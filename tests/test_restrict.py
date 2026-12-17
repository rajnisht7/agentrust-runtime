"""Restrictions at the model gateway: what each rule names (restrict.py), the
instructions added to each request (the adapters), and the model_call that
carries them (edge.py)."""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.approvals import CONTROLS, Gate, Rules
from agentrust_runtime.model_gateway.observe import Observation, RequestedTool
from tests import fake_model, fake_openai
from tests.conftest import Run, serve
from tests.test_approvals import _anthropic, _approvals

from agentrust_runtime.model_gateway.anthropic import MessagesAdapter
from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter
from agentrust_runtime.model_gateway.responses import ResponsesAdapter
from agentrust_runtime.model_gateway.restrict import (
    Restriction,
    action_rule,
    instructions,
    named,
)

HOME = os.path.expanduser("~")


def _rule(restrict: list[Restriction], name: str, args: Any,
          aliases: dict[str, str] | None = None) -> int | None:
    return action_rule(tuple(restrict), name, args, aliases or {}, "/work/proj")


@pytest.mark.parametrize(("pattern", "name", "aliases", "hit"), [
    ("WebSearch", "WebSearch", None, True),
    ("WebSearch", "WebFetch", None, False),
    ("weather.get", "weather_get", None, True),  # cMCP's name, as a model writes it
    ("weather.get", "mcp__cmcp__weather_get", None, True),  # Claude Code's form
    ("weather.get", "get_weather", {"get_weather": "weather.get"}, True),  # an alias
    ("weather.get", "get_weather", None, False),
    ("mcp__*", "mcp__cmcp__weather_get", None, True),
    ("mcp__*", "Bash", None, False),
])
def test_a_tool_rule(pattern: str, name: str, aliases: dict[str, str] | None, hit: bool) -> None:
    assert (_rule([Restriction("tool", pattern)], name, {}, aliases) == 0) is hit


@pytest.mark.parametrize(("pattern", "name", "args", "hit"), [
    ("git push --force*", "Bash", {"command": "git push --force-with-lease"}, True),
    ("git push --force*", "Bash", {"command": "cd x && git push --force"}, False),
    ("*git push --force*", "Bash", {"command": "cd x && git push --force"}, True),
    ("rm -rf *", "exec_command", {"cmd": "rm -rf build"}, True),
    ("rm -rf *", "exec", 'tools.exec_command({cmd:"rm -rf build"})', True),
    ("rm -rf *", "Bash", {"command": "ls"}, False),
    ("rm -rf *", "Bash", {"command": ["rm", "-rf", "x"]}, False),  # not readable as a command
    ("rm -rf *", "Read", {"file_path": "rm -rf x"}, False),  # not a shell tool
])
def test_a_command_rule(pattern: str, name: str, args: Any, hit: bool) -> None:
    assert (_rule([Restriction("command", pattern)], name, args) == 0) is hit


@pytest.mark.parametrize(("pattern", "args", "hit"), [
    ("~/.ssh/*", {"file_path": f"{HOME}/.ssh/id_ed25519"}, True),
    ("~/.ssh/*", {"file_path": "~/.ssh/config"}, True),
    ("~/.ssh/*", {"file_path": f"{HOME}/.sshx/k"}, False),
    ("*.env", {"file_path": "/work/proj/.env"}, True),
    ("*.env", {"path": "/srv/app/prod.env"}, True),
    ("secrets/*", {"file_path": "secrets/k.txt"}, True),  # under the work folder
    ("secrets/*", {"file_path": "/elsewhere/secrets/k.txt"}, False),
    ("/etc/*", {"notebook_path": "/etc/../etc/passwd"}, True),  # as normalised
    ("/etc/*", {"file_path": "/work/proj/etc/x"}, False),
    ("/etc/*", {"command": "cat /etc/passwd"}, False),  # paths in commands are not read
])
def test_a_path_rule(pattern: str, args: Any, hit: bool) -> None:
    assert (_rule([Restriction("path", pattern)], "Read", args) == 0) is hit


@pytest.mark.parametrize(("pattern", "url", "hit"), [
    ("*.example.com", "https://API.Example.com/x", True),
    ("*.example.com", "https://example.com/x", False),
    ("*.Example.COM", "https://api.example.com/x", True),
    ("example.com", "example.com/path", True),
    ("example.com", "https://example.com.evil.net", False),
    ("example.com", "http://[::1", False),  # not a URL
])
def test_a_host_rule(pattern: str, url: str, hit: bool) -> None:
    assert (_rule([Restriction("host", pattern)], "WebFetch", {"url": url}) == 0) is hit


def test_the_first_rule_that_names_it() -> None:
    restrict = [Restriction("model", "x"), Restriction("tool", "Bash"),
                Restriction("command", "ls*"), Restriction("program", "ls")]
    assert _rule(restrict, "Bash", {"command": "ls"}) == 1
    assert _rule(restrict[2:], "Bash", {"command": "ls"}) == 0
    assert _rule([Restriction("program", "ls"), Restriction("agent", "Bash")], "Bash",
                 {"command": "ls"}) is None  # neither names an action


def test_models_and_agents_by_name() -> None:
    restrict = (Restriction("tool", "big-*"), Restriction("model", "big-*"),
                Restriction("agent", "w*"))
    assert named(restrict, "model", "big-model") == 1
    assert named(restrict, "model", "small") is None
    assert named(restrict, "agent", "worker") == 2


def test_the_instructions_say_each_rule_and_preference() -> None:
    text = instructions((Restriction("tool", "WebSearch", "no web"),
                         Restriction("command", "git push*"), Restriction("model", "big-*"),
                         Restriction("agent", "worker", "it is slow")), ("Use pytest.",))
    assert text is not None
    assert "- the tool WebSearch (no web)" in text
    assert "- shell commands matching `git push*`" in text
    assert "- handing tasks to worker (it is slow)" in text
    assert "big-*" not in text  # the model cannot choose its model
    assert text.endswith("They prefer:\n- Use pytest.")
    assert instructions((Restriction("model", "x"),), ()) is None
    assert instructions((), ()) is None
    assert "Do not use" not in (instructions((), ("a",)) or "")


# ── The instructions in each request ─────────────────────────────────────────


@pytest.mark.parametrize(("given", "system"), [
    ({}, "RULES"),
    ({"system": "Be kind."}, "Be kind.\n\nRULES"),
    ({"system": ""}, "RULES"),
    ({"system": [{"type": "text", "text": "Be kind.", "cache_control": {"type": "ephemeral"}}]},
     [{"type": "text", "text": "Be kind.", "cache_control": {"type": "ephemeral"}},
      {"type": "text", "text": "RULES"}]),
])
def test_messages_get_the_instructions_after_their_own(given: dict[str, Any], system: Any) -> None:
    body = json.dumps({"model": "m", "messages": [], **given}).encode()
    out = json.loads(MessagesAdapter().instructed(body, "RULES") or b"")
    assert out["system"] == system and out["messages"] == []


def test_chat_completions_get_them_after_the_leading_instructions() -> None:
    messages = [{"role": "system", "content": "a"}, {"role": "developer", "content": "b"},
                {"role": "user", "content": "hi"}, {"role": "system", "content": "late"}]
    body = json.dumps({"model": "m", "messages": messages}).encode()
    out = json.loads(ChatCompletionsAdapter().instructed(body, "RULES") or b"")
    assert [m["content"] for m in out["messages"]] == ["a", "b", "RULES", "hi", "late"]
    assert out["messages"][2]["role"] == "system"
    assert ChatCompletionsAdapter().instructed(b'{"model": "m"}', "RULES") is None


@pytest.mark.parametrize(("given", "instructions_"), [
    ({}, "RULES"), ({"instructions": "Be kind."}, "Be kind.\n\nRULES"),
])
def test_responses_get_them_in_their_instructions(given: dict[str, Any],
                                                   instructions_: str) -> None:
    body = json.dumps({"model": "m", "input": "hi", **given}).encode()
    out = json.loads(ResponsesAdapter().instructed(body, "RULES") or b"")
    assert out["instructions"] == instructions_ and out["input"] == "hi"


@pytest.mark.parametrize("adapter", [MessagesAdapter(), ChatCompletionsAdapter(),
                                     ResponsesAdapter()])
def test_not_a_request_is_left_alone(adapter: Any) -> None:
    assert adapter.instructed(b"not json", "RULES") is None
    assert adapter.instructed(b"[1]", "RULES") is None


# ── At the gateway ───────────────────────────────────────────────────────────


@pytest.fixture
def controlled(upstream: str, openai_upstream: str, tmp_path: pathlib.Path) -> Iterator[Any]:
    """A gateway enforcing *restrict* (and more Rules), asking no one;
    returns (url, run, gate, asks path)."""
    stops = []

    def make(*restrict: Restriction, **more: Any) -> tuple[str, Run, Gate, pathlib.Path]:
        run = Run(tmp_path)
        path = tmp_path / f"approvals-{len(stops)}.jsonl"
        asks.create(path)
        gate = Gate(Rules(timeout_seconds=30, ask=False, restrict=restrict, **more), path,
                    run.edge)
        if gate.rules.instructions:
            run.edge.instruct(gate.rules.instructions)
        url, stop = serve(create_app(
            run.edge, {"anthropic": upstream, "openai": openai_upstream + "/v1"}, gate=gate))
        stops.append(stop)
        return url, run, gate, path

    yield make
    for stop in stops:
        stop()


def test_a_restricted_model_gets_why(controlled):
    url, run, _, _ = controlled(Restriction("model", "fake-*", "too costly"))
    fake_model.RECEIVED.clear()
    got = _anthropic(url, "fake-text")
    assert got.status_code == 403
    assert "the model fake-text breaks a rule the person running you set: too costly" in got.text
    assert fake_model.RECEIVED == [] and run.blocks == []


def test_a_restricted_provider_tool_is_refused_before_it_could_run(controlled):
    url, _, _, _ = controlled(Restriction("tool", "web_search", "no web"))
    tools = [{"type": "web_search_20250305", "name": "web_search"}]
    got = _anthropic(url, "fake-text", tools=tools)
    assert got.status_code == 400 and "web_search would run at the provider" in got.text
    # Another provider tool runs as it would without controls (nothing is asked).
    other = [{"type": "web_search_20250305", "name": "web_fetch"}]
    assert _anthropic(url, "fake-text", tools=other).status_code == 200


@pytest.mark.parametrize("stream", [False, True])
def test_one_of_two_actions_refused_the_other_reaches_the_agent(controlled, stream):
    url, run, gate, path = controlled(Restriction("tool", "get_time"))
    got = _anthropic(url, "fake-two-tools", stream=stream)
    assert got.status_code == 200
    text = got.text
    assert "get_weather" in text and "Refused: get_time breaks a rule" in text
    [refusal] = _approvals(run)
    assert refusal["body"]["approver"] == CONTROLS and refusal["body"]["index"] == 1
    assert refusal["body"]["rule"] == 0
    assert not any("ask" in e for e in asks.read(path)[0])
    # One action stays the agent's: the model is not asked to go on.
    assert [b for b in run.blocks if b["kind"] == "model_call" and "continues" in b["body"]] == []


@pytest.mark.parametrize("stream", [False, True])
def test_every_action_refused_the_model_goes_on(controlled, stream):
    url, run, _, _ = controlled(Restriction("tool", "get_weather", "not today"))
    got = _anthropic(url, "fake-tool", stream=stream)
    assert got.status_code == 200
    calls = [b for b in run.blocks if b["kind"] == "model_call"]
    assert len(calls) == 2 and "continues" in calls[1]["body"]
    assert "not today" in got.text


def test_the_limit_stops_the_run(controlled):
    url, _, gate, path = controlled(Restriction("tool", "get_*"), limit=2)
    assert _anthropic(url, "fake-two-tools").status_code == 200  # both refused: 2
    assert gate.stopped is not None and "2 actions broke the agent's controls" in gate.stopped
    [stop] = [e for e in asks.read(path)[0] if "stop" in e]
    assert stop == {"stop": "controls_limit", "by": "model-gateway", "refused": 2}
    assert _anthropic(url, "fake-text").status_code == 403


def test_every_call_carries_the_instructions_and_says_so(controlled):
    text = instructions((Restriction("tool", "get_weather"),), ("Be brief.",))
    url, run, _, _ = controlled(Restriction("tool", "get_weather"), instructions=text)
    fake_model.RECEIVED.clear()
    assert _anthropic(url, "fake-tool", system="Mine.").status_code == 200
    sent = [json.loads(b) for p, _, b in fake_model.RECEIVED if p.endswith("/messages")]
    assert len(sent) == 2 and all(s["system"] == f"Mine.\n\n{text}" for s in sent)
    calls = [b for b in run.blocks if b["kind"] == "model_call"]
    assert [c["body"].get("preferred") for c in calls] == [True, True]


def test_openai_calls_carry_them_too(controlled):
    url, run, _, _ = controlled(instructions="Prefer brevity, é.")
    fake_openai.RECEIVED.clear()
    body = {"model": "gpt-text", "messages": [{"role": "user", "content": "hi"}]}
    got = httpx.post(url + "/openai/chat/completions", json=body,
                     headers={"authorization": "Bearer k"}, timeout=60)
    assert got.status_code == 200
    [(_, _, sent)] = fake_openai.RECEIVED
    assert json.loads(sent)["messages"][0] == {"role": "system", "content": "Prefer brevity, é."}
    [call] = [b for b in run.blocks if b["kind"] == "model_call"]
    assert call["body"]["preferred"] is True


def test_a_call_whose_request_lacks_them_is_not_preferred(tmp_path: pathlib.Path) -> None:
    run = Run(tmp_path)
    run.edge.instruct("Be brief.\nAlways.")
    seen = Observation(model="m")
    plain = run.edge.record(b'{"system": "other"}', b"{}", seen)
    carried = run.edge.record(json.dumps({"system": "Be brief.\nAlways."}).encode(), b"{}", seen)
    blocks = {b["seq"]: b for b in run.blocks}
    assert "preferred" not in blocks[plain.seq]["body"]
    assert blocks[carried.seq]["body"]["preferred"] is True


def test_a_refusal_needs_no_person_and_names_its_rule(tmp_path: pathlib.Path) -> None:
    run = Run(tmp_path)
    path = tmp_path / "approvals.jsonl"
    asks.create(path)
    gate = Gate(Rules(timeout_seconds=30, ask=False,
                      restrict=(Restriction("path", "~/.ssh/*", "keys"),)), path, run.edge)
    tools = [RequestedTool("Read", {"file_path": "~/.ssh/id_ed25519"}),
             RequestedTool("Read", {"file_path": "README.md"}),
             RequestedTool("web_search", {"q": "x"}, client=False)]
    call = run.edge.record(b"{}", b"{}", Observation(model="m", tools=tools))
    assert gate.needs(call, tools)
    assert not gate.needs(call, tools[1:])
    denied = asyncio.run(gate.answer(call, tools))
    assert list(denied.texts) == [0] and denied.restricted
    assert "files matching `~/.ssh/*` (keys)" in denied.texts[0]
    [refusal] = _approvals(run)
    assert refusal["body"]["rule"] == 0 and refusal["body"]["approver"] == CONTROLS


def test_a_compressed_request_goes_on_as_plain_json_with_the_instructions(controlled):
    import gzip

    url, run, _, _ = controlled(instructions="Be brief.")
    fake_model.RECEIVED.clear()
    body = {"model": "fake-text", "max_tokens": 64,
            "messages": [{"role": "user", "content": "hi"}]}
    packed = gzip.compress(json.dumps(body).encode())
    got = httpx.post(url + "/anthropic/v1/messages", content=packed,
                     headers={"x-api-key": "k", "anthropic-version": "2023-06-01",
                              "content-type": "application/json", "content-encoding": "gzip"},
                     timeout=60)
    assert got.status_code == 200
    [(_, headers, sent)] = fake_model.RECEIVED
    assert "content-encoding" not in headers
    assert json.loads(sent)["system"] == "Be brief."
    [call] = [b for b in run.blocks if b["kind"] == "model_call"]
    assert call["body"]["preferred"] is True
