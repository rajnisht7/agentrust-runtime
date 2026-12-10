"""Approvals: each action a model call asks for waits for a person, the answer is
signed, and only approved actions reach the agent as the model asked."""

from __future__ import annotations

import json
import pathlib
import threading
import time
from collections.abc import Iterator
from typing import Any

import anthropic
import httpx
import openai
import pytest
from agentrust_trace.behavior import block_digest
from agentrust_trace.edge import Committer

from agentrust_runtime import asks
from agentrust_runtime.model_gateway import app as gateway_app
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.approvals import Gate, Guidance, Rules
from agentrust_runtime.model_gateway.observe import Observation, RequestedTool
from tests import fake_model, fake_openai
from tests.conftest import Run, serve
from tests.fake_model import TOOL_INPUT

HEADERS = {"x-api-key": "test-key", "anthropic-version": "2023-06-01"}
GUIDE = Guidance("Use get_forecast instead.", "sha256:" + "a" * 64)
ANY_GUIDE = Guidance("Ask the user what to do.", "sha256:" + "b" * 64)


@pytest.fixture
def gated(upstream: str, openai_upstream: str, tmp_path: pathlib.Path) -> Iterator[Any]:
    """A gateway whose actions wait for a person; returns (url, run, gate, asks path)."""
    stops = []

    def make(**rules: Any) -> tuple[str, Run, Gate, pathlib.Path]:
        run = Run(tmp_path)
        path = tmp_path / f"approvals-{len(stops)}.jsonl"
        asks.create(path)
        gate = Gate(Rules(**{"timeout_seconds": 30, **rules}), path, run.edge)
        url, stop = serve(create_app(
            run.edge, {"anthropic": upstream, "openai": openai_upstream + "/v1"}, gate=gate))
        stops.append(stop)
        return url, run, gate, path

    yield make
    for stop in stops:
        stop()


def answering(path: pathlib.Path, *answers: tuple[bool, str | None],
              delay: float = 0.0) -> threading.Thread:
    """Answer the asks as they come, in order, each with (allow, remember)."""

    def go() -> None:
        done: set[str] = set()
        deadline = time.monotonic() + 20
        for allow, remember in answers:
            while time.monotonic() < deadline:
                open_ = [e["ask"] for e in asks.waiting(path) if e["ask"] not in done]
                if open_:
                    time.sleep(delay)
                    asks.answer(path, open_[0], allow, remember)
                    done.add(open_[0])
                    break
                time.sleep(0.02)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


def _anthropic(url: str, model: str, *, stream: bool = False, **extra: Any) -> httpx.Response:
    body = {"model": model, "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}],
            **({"stream": True} if stream else {}), **extra}
    return httpx.post(url + "/anthropic/v1/messages", content=json.dumps(body).encode(),
                      headers=HEADERS, timeout=60)


def _direct(upstream: str, model: str, *, stream: bool = False) -> bytes:
    """What the upstream itself sends for the same request."""
    body = {"model": model, "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}],
            **({"stream": True} if stream else {})}
    return httpx.post(upstream + "/v1/messages", content=json.dumps(body).encode(),
                      headers=HEADERS, timeout=60).content


def _sdk(url: str) -> anthropic.Anthropic:
    return anthropic.Anthropic(base_url=url + "/anthropic", api_key="test-key", max_retries=0)


def _approvals(run: Run) -> list[dict[str, Any]]:
    return [b for b in run.blocks if b["kind"] == "approval"]


def _closed(path: pathlib.Path) -> list[dict[str, Any]]:
    return [e for e in asks.read(path)[0] if "closed" in e]


def _granted(path: pathlib.Path) -> list[dict[str, Any]]:
    return [e for e in asks.read(path)[0] if "granted" in e]


# ── Approved ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stream", [False, True])
def test_an_approved_action_reaches_the_agent_as_the_model_asked(gated, upstream, stream):
    url, run, _, path = gated()
    answering(path, (True, None))
    response = _anthropic(url, "fake-tool", stream=stream)
    direct = _direct(upstream, "fake-tool", stream=stream)
    # Exactly as the model sent it (in a stream, a ping may go ahead of held events).
    assert sorted(response.content.split(b"\n\n")) == sorted(direct.split(b"\n\n"))
    [call] = run.calls()
    [approval] = _approvals(run)
    assert approval["body"] == {
        "approver": "local-user", "approves": block_digest(call), "decision": "approved",
        "index": 0, "tool": "get_weather", "args": call["body"]["requested_tools"][0]["args"],
    }
    assert approval["parents"] == [block_digest(call)]
    [ask] = [e for e in asks.read(path)[0] if "ask" in e]
    assert (ask["tool"], ask["input"], ask["call"], ask["index"]) == (
        "get_weather", TOOL_INPUT, block_digest(call), 0)
    assert _closed(path) == [{"closed": ask["ask"], "allow": True, "by": "local-user",
                              "approval": block_digest(approval)}]
    # cMCP's grant: the approved action, as the approval names it.
    assert _granted(path) == [{"granted": block_digest(approval), "tool": "get_weather",
                               "args": approval["body"]["args"]}]
    assert run.verify() == {"classification": "verified", "codes": []}


def test_the_sdk_gets_the_approved_tool_use(gated):
    url, run, _, path = gated()
    answering(path, (True, None))
    with _sdk(url).messages.stream(model="fake-tool", max_tokens=64,
                                   messages=[{"role": "user", "content": "hi"}]) as s:
        message = s.get_final_message()
    assert [b.type for b in message.content] == ["text", "tool_use"]
    assert message.content[1].input == TOOL_INPUT and message.stop_reason == "tool_use"


# ── Denied ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stream", [False, True])
def test_a_denied_action_becomes_its_guidance_and_the_turn_ends(gated, stream):
    url, run, _, path = gated(guidance={"get_weather": GUIDE})
    answering(path, (False, None))
    client = _sdk(url)
    params = {"model": "fake-tool", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    assert [b.type for b in message.content] == ["text", "text"]
    assert message.content[1].text == (
        "Not approved: get_weather (the person approving this run's actions denied it). "
        "Use get_forecast instead.")
    assert message.stop_reason == "end_turn"
    [call] = run.calls()
    [approval] = _approvals(run)
    assert approval["body"]["decision"] == "rejected"
    assert approval["body"]["guidance"] == GUIDE.commitment
    # The record keeps what the model sent: the action it asked for.
    assert call["body"]["requested_tools"][0]["tool"] == "get_weather"
    assert run.verify()["classification"] == "verified"
    assert _granted(path) == []  # nothing for cMCP to let run


@pytest.mark.parametrize("stream", [False, True])
def test_one_of_two_actions_denied(gated, stream):
    url, run, _, path = gated()
    answering(path, (True, None), (False, None))
    client = _sdk(url)
    params = {"model": "fake-two-tools", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    kinds = [(b.type, getattr(b, "name", None)) for b in message.content]
    assert kinds == [("text", None), ("tool_use", "get_weather"), ("text", None)]
    assert message.content[2].text.startswith("Not approved: get_time")
    assert message.stop_reason == "tool_use"  # one action is still the agent's to run
    decisions = sorted((a["body"]["index"], a["body"]["decision"]) for a in _approvals(run))
    assert decisions == [(0, "approved"), (1, "rejected")]


def test_no_answer_in_time_is_a_denial_with_the_default_guidance(gated):
    url, run, _, path = gated(timeout_seconds=1, default_guidance=ANY_GUIDE)
    message = _sdk(url).messages.create(model="fake-tool", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == (
        "Not approved: get_weather (no one answered within 1 seconds). Ask the user what to do.")
    [approval] = _approvals(run)
    assert (approval["body"]["approver"], approval["body"]["guidance"]) == (
        "timeout", ANY_GUIDE.commitment)
    assert asks.waiting(path) == []


# ── Not asked ────────────────────────────────────────────────────────────────


def test_an_excepted_tool_is_not_asked(gated, upstream):
    url, run, _, path = gated(except_tools=frozenset({"get_weather"}))
    response = _anthropic(url, "fake-tool")
    assert response.content == _direct(upstream, "fake-tool")
    assert _approvals(run) == [] and asks.read(path)[0] == []


def test_a_reply_without_actions_passes_through(gated, upstream):
    url, run, _, path = gated()
    assert _anthropic(url, "fake-text").content == _direct(upstream, "fake-text")
    assert asks.read(path)[0] == []


@pytest.mark.parametrize("remember", ["action", "tool"])
def test_a_remembered_answer_is_signed_again_without_asking(gated, remember):
    url, run, _, path = gated()
    answering(path, (True, remember))
    _anthropic(url, "fake-tool")
    first = _approvals(run)[0]
    _anthropic(url, "fake-tool")  # the same action again: no one is asked
    assert len([e for e in asks.read(path)[0] if "ask" in e]) == 1
    second = _approvals(run)[1]
    assert second["body"]["approver"] == "remembered"
    assert second["body"]["decision"] == "approved"
    assert second["parents"] == [second["body"]["approves"], block_digest(first)]
    assert [g["granted"] for g in _granted(path)] == [block_digest(first), block_digest(second)]


def test_remembering_an_action_does_not_allow_other_input(gated):
    url, run, _, path = gated()
    answering(path, (True, "action"), (False, None))
    _anthropic(url, "fake-tool")
    _anthropic(url, "fake-two-tools")  # get_weather with the same input, and get_time
    later = _approvals(run)[1:]
    assert [(a["body"]["tool"], a["body"]["approver"]) for a in later] == [
        ("get_weather", "remembered"), ("get_time", "local-user")]


def test_a_tool_the_provider_ran_is_not_asked(gated):
    """It ran before the gateway saw it: no one could have approved it, so the
    record shows it without an approval (approval_missing in the signals)."""
    url, run, _, path = gated()
    _anthropic(url, "fake-server-tool")
    assert asks.read(path)[0] == [] and _approvals(run) == []


def test_the_first_answer_to_an_ask_is_the_answer(gated):
    url, run, _, path = gated()

    def answer_twice() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            open_ = asks.waiting(path)
            if open_:
                asks.append(path, {"answer": open_[0]["ask"], "allow": True})
                asks.append(path, {"answer": open_[0]["ask"], "allow": False})
                return
            time.sleep(0.02)

    threading.Thread(target=answer_twice, daemon=True).start()
    _anthropic(url, "fake-tool")
    [approval] = _approvals(run)
    assert approval["body"]["decision"] == "approved"


def test_a_client_that_leaves_does_not_count_toward_the_deny_limit(gated):
    url, run, gate, path = gated(deny_limit=1)
    with pytest.raises(httpx.ReadTimeout):
        _anthropic_timeout(url, 1.0)
    deadline = time.monotonic() + 10
    while not _approvals(run) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _approvals(run)[0]["body"]["approver"] == "shutdown"
    assert gate.stopped is None and not [e for e in asks.read(path)[0] if "stop" in e]


def _anthropic_timeout(url: str, timeout: float) -> httpx.Response:
    body = {"model": "fake-tool", "max_tokens": 64, "stream": True,
            "messages": [{"role": "user", "content": "hi"}]}
    return httpx.post(url + "/anthropic/v1/messages", headers=HEADERS, timeout=timeout,
                      content=json.dumps(body).encode())


def _gate_answers(tmp_path: pathlib.Path, tools: list[RequestedTool],
                  *answers: tuple[bool, str | None], gate: Gate | None = None,
                  run: Run | None = None) -> tuple[Run, Gate, dict[int, str]]:
    """Sign a model call asking for *tools* and let the gate answer it, the
    person answering as given."""
    import asyncio

    run = run or Run(tmp_path)
    if gate is None:
        path = tmp_path / "approvals.jsonl"
        asks.create(path)
        gate = Gate(Rules(timeout_seconds=30), path, run.edge)
    call = run.edge.record(b"{}", b"{}", Observation(model="m", tools=tools))
    answering(gate.asks_path, *answers)
    return run, gate, asyncio.run(gate.answer(call, tools))


def test_only_the_actions_the_client_runs_are_asked(tmp_path):
    tools = [RequestedTool("web_search", {"q": "x"}, client=False),
             RequestedTool("get_weather", TOOL_INPUT)]
    run, gate, denied = _gate_answers(tmp_path, tools, (True, None))
    [ask] = [e for e in asks.read(gate.asks_path)[0] if "ask" in e]
    assert (ask["tool"], ask["index"]) == ("get_weather", 1)
    assert [(a["body"]["index"], a["body"]["tool"]) for a in _approvals(run)] == [
        (1, "get_weather")]
    assert denied == {}


def test_remembering_an_action_does_not_allow_the_tool_with_other_input(tmp_path):
    run, gate, _ = _gate_answers(tmp_path, [RequestedTool("get_weather", TOOL_INPUT)],
                                 (True, "action"))
    other = [RequestedTool("get_weather", {"city": "Rome", "days": 1})]
    _, _, denied = _gate_answers(tmp_path, other, (False, None), gate=gate, run=run)
    assert [a["body"]["approver"] for a in _approvals(run)] == ["local-user", "local-user"]
    assert list(denied) == [0]


def test_remembering_a_tool_allows_it_with_any_input(tmp_path):
    run, gate, _ = _gate_answers(tmp_path, [RequestedTool("get_weather", TOOL_INPUT)],
                                 (True, "tool"))
    other = [RequestedTool("get_weather", {"city": "Rome", "days": 1})]
    _, _, denied = _gate_answers(tmp_path, other, gate=gate, run=run)
    assert [a["body"]["approver"] for a in _approvals(run)] == ["local-user", "remembered"]
    assert denied == {}


def test_a_denied_streamed_action_leaves_no_trace_of_its_input(gated):
    """The text block that replaces it carries only text, never the tool's input."""
    url, _, _, path = gated()
    answering(path, (False, None))
    events = [json.loads(gateway_app._fields(raw)[1])
              for raw in gateway_app._split(_anthropic(url, "fake-tool", stream=True).content)[0]
              if not raw.startswith(b":")]
    started = [e for e in events if e.get("type") == "content_block_start"]
    denied_index = started[-1]["index"]
    assert started[-1]["content_block"] == {"type": "text", "text": ""}
    deltas = [e["delta"]["type"] for e in events
              if e.get("type") == "content_block_delta" and e["index"] == denied_index]
    assert deltas == ["text_delta"]
    assert b"Paris" not in json.dumps(events).encode()


# ── Refused ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("tools", [
    [{"type": "web_search_20250305", "name": "web_search"}],
    [{"type": "code_execution_20250825", "name": "code_execution"}],
    [{"type": "some_future_tool_20990101", "name": "future"}],
])
def test_a_tool_the_provider_runs_is_refused_before_it_runs(gated, tools):
    url, run, _, _ = gated()
    before = len(fake_model.RECEIVED)
    response = _anthropic(url, "fake-text", tools=tools)
    assert response.status_code == 400
    assert response.headers["x-should-retry"] == "false"
    assert tools[0]["name"] in response.json()["error"]["message"]
    assert len(fake_model.RECEIVED) == before and run.calls() == []


def test_client_run_typed_tools_and_plain_tools_are_held_not_refused(gated):
    url, _, _, path = gated()
    answering(path, (True, None))
    tools = [{"type": "bash_20250124", "name": "bash"},
             {"name": "get_weather", "input_schema": {"type": "object"}}]
    assert _anthropic(url, "fake-tool", tools=tools).status_code == 200


def test_the_deny_limit_stops_the_run(gated):
    url, run, gate, path = gated(deny_limit=1)
    answering(path, (False, None))
    _anthropic(url, "fake-tool")
    assert gate.stopped is not None
    assert [e for e in asks.read(path)[0] if "stop" in e] == [
        {"stop": "deny_limit", "by": "model-gateway", "denied": 1}]
    before = len(fake_model.RECEIVED)
    refused = _anthropic(url, "fake-text")
    assert refused.status_code == 403 and "stopped" in refused.json()["error"]["message"]
    assert len(fake_model.RECEIVED) == before  # never reached the model


# ── Waiting ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stream", [False, True])
def test_a_long_wait_keeps_the_client_waiting(gated, monkeypatch, stream):
    monkeypatch.setattr(gateway_app, "KEEPALIVE_SECONDS", 0.05)
    url, run, _, path = gated()
    answering(path, (True, None), delay=0.6)
    response = _anthropic(url, "fake-tool", stream=stream)
    if stream:
        assert b": waiting for approval\n\n" in response.content
    else:
        assert response.content.startswith(b" ")
        assert response.json()["content"][1]["input"] == TOOL_INPUT
    message_sdk = _sdk(url)
    answering(path, (True, None), delay=0.6)
    with message_sdk.messages.stream(model="fake-tool", max_tokens=64,
                                     messages=[{"role": "user", "content": "hi"}]) as s:
        assert s.get_final_message().content[1].input == TOOL_INPUT


def test_a_client_that_leaves_while_waiting_leaves_a_signed_denial(gated):
    url, run, _, path = gated()
    with pytest.raises(httpx.ReadTimeout):
        httpx.post(url + "/anthropic/v1/messages", headers=HEADERS, timeout=1.0,
                   content=json.dumps({"model": "fake-tool", "max_tokens": 64, "stream": True,
                                       "messages": [{"role": "user", "content": "hi"}]}).encode())
    deadline = time.monotonic() + 10
    while not _approvals(run) and time.monotonic() < deadline:
        time.sleep(0.05)
    [approval] = _approvals(run)
    assert (approval["body"]["approver"], approval["body"]["decision"]) == ("shutdown", "rejected")
    assert [e["by"] for e in _closed(path)] == ["shutdown"]


# ── Chat Completions ─────────────────────────────────────────────────────────


def _openai(url: str) -> openai.OpenAI:
    return openai.OpenAI(base_url=url + "/openai", api_key="test-key", max_retries=0)


@pytest.mark.parametrize("stream", [False, True])
def test_chat_completions_approve_one_deny_the_other(gated, stream):
    url, run, _, path = gated(guidance={"get_time": GUIDE})
    answering(path, (True, None), (False, None))
    client = _openai(url)
    params = {"model": "gpt-two-tools", "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.chat.completions.stream(**params) as s:
            message = s.get_final_completion().choices[0].message
    else:
        message = client.chat.completions.create(**params).choices[0].message
    assert [c.function.name for c in message.tool_calls] == ["get_weather"]
    assert message.content.endswith("Use get_forecast instead.")
    decisions = sorted((a["body"]["index"], a["body"]["decision"]) for a in _approvals(run))
    assert decisions == [(0, "approved"), (1, "rejected")]


@pytest.mark.parametrize("stream", [False, True])
def test_chat_completions_all_denied_finishes_with_stop(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, None), (False, None))
    client = _openai(url)
    params = {"model": "gpt-two-tools", "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.chat.completions.stream(**params) as s:
            choice = s.get_final_completion().choices[0]
    else:
        choice = client.chat.completions.create(**params).choices[0]
    assert choice.finish_reason == "stop" and not choice.message.tool_calls
    assert choice.message.content.count("Not approved:") == 2


def test_the_second_of_two_streamed_calls_keeps_a_contiguous_index(gated):
    url, _, _, path = gated()
    answering(path, (False, None), (True, None))
    with _openai(url).chat.completions.stream(
            model="gpt-two-tools", messages=[{"role": "user", "content": "hi"}]) as s:
        calls = s.get_final_completion().choices[0].message.tool_calls
    assert [c.function.name for c in calls] == ["get_time"]
    assert json.loads(calls[0].function.arguments) == {"tz": "CET"}


def test_chat_completions_refuses_provider_search(gated):
    url, run, _, _ = gated()
    before = len(fake_openai.RECEIVED)
    response = httpx.post(url + "/openai/chat/completions", timeout=30, json={
        "model": "gpt-text", "messages": [{"role": "user", "content": "hi"}],
        "web_search_options": {}})
    assert response.status_code == 400 and len(fake_openai.RECEIVED) == before


# ── The answer file ──────────────────────────────────────────────────────────


def test_answers_only_reach_open_asks(tmp_path):
    path = tmp_path / "approvals.jsonl"
    asks.create(path)
    asks.append(path, {"ask": "a1", "tool": "t", "until": time.time() + 60})
    asks.append(path, {"ask": "a2", "tool": "t", "until": time.time() - 1})  # passed
    assert [e["ask"] for e in asks.waiting(path)] == ["a1"]
    assert asks.answer(path, "a2", True) is False
    assert asks.answer(path, "nope", True) is False
    assert asks.answer(path, "a1", True, "tool") is True
    assert asks.answer(path, "a1", False) is False  # answered already
    with pytest.raises(ValueError):
        asks.answer(path, "a1", False, "action")


def test_a_half_written_line_waits(tmp_path):
    path = tmp_path / "approvals.jsonl"
    asks.create(path)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write('{"ask": "a1"')
    assert asks.read(path) == ([], 0)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(', "until": 1}\nnot json\n[1]\n')
    entries, offset = asks.read(path)
    assert entries == [{"ask": "a1", "until": 1}] and offset == path.stat().st_size


def test_the_answer_file_is_private_and_never_followed_through_a_link(tmp_path):
    path = tmp_path / "approvals.jsonl"
    asks.create(path)
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        asks.create(path)
    link = tmp_path / "link.jsonl"
    link.symlink_to(path)
    with pytest.raises(OSError):
        asks.append(link, {"answer": "x", "allow": True})
    assert asks.read(link) == ([], 0)


def test_the_record_commits_to_what_the_model_sent_not_what_the_agent_got(gated, upstream):
    url, run, _, path = gated()
    answering(path, (False, None))
    response = _anthropic(url, "fake-tool")
    [call] = run.calls()
    committer = Committer(run.commitment_key)
    assert call["body"]["response"] == committer.bytes(_direct(upstream, "fake-tool"))
    assert call["body"]["response"] != committer.bytes(response.content)
