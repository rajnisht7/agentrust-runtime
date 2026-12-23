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
from agentrust_runtime.model_gateway.approvals import Denials, Gate, Guidance, Rules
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


def answering(path: pathlib.Path, *answers: tuple[Any, Any],
              delay: float = 0.0) -> threading.Thread:
    """Answer the asks as they come, in order, each with (allow, remember);
    (False, "explore") denies and asks for other ways, ("choose", n or None)
    answers the next list of ways."""

    def go() -> None:
        done: set[str] = set()
        deadline = time.monotonic() + 20
        for first, second in answers:
            while time.monotonic() < deadline:
                if first == "choose":
                    open_ = [e["ways"] for e in asks.ways(path) if e["ways"] not in done]
                else:
                    open_ = [e["ask"] for e in asks.waiting(path) if e["ask"] not in done]
                if open_:
                    time.sleep(delay)
                    if first == "choose":
                        asks.choose(path, open_[0], second)
                    elif second == "explore":
                        asks.answer(path, open_[0], False, explore=True)
                    elif second == "again":
                        asks.answer(path, open_[0], True, again=True)
                    else:
                        asks.answer(path, open_[0], first, second)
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


def test_an_action_that_may_have_happened_is_asked_again_with_a_warning(gated):
    """The person allowed this action for the run; then cMCP lost the reply of
    the call it made for it. The same action again is asked, with the warning,
    not approved as remembered; once allowed again, the warning is spent."""
    url, run, _, path = gated()
    params = {"model": "fake-tool", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    held = lambda: [e for e in asks.read(path)[0] if "ask" in e]  # noqa: E731
    answering(path, (True, "action")).join(0)
    _sdk(url).messages.create(**params)
    args = run.calls()[0]["body"]["requested_tools"][0]["args"]
    lost = "sha256:" + "9" * 64
    # A lost reply of another action, or of another tool, changes nothing here.
    asks.append(path, {"unknown": "sha256:" + "8" * 64, "edge": "cmcp", "tool": "get_weather",
                       "args": "sha256:" + "7" * 64})
    asks.append(path, {"unknown": "sha256:" + "6" * 64, "edge": "cmcp", "tool": "get_time",
                       "args": args})
    _sdk(url).messages.create(**params)
    assert len(held()) == 1
    asks.append(path, {"unknown": lost, "edge": "cmcp", "tool": "get_weather", "args": args})
    answering(path, (True, None))
    _sdk(url).messages.create(**params)
    assert len(held()) == 2 and held()[1]["maybe_done"] == lost
    assert "maybe_done" not in held()[0]
    # Allowed, it is retried as the same operation: cMCP is told which call's.
    assert [e for e in asks.read(path)[0] if "retry" in e] == [{"retry": lost}]
    _sdk(url).messages.create(**params)  # allowed again knowing: remembered once more
    assert len(held()) == 2
    assert [a["body"]["approver"] for a in _approvals(run)] == [
        "local-user", "remembered", "local-user", "remembered"]


def test_done_again_an_action_that_may_have_happened_is_a_new_operation(gated):
    url, run, _, path = gated()
    params = {"model": "fake-tool", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    answering(path, (True, None)).join(0)
    _sdk(url).messages.create(**params)
    args = run.calls()[0]["body"]["requested_tools"][0]["args"]
    asks.append(path, {"unknown": "sha256:" + "9" * 64, "edge": "cmcp", "tool": "get_weather",
                       "args": args})
    answering(path, (True, "again"))
    _sdk(url).messages.create(**params)
    entries = asks.read(path)[0]
    assert [e.get("again") for e in entries if "answer" in e] == [None, True]
    assert [e for e in entries if "retry" in e] == []  # no retry: a new operation
    assert [a["body"]["decision"] for a in _approvals(run)] == ["approved", "approved"]


def test_only_an_allowed_action_that_may_have_happened_is_done_again(tmp_path):
    path = tmp_path / asks.ASKS
    asks.create(path)
    asks.append(path, {"ask": "a1", "tool": "pay", "input": {}, "until": time.time() + 60,
                       "maybe_done": "sha256:" + "9" * 64})
    asks.append(path, {"ask": "a2", "tool": "pay", "input": {}, "until": time.time() + 60})
    assert asks.reply(path, {"id": "a2", "allow": True, "again": True})[0] == 400  # no warning
    assert asks.reply(path, {"id": "a1", "allow": False, "again": True})[0] == 400  # denied
    assert asks.reply(path, {"id": "a1", "allow": True, "again": "yes"})[0] == 400
    assert asks.reply(path, {"id": "a1", "allow": True, "again": True}) == (
        200, {"answered": "a1"})
    assert asks.read(path)[0][-1] == {"answer": "a1", "allow": True, "again": True}


def test_past_a_token_limit_the_gateway_does_not_ask_the_model_to_go_on(gated):
    """The first call used 34 output tokens, past a limit of 30: after the
    denial, the gateway makes no call of its own; the agent gets the denial."""
    url, run, _, path = gated()
    run.edge.limits = {"max_output_tokens": 30}
    answering(path, (False, None))
    before = len(fake_model.RECEIVED)
    message = _sdk(url).messages.create(
        model="fake-tool", max_tokens=64, messages=[{"role": "user", "content": "hi"}])
    assert [b.type for b in message.content] == ["text", "text"]
    assert message.content[1].text.startswith("Not approved: get_weather")
    assert len(fake_model.RECEIVED) - before == 1
    assert len(run.calls()) == 1
    with pytest.raises(anthropic.PermissionDeniedError, match="limit of 30 output tokens"):
        _sdk(url).messages.create(
            model="fake-text", max_tokens=64, messages=[{"role": "user", "content": "hi"}])
    assert len(fake_model.RECEIVED) - before == 1  # refused before the model


@pytest.mark.parametrize("stream", [False, True])
def test_a_denied_action_is_handed_back_and_the_model_goes_on(gated, stream):
    url, run, _, path = gated(guidance={"get_weather": GUIDE})
    answering(path, (False, None))
    client = _sdk(url)
    params = {"model": "fake-tool", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    before = len(fake_model.RECEIVED)
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    denial = ("Not approved: get_weather (the person approving this run's actions denied it). "
              "Use get_forecast instead.")
    # The agent gets one reply: the model's text, the denial in the action's
    # place, and what the model said once told (in the same turn).
    assert [b.type for b in message.content] == ["text", "text", "text"]
    assert [b.text for b in message.content] == [
        "Let me look.", denial, "Going on without it. " + denial]
    assert message.stop_reason == "end_turn"
    first, after = run.calls()
    [approval] = _approvals(run)
    assert approval["body"]["decision"] == "rejected"
    assert approval["body"]["guidance"] == GUIDE.commitment
    # The record keeps what the model sent: the action it asked for.
    assert first["body"]["requested_tools"][0]["tool"] == "get_weather"
    # The gateway's own call: the agent's request, the reply, the denial as a
    # tool error; not streamed, with the agent's credentials.
    [(_, headers, _), (_, again, going_on)] = fake_model.RECEIVED[before:]
    asked = json.loads(going_on)
    assert "stream" not in asked
    assert asked["messages"][:-2] == params["messages"]
    assert asked["messages"][-2] == {"role": "assistant", "content": [
        {"type": "text", "text": "Let me look."},
        {"type": "tool_use", "id": "toolu_01", "name": "get_weather", "input": TOOL_INPUT}]}
    assert asked["messages"][-1] == {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "toolu_01", "content": denial, "is_error": True}]}
    auth = ("authorization", "x-api-key", "anthropic-version")
    assert {k: headers[k] for k in auth if k in headers}  # the agent sent some
    assert {k: again.get(k) for k in auth} == {k: headers.get(k) for k in auth}
    # Signed as the gateway's: it continues the call, after the person's denial.
    assert after["body"]["continues"] == block_digest(first)
    assert after["parents"] == [block_digest(approval)]
    assert after["body"]["request"] == Committer(run.commitment_key).bytes(going_on)
    assert "requested_tools" not in after["body"]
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
    [_] = run.calls()  # the agent still has an action to run: no need to go on


def test_no_answer_in_time_is_a_denial_with_the_default_guidance(gated):
    url, run, _, path = gated(timeout_seconds=1, default_guidance=ANY_GUIDE)
    message = _sdk(url).messages.create(model="fake-tool", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == (
        "Not approved: get_weather (no one answered within 1 seconds). Ask the user what to do.")
    assert message.stop_reason == "end_turn"
    [_] = run.calls()  # no one denied it: the model is not asked to go on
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
                  run: Run | None = None) -> tuple[Run, Gate, Denials]:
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
    assert denied == Denials()


def test_remembering_an_action_does_not_allow_the_tool_with_other_input(tmp_path):
    run, gate, _ = _gate_answers(tmp_path, [RequestedTool("get_weather", TOOL_INPUT)],
                                 (True, "action"))
    other = [RequestedTool("get_weather", {"city": "Rome", "days": 1})]
    _, _, denied = _gate_answers(tmp_path, other, (False, None), gate=gate, run=run)
    approvals = _approvals(run)
    assert [a["body"]["approver"] for a in approvals] == ["local-user", "local-user"]
    assert list(denied.texts) == [0]
    assert denied.by_person == {0: block_digest(approvals[1])}


def test_remembering_a_tool_allows_it_with_any_input(tmp_path):
    run, gate, _ = _gate_answers(tmp_path, [RequestedTool("get_weather", TOOL_INPUT)],
                                 (True, "tool"))
    other = [RequestedTool("get_weather", {"city": "Rome", "days": 1})]
    _, _, denied = _gate_answers(tmp_path, other, gate=gate, run=run)
    assert [a["body"]["approver"] for a in _approvals(run)] == ["local-user", "remembered"]
    assert denied == Denials()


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
def test_chat_completions_all_denied_goes_on(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, None), (False, None))
    client = _openai(url)
    params = {"model": "gpt-two-tools", "messages": [{"role": "user", "content": "hi"}]}
    before = len(fake_openai.RECEIVED)
    if stream:
        with client.chat.completions.stream(**params) as s:
            choice = s.get_final_completion().choices[0]
    else:
        choice = client.chat.completions.create(**params).choices[0]
    assert choice.finish_reason == "stop" and not choice.message.tool_calls
    weather = "Not approved: get_weather (the person approving this run's actions denied it)."
    time_ = "Not approved: get_time (the person approving this run's actions denied it)."
    assert choice.message.content == (
        f"{weather}\n\n{time_}\n\nGoing on without it. {weather} | {time_}")
    first, after = run.calls()
    assert after["body"]["continues"] == block_digest(first)
    assert sorted(after["parents"]) == sorted(block_digest(a) for a in _approvals(run))
    asked = json.loads(fake_openai.RECEIVED[before + 1][2])
    assert "stream" not in asked and "stream_options" not in asked
    assert [m["role"] for m in asked["messages"][-3:]] == ["assistant", "tool", "tool"]
    assert [m["tool_call_id"] for m in asked["messages"][-2:]] == ["call_1", "call_2"]
    assert asked["messages"][-1]["content"] == time_
    assert run.verify()["classification"] == "verified"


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
    call = run.calls()[0]
    committer = Committer(run.commitment_key)
    assert call["body"]["response"] == committer.bytes(_direct(upstream, "fake-tool"))
    assert call["body"]["response"] != committer.bytes(response.content)


# ── Going on after a denial ──────────────────────────────────────────────────


@pytest.mark.parametrize("stream", [False, True])
def test_the_model_goes_on_until_an_action_is_approved(gated, stream):
    """Denied twice, the model is asked twice to go on; the third ask is approved
    and the agent gets it, after both denials."""
    url, run, _, path = gated()
    answering(path, (False, None), (False, None), (True, None))
    client = _sdk(url)
    params = {"model": "fake-insist", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    assert [b.type for b in message.content] == [
        "text", "text", "text", "text", "text", "tool_use"]
    assert [b.text for b in message.content if b.type == "text"].count(
        "Not approved: get_weather (the person approving this run's actions denied it).") == 2
    assert message.content[-1].input == TOOL_INPUT
    assert message.stop_reason == "tool_use"
    calls = run.calls()
    approvals = _approvals(run)
    assert [a["body"]["decision"] for a in approvals] == ["rejected", "rejected", "approved"]
    assert [c["body"].get("continues") for c in calls] == [
        None, block_digest(calls[0]), block_digest(calls[1])]
    assert [c["parents"] for c in calls[1:]] == [
        [block_digest(approvals[0])], [block_digest(approvals[1])]]
    assert _granted(path)[0]["granted"] == block_digest(approvals[2])
    assert run.verify()["classification"] == "verified"


def test_a_timeout_after_going_on_ends_the_turn(gated):
    url, run, _, path = gated(timeout_seconds=2)
    answering(path, (False, None))  # the second ask goes unanswered
    message = _sdk(url).messages.create(model="fake-insist", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.stop_reason == "end_turn"
    assert message.content[-1].text.startswith("Not approved: get_weather (no one answered")
    assert len(run.calls()) == 2
    assert [a["body"]["approver"] for a in _approvals(run)] == ["local-user", "timeout"]


def test_the_deny_limit_stops_going_on(gated):
    url, run, _, path = gated(deny_limit=1)
    answering(path, (False, None))
    message = _sdk(url).messages.create(model="fake-tool", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.stop_reason == "end_turn"
    [_] = run.calls()  # the run is stopping: the model is not asked again


@pytest.mark.parametrize("stream", [False, True])
def test_a_failed_call_to_go_on_is_recorded_and_the_agent_gets_the_denial(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, None))
    client = _sdk(url)
    params = {"model": "fake-fails-after", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    assert [b.type for b in message.content] == ["text", "text"]
    assert message.content[1].text.startswith("Not approved: get_weather")
    assert message.stop_reason == "end_turn"
    first, failed = run.calls()
    assert failed["body"]["continues"] == block_digest(first)
    assert (failed["body"]["status"], failed["body"]["error"]) == (500, True)
    assert run.verify()["classification"] == "verified"


# ── Rebuilding and continuing replies ────────────────────────────────────────


def _feed(observer: Any, events: list[bytes]) -> None:
    from agentrust_runtime.model_gateway.observe import event_fields

    for raw in events:
        observer.event(*event_fields(raw))
    observer.finish()


REPLY = [
    {"type": "thinking", "thinking": "The user wants weather.", "signature": "c2lnbmF0dXJl"},
    {"type": "text", "text": "Checking.", "citations": [
        {"type": "char_location", "cited_text": "x", "document_index": 0,
         "start_char_index": 0, "end_char_index": 1}]},
    {"type": "redacted_thinking", "data": "b3BhcXVl"},
    {"type": "tool_use", "id": "toolu_9", "name": "get_weather", "input": {"city": "Oslo"}},
]


def test_a_streamed_reply_is_rebuilt_and_rebuilt_events_say_the_same():
    """The events made for a reply, read back as a stream, give the same reply:
    thinking with its signature (which must go back unchanged), citations,
    redacted thinking and a tool call."""
    from agentrust_runtime.model_gateway.anthropic import MessagesAdapter, _block_events

    adapter = MessagesAdapter()
    events = [b for i, block in enumerate(REPLY) for b in _block_events(i, block)]
    observer = adapter.stream()
    _feed(observer, events)
    assert observer.message() == {"content": REPLY}


def test_continuation_sends_the_reply_back_unchanged():
    from agentrust_runtime.model_gateway.anthropic import MessagesAdapter

    request = json.dumps({"model": "m", "stream": True, "max_tokens": 9, "thinking": {
        "type": "enabled", "budget_tokens": 1024}, "messages": [{"role": "user", "content": "hi"}]})
    following = json.loads(MessagesAdapter().continuation(
        request.encode(), {"content": REPLY}, {0: "Not approved."}) or b"null")
    assert following["thinking"] == {"type": "enabled", "budget_tokens": 1024}
    assert "stream" not in following
    assert following["messages"][-2] == {"role": "assistant", "content": REPLY}
    assert following["messages"][-1]["content"] == [
        {"type": "tool_result", "tool_use_id": "toolu_9", "content": "Not approved.",
         "is_error": True}]


@pytest.mark.parametrize("reply", [
    {"content": [{"type": "tool_use", "name": "get_weather", "input": {}}]},  # no id
    {"content": [{"type": "server_tool_use", "id": "s", "name": "web_search", "input": {}}]},
    {"content": [{"type": "text", "text": "no action"}]},
    {"content": "not a list"},
])
def test_no_continuation_without_a_tool_use_to_answer(reply):
    from agentrust_runtime.model_gateway.anthropic import MessagesAdapter

    request = b'{"model": "m", "messages": [{"role": "user", "content": "hi"}]}'
    assert MessagesAdapter().continuation(request, reply, {0: "Not approved."}) is None


def test_a_streamed_input_that_is_not_json_cannot_be_sent_back():
    from agentrust_runtime.model_gateway.anthropic import MessagesAdapter

    observer = MessagesAdapter().stream()
    _feed(observer, fake_model.stream_events("fake-eager-bad"))
    assert observer.message() is None


@pytest.mark.parametrize("change", ["n", "legacy", "no-id"])
def test_chat_completions_continues_only_one_reply_of_tool_calls(change):
    from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter

    params: dict[str, Any] = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    call = {"id": "call_1", "type": "function",
            "function": {"name": "get_weather", "arguments": "{}"}}
    message: dict[str, Any] = {"role": "assistant", "content": None, "tool_calls": [call]}
    if change == "n":
        params["n"] = 2
    elif change == "legacy":
        message = {"role": "assistant", "content": None,
                   "function_call": {"name": "get_weather", "arguments": "{}"}}
    else:
        message["tool_calls"] = [{**call, "id": None}]
    reply = {"object": "chat.completion", "choices": [{"index": 0, "message": message}]}
    adapter = ChatCompletionsAdapter()
    assert adapter.continuation(json.dumps(params).encode(), reply, {0: "No."}) is None


def test_a_streamed_chat_completion_that_goes_on_ends_with_the_last_usage(gated):
    url, run, _, path = gated()
    answering(path, (False, None))
    client = _openai(url)
    with client.chat.completions.stream(
            model="gpt-tool", messages=[{"role": "user", "content": "hi"}],
            stream_options={"include_usage": True}) as s:
        completion = s.get_final_completion()
    assert completion.usage is not None
    assert completion.usage.completion_tokens == fake_openai.USAGE["completion_tokens"]
    # The gateway's own call is not streamed, so it asks for no stream options
    # (OpenAI refuses them without stream).
    asked = json.loads(fake_openai.RECEIVED[-1][2])
    assert "stream" not in asked and "stream_options" not in asked
    assert completion.choices[0].message.content.endswith(
        "Going on without it. Not approved: get_weather (the person approving this run's "
        "actions denied it).")
    assert len(run.calls()) == 2



def test_a_continued_stream_is_one_well_formed_message(gated):
    """Raw events, as a strict client reads them: one message_start, content
    blocks indexed 0, 1, 2... each started and stopped once, then exactly one
    message_delta and one message_stop, last."""
    url, run, _, path = gated()
    answering(path, (False, None), (True, None))
    response = _anthropic(url, "fake-insist", stream=True)
    kinds, indexes = [], []
    for raw in response.content.split(b"\n\n"):
        name, data = gateway_app._fields(raw + b"\n\n")
        if not data:
            continue  # a keepalive comment
        event = json.loads(data)
        kinds.append(event["type"])
        if event["type"] in ("content_block_start", "content_block_stop"):
            indexes.append((event["type"], event["index"]))
    assert kinds.count("message_start") == 1 and kinds[0] == "message_start"
    assert kinds.count("message_delta") == 1 and kinds.count("message_stop") == 1
    assert kinds[-2:] == ["message_delta", "message_stop"]
    starts = [i for k, i in indexes if k == "content_block_start"]
    stops = [i for k, i in indexes if k == "content_block_stop"]
    assert starts == stops == list(range(len(starts))) and len(starts) == 4


@pytest.mark.parametrize("stream", [False, True])
def test_a_reply_after_going_on_may_ask_again_and_be_approved_chat(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, None), (True, None))
    client = _openai(url)
    params = {"model": "gpt-insist", "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.chat.completions.stream(**params) as s:
            choice = s.get_final_completion().choices[0]
    else:
        choice = client.chat.completions.create(**params).choices[0]
    assert choice.finish_reason == "tool_calls"
    assert [c.function.name for c in choice.message.tool_calls] == ["get_weather"]
    # The same text streamed or not: the model's, the denial, the model's again.
    assert choice.message.content == (
        "Let me look.\n\nNot approved: get_weather (the person approving this run's actions "
        "denied it).\n\nLet me look.")
    assert [a["body"]["decision"] for a in _approvals(run)] == ["rejected", "approved"]


def test_a_failed_call_to_go_on_is_never_the_answer(gated):
    """An upstream that fails with a body shaped like a reply: the agent gets the
    denial, not that body."""
    url, run, _, path = gated()
    answering(path, (False, None))
    message = _sdk(url).messages.create(model="fake-500-message", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert "This is not an answer." not in [b.text for b in message.content]
    assert message.content[-1].text.startswith("Not approved: get_weather")
    _, failed = run.calls()
    assert (failed["body"]["status"], failed["body"]["error"]) == (500, True)


# ── Exploring other ways ─────────────────────────────────────────────────────


def _ways(run: Run) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    return ([b for b in run.blocks if b["kind"] == "alternatives"],
            [b for b in run.blocks if b["kind"] == "path_choice"])


DENIED = "Not approved: get_weather (the person approving this run's actions denied it)."


@pytest.mark.parametrize("stream", [False, True])
def test_a_person_explores_other_ways_and_chooses_one(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, "explore"), ("choose", 0))
    client = _sdk(url)
    params = {"model": "fake-tool", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    before = len(fake_model.RECEIVED)
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    # The agent gets the denial, then the model going on the chosen way.
    assert [b.text for b in message.content] == [
        "Let me look.", DENIED, "Taking the way: Use the forecast"]
    first, exploring, going_on = run.calls()
    [approval] = _approvals(run)
    [listed], [choice] = _ways(run)
    commit = Committer(run.commitment_key)
    assert approval["body"]["explore"] is True
    assert exploring["body"]["explores"] == block_digest(first)
    assert exploring["parents"] == [block_digest(approval)]
    assert listed["body"] == {"explored": block_digest(exploring), "paths": [
        {"title": commit.bytes(w["title"].encode()), "plan": commit.bytes(w["plan"].encode()),
         "tools": w["tools"]} for w in fake_model.WAYS]}
    assert listed["parents"] == [block_digest(exploring)]
    assert choice["body"] == {"approver": "local-user", "alternatives": block_digest(listed),
                              "decision": "chosen", "index": 0}
    assert going_on["body"]["continues"] == block_digest(first)
    assert going_on["parents"] == [block_digest(choice)]
    # What the gateway asked: for ways through its own tool, forced; then to go
    # on with the chosen way, stated after the denial.
    [_, (_, _, asking), (_, _, following)] = fake_model.RECEIVED[before:]
    asked, went = json.loads(asking), json.loads(following)
    assert [t["name"] for t in asked["tools"]][-1] == "agentrust_propose_paths"
    assert asked["tool_choice"] == {"type": "tool", "name": "agentrust_propose_paths"}
    assert asked["messages"][-1]["content"][-1]["text"].startswith(
        "The person approving this run's actions did not approve that.")
    assert went["messages"][-1]["content"] == [
        {"type": "tool_result", "tool_use_id": "toolu_01", "content": DENIED, "is_error": True},
        {"type": "text", "text": "The person approving this run's actions chose this way: "
                                 "Use the forecast\nPlan: 1. Call get_forecast for Paris.\n"
                                 "2. Summarise it.\nGo on with it."}]
    assert "tool_choice" not in went and [t["name"] for t in went.get("tools", [])] == []
    # The person saw the ways as the model wrote them, and the gateway's answer.
    entries = asks.read(path)[0]
    [ways] = [e for e in entries if "ways" in e]
    assert ways["paths"] == fake_model.WAYS and ways["call"] == block_digest(first)
    assert [e for e in entries if "chosen" in e] == [
        {"chosen": ways["ways"], "path": 0, "by": "local-user", "choice": block_digest(choice)}]
    assert run.verify()["classification"] == "verified"


def test_explore_all_explores_every_denial(gated):
    url, run, _, path = gated(explore_all=True)
    answering(path, (False, None), ("choose", 1))
    message = _sdk(url).messages.create(model="fake-tool", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == "Taking the way: Ask the user"
    [approval] = _approvals(run)
    assert "explore" not in approval["body"]  # the contract asked, not the person
    assert [c["body"].get("explores") is not None for c in run.calls()] == [False, True, False]


@pytest.mark.parametrize("stream", [False, True])
def test_declining_every_way_ends_the_turn(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, "explore"), ("choose", None))
    client = _sdk(url)
    params = {"model": "fake-tool", "max_tokens": 64,
              "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        with client.messages.stream(**params) as s:
            message = s.get_final_message()
    else:
        message = client.messages.create(**params)
    assert [b.text for b in message.content] == ["Let me look.", DENIED]
    assert message.stop_reason == "end_turn"
    assert len(run.calls()) == 2  # asked for ways, never to go on
    [_], [choice] = _ways(run)
    assert (choice["body"]["approver"], choice["body"]["decision"]) == ("local-user", "declined")


def test_no_choice_in_time_declines(gated):
    url, run, _, path = gated(timeout_seconds=2)
    answering(path, (False, "explore"))
    message = _sdk(url).messages.create(model="fake-tool", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == DENIED
    [_], [choice] = _ways(run)
    assert choice["body"] == {"approver": "timeout", "alternatives": choice["parents"][0],
                              "decision": "declined"}
    assert asks.ways(path) == []


def test_the_chosen_ways_actions_are_held_too(gated):
    url, run, _, path = gated()
    answering(path, (False, "explore"), ("choose", 0), (True, None))
    message = _sdk(url).messages.create(model="fake-insist", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.stop_reason == "tool_use" and message.content[-1].type == "tool_use"
    approvals = _approvals(run)
    assert [a["body"]["decision"] for a in approvals] == ["rejected", "approved"]
    going_on = run.calls()[2]
    assert approvals[1]["body"]["approves"] == block_digest(going_on)
    assert _granted(path)[0]["granted"] == block_digest(approvals[1])


def test_no_usable_ways_and_the_model_just_goes_on(gated):
    url, run, _, path = gated()
    answering(path, (False, "explore"))
    message = _sdk(url).messages.create(model="fake-bad-ways", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == "Going on without it. " + DENIED
    first, exploring, going_on = run.calls()
    [approval] = _approvals(run)
    assert exploring["body"]["explores"] == block_digest(first)
    assert _ways(run) == ([], [])  # nothing to choose from
    assert going_on["parents"] == [block_digest(approval)]  # after the denial itself


def test_a_failed_call_for_ways_falls_back_to_going_on(gated):
    url, run, _, path = gated()
    answering(path, (False, "explore"))
    message = _sdk(url).messages.create(model="fake-fails-after", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == DENIED
    _, exploring, going_on = run.calls()
    assert (exploring["body"]["error"], going_on["body"]["error"]) == (True, True)


def test_a_client_that_leaves_while_choosing_leaves_a_signed_decline(gated):
    url, run, _, path = gated()
    answering(path, (False, "explore"))
    with pytest.raises(httpx.ReadTimeout):
        _anthropic_timeout(url, 2.5)
    deadline = time.monotonic() + 10
    while not _ways(run)[1] and time.monotonic() < deadline:
        time.sleep(0.05)
    [choice] = _ways(run)[1]
    assert (choice["body"]["approver"], choice["body"]["decision"]) == ("shutdown", "declined")


@pytest.mark.parametrize("stream", [False, True])
def test_chat_completions_explore_and_choose(gated, stream):
    url, run, _, path = gated()
    answering(path, (False, "explore"), ("choose", 0))
    client = _openai(url)
    params = {"model": "gpt-tool", "messages": [{"role": "user", "content": "hi"}]}
    before = len(fake_openai.RECEIVED)
    if stream:
        with client.chat.completions.stream(**params) as s:
            choice = s.get_final_completion().choices[0]
    else:
        choice = client.chat.completions.create(**params).choices[0]
    assert choice.message.content == f"Let me look.\n\n{DENIED}\n\nTaking the way: Use the forecast"
    assert choice.finish_reason == "stop"
    asked = json.loads(fake_openai.RECEIVED[before + 1][2])
    assert asked["tool_choice"] == {"type": "function",
                                    "function": {"name": "agentrust_propose_paths"}}
    went = json.loads(fake_openai.RECEIVED[before + 2][2])
    assert went["messages"][-1]["role"] == "user"
    assert went["messages"][-1]["content"].startswith(
        "The person approving this run's actions chose this way: Use the forecast")
    assert len(run.calls()) == 3 and run.verify()["classification"] == "verified"


def test_with_thinking_the_tool_for_ways_is_offered_not_forced():
    from agentrust_runtime.model_gateway.anthropic import MessagesAdapter

    request = json.dumps({"model": "m", "max_tokens": 9, "thinking": {
        "type": "enabled", "budget_tokens": 1024}, "tools": [{"name": "get_weather"}],
        "messages": [{"role": "user", "content": "hi"}]}).encode()
    asking = json.loads(MessagesAdapter().exploration(
        request, {"content": REPLY}, {0: "Not approved."}) or b"null")
    assert asking["tool_choice"] == {"type": "auto"}
    assert [t["name"] for t in asking["tools"]] == ["get_weather", "agentrust_propose_paths"]


@pytest.mark.parametrize("given, expected", [
    ({"paths": [{"title": " T ", "plan": " P ", "tools": ["a", "a", "b"]}]},
     [{"title": "T", "plan": "P", "tools": ["a", "b"]}]),
    ({"paths": []}, None),
    ({"paths": [{"title": "", "plan": "P", "tools": []}]}, None),
    ({"paths": [{"title": "T", "plan": "P", "tools": [1]}]}, None),
    ({"paths": [{"title": "T", "plan": "P"}]}, None),
    ({"paths": [{"title": "T", "plan": "P", "tools": []}] * 9}, None),
    ("not an object", None),
])
def test_only_well_formed_ways_are_taken(given, expected):
    from agentrust_runtime.model_gateway import explore

    assert explore.paths(given) == expected


def test_choices_are_checked_and_the_first_counts(tmp_path):
    path = tmp_path / "approvals.jsonl"
    asks.create(path)
    asks.append(path, {"ways": "w1", "edge": "model-gateway", "call": "c",
                       "until": time.time() + 60, "paths": fake_model.WAYS})
    with pytest.raises(ValueError):
        asks.choose(path, "w1", 2)
    with pytest.raises(ValueError):
        asks.choose(path, "w1", True)  # type: ignore[arg-type]
    assert asks.choose(path, "nope", 0) is False
    assert asks.choose(path, "w1", 1) is True
    assert asks.choose(path, "w1", 0) is False  # answered already
    assert asks.ways(path) == []
    with pytest.raises(ValueError):
        asks.answer(path, "any", True, explore=True)


def test_ways_from_a_failed_call_are_never_offered(gated):
    """An upstream failing with a body that looks like ways: none is shown."""
    url, run, _, path = gated()
    answering(path, (False, "explore"))
    message = _sdk(url).messages.create(model="fake-500-message", max_tokens=64,
                                        messages=[{"role": "user", "content": "hi"}])
    assert message.content[-1].text == DENIED
    assert _ways(run) == ([], []) and [e for e in asks.read(path)[0] if "ways" in e] == []


def _choosing(tmp_path: pathlib.Path, *written: dict[str, Any]) -> tuple[Run, Any]:
    """The gate waiting for a choice among fake_model.WAYS, the answers file
    holding *written* (each with "choose" set to the list's id, unless it names
    another) once it waits."""
    import asyncio

    run = Run(tmp_path)
    path = tmp_path / "approvals.jsonl"
    asks.create(path)
    gate = Gate(Rules(timeout_seconds=5), path, run.edge)
    call = run.edge.record(b"{}", b"{}", Observation(model="m"))

    def write() -> None:
        deadline = time.monotonic() + 5
        while not asks.ways(path) and time.monotonic() < deadline:
            time.sleep(0.02)
        ways = asks.ways(path)[0]["ways"]
        for entry in written:
            asks.append(path, {"choose": ways, **entry})

    threading.Thread(target=write, daemon=True).start()
    return run, asyncio.run(gate.choose(call, "sha256:" + "a" * 64, fake_model.WAYS))


def test_the_gate_takes_the_first_well_formed_choice(tmp_path):
    _, (index, _) = _choosing(tmp_path, {"path": True}, {"path": -1}, {"path": "1"},
                              {"path": 1}, {"path": 0})
    assert index == 1


def test_a_choice_of_a_path_not_listed_declines(tmp_path):
    run, (index, digest) = _choosing(tmp_path, {"path": 7})
    assert index is None
    [choice] = [b for b in run.blocks if b["kind"] == "path_choice"]
    assert (choice["body"]["approver"], choice["body"]["decision"]) == ("local-user", "declined")
    assert block_digest(choice) == digest


def test_only_the_gateways_own_tool_proposes_ways():
    from agentrust_runtime.model_gateway.anthropic import MessagesAdapter
    from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter

    ways = {"paths": fake_model.WAYS}
    other = {"content": [{"type": "tool_use", "id": "t", "name": "get_weather", "input": ways}]}
    assert MessagesAdapter().proposed(json.dumps(other).encode()) is None
    chat = {"object": "chat.completion", "choices": [{"index": 0, "message": {
        "role": "assistant", "tool_calls": [{"id": "c", "type": "function", "function": {
            "name": "get_weather", "arguments": json.dumps(ways)}}]}}]}
    assert ChatCompletionsAdapter().proposed(json.dumps(chat).encode()) is None


def test_a_choice_for_another_list_is_not_this_ones(tmp_path):
    _, (index, _) = _choosing(tmp_path, {"choose": "another", "path": 0}, {"path": 1})
    assert index == 1
