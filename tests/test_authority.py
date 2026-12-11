"""Revoking at the model gateway: a person takes back a model, an allowance or an
exception; the gateway signs it, holds the next use and asks, and the record
shows each change in order (docs/rfcs/behavior-trace.md: authority)."""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from agentrust_trace.behavior import block_digest

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.approvals import Gate, Rules
from agentrust_runtime.model_gateway.authority import Authority
from agentrust_runtime.model_gateway.edge import Recorded
from agentrust_runtime.model_gateway.observe import Observation, RequestedTool
from tests.conftest import Run, serve
from tests.test_approvals import HEADERS, _anthropic, _approvals, _direct, answering


@pytest.fixture
def revoking(upstream: str, tmp_path: pathlib.Path) -> Iterator[Any]:
    """A gateway that holds what a person revoked; with *rules*, actions wait for a
    person too. Returns (url, run, authority, gate, asks path)."""
    stops = []

    def make(rules: dict[str, Any] | None = None, wait: int = 30
             ) -> tuple[str, Run, Authority, Gate | None, pathlib.Path]:
        run = Run(tmp_path)
        path = tmp_path / f"approvals-{len(stops)}.jsonl"
        asks.create(path)
        authority = Authority(path, run.edge, wait_seconds=wait)
        gate = Gate(Rules(**{"timeout_seconds": 30, **rules}), path, run.edge,
                    authority=authority) if rules is not None else None
        url, stop = serve(create_app(run.edge, {"anthropic": upstream}, gate=gate,
                                     authority=authority))
        stops.append(stop)
        return url, run, authority, gate, path

    yield make
    for stop in stops:
        stop()


def _authority(run: Run) -> list[tuple[str, str, str]]:
    return [(b["body"]["change"], b["body"]["kind"], b["body"]["by"])
            for b in run.blocks if b["kind"] == "authority"]


def _kinds(run: Run) -> list[str]:
    return [b["kind"] for b in run.blocks if b["kind"] in ("authority", "model_call", "approval")]


def _signed(path: pathlib.Path, how: str, kind: str, key: str) -> None:
    """Wait until an edge signed *how* of *key*."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if any(e.get("signed") == how and e.get("kind") == kind
               and key in (e.get("name"), e.get("approval")) for e in asks.read(path)[0]):
            return
        time.sleep(0.02)
    raise AssertionError(f"{how} {kind} {key} was not signed")


def _answer_use(path: pathlib.Path, allow: bool, restore: bool = False) -> threading.Thread:
    """Answer the next held use of what was revoked."""

    def go() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            open_ = [e["ask"] for e in asks.waiting(path) if "authority" in e]
            if open_:
                asks.answer(path, open_[0], allow, restore=restore)
                return
            time.sleep(0.02)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


# ── A model ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stream", [False, True])
def test_a_revoked_model_is_held_and_allowed_once(revoking, upstream, stream):
    url, run, _, _, path = revoking()
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    _answer_use(path, True)
    assert _anthropic(url, "fake-text", stream=stream).content == _direct(
        upstream, "fake-text", stream=stream)
    assert _authority(run) == [("revoke", "model", "local-user"),
                               ("allow_once", "model", "local-user")]
    assert _kinds(run) == ["authority", "authority", "model_call"]
    [ask] = [e for e in asks.read(path)[0] if "ask" in e]
    assert ask["authority"] == {"kind": "model", "name": "fake-text"}
    # Allowed once: the next call is asked again.
    _answer_use(path, True)
    _anthropic(url, "fake-text", stream=stream)
    assert len([e for e in asks.read(path)[0] if "ask" in e]) == 2


def test_restoring_from_the_answer_gives_the_model_back(revoking):
    url, run, _, _, path = revoking()
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    _answer_use(path, True, restore=True)
    _anthropic(url, "fake-text")
    _anthropic(url, "fake-text")  # restored: not asked
    assert _authority(run) == [("revoke", "model", "local-user"),
                               ("restore", "model", "local-user")]
    assert len([e for e in asks.read(path)[0] if "ask" in e]) == 1
    assert asks.revoked(path) == {}


def test_kept_revoked_the_call_never_reaches_the_model(revoking):
    url, run, _, _, path = revoking()
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    _answer_use(path, False)
    response = _anthropic(url, "fake-text")
    assert response.status_code == 403 and "revoked" in response.json()["error"]["message"]
    assert response.headers["x-should-retry"] == "false"
    assert _authority(run) == [("revoke", "model", "local-user"), ("keep", "model", "local-user")]
    assert run.calls() == []
    assert asks.revoked(path) == {"model-gateway": [{"kind": "model", "name": "fake-text"}]}


def test_no_answer_in_time_keeps_it_revoked(revoking):
    url, run, _, _, path = revoking(wait=1)
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    assert _anthropic(url, "fake-text").status_code == 403
    assert _authority(run) == [("revoke", "model", "local-user"), ("keep", "model", "timeout")]


def test_another_model_is_not_held(revoking, upstream):
    url, run, _, _, path = revoking()
    asks.change(path, "revoke", "model", "fake-tool")
    _signed(path, "revoke", "model", "fake-tool")
    assert _anthropic(url, "fake-text").content == _direct(upstream, "fake-text")
    assert [e for e in asks.read(path)[0] if "ask" in e] == []


def test_a_restore_from_the_panel_lets_a_held_call_go(revoking):
    url, run, _, _, path = revoking()
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")

    def restore() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not asks.waiting(path):
            time.sleep(0.02)
        asks.change(path, "restore", "model", "fake-text")

    threading.Thread(target=restore, daemon=True).start()
    started = time.monotonic()
    assert _anthropic(url, "fake-text").status_code == 200
    assert time.monotonic() - started < 10  # at once, not at the end of the wait
    # Restored, not allowed once: nothing is signed for this use.
    assert _authority(run) == [("revoke", "model", "local-user"),
                               ("restore", "model", "local-user")]
    [closed] = [e for e in asks.read(path)[0] if "closed" in e]
    assert closed == {"closed": closed["closed"], "allow": True, "by": "local-user",
                      "authority": None}


@pytest.mark.parametrize("stream", [False, True])
def test_a_revoke_after_calls_is_signed(revoking, stream):
    """Each call that went ahead is done once recorded: a revoke after it is not held up."""
    url, run, _, _, path = revoking()
    _anthropic(url, "fake-text", stream=stream)
    _anthropic(url, "fake-tool", stream=stream)
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")


def test_a_client_that_leaves_while_held_leaves_it_revoked(revoking):
    url, run, authority, _, path = revoking()
    asks.change(path, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    body = {"model": "fake-text", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]}
    with pytest.raises(httpx.TimeoutException):
        httpx.post(url + "/anthropic/v1/messages", headers=HEADERS, timeout=1,
                   content=json.dumps(body).encode())
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not any("closed" in e for e in asks.read(path)[0]):
        time.sleep(0.02)
    assert _authority(run) == [("revoke", "model", "local-user"), ("keep", "model", "shutdown")]
    assert run.calls() == [] and asks.waiting(path) == []
    # Nothing is left in flight: a restore and a revoke again are signed.
    asks.change(path, "restore", "model", "fake-text")
    asks.change(path, "revoke", "model", "fake-text")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and len(_authority(run)) < 4:
        time.sleep(0.02)
    assert [c for c, _, _ in _authority(run)] == ["revoke", "keep", "restore", "revoke"]


def test_a_revoke_waits_for_the_calls_already_made(tmp_path):
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge)
    flying = asyncio.run(authority.begin("m"))
    assert flying is not None
    asks.change(path, "revoke", "model", "m")
    authority.sync()
    assert _authority(run) == []  # the call made before it is not yet recorded
    assert authority.try_begin("m") is None  # one after it waits for it
    assert authority.try_begin("other") is not None
    flying.done("m")
    authority.sync()
    assert _authority(run) == [("revoke", "model", "local-user")]


def test_a_name_the_model_resolved_to_holds_the_name_asked_for(tmp_path):
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge)
    ticket = authority.try_begin("model-latest")
    assert ticket is not None
    ticket.done("model-2026-01-01")  # the record names what it resolved to
    asks.change(path, "revoke", "model", "model-2026-01-01")
    assert authority.try_begin("model-latest") is None


def test_a_ticket_is_done_once(tmp_path):
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge)
    first = authority.try_begin("m")
    second = authority.try_begin("m")
    assert first is not None and second is not None
    first.done("m")
    first.done("m")
    asks.change(path, "revoke", "model", "m")
    authority.sync()
    assert _authority(run) == []  # the second is still in flight
    second.done("m")
    authority.sync()
    assert _authority(run) == [("revoke", "model", "local-user")]


def test_the_gateway_does_not_go_on_with_a_revoked_model(revoking):
    url, run, authority, _, path = revoking(rules={})

    def deny_after_revoking() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not asks.waiting(path):
            time.sleep(0.02)
        asks.change(path, "revoke", "model", "fake-tool")
        _signed(path, "revoke", "model", "fake-tool")
        asks.answer(path, asks.waiting(path)[0]["ask"], False)

    threading.Thread(target=deny_after_revoking, daemon=True).start()
    response = _anthropic(url, "fake-tool")
    assert "Not approved: get_weather" in response.text
    # One call (the agent's): no continues after the denial, the model being revoked.
    assert [b for b in run.calls() if "continues" in b["body"]] == []
    assert len(run.calls()) == 1


# ── An allowance, an exception ──────────────────────────────────────────────


def test_a_revoked_allowance_is_asked_again(revoking):
    url, run, _, _, path = revoking(rules={})
    answering(path, (True, "tool"), (True, None))
    _anthropic(url, "fake-tool")
    first = _approvals(run)[0]
    asks.change(path, "revoke", "allowance", approval=block_digest(first))
    _signed(path, "revoke", "allowance", block_digest(first))
    _anthropic(url, "fake-tool")
    later = _approvals(run)[1]
    assert later["body"]["approver"] == "local-user"  # asked, not remembered
    assert len([e for e in asks.read(path)[0] if "ask" in e]) == 2


def test_a_restored_allowance_answers_again(revoking):
    url, run, _, _, path = revoking(rules={})
    answering(path, (True, "tool"))
    _anthropic(url, "fake-tool")
    first = block_digest(_approvals(run)[0])
    asks.change(path, "revoke", "allowance", approval=first)
    asks.change(path, "restore", "allowance", approval=first)
    _signed(path, "restore", "allowance", first)
    _anthropic(url, "fake-tool")
    assert _approvals(run)[1]["body"]["approver"] == "remembered"


def test_an_earlier_allowance_answers_when_a_later_one_is_revoked(revoking):
    url, run, _, _, path = revoking(rules={})
    answering(path, (True, "tool"), (True, "tool"))
    _anthropic(url, "fake-tool")
    first = block_digest(_approvals(run)[0])
    asks.change(path, "revoke", "allowance", approval=first)
    _signed(path, "revoke", "allowance", first)
    _anthropic(url, "fake-tool")  # asked again, and allowed for the run again
    second = block_digest(_approvals(run)[1])
    assert _approvals(run)[1]["body"]["approver"] == "local-user"
    asks.change(path, "restore", "allowance", approval=first)
    asks.change(path, "revoke", "allowance", approval=second)
    _signed(path, "revoke", "allowance", second)
    _anthropic(url, "fake-tool")
    third = _approvals(run)[2]["body"]
    assert third["approver"] == "remembered"
    assert _approvals(run)[2]["parents"][1] == first


def test_a_streamed_call_is_done_before_its_actions_are_answered(revoking):
    url, run, _, _, path = revoking(rules={})
    got: list[Any] = []
    calling = threading.Thread(
        target=lambda: got.append(_anthropic(url, "fake-tool", stream=True)), daemon=True)
    calling.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not asks.waiting(path):
        time.sleep(0.02)
    asks.change(path, "revoke", "model", "fake-tool")
    _signed(path, "revoke", "model", "fake-tool")  # while its action still waits
    asks.answer(path, asks.waiting(path)[0]["ask"], True)
    calling.join(30)
    assert got and got[0].status_code == 200


def test_a_revoked_exception_is_asked(revoking):
    url, run, _, _, path = revoking(rules={"except_tools": frozenset({"get_weather"})})
    _anthropic(url, "fake-tool")
    assert _approvals(run) == []  # excepted: not asked
    asks.change(path, "revoke", "exception", "get_weather")
    _signed(path, "revoke", "exception", "get_weather")
    answering(path, (True, None))
    _anthropic(url, "fake-tool")
    [approval] = _approvals(run)
    assert approval["body"]["tool"] == "get_weather"


def test_an_exception_is_judged_as_of_the_call_that_asked(tmp_path):
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge)
    gate = Gate(Rules(timeout_seconds=30, except_tools=frozenset({"search"})), path, run.edge,
                authority=authority)
    tool = [RequestedTool("search", {"q": "x"}, True)]

    def call() -> Recorded:
        return run.edge.record(b"{}", b"{}", Observation(model="m"), 0)

    before = call()
    asks.change(path, "revoke", "exception", "search")
    authority.sync()
    after = call()
    assert not gate.needs(before, tool)  # asked for before the revoke: still excepted
    assert gate.needs(after, tool)
    asks.change(path, "restore", "exception", "search")
    authority.sync()
    assert not gate.needs(call(), tool)
    assert gate.needs(after, tool)  # between the revoke and the restore


def test_handing_over_all_leaves_out_what_was_revoked(tmp_path):
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge)
    gate = Gate(Rules(timeout_seconds=30, except_tools=frozenset({"search", "notes"})), path,
                run.edge, authority=authority)
    gate._tools = {"book": ["sha256:" + "a" * 64], "fly": ["sha256:" + "b" * 64]}
    assert gate.handed("all")["except"] == ["book", "fly", "notes", "search"]
    asks.change(path, "revoke", "exception", "notes")
    asks.change(path, "revoke", "allowance", approval="sha256:" + "b" * 64)
    assert gate.handed("all")["except"] == ["book", "search"]


def test_a_tool_allowed_twice_is_free_while_one_allowance_stands(tmp_path):
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge)
    gate = Gate(Rules(timeout_seconds=30), path, run.edge, authority=authority)
    gate._tools = {"book": ["sha256:" + "a" * 64, "sha256:" + "b" * 64]}
    asks.change(path, "revoke", "allowance", approval="sha256:" + "b" * 64)
    assert gate.handed("all")["except"] == ["book"]


# ── The file ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("how", "kind", "name", "approval"), [
    ("suspend", "model", "m", None), ("revoke", "file", "m", None),
    ("revoke", "model", None, None), ("revoke", "model", "m", "sha256:" + "a" * 64),
    ("revoke", "allowance", "m", None), ("revoke", "allowance", None, None),
    ("revoke", "tool", "", None),
])
def test_a_change_must_be_well_formed(tmp_path, how, kind, name, approval):
    path = tmp_path / asks.ASKS
    asks.create(path)
    with pytest.raises(ValueError):
        asks.change(path, how, kind, name, approval)
    assert asks.read(path)[0] == []


def test_a_reply_revokes_and_restores(tmp_path):
    path = tmp_path / asks.ASKS
    asks.create(path)
    assert asks.reply(path, {"authority": "revoke", "kind": "tool", "name": "search"}) == (
        200, {"revoke": "search"})
    assert asks.reply(path, {"authority": "revoke", "kind": "tool"})[0] == 400
    assert asks.reply(path, {"authority": "revoke", "kind": "tool", "name": "x", "extra": 1}
                      )[0] == 400
    assert asks.reply(path, {"authority": 5, "kind": "tool", "name": "x"})[0] == 400
    assert asks.read(path)[0] == [
        {"authority": "revoke", "kind": "tool", "name": "search"}]


def test_restore_answers_only_a_held_use(tmp_path):
    path = tmp_path / asks.ASKS
    asks.create(path)
    until = time.time() + 60
    asks.append(path, {"ask": "a1", "edge": "model-gateway", "call": "c", "index": 0,
                       "tool": "t", "input": {}, "until": until})
    asks.append(path, {"ask": "a2", "edge": "model-gateway",
                       "authority": {"kind": "model", "name": "m"}, "until": until})
    with pytest.raises(ValueError):
        asks.answer(path, "a1", True, restore=True)  # an action, not a revoked use
    with pytest.raises(ValueError):
        asks.answer(path, "a2", False, restore=True)
    assert asks.reply(path, {"id": "a2", "allow": True, "restore": True}) == (
        200, {"answered": "a2"})
    assert asks.read(path)[0][-1] == {"answer": "a2", "allow": True, "restore": True}


def test_what_is_revoked_follows_what_was_signed(tmp_path):
    path = tmp_path / asks.ASKS
    asks.create(path)
    asks.append(path, {"signed": "revoke", "edge": "cmcp", "kind": "tool", "name": "a",
                       "by": "local-user", "block": "x"})
    asks.append(path, {"signed": "revoke", "edge": "cmcp", "kind": "tool", "name": "b",
                       "by": "local-user", "block": "y"})
    asks.append(path, {"signed": "restore", "edge": "cmcp", "kind": "tool", "name": "a",
                       "by": "local-user", "block": "z"})
    asks.append(path, {"signed": "allow_once", "edge": "cmcp", "kind": "tool", "name": "b",
                       "by": "local-user", "block": "w"})
    asks.append(path, {"authority": "revoke", "kind": "tool", "name": "c"})  # not yet signed
    assert asks.revoked(path) == {"cmcp": [{"kind": "tool", "name": "b"}]}


# ── A run ────────────────────────────────────────────────────────────────────


def test_a_run_without_approvals_revokes_a_model_and_the_record_holds(setup):
    from tests.test_approvals_run import _hard
    from tests.test_wrapper import AGENT, _agent_log, _bundle, _template
    from agentrust_runtime.run import run_agent as run

    runs = setup["tmp"] / "runs"

    def person() -> None:
        deadline = time.monotonic() + 60
        # After the agent's first call (it then sleeps), revoke the model.
        while time.monotonic() < deadline and not any(
                s["step"] == "model" for s in _agent_log(setup)):
            time.sleep(0.05)
        [path] = sorted(runs.glob(f"*/{asks.ASKS}"))
        asks.change(path, "revoke", "model", "fake-text")
        for allow in (True, False):
            while time.monotonic() < deadline:
                open_ = [e["ask"] for e in asks.waiting(path) if "authority" in e]
                if open_:
                    asks.answer(path, open_[0], allow)
                    break
                time.sleep(0.05)

    threading.Thread(target=person, daemon=True).start()
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"], ["sleep", 1.5],
                                           ["model", "fake-text"], ["model", "fake-text"]])
    result = run(_template(), setup["requester"], AGENT, runs_dir=runs,
                 model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"])
    steps = [s for s in _agent_log(setup) if s["step"] == "model"]
    assert [("error" in s) for s in steps] == [False, False, True]
    bundle = _bundle(result)
    gateway = [b for b in bundle["blocks"] if b["edge"] == "model-gateway"
               and b["kind"] in ("authority", "model_call")]
    assert [(b["kind"], b["body"].get("change")) for b in gateway] == [
        ("model_call", None), ("authority", "revoke"), ("authority", "allow_once"),
        ("model_call", None), ("authority", "keep")]
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert _hard(result) == []


def test_a_run_revokes_a_tool_at_cmcp_and_the_record_holds(setup):
    from agentrust_runtime.run import run_agent as run
    from tests.test_approvals_run import _hard
    from tests.test_wrapper import AGENT, _agent_log, _bundle, _template

    runs = setup["tmp"] / "runs"

    def person() -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not any(
                s["step"] == "tool" for s in _agent_log(setup)):
            time.sleep(0.05)
        [path] = sorted(runs.glob(f"*/{asks.ASKS}"))
        asks.change(path, "revoke", "tool", "weather.get")
        for allow in (True, False):
            while time.monotonic() < deadline:
                open_ = [e["ask"] for e in asks.waiting(path) if "authority" in e]
                if open_:
                    asks.answer(path, open_[0], allow)
                    break
                time.sleep(0.05)

    threading.Thread(target=person, daemon=True).start()
    os.environ["AGENT_PLAN"] = json.dumps([
        ["tool", "weather.get", {"city": "Rome"}], ["sleep", 1.5],
        ["tool", "weather.get", {"city": "Oslo"}], ["tool", "weather.get", {"city": "Lima"}]])
    result = run(_template(), setup["requester"], AGENT, runs_dir=runs,
                 model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"])
    steps = [s for s in _agent_log(setup) if s["step"] == "tool"]
    assert [("error" in s or s.get("is_error") is True) for s in steps] == [False, False, True]
    bundle = _bundle(result)
    cmcp = [(b["kind"], b["body"].get("change") or b["body"].get("decision"))
            for b in bundle["blocks"] if b["edge"] == "cmcp"
            and b["kind"] in ("authority", "tool_call")]
    assert cmcp == [("tool_call", "allow"), ("authority", "revoke"), ("authority", "allow_once"),
                    ("tool_call", "allow"), ("authority", "keep"), ("tool_call", "deny")]
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert _hard(result) == []
    # A revoked tool refused does not stop the run, unlike a call no one approved.
    [end] = [b for b in bundle["blocks"] if b["kind"] == "run_end"]
    assert end["body"]["outcome"] == "completed" and result.exit_code == 0
