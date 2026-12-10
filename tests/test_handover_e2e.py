"""Handing over approvals, end to end: a run under approvals hands a task to a
hosted worker; the person chooses what of the approvals it gets; the worker's
actions wait for them in the parent run; both runs verify, and as a group."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import threading
import time
from typing import Any

import pytest
from agentrust_trace.behavior import block_digest
from agentrust_trace.group import verify_run_group

pytest.importorskip("ca2a_runtime")
from agentrust_runtime import asks  # noqa: E402
from agentrust_runtime.host import AgentHost, create_app  # noqa: E402
from agentrust_runtime.run import Approvals, run_agent  # noqa: E402
from tests.conftest import serve  # noqa: E402
from tests.test_delegation import delegation_cmcp_setup  # noqa: E402
from tests.test_wrapper import AGENT, _template  # noqa: E402

AGENTS = pathlib.Path(__file__).resolve().parent / "agents"


@pytest.fixture
def worker(setup: dict[str, Any]) -> Any:
    hosted, stop = start_worker(setup)
    yield hosted
    stop()


def start_worker(setup: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    """A hosted worker: an agent loop on the fake model, its own cMCP with the
    weather tool, a model gateway (so handed approvals can hold its actions).
    Returns it and how to stop serving it."""
    log = setup["tmp"] / "worker.log"
    command = ["env", f"AGENT_PLAN={json.dumps([['loop', 'fake-agent']])}", f"AGENT_LOG={log}",
               sys.executable, str(AGENTS / "agent.py")]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    host = AgentHost("worker", command,
                     {"requester": {"id": "workload:worker-host"},
                      "scope": {"tools": ["weather.get"]}},
                     Ed25519PrivateKey.generate(),
                     [setup["requester"].public_key().public_bytes_raw().hex()],
                     runs_dir=setup["tmp"] / "worker-runs", model_upstream=setup["upstream"],
                     cmcp_config=setup["cmcp_config"])
    url, stop = serve(create_app(host))
    return {"url": url, "host": host, "log": log}, stop


def answering(runs: pathlib.Path, *answers: dict[str, Any]) -> list[dict[str, Any]]:
    """Answer what the parent run waits for, in order: each answer's keywords
    for asks.answer, or {"choose": n}. Returns the asks answered, as listed."""
    seen: list[dict[str, Any]] = []

    def go() -> None:
        deadline = time.monotonic() + 120
        done: set[str] = set()
        for answer in answers:
            while time.monotonic() < deadline:
                found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
                waiting = asks.waiting(found[-1]) if found else []
                open_ = [e for e in waiting if e["ask"] not in done]
                if open_:
                    seen.append(open_[0])
                    asks.answer(found[-1], open_[0]["ask"], **answer)
                    done.add(open_[0]["ask"])
                    break
                time.sleep(0.05)

    threading.Thread(target=go, daemon=True).start()
    return seen


def _bundle(directory: pathlib.Path) -> dict[str, Any]:
    bundle = json.loads((directory / "bundle.json").read_text())
    return {"contract": bundle["contract"], "blocks": bundle["blocks"], "report": bundle["report"]}


def _hand_off(setup: dict[str, Any], worker: dict[str, Any], **approvals: Any) -> Any:
    os.environ["AGENT_PLAN"] = json.dumps([["loop", "fake-delegator"]])
    return run_agent(
        _template(scope={"tools": ["agent.delegate", "weather.get"]}), setup["requester"], AGENT,
        runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
        cmcp_config=delegation_cmcp_setup(setup["tmp"] / "parent-cmcp"),
        delegate={"worker": worker["url"]}, approvals=Approvals(timeout_seconds=60, **approvals))


def _hard(report: dict[str, Any]) -> list[str]:
    return [f["signal"] for f in report["signals"] if f["severity"] == "hard"]


def test_a_selection_handed_over_and_the_workers_action_answered_here(setup, worker):
    seen = answering(setup["tmp"] / "runs",
                     {"allow": True, "handover": "selected", "keep": ["deny_limit"]},
                     {"allow": True})
    result = _hand_off(setup, worker, deny_limit=2, explore_all=True)
    worker["host"].wait()
    assert result.exit_code == 0, result.notes
    # The hand-off was asked, then the worker's own action, relayed here.
    assert "handover" in seen[0] and seen[0].get("agent") is None
    assert (seen[1]["agent"], seen[1]["tool"]) == ("worker", "weather_get")

    parent = _bundle(result.directory)
    [child_dir] = list((setup["tmp"] / "worker-runs").iterdir())
    child = _bundle(child_dir)
    # The parent's record: the person's choice, and what the hand-off handed.
    [handing] = [b for b in parent["blocks"] if b["kind"] == "approval"]
    assert handing["body"]["handover"] == "selected"
    [handed] = [b for b in parent["blocks"] if b["kind"] == "delegation"]
    assert handed["body"]["handover"] == "selected"
    assert handed["body"]["approvals"] == {"timeout_seconds": 60, "deny_limit": 2}
    # The child's contract holds it; its action was answered by the person.
    assert child["contract"]["approvals"] == {"timeout_seconds": 60, "deny_limit": 2}
    [answered] = [b for b in child["blocks"] if b["kind"] == "approval"]
    assert (answered["body"]["approver"], answered["body"]["decision"]) == (
        "local-user", "approved")
    assert [b["body"]["tool"] for b in child["blocks"] if b["kind"] == "tool_call"] == [
        "weather.get"]
    # Each run verifies with no hard signal, and the two as a group.
    for run in (parent, child):
        assert run["report"]["verification"]["classification"] == "verified"
        assert _hard(run["report"]) == []
    group = verify_run_group([parent, child], trusted_requesters=[
        parent["contract"]["requester"]["key"]])
    assert (group["classification"], group["codes"], group["gaps"], group["signals"]) == (
        "verified", [], [], [])
    # Nothing is left waiting in the parent.
    assert asks.waiting(result.directory / asks.ASKS) == []


def test_nothing_handed_over_and_the_worker_acts_without_asking(setup, worker):
    seen = answering(setup["tmp"] / "runs", {"allow": True, "handover": "none"})
    result = _hand_off(setup, worker)
    worker["host"].wait()
    assert result.exit_code == 0, result.notes
    assert len(seen) == 1  # the hand-off only: nothing of the worker's was asked
    parent = _bundle(result.directory)
    [child_dir] = list((setup["tmp"] / "worker-runs").iterdir())
    child = _bundle(child_dir)
    [handed] = [b for b in parent["blocks"] if b["kind"] == "delegation"]
    assert handed["body"]["handover"] == "none" and "approvals" not in handed["body"]
    assert "approvals" not in child["contract"]
    assert [b for b in child["blocks"] if b["kind"] == "approval"] == []
    assert _hard(parent["report"]) == []
    group = verify_run_group([parent, child], trusted_requesters=[
        parent["contract"]["requester"]["key"]])
    assert group["classification"] == "verified"
    assert group["signals"] == [{"signal": "oversight_dropped",
                                 "run": block_digest([b for b in child["blocks"]
                                                      if b["kind"] == "run_start"][0])}]


def test_the_workers_action_denied_here_never_runs_there(setup, worker):
    answering(setup["tmp"] / "runs", {"allow": True}, {"allow": False})
    result = _hand_off(setup, worker)
    worker["host"].wait()
    assert result.exit_code == 0, result.notes
    [child_dir] = list((setup["tmp"] / "worker-runs").iterdir())
    child = _bundle(child_dir)
    assert child["contract"]["approvals"] == {"timeout_seconds": 60}
    [denied] = [b for b in child["blocks"] if b["kind"] == "approval"]
    assert (denied["body"]["approver"], denied["body"]["decision"]) == ("local-user", "rejected")
    assert [b for b in child["blocks"] if b["kind"] == "tool_call"] == []
    assert _hard(child["report"]) == []
