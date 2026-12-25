"""The controls through the wrapper, end to end: real edge processes, the
scripted agent on the official clients, and the bundle checked by the verifier."""

from __future__ import annotations

import base64
import json
import os
import time
from typing import Any

import pytest
from agentrust_trace.behavior import block_digest

from agentrust_runtime import controls
from agentrust_runtime.run import (
    APPROVALS_RULES,
    CONTROLS_FILE,
    Approvals,
    RunError,
    task_commitment,
)
from agentrust_runtime.run import run_agent as run
from tests import fake_model
from tests.test_approvals_run import _hard, _loop, answer_in_run, choose_in_run
from tests.test_wrapper import AGENT, _agent_log, _bundle, _of, _template


def _rules(text: str) -> controls.Controls:
    return controls.for_agent("## All agents\n" + text, "agent")


def _run(setup: dict[str, Any], plan: list[Any], rules: controls.Controls, **kw: Any) -> Any:
    os.environ["AGENT_PLAN"] = json.dumps(plan)
    fake_model.RECEIVED.clear()
    return run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
               model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
               controls=rules, **kw)


def _signals(result: Any) -> list[str]:
    return [f["signal"] for f in result.report["signals"]]


def _kept(result: Any) -> dict[str, Any]:
    return json.loads((result.directory / CONTROLS_FILE).read_text())


def test_a_restricted_tool_is_refused_and_the_agent_goes_on(setup):
    result = _run(setup, [["loop", "fake-agent"]],
                  _rules("- restrict tool weather.get: no weather today\n"))
    assert result.exit_code == 0
    step = _loop(setup)
    assert step["called"] == []  # never ran
    assert "Refused: weather_get breaks a rule the person running you set: the tool " \
        "weather.get (no weather today)" in step["answer"]
    bundle = _bundle(result)
    assert _of(bundle, "cmcp", "tool_call") == []
    [refusal] = _of(bundle, "model-gateway", "approval")
    assert refusal["body"] == {**refusal["body"], "approver": "controls", "decision": "rejected",
                               "rule": 0, "tool": "weather_get", "index": 0}
    first, going_on = _of(bundle, "model-gateway", "model_call")
    assert going_on["body"]["continues"] == block_digest(first)
    assert going_on["parents"] == [block_digest(refusal)]
    # Signed into the contract; the text the gateway added, committed and kept.
    signed = bundle["contract"]["controls"]
    kept = _kept(result)
    salt = base64.urlsafe_b64decode(kept["salt"] + "==")
    assert signed == {"restrict": [{"kind": "tool", "pattern": "weather.get"}], "limit": 3,
                      "prefer": task_commitment(kept["instructions"], salt)}
    assert (result.directory / CONTROLS_FILE).stat().st_mode & 0o777 == 0o600
    # Every model call carried the instructions, and says so.
    assert all(c["body"].get("preferred") is True for c in (first, going_on))
    systems = [json.loads(b).get("system") for p, _, b in fake_model.RECEIVED
               if p.endswith("/messages")]
    assert len(systems) == 2 and all(_said(s, kept["instructions"]) for s in systems)
    assert "the tool weather.get (no weather today)" in kept["instructions"]
    assert "approval_denied" in _signals(result) and _hard(result) == []
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert not any(e.get("ask") for e in _ask_entries(result))  # no one was asked


def _said(system: Any, text: str) -> bool:
    """Whether a Messages request's system prompt holds *text*."""
    if isinstance(system, list):
        system = "\n".join(b.get("text", "") for b in system if isinstance(b, dict))
    return isinstance(system, str) and text in system


def _ask_entries(result: Any) -> list[dict[str, Any]]:
    path = result.directory / "approvals.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_the_limit_stops_the_run(setup):
    started = time.monotonic()
    result = _run(setup, [["loop", "fake-agent"], ["hang"]],
                  _rules("- restrict tool weather.get\n- limit 1\n"))
    assert time.monotonic() - started < 30
    assert _of(_bundle(result), "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    assert any("broke the agent's controls" in n for n in result.notes)
    assert result.report["verification"]["classification"] == "verified"


def test_a_restricted_model_is_refused_before_it_is_called(setup):
    result = _run(setup, [["model", "fake-text"]], _rules("- restrict model fake-*: too costly\n"))
    [step] = [s for s in _agent_log(setup) if s["step"] == "model"]
    assert step["error"] == "PermissionDeniedError"  # 403: its words, test_restrict.py
    assert _of(_bundle(result), "model-gateway", "model_call") == []
    assert [r for _, _, r in fake_model.RECEIVED] == []  # never reached the model
    assert _hard(result) == []


def test_a_refusal_explored_and_a_way_chosen(setup):
    choose_in_run(setup["tmp"] / "runs", 0)
    result = _run(setup, [["loop", "fake-agent"]],
                  _rules("- restrict tool weather.get\n- explore\n"))
    assert _loop(setup)["answer"].splitlines()[-1] == "Taking the way: Use the forecast"
    bundle = _bundle(result)
    assert bundle["contract"]["controls"]["explore"] is True
    assert len(_of(bundle, "model-gateway", "alternatives")) == 1
    assert "path_chosen" in _signals(result) and _hard(result) == []
    assert _of(bundle, "cmcp", "tool_call") == []


def test_under_approvals_a_restricted_exception_is_refused_not_asked(setup):
    result = _run(setup, [["loop", "fake-agent"]], _rules("- restrict tool weather.get\n"),
                  approvals=Approvals(timeout_seconds=30, except_tools=("weather_get",)))
    assert _loop(setup)["called"] == []
    assert not any(e.get("ask") for e in _ask_entries(result))
    [refusal] = _of(_bundle(result), "model-gateway", "approval")
    assert refusal["body"]["approver"] == "controls"
    assert _hard(result) == []
    rules = json.loads((result.directory / APPROVALS_RULES).read_text())
    assert "ask" not in rules  # with approvals, every other action is asked
    assert rules["controls"]["restrict"][0]["pattern"] == "weather.get"


def test_under_approvals_what_is_not_restricted_is_asked(setup):
    answer_in_run(setup["tmp"] / "runs", (True, None))
    result = _run(setup, [["loop", "fake-agent"]], _rules("- restrict tool other.tool\n"),
                  approvals=Approvals(timeout_seconds=30))
    assert _loop(setup)["called"] == ["weather.get"]
    [approval] = _of(_bundle(result), "model-gateway", "approval")
    assert approval["body"]["approver"] != "controls"
    assert _hard(result) == []


def test_a_restricted_command_is_refused_by_its_committed_pattern(setup):
    result = _run(setup, [["loop", "fake-bash"]], _rules("- restrict command `*wc -l*`\n"))
    bundle = _bundle(result)
    [refusal] = _of(bundle, "model-gateway", "approval")
    assert refusal["body"]["tool"] == "Bash" and refusal["body"]["rule"] == 0
    salt = base64.urlsafe_b64decode(_kept(result)["salt"] + "==")
    assert bundle["contract"]["controls"]["restrict"] == [
        {"kind": "command", "commitment": task_commitment("*wc -l*", salt)}]
    assert "*wc -l*" not in json.dumps(bundle["contract"])  # only its commitment
    assert _hard(result) == []


def test_preferences_alone_go_to_the_model(setup):
    result = _run(setup, [["model", "fake-text"]], _rules("- prefer: Answer in French.\n"))
    bundle = _bundle(result)
    [call] = _of(bundle, "model-gateway", "model_call")
    assert call["body"]["preferred"] is True
    assert bundle["contract"]["controls"]["restrict"] == []
    [(_, _, body)] = [r for r in fake_model.RECEIVED if r[0].endswith("/messages")]
    assert "They prefer:\n- Answer in French." in json.loads(body)["system"]
    assert _of(bundle, "model-gateway", "approval") == []
    assert "preferences_not_sent" not in _signals(result) and _hard(result) == []


def test_no_rules_change_nothing(setup):
    result = _run(setup, [["model", "fake-text"]], controls.Controls())
    bundle = _bundle(result)
    assert "controls" not in bundle["contract"]
    assert not (result.directory / CONTROLS_FILE).exists()
    # The gateway still takes rules a person adds while the run goes on: none here.
    assert json.loads((result.directory / APPROVALS_RULES).read_text()) == {
        "timeout_seconds": 300, "ask": False}
    [call] = _of(bundle, "model-gateway", "model_call")
    assert "preferred" not in call["body"]


def test_controls_need_a_model_upstream(setup):
    with pytest.raises(RunError, match="model upstream"):
        run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
            controls=_rules("- restrict tool x\n"))


def test_controls_are_given_once(setup):
    with pytest.raises(RunError, match="give controls once"):
        run({**_template(), "controls": {"restrict": [], "limit": 3}}, setup["requester"],
            AGENT, runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
            controls=_rules("- restrict tool x\n"))


# ── This run's own rules ─────────────────────────────────────────────────────


def test_a_runs_own_rule_is_enforced_and_marked_as_the_runs(setup):
    rules = controls.with_run(_rules("- prefer: be brief\n"),
                              ["restrict tool weather.get: not in this run",
                               "prefer: also say the date"])
    result = _run(setup, [["loop", "fake-agent"]], rules)
    assert result.exit_code == 0
    step = _loop(setup)
    assert step["called"] == []  # refused, as a rule from the file would be
    bundle = _bundle(result)
    [refusal] = _of(bundle, "model-gateway", "approval")
    assert refusal["body"]["approver"] == "controls" and refusal["body"]["rule"] == 0
    contract = bundle["contract"]
    assert contract["controls"]["restrict"] == [{"kind": "tool", "pattern": "weather.get",
                                                 "layer": "run"}]
    # The model gets the file's preferences and this run's, marked as the run's.
    kept = _kept(result)
    assert kept["run_prefer"] == ["also say the date"]
    said = kept["instructions"]
    assert "be brief" in said and "For this run: also say the date" in said
    salt = base64.urlsafe_b64decode(kept["salt"] + "==")
    assert contract["controls"]["prefer"] == task_commitment(said, salt)
    systems = [json.loads(b).get("system") for p, _, b in fake_model.RECEIVED
               if p.endswith("/messages")]
    assert systems and all(_said(s, "For this run: also say the date") for s in systems)
    assert result.report["verification"]["classification"] == "verified"
