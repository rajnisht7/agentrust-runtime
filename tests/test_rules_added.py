"""Rules a person adds while a run goes on: the model gateway signs each as a
``rule`` block and applies it from the next model call, a restriction refused
as the contract's are (numbered after them), a preference sent to the model;
end to end, with the scripted agent and the bundle checked by the verifier."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import secrets
import threading
import time
from typing import Any

from agentrust_runtime import asks, controls
from agentrust_runtime.model_gateway.approvals import RULES_KEPT
from agentrust_runtime.run import Approvals
from tests import fake_model
from tests.passkeys import Passkey, b64
from tests.test_controls_run import _rules, _said
from tests.test_controls_run import _run as _run_with
from tests.test_wrapper import _bundle, _of

MINE = Passkey()
PLAN = [["model", "fake-text"], ["sleep", 3], ["loop", "fake-agent"]]


def _answers(runs: pathlib.Path) -> pathlib.Path:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        for path in runs.glob(f"*/{asks.ASKS}"):
            if any(b.get("kind") == "model_call" for b in _blocks(path.parent)):
                return path
        time.sleep(0.05)
    raise AssertionError("the run made no model call")


def _blocks(directory: pathlib.Path) -> list[dict[str, Any]]:
    path = directory / "blocks" / "model-gateway.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _adding(runs: pathlib.Path, *rules: str | dict[str, Any]) -> threading.Thread:
    """Add *rules* (lines, or answers-file entries) once the run made its first call."""

    def go() -> None:
        path = _answers(runs)
        for rule in rules:
            if isinstance(rule, str):
                asks.add_rule(path, rule)
            else:
                asks.append(path, rule)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


def _entries(result: Any) -> list[dict[str, Any]]:
    return asks.read(result.directory / asks.ASKS)[0]


def test_a_rule_added_during_the_run_holds_from_the_next_call(setup):
    os.environ["AGENT_PLAN"] = json.dumps(PLAN)
    _adding(setup["tmp"] / "runs", "restrict tool weather.get: not after all",
            "prefer: say the date too")
    result = _run_with(setup, PLAN, controls.Controls())
    assert result.exit_code == 0
    bundle = _bundle(result)
    rules = _of(bundle, "model-gateway", "rule")
    assert [sorted(r["body"]) for r in rules] == [["by", "restrict"], ["by", "prefer"]]
    assert rules[0]["body"]["restrict"] == {"kind": "tool", "pattern": "weather.get"}
    # The next action of that tool is refused by it: rule 0, the first added.
    [refusal] = _of(bundle, "model-gateway", "approval")
    assert refusal["body"]["approver"] == "controls" and refusal["body"]["rule"] == 0
    assert _of(bundle, "cmcp", "tool_call") == []
    # The preference went to the model from then on; its text and salt kept.
    kept = [json.loads(line) for line in (result.directory / RULES_KEPT).read_text().splitlines()]
    assert [k["rule"] for k in kept] == ["restrict tool weather.get: not after all",
                                         "prefer: say the date too"]
    salt = base64.urlsafe_b64decode(kept[1]["salt"] + "==")
    assert rules[1]["body"]["prefer"] == "sha256:" + hashlib.sha256(
        salt + b"say the date too").hexdigest()
    systems = [json.loads(body).get("system") for p, _, body in fake_model.RECEIVED
               if p.endswith("/messages")]
    assert not _said(systems[0], "say the date too")  # the call before the rule
    assert all(_said(s, "Also, for this run: say the date too") for s in systems[1:])
    assert all(_said(s, "do not use: the tool weather.get") for s in systems[1:])
    signals = [(f["signal"], f.get("kind")) for f in result.report["signals"]]
    assert signals.count(("rule_added", "restrict")) == 1 and ("rule_added", "prefer") in signals
    assert [f for f in result.report["signals"] if f["severity"] == "hard"] == []
    said = [e for e in _entries(result) if "rule_added" in e]
    assert [e["line"] for e in said] == ["restrict tool weather.get: not after all",
                                         "prefer: say the date too"]


def test_a_rule_the_gateway_cannot_apply_or_take_is_refused_and_said(setup):
    _adding(setup["tmp"] / "runs", "restrict path `~/.ssh/*`", "limit 1",
            {"rule": "prefer: hi", "salt": "short"})
    result = _run_with(setup, PLAN, controls.Controls())
    refused = [e["why"] for e in _entries(result) if "rule_refused" in e]
    assert len(refused) == 3
    assert "kept by the watch" in refused[0] and "restrict or prefer" in refused[1]
    assert "salt" in refused[2]
    assert _of(_bundle(result), "model-gateway", "rule") == []


def test_a_locked_run_takes_no_rule(setup):
    _adding(setup["tmp"] / "runs", "prefer: hi")
    result = _run_with(setup, PLAN, controls.Controls(locked=True))
    assert _bundle(result)["contract"]["controls"] == {"restrict": [], "limit": 3, "locked": True}
    assert [e["why"] for e in _entries(result) if "rule_refused" in e] == [
        "this run keeps the rules it was started with (its controls are locked)"]
    assert _of(_bundle(result), "model-gateway", "rule") == []


def _signed_rule(path: pathlib.Path, line: str, members: dict[str, Any]) -> dict[str, Any]:
    run_id = next(json.loads(x) for x in (path.parent / "blocks" / "wrapper.jsonl")
                  .read_text().splitlines())
    from agentrust_trace.behavior import block_digest

    nonce = b64(secrets.token_bytes(18))
    return {"rule": line, "nonce": nonce,
            "passkey": MINE.sign_body("rule", block_digest(run_id), {**members, "nonce": nonce})}


def test_with_passkeys_a_rule_counts_only_signed(setup):
    salt = secrets.token_bytes(32)
    commitment = "sha256:" + hashlib.sha256(salt + b"be brief").hexdigest()

    def go() -> None:
        path = _answers(setup["tmp"] / "runs")
        asks.add_rule(path, "prefer: be brief")  # unsigned: not taken
        entry = _signed_rule(path, "prefer: be brief", {"prefer": commitment})
        asks.append(path, {**entry, "salt": b64(salt)})
        asks.append(path, {**entry, "salt": b64(salt)})  # the same again: its nonce is used

    threading.Thread(target=go, daemon=True).start()
    result = _run_with(setup, PLAN, _rules("- prefer: x\n"),
                       approvals=Approvals(timeout_seconds=3, approvers=(MINE.approver(),)))
    rules = _of(_bundle(result), "model-gateway", "rule")
    assert len(rules) == 1 and rules[0]["body"]["prefer"] == commitment
    assert "signed" in rules[0]["body"]
    assert [e["why"] for e in _entries(result) if "rule_refused" in e] == ["missing", "invalid"]
    assert not [f for f in result.report["signals"] if f["signal"] == "answer_unsigned"]
