"""Approvals through the wrapper, end to end: real edge processes, the scripted
agent on the official clients, and the bundle checked by the verifier."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import threading
import time
from typing import Any

import pytest
import yaml
from agentrust_trace.behavior import block_digest
from agentrust_trace.signals import run_report

from agentrust_runtime import asks
from agentrust_runtime.cli import main as cli
from agentrust_runtime.run import APPROVALS_RULES, Approvals, RunError, task_commitment
from agentrust_runtime.run import run_agent as run
from tests.test_wrapper import AGENT, _agent_log, _bundle, _of, _template


def _run(setup: dict[str, Any], plan: list[Any], approvals: Approvals, **kw: Any) -> Any:
    os.environ["AGENT_PLAN"] = json.dumps(plan)
    return run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
               model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
               approvals=approvals, **kw)


def answer_in_run(runs: pathlib.Path, *answers: tuple[bool, str | None]) -> threading.Thread:
    """Find the run's approvals.jsonl, then answer its asks in order."""

    def go() -> None:
        deadline = time.monotonic() + 60
        path = None
        while path is None and time.monotonic() < deadline:
            found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
            path = found[-1] if found else None
            time.sleep(0.05)
        if path is None:
            return
        done: set[str] = set()
        for allow, remember in answers:
            while time.monotonic() < deadline:
                open_ = [e["ask"] for e in asks.waiting(path) if e["ask"] not in done]
                if open_:
                    asks.answer(path, open_[0], allow, remember)
                    done.add(open_[0])
                    break
                time.sleep(0.05)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


def _loop(setup: dict[str, Any]) -> dict[str, Any]:
    [step] = [e for e in _agent_log(setup) if e["step"] == "loop"]
    return step


def _hard(result: Any) -> list[str]:
    return [f["signal"] for f in result.report["signals"] if f["severity"] == "hard"]


def test_an_approved_action_runs_and_the_record_shows_it_was_approved(setup):
    answer_in_run(setup["tmp"] / "runs", (True, None))
    result = _run(setup, [["loop", "fake-agent"]], Approvals(timeout_seconds=30))
    assert result.exit_code == 0
    step = _loop(setup)
    assert step["called"] == ["weather.get"] and step["answer"].startswith("Done.")
    bundle = _bundle(result)
    [approval] = _of(bundle, "model-gateway", "approval")
    assert approval["body"]["decision"] == "approved"
    assert approval["body"]["tool"] == "weather_get"  # the model's name for weather.get
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert _hard(result) == []  # the call cMCP carried is the one approved
    assert bundle["contract"]["approvals"] == {"timeout_seconds": 30}


def test_a_denied_action_reaches_the_agent_as_text_and_is_never_run(setup):
    answer_in_run(setup["tmp"] / "runs", (False, None))
    result = _run(setup, [["loop", "fake-agent"]],
                  Approvals(timeout_seconds=30, guidance={"weather_get": "Say you cannot."}))
    step = _loop(setup)
    assert step["called"] == []
    assert step["answer"].endswith("Say you cannot.")
    signals = [f["signal"] for f in result.report["signals"]]
    assert "approval_denied" in signals and _hard(result) == []
    bundle = _bundle(result)
    assert _of(bundle, "cmcp", "tool_call") == []
    # The guidance the agent got is the one the contract committed to.
    rules = json.loads((result.directory / APPROVALS_RULES).read_text())
    kept = rules["guidance"]["weather_get"]
    salt = base64.urlsafe_b64decode(kept["salt"] + "==")
    assert kept["commitment"] == task_commitment("Say you cannot.", salt)
    assert bundle["contract"]["approvals"]["guidance"] == {"weather_get": kept["commitment"]}
    [approval] = _of(bundle, "model-gateway", "approval")
    assert approval["body"]["guidance"] == kept["commitment"]
    # The model was asked to go on, by the gateway, after the person's denial.
    first, going_on = _of(bundle, "model-gateway", "model_call")
    assert going_on["body"]["continues"] == block_digest(first)
    assert going_on["parents"] == [block_digest(approval)]
    assert "continuation_invalid" not in signals


def test_the_deny_limit_stops_the_agent_and_the_run_ends_blocked(setup):
    answer_in_run(setup["tmp"] / "runs", (False, None))
    started = time.monotonic()
    result = _run(setup, [["loop", "fake-agent"], ["hang"]],
                  Approvals(timeout_seconds=30, deny_limit=1))
    assert time.monotonic() - started < 30  # stopped, not left hanging
    end = _of(_bundle(result), "wrapper", "run_end")[0]
    assert end["body"]["outcome"] == "blocked"
    assert any("stopped the run" in n and "deny limit" in n for n in result.notes)
    assert result.report["verification"]["classification"] == "verified"


def test_an_excepted_tool_runs_without_asking(setup):
    result = _run(setup, [["loop", "fake-agent"]],
                  Approvals(timeout_seconds=30, except_tools=("weather_get",)))
    assert _loop(setup)["called"] == ["weather.get"]
    assert _of(_bundle(result), "model-gateway", "approval") == []
    assert _hard(result) == []


def test_a_call_no_one_approved_is_refused_before_it_runs_and_stops_the_run(setup):
    """After the approved call, the agent runs the same tool for another city,
    which no one approved: cMCP refuses it before it runs, and the run stops."""
    answer_in_run(setup["tmp"] / "runs", (True, None))
    started = time.monotonic()
    result = _run(setup, [["loop", "fake-agent"], ["tool", "weather.get", {"city": "Rome"}],
                          ["hang"]], Approvals(timeout_seconds=30))
    assert time.monotonic() - started < 30  # stopped, not left hanging
    bundle = _bundle(result)
    calls = _of(bundle, "cmcp", "tool_call")
    assert [c["body"]["decision"] for c in calls] == ["allow", "deny"]
    assert calls[1]["body"]["rule"] == "agentrust:not-approved"
    assert len(_of(bundle, "cmcp", "tool_result")) == 1  # only the approved call ran
    assert _of(bundle, "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    assert any("stopped the run" in n and "no one approved" in n for n in result.notes)
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert _hard(result) == []  # refused, so nothing ran unapproved
    grants = [e for e in asks.read(result.directory / asks.ASKS)[0] if "granted" in e]
    [approval] = _of(bundle, "model-gateway", "approval")
    assert grants == [{"granted": block_digest(approval), "tool": "weather_get",
                       "args": approval["body"]["args"]}]


@pytest.mark.parametrize("case", ["deny_limit", "not_approved"])
def test_a_stop_asked_for_just_before_the_agent_exits_still_blocks_the_run(setup, monkeypatch,
                                                                          case):
    """The agent ends on its own right after the denial or the refused call,
    before the wrapper's watcher looks (here it would look only after 60 s): the
    run ends blocked all the same."""
    from agentrust_runtime.run import RecordedRun

    monkeypatch.setattr(RecordedRun, "WATCH_SECONDS", 60)
    if case == "deny_limit":
        answer_in_run(setup["tmp"] / "runs", (False, None))
        result = _run(setup, [["loop", "fake-agent"]], Approvals(timeout_seconds=30, deny_limit=1))
    else:
        answer_in_run(setup["tmp"] / "runs", (True, None))
        result = _run(setup, [["loop", "fake-agent"], ["tool", "weather.get", {"city": "Rome"}]],
                      Approvals(timeout_seconds=30))
    assert result.exit_code == 0  # the agent itself finished
    assert _of(_bundle(result), "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    assert any("stopped the run" in n for n in result.notes)


STOPPED_PLAN = [["ignore-term"], ["model", "fake-tool"], ["model", "fake-tool"], ["sleep", 1.5],
                ["tool", "weather.get", {"city": "Paris", "days": 3}]]


def test_an_approved_call_runs_when_the_run_was_not_stopped(setup):
    """The control for the next test: the same plan, both actions approved; the
    agent's own call is covered by the first approval and runs."""
    answer_in_run(setup["tmp"] / "runs", (True, None), (True, None))
    result = _run(setup, STOPPED_PLAN, Approvals(timeout_seconds=30,
                                                 aliases={"get_weather": "weather.get"}))
    calls = _of(_bundle(result), "cmcp", "tool_call")
    assert [c["body"]["decision"] for c in calls] == ["allow"]
    assert _of(_bundle(result), "wrapper", "run_end")[0]["body"]["outcome"] == "completed"


def test_after_a_stop_an_approved_call_is_refused(setup):
    """The first action is approved and the agent keeps it; the second is
    denied, which reaches the deny limit and stops the run. The agent ignores
    SIGTERM and makes the approved call anyway: cMCP refuses it, as stopped."""
    answer_in_run(setup["tmp"] / "runs", (True, None), (False, None))
    result = _run(setup, STOPPED_PLAN, Approvals(timeout_seconds=30, deny_limit=1,
                                                 aliases={"get_weather": "weather.get"}))
    bundle = _bundle(result)
    [call] = _of(bundle, "cmcp", "tool_call")
    assert (call["body"]["decision"], call["body"]["rule"]) == ("deny", "agentrust:stopped")
    assert _of(bundle, "cmcp", "tool_result") == []  # it never ran
    [stop] = _of(bundle, "cmcp", "authority")
    assert stop["body"] == {"change": "stop", "kind": "run", "by": "model-gateway"}
    assert _of(bundle, "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    [said] = [e for e in asks.read(result.directory / asks.ASKS)[0] if "stopped" in e]
    assert said["by"] == "model-gateway" and "deny limit" in said["stopped"]
    log = _agent_log(setup)
    assert log[-1]["step"] == "tool" and log[-1]["is_error"] is True
    assert "this run was stopped" in log[-1]["text"][0]
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert _hard(result) == []


def test_cmcp_is_told_the_runs_approvals(setup):
    """The wrapper gives cMCP the run's rules and answer file, and the rules
    carry the contract's aliases."""
    result = _run(setup, [["loop", "fake-agent"]],
                  Approvals(timeout_seconds=30, except_tools=("weather_get",),
                            aliases={"get_weather": "weather.get"}))
    config = yaml.safe_load(next(result.directory.glob("cmcp*.yaml")).read_text())
    assert config["behavior_trace"]["approvals"] == {
        "rules": str(result.directory / APPROVALS_RULES),
        "asks": str(result.directory / asks.ASKS)}
    rules = json.loads((result.directory / APPROVALS_RULES).read_text())
    assert rules["aliases"] == {"get_weather": "weather.get"}
    assert _loop(setup)["called"] == ["weather.get"]


def test_without_approvals_cmcp_does_not_gate(setup):
    os.environ["AGENT_PLAN"] = json.dumps([["tool", "weather.get", {"city": "Rome"}]])
    result = run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                 model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"])
    config = yaml.safe_load(next(result.directory.glob("cmcp*.yaml")).read_text())
    assert "approvals" not in config["behavior_trace"]
    assert [c["body"]["decision"] for c in _of(_bundle(result), "cmcp", "tool_call")] == ["allow"]


def test_the_signals_recompute_from_the_bundle_alone(setup):
    answer_in_run(setup["tmp"] / "runs", (True, None))
    result = _run(setup, [["loop", "fake-agent"]], Approvals(timeout_seconds=30))
    bundle = _bundle(result)
    assert run_report(bundle["blocks"], bundle["contract"]) == bundle["report"]


# ── Setting it up ────────────────────────────────────────────────────────────


def test_approvals_need_a_model_upstream(setup):
    with pytest.raises(RunError, match="model upstream"):
        run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
            approvals=Approvals())


def test_approvals_are_given_once(setup):
    with pytest.raises(RunError, match="once"):
        run(_template(approvals={"timeout_seconds": 5}), setup["requester"], AGENT,
            runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
            approvals=Approvals())


def test_guidance_in_the_contract_needs_its_text(setup):
    with pytest.raises(RunError, match="text"):
        run(_template(approvals={"timeout_seconds": 5, "default_guidance": "sha256:" + "a" * 64}),
            setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
            model_upstream=setup["upstream"])


def test_a_bad_timeout_is_refused_by_the_contract(setup):
    with pytest.raises(RunError, match="contract"):
        run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
            model_upstream=setup["upstream"], approvals=Approvals(timeout_seconds=0))


def test_approvals_in_the_contract_template_hold_actions_too(setup):
    os.environ["AGENT_PLAN"] = json.dumps([["loop", "fake-agent"]])
    answer_in_run(setup["tmp"] / "runs", (True, None))
    result = run(_template(approvals={"timeout_seconds": 30}), setup["requester"], AGENT,
                 runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
                 cmcp_config=setup["cmcp_config"])
    assert len(_of(_bundle(result), "model-gateway", "approval")) == 1


def test_aliases_in_the_contract_template_reach_cmcp(setup):
    os.environ["AGENT_PLAN"] = json.dumps([["loop", "fake-agent"]])
    result = run(_template(approvals={"timeout_seconds": 30, "except": ["weather_get"],
                                      "aliases": {"get_weather": "weather.get"}}),
                 setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                 model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"])
    rules = json.loads((result.directory / APPROVALS_RULES).read_text())
    assert rules["aliases"] == {"get_weather": "weather.get"}


# ── The command line ─────────────────────────────────────────────────────────


def test_agentrust_approve_lists_and_answers(tmp_path, capsys):
    path = tmp_path / asks.ASKS
    asks.create(path)
    asks.append(path, {"ask": "a1", "tool": "Bash", "input": {"command": "ls"},
                       "until": time.time() + 60})
    assert cli(["approve", str(tmp_path)]) == 0
    listed = capsys.readouterr().out
    assert listed.startswith("a1  Bash  {\"command\": \"ls\"}")
    assert cli(["approve", str(tmp_path), "a1", "--remember", "tool"]) == 0
    assert asks.read(path)[0][-1] == {"answer": "a1", "allow": True, "remember": "tool"}
    assert cli(["approve", str(tmp_path), "a1", "--deny"]) == 1  # answered already
    assert cli(["approve", str(tmp_path / "nowhere")]) == 2


def test_an_action_that_may_have_happened_is_listed_with_the_warning(tmp_path, capsys):
    from agentrust_runtime.dashboard import Runs

    run = tmp_path / "20261224T000000Z-00000000"
    run.mkdir()
    path = run / asks.ASKS
    asks.create(path)
    asks.append(path, {"ask": "a1", "tool": "pay", "input": {"to": "bob"},
                       "until": time.time() + 60, "maybe_done": "sha256:" + "9" * 64})
    asks.append(path, {"ask": "a2", "tool": "pay", "input": {"to": "eve"},
                       "until": time.time() + 60})
    assert cli(["approve", str(run)]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert listed[1].strip().startswith("may have happened already")
    assert len(listed) == 3  # the other action carries no warning
    [warned, plain] = Runs(tmp_path).waiting(run.name)
    assert warned["maybe_done"] == "sha256:" + "9" * 64 and "maybe_done" not in plain
    assert cli(["approve", str(run), "a2", "--again"]) == 2  # no warning: nothing to do again
    assert cli(["approve", str(run), "a1", "--again"]) == 0
    assert asks.read(path)[0][-1] == {"answer": "a1", "allow": True, "again": True}


def test_agentrust_approve_explores_and_chooses(tmp_path, capsys):
    path = tmp_path / asks.ASKS
    asks.create(path)
    asks.append(path, {"ask": "a1", "tool": "Bash", "input": {}, "until": time.time() + 60})
    assert cli(["approve", str(tmp_path), "a1", "--explore"]) == 0
    assert asks.read(path)[0][-1] == {"answer": "a1", "allow": False, "explore": True}
    asks.append(path, {"ways": "w1", "call": "c", "until": time.time() + 60,
                       "paths": [{"title": "Use the forecast", "plan": "1. Ask.\n2. Sum up.",
                                  "tools": ["get_forecast"]}]})
    capsys.readouterr()
    assert cli(["approve", str(tmp_path)]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert listed[0].startswith("w1  other ways (")
    assert listed[1:] == [
        "  0. Use the forecast  [get_forecast]", "       1. Ask.", "       2. Sum up."]
    assert cli(["approve", str(tmp_path), "w1", "--choose", "3"]) == 2  # no such path
    assert cli(["approve", str(tmp_path), "w1", "--choose", "0", "--deny"]) == 2
    assert cli(["approve", str(tmp_path), "w1", "--choose", "0"]) == 0
    assert asks.read(path)[0][-1] == {"choose": "w1", "path": 0}
    assert cli(["approve", str(tmp_path), "w1", "--choose", "none"]) == 1  # chosen already


def choose_in_run(runs: pathlib.Path, index: int | None) -> threading.Thread:
    """Find the run's approvals.jsonl, then choose path *index* of the first ways."""

    def go() -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
            listed = asks.ways(found[-1]) if found else []
            if listed:
                asks.choose(found[-1], listed[0]["ways"], index)
                return
            time.sleep(0.05)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


def test_a_run_that_explores_every_denial(setup):
    answer_in_run(setup["tmp"] / "runs", (False, None))
    choose_in_run(setup["tmp"] / "runs", 0)
    result = _run(setup, [["loop", "fake-agent"]],
                  Approvals(timeout_seconds=30, explore_all=True))
    assert _loop(setup)["answer"].splitlines() == [
        "Let me look.",
        "Not approved: weather_get (the person approving this run's actions denied it).",
        "Taking the way: Use the forecast"]
    bundle = _bundle(result)
    assert bundle["contract"]["approvals"] == {"timeout_seconds": 30, "explore_all": True}
    rules = json.loads((result.directory / APPROVALS_RULES).read_text())
    assert rules["explore_all"] is True
    assert [b["kind"] for b in _of(bundle, "model-gateway", "alternatives")] == ["alternatives"]
    [choice] = _of(bundle, "model-gateway", "path_choice")
    signals = {f["signal"]: f for f in result.report["signals"]}
    assert signals["path_chosen"]["block"] == block_digest(choice)
    assert _hard(result) == []
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    assert _of(bundle, "cmcp", "tool_call") == []  # the denied action never ran


def test_the_approval_options_need_approvals(setup):
    contract = setup["tmp"] / "c.json"
    contract.write_text(json.dumps(_template()))
    key = setup["tmp"] / "k.pem"
    from cryptography.hazmat.primitives import serialization

    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    assert cli(["run", "--contract", str(contract), "--requester-key", str(key),
                "--deny-limit", "2", "--", "true"]) == 70
    assert cli(["run", "--contract", str(contract), "--requester-key", str(key),
                "--explore-all", "--", "true"]) == 70


# ── Claude Code ──────────────────────────────────────────────────────────────


def claude_code_run(setup: dict[str, Any], wait: float, extra_env: dict[str, str] | None = None,
                    answers: tuple[tuple[bool, str | None], ...] = ((True, None),)) -> Any:
    """Claude Code itself (isolated as in test_e2e_agents) under --approvals, every
    model call to the fake model; the person answers after *wait* seconds."""
    import shutil
    import subprocess

    from cryptography.hazmat.primitives import serialization

    from tests.test_e2e_agents import CLI

    if shutil.which("claude") is None:
        pytest.skip("needs Claude Code (`claude`)")
    tmp = setup["tmp"]
    (tmp / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"cmcp": {"type": "http", "url": "${AGENTRUST_CMCP_URL}"}}}))
    home, project = tmp / "home", tmp / "project"
    home.mkdir()
    project.mkdir()
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))

    def answer_late() -> None:
        time.sleep(wait)
        answer_in_run(tmp / "runs", *answers).join()

    threading.Thread(target=answer_late, daemon=True).start()
    done = subprocess.run(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(tmp / "runs"), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--approvals", "--watch",
         "--approval-timeout", "900",
         "--", "claude", "-p", "What is the weather in Paris?", "--model", "fake-agent",
         "--mcp-config", str(tmp / "mcp.json"), "--strict-mcp-config",
         "--allowedTools", "mcp__cmcp", "--output-format", "json"],
        env={**os.environ, "HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
             "ANTHROPIC_API_KEY": "test-key", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
             "DISABLE_AUTOUPDATER": "1", "ENABLE_TOOL_SEARCH": "false", **(extra_env or {})},
        cwd=project, capture_output=True, text=True, timeout=wait + 600)
    [bundle] = (tmp / "runs").glob("*/bundle.json")
    return done, json.loads(bundle.read_text())


def test_claude_code_waits_for_the_answer_and_runs_the_approved_action(setup):
    done, bundle = claude_code_run(setup, wait=25)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["result"].startswith("Done. The tool said:")
    [approval] = _of(bundle, "model-gateway", "approval")
    assert (approval["body"]["approver"], approval["body"]["tool"]) == (
        "local-user", "mcp__cmcp__weather_get")
    assert [c["body"]["tool"] for c in _of(bundle, "cmcp", "tool_call")] == ["weather.get"]
    assert [f for f in bundle["report"]["signals"] if f["severity"] == "hard"] == []


def test_claude_code_goes_on_after_a_denial(setup):
    """Claude Code itself: the action denied, the model is asked to go on, and
    Claude Code gets that answer in the same turn."""
    done, bundle = claude_code_run(setup, wait=2, answers=((False, None),))
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)["result"]
    assert result.startswith("Done. The tool said: Not approved: mcp__cmcp__weather_get")
    [approval] = _of(bundle, "model-gateway", "approval")
    assert approval["body"]["decision"] == "rejected"
    going_on = [c for c in _of(bundle, "model-gateway", "model_call") if "continues" in c["body"]]
    assert [c["parents"] for c in going_on] == [[block_digest(approval)]]
    assert _of(bundle, "cmcp", "tool_call") == []
    assert [f for f in bundle["report"]["signals"] if f["severity"] == "hard"] == []
