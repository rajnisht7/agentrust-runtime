"""The quick-tier wrapper, end to end: real edge processes, a scripted agent on the
official clients, a fake model and a fake tool server, and the bundle checked by
the verifier."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any

import pytest
from agentrust_trace.behavior import block_digest
from agentrust_trace.contract import contract_digest
from agentrust_trace.edge import Committer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime.cli import main as cli
from agentrust_runtime.run import EXIT_SETUP, RunError, prepare_contract
from agentrust_runtime.run import run_agent as run
from tests import tool_server

ROOT = pathlib.Path(__file__).resolve().parents[1]
AGENT = [sys.executable, str(ROOT / "tests" / "agents" / "agent.py")]
TASK = {"statement_commitment": "sha256:" + "1" * 64}
WEATHER = {"city": "Paris", "days": 3}  # what the fake model asks for, too


def _template(**members: Any) -> dict[str, Any]:
    return {"requester": {"id": "workload:test"}, "task": TASK, **members}


def _go(setup: dict[str, Any], plan: list[Any], *, model: bool = True, cmcp: bool = True,
        command: list[str] | None = None, **members: Any) -> Any:
    os.environ["AGENT_PLAN"] = json.dumps(plan)
    return run(_template(**members), setup["requester"], command or AGENT,
               runs_dir=setup["tmp"] / "runs",
               model_upstream=setup["upstream"] if model else None,
               cmcp_config=setup["cmcp_config"] if cmcp else None)


def _agent_log(setup: dict[str, Any]) -> list[dict[str, Any]]:
    path = setup["tmp"] / "agent.log"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _bundle(result: Any) -> dict[str, Any]:
    return json.loads(result.bundle.read_text())


def _of(bundle: dict[str, Any], edge: str, kind: str | None = None) -> list[dict[str, Any]]:
    blocks = sorted((b for b in bundle["blocks"] if b["edge"] == edge), key=lambda b: b["seq"])
    return [b for b in blocks if kind is None or b["kind"] == kind]


def _signals(result: Any) -> list[tuple[str, Any]]:
    return [(f["signal"], f.get("tool") or f.get("edge") or f.get("model") or f.get("limit"))
            for f in result.report["signals"] or []]


# ── A whole run ──────────────────────────────────────────────────────────────


def test_a_full_run_records_every_edge_and_verifies(setup: dict[str, Any]) -> None:
    tool_server.CALLS.clear()
    result = _go(setup, [
        ["model", "fake-tool", "stream"],
        ["tool", "weather.get", WEATHER],
        ["tool", "admin.delete", {"id": "x"}],
        ["model", "fake-text"],
    ], scope={"tools": ["weather.get"]})
    assert result.exit_code == 0 and result.notes == []
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    bundle = _bundle(result)

    # The agent saw the edges, and only the allowed call reached the tool server.
    log = _agent_log(setup)
    assert log[0]["base_url"].startswith("http://127.0.0.1:")
    assert log[0]["cmcp_url"].endswith("/mcp")
    assert log[0]["run_id"] == block_digest(_of(bundle, "wrapper", "run_start")[0])
    assert log[1] == {"step": "model", "stop": "tool_use", "tools": ["get_weather"]}
    assert log[2]["is_error"] is False and "sunny in Paris" in log[2]["text"][0]
    # The refusal reaches the agent as a tool error it can read, not a broken connection.
    assert log[3] == {"step": "tool", "is_error": True, "text": ["Refused by policy"]}
    assert tool_server.CALLS == [("weather.get", WEATHER)]

    # Each edge's chain, as observed.
    assert [b["body"]["decision"] for b in _of(bundle, "cmcp", "tool_call")] == ["allow", "deny"]
    assert [b["body"]["model"] for b in _of(bundle, "model-gateway", "model_call")] == [
        "fake-tool", "fake-text"]
    start, end = _of(bundle, "wrapper", "run_start")[0], _of(bundle, "wrapper")[-1]
    assert start["body"]["contract"] == contract_digest(bundle["contract"])
    assert end["kind"] == "run_end" and end["body"] == {"outcome": "completed", "exit_code": 0}

    # run_end follows every edge's last block.
    last = {e: block_digest(_of(bundle, e)[-1]) for e in ("cmcp", "model-gateway")}
    assert sorted(end["parents"]) == sorted(last.values())
    assert all(_of(bundle, e)[-1]["kind"] == "heartbeat" for e in last)
    # The wrapper's own last heartbeat, just before run_end, names them too.
    closing = _of(bundle, "wrapper")[-2]
    assert closing["kind"] == "heartbeat" and closing["body"]["peers"] == last

    # One commitment key for the run: the model's tool request and the tool call
    # it led to commit to the same arguments.
    asked = _of(bundle, "model-gateway", "model_call")[0]["body"]["requested_tools"][0]["args"]
    called = _of(bundle, "cmcp", "tool_call")[0]["body"]["args"]
    assert asked == called
    key = (result.directory / "commitment.key").read_text().strip()
    raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    assert called == Committer(raw).json(WEATHER)

    assert ("out_of_scope.tool", "admin.delete") in _signals(result)
    assert cli(["verify", str(result.bundle)]) == 0


def test_a_manifest_in_the_contract_is_bound_to_the_run(setup: dict[str, Any]) -> None:
    manifest = "sha256:" + "d" * 64
    result = _go(setup, [["exit", 0]], model=False, cmcp=False, manifest=manifest)
    start = _of(_bundle(result), "wrapper", "run_start")[0]
    assert start["body"]["manifest"] == manifest
    assert result.report["verification"] == {"classification": "verified", "codes": []}


def test_secrets_and_permissions(setup: dict[str, Any]) -> None:
    result = _go(setup, [["model", "fake-text"]], cmcp=False)
    d = result.directory
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "commitment.key").stat().st_mode) == 0o600
    assert list((d / "edges").iterdir()) == []  # edge keys gone: no one adds blocks now
    contract = json.loads((d / "contract.json").read_text())
    assert contract == _bundle(result)["contract"]
    assert set(contract["edge_keys"]) == {"wrapper", "model-gateway"}
    for jwks in contract["edge_keys"].values():
        assert all(set(jwk) == {"kty", "crv", "x"} for jwk in jwks)  # public keys only


@pytest.mark.parametrize(
    "model, cmcp, edges",
    [(True, False, {"wrapper", "model-gateway"}), (False, True, {"wrapper", "cmcp"}),
     (False, False, {"wrapper"})],
)
def test_only_the_edges_asked_for(setup: dict[str, Any], model: bool, cmcp: bool,
                                  edges: set[str]) -> None:
    plan = ([["model", "fake-text"]] if model else []) + (
        [["tool", "weather.get", WEATHER]] if cmcp else [])
    result = _go(setup, plan, model=model, cmcp=cmcp)
    bundle = _bundle(result)
    assert set(bundle["contract"]["edge_keys"]) == edges
    assert {b["edge"] for b in bundle["blocks"]} == edges
    assert result.exit_code == 0 and result.report["verification"]["classification"] == "verified"
    log = _agent_log(setup)[0]
    assert (log["base_url"] is not None) is model and (log["cmcp_url"] is not None) is cmcp


# ── How runs end ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("code, outcome", [(0, "completed"), (3, "failed"), (1, "failed")])
def test_the_agents_exit_code_and_outcome(setup: dict[str, Any], code: int, outcome: str) -> None:
    result = _go(setup, [["exit", code]], cmcp=False)
    assert result.exit_code == code
    # How the agent's process ended, signed: agent_failed for a non-zero code.
    assert _of(_bundle(result), "wrapper")[-1]["body"] == {"outcome": outcome, "exit_code": code}
    assert result.report["verification"]["classification"] == "verified"
    failed = [s for s in result.report["signals"] if s["signal"] == "agent_failed"]
    assert failed == ([] if code == 0 else [{**failed[0], "exit_code": code}])


@pytest.mark.parametrize("signame", ["TERM", "KILL"])  # stopped, and crashed
def test_an_edge_that_stops_partway_is_signed_where_it_stopped(
    setup: dict[str, Any], signame: str
) -> None:
    result = _go(setup, [
        ["tool", "weather.get", WEATHER],
        ["shell", f'pkill -{signame} -f "${{AGENTRUST_RUN_DIR}}/[c]mcp-config.yaml"'],
        ["sleep", 2], ["model", "fake-text"],
    ])
    assert result.exit_code == 0  # the agent carried on
    bundle = _bundle(result)
    [stopped] = [b for b in _of(bundle, "wrapper") if b["kind"] == "edge_stopped"]
    assert stopped["body"] == {"edge": "cmcp", "exit_signal": f"SIG{signame}"}
    # Its parent is cMCP's last block: where the line breaks off.
    last = _of(bundle, "cmcp")[-1]
    assert stopped["parents"] == [block_digest(last)]
    assert result.report["verification"]["classification"] == "verified"
    stops = [s["edge"] for s in result.report["signals"] if s["signal"] == "edge_stopped"]
    assert stops == ["cmcp"]
    assert any("cmcp stopped on its own" in n for n in result.notes)


def test_an_agent_that_cannot_start(setup: dict[str, Any]) -> None:
    result = _go(setup, [], cmcp=False, command=["/nonexistent/agent"])
    assert result.exit_code == 127
    assert _of(_bundle(result), "wrapper")[-1]["body"] == {"outcome": "failed"}
    assert result.report["verification"]["classification"] == "verified"


def test_a_setup_failure_starts_no_agent(setup: dict[str, Any]) -> None:
    (setup["cmcp_config"].parent / "catalog.json").write_text("not json")
    result = _go(setup, [["model", "fake-text"]])
    assert result.exit_code == EXIT_SETUP
    assert any("cmcp exited" in n for n in result.notes)
    assert _agent_log(setup) == []
    bundle = _bundle(result)
    assert _of(bundle, "wrapper")[-1]["body"] == {"outcome": "failed"}
    assert result.report["verification"]["classification"] == "verified"
    assert "Catalog invalid" in (result.directory / "logs" / "cmcp.log").read_text()
    # cMCP died while starting: signed, so the run says which edge failed and how.
    [stopped] = [b for b in _of(bundle, "wrapper") if b["kind"] == "edge_stopped"]
    assert stopped["body"]["edge"] == "cmcp" and stopped["body"]["exit_code"] != 0
    assert any(s["signal"] == "edge_stopped" for s in result.report["signals"])


def _cli_run(setup: dict[str, Any], plan: list[Any], *extra: str) -> subprocess.Popen[str]:
    key = setup["tmp"] / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    contract = setup["tmp"] / "task.json"
    contract.write_text(json.dumps(_template()))
    env = {**os.environ, "AGENT_PLAN": json.dumps(plan)}
    return subprocess.Popen(
        [sys.executable, "-m", "agentrust_runtime.cli", "run", "--contract", str(contract),
         "--requester-key", str(key), "--runs-dir", str(setup["tmp"] / "runs"), *extra,
         "--", *AGENT],
        env=env, stderr=subprocess.PIPE, text=True,
    )


def _wait_for(setup: dict[str, Any], step: str, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while not any(e.get("step") == step for e in _agent_log(setup)):
        assert time.monotonic() < deadline, f"agent never reached {step}"
        time.sleep(0.05)


def _only_bundle(setup: dict[str, Any]) -> dict[str, Any]:
    [path] = (setup["tmp"] / "runs").glob("*/bundle.json")
    return json.loads(path.read_text())


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_to_the_wrapper_reaches_the_agent(setup: dict[str, Any], signum: int) -> None:
    proc = _cli_run(setup, [["model", "fake-text"], ["hang"]],
                    "--model-upstream", setup["upstream"])
    _wait_for(setup, "hang")
    proc.send_signal(signum)
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 128 + signum
    bundle = _only_bundle(setup)
    assert _of(bundle, "wrapper")[-1]["body"] == {
        "outcome": "killed", "exit_signal": signal.Signals(signum).name}
    assert bundle["report"]["verification"]["classification"] == "verified"
    assert "run: verified" in err
    # SIGTERM stops the run, and the edges are told so; a SIGINT not from the
    # terminal is passed on and stops nothing by itself.
    [answers] = (setup["tmp"] / "runs").glob("*/approvals.jsonl")
    said = [json.loads(line) for line in answers.read_text().splitlines() if "stopped" in line]
    assert said == ([{"stopped": "the wrapper was sent SIGTERM", "by": "signal"}]
                    if signum == signal.SIGTERM else [])


def test_after_sigterm_to_the_wrapper_cmcp_refuses_the_agents_calls(setup: dict[str, Any]) -> None:
    """The agent ignores SIGTERM and calls a tool after it: cMCP refuses the
    call, as the run was stopped."""
    proc = _cli_run(setup, [["ignore-term"], ["sleep", 2], ["tool", "weather.get", WEATHER]],
                    "--cmcp-config", str(setup["cmcp_config"]))
    _wait_for(setup, "ignore-term")
    proc.send_signal(signal.SIGTERM)
    proc.communicate(timeout=60)
    assert proc.returncode == 128 + signal.SIGTERM
    log = _agent_log(setup)
    assert log[-1]["step"] == "tool" and log[-1]["is_error"] is True
    assert "this run was stopped" in log[-1]["text"][0]
    bundle = _only_bundle(setup)
    [call] = _of(bundle, "cmcp", "tool_call")
    assert (call["body"]["decision"], call["body"]["rule"]) == ("deny", "agentrust:stopped")
    [stop] = _of(bundle, "cmcp", "authority")
    assert stop["body"] == {"change": "stop", "kind": "run", "by": "signal"}
    assert bundle["report"]["verification"]["classification"] == "verified"
    assert not [s for s in bundle["report"]["signals"] if s["severity"] == "hard"]


def test_an_agent_that_handles_sigint_and_carries_on_was_not_killed(
    setup: dict[str, Any]
) -> None:
    """Ctrl-C interrupts a turn of an interactive agent; it may then finish normally."""
    proc = _cli_run(setup, [["hang-trap", 0]])
    _wait_for(setup, "hang")
    proc.send_signal(signal.SIGINT)
    proc.communicate(timeout=60)
    assert proc.returncode == 0
    assert _agent_log(setup)[-1] == {"step": "interrupted", "sigint": 1, "sigterm": 0}
    assert _of(_only_bundle(setup), "wrapper")[-1]["body"] == {
        "outcome": "completed", "exit_code": 0}


def test_ctrl_c_at_the_terminal_reaches_the_agent_once(setup: dict[str, Any]) -> None:
    """The terminal sends SIGINT to the whole foreground group, agent included; the
    wrapper must not pass on a second one."""
    import fcntl
    import pty
    import termios

    master, slave = pty.openpty()

    def own_terminal() -> None:
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    key = setup["tmp"] / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    contract = setup["tmp"] / "task.json"
    contract.write_text(json.dumps(_template()))
    proc = subprocess.Popen(
        [sys.executable, "-m", "agentrust_runtime.cli", "run", "--contract", str(contract),
         "--requester-key", str(key), "--runs-dir", str(setup["tmp"] / "runs"), "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps([["hang-trap", 0]])},
        stdin=slave, stdout=slave, stderr=slave, preexec_fn=own_terminal,  # noqa: PLW1509
    )
    os.close(slave)
    try:
        _wait_for(setup, "hang")
        os.write(master, b"\x03")  # Ctrl-C, as typed
        proc.wait(timeout=60)
    finally:
        os.close(master)
    assert proc.returncode == 0
    assert _agent_log(setup)[-1] == {"step": "interrupted", "sigint": 1, "sigterm": 0}
    assert _of(_only_bundle(setup), "wrapper")[-1]["body"] == {
        "outcome": "completed", "exit_code": 0}


def test_sigterm_to_the_wrapper_is_killed_even_if_the_agent_exits_cleanly(
    setup: dict[str, Any]
) -> None:
    proc = _cli_run(setup, [["hang-trap", 0]])
    _wait_for(setup, "hang")
    proc.send_signal(signal.SIGTERM)  # the agent handles it and exits 0
    proc.communicate(timeout=60)
    assert _agent_log(setup)[-1] == {"step": "interrupted", "sigint": 0, "sigterm": 1}
    assert proc.returncode == 128 + signal.SIGTERM
    assert _of(_only_bundle(setup), "wrapper")[-1]["body"] == {"outcome": "killed", "exit_code": 0}


def test_the_cli_prints_a_summary_and_returns_the_agents_code(setup: dict[str, Any]) -> None:
    proc = _cli_run(setup, [["model", "fake-text"], ["exit", 5]],
                    "--model-upstream", setup["upstream"])
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 5
    assert "run: verified" in err and "first_touch.model" in err and "bundle: " in err


def test_the_cli_takes_an_upstream_per_provider(setup: dict[str, Any]) -> None:
    proc = _cli_run(setup, [["model", "fake-text"], ["openai", "gpt-text"]],
                    "--model-upstream", f"anthropic={setup['upstream']}",
                    "--model-upstream", f"openai={setup['openai_upstream']}/v1")
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 0 and "run: verified" in err
    assert [e.get("tools") for e in _agent_log(setup)[1:]] == [[], []]


def test_the_cli_refuses_an_unknown_provider(setup: dict[str, Any]) -> None:
    proc = _cli_run(setup, [], "--model-upstream", "gemini=https://g")
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == EXIT_SETUP and "unknown provider" in err


# ── Edges and heartbeats in a live run ───────────────────────────────────────


def test_timed_heartbeats_share_tips_and_raise_no_false_signal(setup: dict[str, Any]) -> None:
    result = _go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER],
                         ["sleep", 3.5], ["model", "fake-text"]],
                 heartbeat={"every_seconds": 1, "missed_after": 5})
    bundle = _bundle(result)
    digests = {block_digest(b): b for b in bundle["blocks"]}
    for edge in ("wrapper", "cmcp", "model-gateway"):
        beats = _of(bundle, edge, "heartbeat")
        assert len(beats) >= 3, (edge, len(beats))
        for beat in beats:
            for peer, tip in beat["body"]["peers"].items():
                assert digests[tip]["edge"] == peer  # names a real block of that edge
    peers = {p for b in _of(bundle, "cmcp", "heartbeat") for p in b["body"]["peers"]}
    assert peers == {"wrapper", "model-gateway"}
    kinds = {s for s, _ in _signals(result)}
    assert not kinds & {"heartbeat_missed", "silence"}
    assert result.report["verification"]["classification"] == "verified"


def test_each_edge_announces_itself_when_it_comes_up(setup: dict[str, Any]) -> None:
    result = _go(setup, [["exit", 0]], heartbeat={"every_seconds": 3600})
    bundle = _bundle(result)
    start = _of(bundle, "wrapper", "run_start")[0]["t"]["observed_at"]
    for edge in ("cmcp", "model-gateway"):
        first = _of(bundle, edge)[0]
        assert first["kind"] == "heartbeat"
        assert 0 <= first["t"]["observed_at"] - start < 15_000  # its start-up time


def test_an_edge_that_dies_mid_run_shows_in_notes_and_signals(setup: dict[str, Any]) -> None:
    result = _go(setup, [
        ["model", "fake-text"],
        ["shell", 'pkill -KILL -f "agentrust_runtime.model_gateway .*$AGENTRUST_RUN_DIR/"'],
        ["sleep", 2.5],
        ["model", "fake-text"],
    ], cmcp=False, heartbeat={"every_seconds": 1, "missed_after": 1})
    assert any("model-gateway stopped on its own" in n for n in result.notes)
    log = _agent_log(setup)
    assert log[-1] == {"step": "model", "error": "APIConnectionError"}
    assert ("heartbeat_missed", "model-gateway") in _signals(result)
    assert result.report["verification"]["classification"] == "verified"


def test_repeated_calls_raise_a_loop_with_equal_commitments(setup: dict[str, Any]) -> None:
    result = _go(setup, [["tool", "weather.get", WEATHER]] * 3, model=False)
    calls = _of(_bundle(result), "cmcp", "tool_call")
    assert len({c["body"]["args"] for c in calls}) == 1
    assert ("loop", "weather.get") in _signals(result)


def test_limits_reach_the_report(setup: dict[str, Any]) -> None:
    result = _go(setup, [["model", "fake-text"], ["model", "fake-text"]], cmcp=False,
                 limits={"max_output_tokens": 50})
    budgets = sorted((f for f in result.report["signals"] if f["signal"] == "budget"),
                     key=lambda f: f["percent"])
    assert [(f["percent"], f["used"]) for f in budgets] == [(50, 34), (80, 68), (100, 68)]
    assert [f["severity"] for f in budgets] == ["info", "info", "hard"]


# ── The contract the wrapper signs ───────────────────────────────────────────


@pytest.mark.parametrize(
    "template, message",
    [
        ([], "JSON object"),
        ({"requester": {"id": "x"}, "task": TASK, "sig": {}}, "must not hold sig"),
        ({"requester": {"id": "x"}, "task": TASK, "edge_keys": {}}, "must not hold edge_keys"),
        ({"task": TASK}, "requester"),
        ({"requester": {"id": "x", "key": {}}, "task": TASK}, "requester"),
        ({"requester": {"id": "x"}}, "contract_schema_invalid"),
        ({"requester": {"id": "x"}, "task": TASK, "scope": {"tools": ["a b"]}},
         "contract_schema_invalid"),
    ],
)
def test_a_bad_contract_is_refused_before_anything_starts(
    tmp_path: pathlib.Path, template: Any, message: str
) -> None:
    with pytest.raises(RunError, match=message):
        run(template, Ed25519PrivateKey.generate(), ["true"], runs_dir=tmp_path / "runs")
    assert not (tmp_path / "runs").exists()


def test_prepare_contract_keeps_the_template_and_pins_the_keys() -> None:
    requester, wrapper = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    signed = prepare_contract(_template(tier="confined", plan=[{"tool": "a"}]), requester,
                              {"wrapper": wrapper})
    assert signed["tier"] == "confined" and signed["plan"] == [{"tool": "a"}]
    assert signed["v"] == "agentrust-task-contract/experimental-v1"
    assert len(signed["edge_keys"]["wrapper"]) == 1


def test_no_command_is_refused(tmp_path: pathlib.Path) -> None:
    with pytest.raises(RunError, match="no agent command"):
        run(_template(), Ed25519PrivateKey.generate(), [], runs_dir=tmp_path)


def test_cli_setup_errors_exit_70(tmp_path: pathlib.Path) -> None:
    contract = tmp_path / "task.json"
    contract.write_text(json.dumps(_template()))
    bad_key = tmp_path / "key.pem"
    bad_key.write_text("not a pem")
    assert cli(["run", "--contract", str(contract), "--requester-key", str(bad_key),
                "--", "true"]) == EXIT_SETUP
    assert cli(["run", "--contract", str(tmp_path / "missing.json"), "--requester-key",
                str(bad_key), "--", "true"]) == EXIT_SETUP


# ── Verifying a bundle ───────────────────────────────────────────────────────


@pytest.fixture
def finished(setup: dict[str, Any]) -> tuple[pathlib.Path, dict[str, Any], dict[str, Any]]:
    result = _go(setup, [["model", "fake-tool"], ["tool", "weather.get", WEATHER]],
                 scope={"tools": ["search"]})
    return result.bundle, _bundle(result), setup


def _write(path: pathlib.Path, bundle: dict[str, Any]) -> str:
    path.write_text(json.dumps(bundle))
    return str(path)


def test_verify_accepts_the_bundle_and_a_trusted_requester(finished: Any) -> None:
    path, bundle, setup = finished
    jwk = setup["tmp"] / "requester.jwk"
    jwk.write_text(json.dumps(bundle["contract"]["requester"]["key"]))
    assert cli(["verify", str(path)]) == 0
    assert cli(["verify", str(path), "--trusted-requester", str(jwk)]) == 0


def test_verify_refuses_another_requester(finished: Any, tmp_path: pathlib.Path) -> None:
    from agentrust_trace.sign import key_to_jwk

    path, _, _ = finished
    other = tmp_path / "other.jwk"
    other.write_text(json.dumps(key_to_jwk(Ed25519PrivateKey.generate())))
    assert cli(["verify", str(path), "--trusted-requester", str(other)]) == 1


def test_verify_catches_a_hidden_signal(finished: Any, tmp_path: pathlib.Path,
                                        capsys: Any) -> None:
    _, bundle, _ = finished
    bundle["report"]["signals"] = [f for f in bundle["report"]["signals"]
                                   if f["signal"] != "out_of_scope.tool"]
    assert cli(["verify", _write(tmp_path / "b.json", bundle)]) == 1
    assert "does not match" in capsys.readouterr().err


def test_verify_catches_a_changed_block(finished: Any, tmp_path: pathlib.Path) -> None:
    _, bundle, _ = finished
    call = next(b for b in bundle["blocks"] if b["kind"] == "tool_call")
    call["body"]["decision"] = "deny"
    assert cli(["verify", _write(tmp_path / "b.json", bundle)]) == 1


def test_verify_catches_a_dropped_block(finished: Any, tmp_path: pathlib.Path) -> None:
    _, bundle, _ = finished
    bundle["blocks"] = [b for b in bundle["blocks"] if b["kind"] != "tool_result"]
    assert cli(["verify", _write(tmp_path / "b.json", bundle)]) == 1


def test_verify_catches_a_changed_contract(finished: Any, tmp_path: pathlib.Path) -> None:
    _, bundle, _ = finished
    bundle["contract"]["scope"]["tools"] = ["weather.get"]
    assert cli(["verify", _write(tmp_path / "b.json", bundle)]) == 1


@pytest.mark.parametrize("content", ["not json", "[]", '{"bundle": "other"}'])
def test_verify_refuses_what_is_not_a_bundle(tmp_path: pathlib.Path, content: str) -> None:
    path = tmp_path / "b.json"
    path.write_text(content)
    assert cli(["verify", str(path)]) == 2
    assert cli(["verify", str(tmp_path / "missing.json")]) == 2


# ── Kept content ─────────────────────────────────────────────────────────────


def _content(result: Any) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for path in sorted((result.directory / "content").glob("*.jsonl")):
        for line in path.read_text().splitlines():
            item = json.loads(line)
            out[item["commitment"]] = base64.urlsafe_b64decode(
                item["data"] + "=" * (-len(item["data"]) % 4))
    return out


def test_each_edge_keeps_what_it_committed_to_for_the_owner_only(setup: dict[str, Any]) -> None:
    result = _go(setup, [["model", "fake-tool"], ["tool", "weather.get", WEATHER]])
    directory = result.directory
    assert (directory / "content").stat().st_mode & 0o777 == 0o700
    files = sorted(p.name for p in (directory / "content").iterdir())
    assert files == ["cmcp.jsonl", "model-gateway.jsonl", "wrapper.jsonl"]
    assert all((directory / "content" / f).stat().st_mode & 0o777 == 0o600 for f in files)
    kept = _content(result)
    key = base64.urlsafe_b64decode((directory / "commitment.key").read_text().strip() + "==")
    committer = Committer(key)
    assert all(committer.bytes(data) == commitment for commitment, data in kept.items())
    bundle = _bundle(result)
    signed = {v for b in bundle["blocks"] for v in json.dumps(b["body"]).split('"')
              if v.startswith("hmac-sha256:")}
    assert set(kept) <= signed  # every kept value stands for a signed commitment
    [call] = _of(bundle, "cmcp", "tool_call")
    assert json.loads(kept[call["body"]["args"]]) == WEATHER
    [model] = _of(bundle, "model-gateway", "model_call")
    assert json.loads(kept[model["body"]["request"]])["model"] == "fake-tool"
    assert kept[model["body"]["requested_tools"][0]["args"]] == kept[call["body"]["args"]]
    # Nothing readable reaches the bundle.
    assert "Paris" not in result.bundle.read_text()


def test_run_start_commits_to_the_command_and_the_wrapper_keeps_it(
        setup: dict[str, Any]) -> None:
    result = _go(setup, [["model", "fake-text"]], cmcp=False)
    [start] = _of(_bundle(result), "wrapper", "run_start")
    kept = _content(result)
    assert json.loads(kept[start["body"]["command"]]) == AGENT
    assert str(AGENT[1]) not in result.bundle.read_text()


def test_no_content_keeps_only_commitments(setup: dict[str, Any]) -> None:
    plan = [["model", "fake-tool"], ["tool", "weather.get", WEATHER]]
    os.environ["AGENT_PLAN"] = json.dumps(plan)
    result = run(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                 model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                 keep_content=False)
    assert not (result.directory / "content").exists()
    assert result.report["verification"]["classification"] == "verified"
    [start] = _of(_bundle(result), "wrapper", "run_start")
    assert start["body"]["command"].startswith("hmac-sha256:")  # committed, not kept
    # Every file, binary ones too (cMCP's audit database): no argument in clear.
    leaks = [p.name for p in result.directory.rglob("*")
             if p.is_file() and p.name != "cmcp-config.yaml" and b"Paris" in p.read_bytes()]
    assert leaks == []


def test_the_cli_takes_no_content(setup: dict[str, Any]) -> None:
    proc = _cli_run(setup, [["model", "fake-text"]], "--model-upstream", setup["upstream"],
                    "--no-content")
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 0
    [directory] = (setup["tmp"] / "runs").iterdir()
    assert not (directory / "content").exists()


def test_a_model_call_carries_how_long_it_took(setup: dict[str, Any]) -> None:
    result = _go(setup, [["model", "fake-text"], ["model", "fake-tool", "stream"]], cmcp=False)
    calls = _of(_bundle(result), "model-gateway", "model_call")
    assert len(calls) == 2
    assert all(isinstance(c["t"].get("duration_ms"), int) and c["t"]["duration_ms"] >= 0
               for c in calls)


def test_each_edge_states_what_it_was_protected_by(setup: dict[str, Any]) -> None:
    """The quick tier attests nothing, and every edge says so in a signed block;
    cMCP names the platform it attested on (software-only in dev mode)."""
    bundle = _bundle(_go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER]]))
    [start] = _of(bundle, "wrapper", "run_start")
    assert start["body"]["ext"] == {"attestation": "none"}
    assert start["provenance"] == {"/body/ext/attestation": "asserted"}
    gateway = _of(bundle, "model-gateway", "heartbeat")
    assert gateway and all(b["body"]["ext"] == {"attestation": "none"} for b in gateway)
    tools = _of(bundle, "cmcp", "heartbeat")
    assert tools and all(b["body"]["ext"]["attestation"] == "software-only"
                         and b["body"]["ext"]["dev_mode"] is True for b in tools)
    assert all(b["provenance"]["/body/ext/attestation"] == "asserted" for b in gateway + tools)


def test_the_run_keeps_the_policies_and_catalog_cmcp_loaded(setup: dict[str, Any]) -> None:
    """The kept copy hashes, by cMCP's own rule, to the bundle cMCP signed it enforced."""
    from cmcp_runtime.policy.bundle import bundle_hash_of_files

    result = _go(setup, [["tool", "weather.get", WEATHER]], model=False)
    source = setup["cmcp_config"].parent
    kept = result.directory / "policies"
    names = sorted(p.relative_to(kept).as_posix() for p in kept.rglob("*") if p.is_file())
    assert names == sorted(p.relative_to(source / "policies").as_posix()
                           for p in (source / "policies").rglob("*") if p.is_file())
    assert all(kept.joinpath(n).stat().st_mode & 0o777 == 0o600 for n in names)
    assert json.loads((result.directory / "catalog.json").read_text()) == \
        json.loads((source / "catalog.json").read_text())
    stated = {b["body"]["ext"]["policy_bundle"] for b in _of(_bundle(result), "cmcp", "heartbeat")}
    copy = {n: kept.joinpath(n).read_bytes() for n in names}
    assert stated == {bundle_hash_of_files(copy)}
    [call] = _of(_bundle(result), "cmcp", "tool_call")
    assert call["body"]["rule"] == "weather-permitted"  # the policy that decided, by its @id


@pytest.mark.parametrize("version", ["0.2", "0.1"])
def test_the_run_keeps_the_agent_manifest_cmcp_bound(setup: dict[str, Any], version: str) -> None:
    """cMCP states the hash of the manifest file it verified and bound; the kept
    copy has exactly those bytes, and the claim names the same manifest."""
    import hashlib

    from tests import tool_server

    manifest = tool_server.add_agent_manifest(setup["cmcp_config"], version)
    result = _go(setup, [["tool", "weather.get", WEATHER]], model=False)
    kept = (result.directory / "agent-manifest").read_bytes()
    assert (result.directory / "agent-manifest").stat().st_mode & 0o777 == 0o600
    stated = {b["body"]["ext"].get("agent_manifest")
              for b in _of(_bundle(result), "cmcp", "heartbeat")}
    assert stated == {"sha256:" + hashlib.sha256(kept).hexdigest()}
    anchor = json.loads((result.directory / "agent-manifest-trust-anchor.json").read_text())
    assert anchor["keys"][0]["issuers"] == [tool_server.MANIFEST_ISSUER]
    claim = json.loads((result.directory / "cmcp-trace-claim.json").read_text())
    assert claim["gateway"]["agent_identity"]["manifest_id"] == manifest["manifest_id"]


def test_a_run_without_a_manifest_states_none(setup: dict[str, Any]) -> None:
    result = _go(setup, [["tool", "weather.get", WEATHER]], model=False)
    assert not (result.directory / "agent-manifest").exists()
    assert all("agent_manifest" not in b["body"]["ext"]
               for b in _of(_bundle(result), "cmcp", "heartbeat"))
# ── The task and the run's name ──────────────────────────────────────────────


def test_a_task_is_committed_in_the_contract_and_kept_here_only(
        setup: dict[str, Any], tmp_path: pathlib.Path, capsys: Any) -> None:
    """The contract carries the RFC's salted commitment, never the text; the text
    and salt stay in the run directory, readable by its owner only."""
    import hashlib

    template = tmp_path / "task.json"
    template.write_text(json.dumps({"requester": {"id": "workload:test"}}))
    key = tmp_path / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"]])
    task = "What is the current weather in Tokyo?"
    assert cli(["run", "--contract", str(template), "--requester-key", str(key),
                "--model-upstream", setup["upstream"], "--runs-dir", str(setup["tmp"] / "runs"),
                "--task", task, "--name", "Tokyo weather", "--", *AGENT]) == 0
    capsys.readouterr()
    [directory] = (setup["tmp"] / "runs").iterdir()
    contract = json.loads((directory / "contract.json").read_text())
    kept = json.loads((directory / "task.json").read_text())
    assert (directory / "task.json").stat().st_mode & 0o777 == 0o600
    assert kept["statement"] == task
    salt = base64.urlsafe_b64decode(kept["salt"] + "=" * (-len(kept["salt"]) % 4))
    assert len(salt) == 32
    assert contract["task"] == {
        "statement_commitment": "sha256:" + hashlib.sha256(salt + task.encode()).hexdigest()}
    assert contract["name"] == "Tokyo weather"
    bundle = json.loads((directory / "bundle.json").read_text())
    assert task not in json.dumps(bundle)  # the record holds the commitment only
    assert bundle["contract"]["name"] == "Tokyo weather"


def test_each_run_draws_its_own_salt(setup: dict[str, Any]) -> None:
    first = run({"requester": {"id": "workload:test"}}, setup["requester"], AGENT,
                runs_dir=setup["tmp"] / "runs", task="same task")
    second = run({"requester": {"id": "workload:test"}}, setup["requester"], AGENT,
                 runs_dir=setup["tmp"] / "runs", task="same task")
    commitments = {json.loads((r.directory / "contract.json").read_text())["task"]
                   ["statement_commitment"] for r in (first, second)}
    assert len(commitments) == 2


@pytest.mark.parametrize("template, task, name, error", [
    ({"task": TASK}, "a task", None, "give the task once"),
    ({"name": "one"}, None, "another", "give the run's name once"),
    ({}, "", None, "non-empty"),
])
def test_task_and_name_are_given_once(setup: dict[str, Any], template: dict[str, Any],
                                      task: Any, name: Any, error: str) -> None:
    with pytest.raises(RunError, match=error):
        run({"requester": {"id": "workload:test"}, **template}, setup["requester"], AGENT,
            runs_dir=setup["tmp"] / "runs", task=task, name=name)
    assert not (setup["tmp"] / "runs").exists() or not any((setup["tmp"] / "runs").iterdir())


def test_a_name_the_template_already_holds_may_be_given_again(setup: dict[str, Any]) -> None:
    result = run({"requester": {"id": "workload:test"}, "task": TASK, "name": "same"},
                 setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs", name="same")
    assert json.loads((result.directory / "contract.json").read_text())["name"] == "same"
    assert not (result.directory / "task.json").exists()  # no task text was given


# ── The lock on the record: is the process recording a run still there? ─────


def _start_detached(setup: dict[str, Any],
                    plan: list[Any]) -> tuple[subprocess.Popen[str], pathlib.Path]:
    """A wrapper in its own process group, and its run directory once it exists."""
    key = setup["tmp"] / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    contract = setup["tmp"] / "task.json"
    contract.write_text(json.dumps(_template()))
    proc = subprocess.Popen(
        [sys.executable, "-m", "agentrust_runtime.cli", "run", "--contract", str(contract),
         "--requester-key", str(key), "--runs-dir", str(setup["tmp"] / "runs"),
         "--model-upstream", setup["upstream"], "--cmcp-config", str(setup["cmcp_config"]),
         "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps(plan)}, stderr=subprocess.DEVNULL,
        text=True, start_new_session=True)
    _wait_for(setup, "hang")
    [directory] = (setup["tmp"] / "runs").iterdir()
    return proc, directory


def _until(check: Any, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.05)


def test_the_record_is_locked_until_its_process_is_gone_and_its_edges_never_hold_it(
        setup: dict[str, Any]) -> None:
    from agentrust_runtime.dashboard import recording_process

    proc, directory = _start_detached(setup, [["model", "fake-text"], ["hang"]])
    try:
        assert recording_process(directory) == "held"
        os.kill(proc.pid, signal.SIGKILL)  # no chance to write an end or let go
        proc.wait(timeout=10)
        # Its edges live on, orphaned (each in its own session): they never held it.
        edges = subprocess.run(["pgrep", "-f", str(directory)], capture_output=True, text=True)
        assert edges.stdout.split(), "the edges should outlive the wrapper here"
        assert recording_process(directory) == "gone"
        assert not (directory / "bundle.json").exists()
    finally:
        subprocess.run(["pkill", "-KILL", "-f", str(directory)], check=False)
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)  # the agent, in the wrapper's group


def test_a_record_put_in_place_of_the_locked_one_is_locked_again(setup: dict[str, Any]) -> None:
    from agentrust_runtime.dashboard import recording_process

    proc, directory = _start_detached(setup, [["model", "fake-text"], ["hang"]])
    try:
        record = directory / "blocks" / "wrapper.jsonl"
        copy = directory / "blocks" / ".copy"
        shutil.copyfile(record, copy)
        os.replace(copy, record)  # a new file at the path, unlocked
        _until(lambda: recording_process(directory) == "held", timeout=5)  # within a watch
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=60)
    # It let go once its bundle was written.
    assert (directory / "bundle.json").exists()
    assert recording_process(directory) == "gone"


def test_no_edge_key_is_ever_in_a_file_the_agent_could_read(setup: dict[str, Any]) -> None:
    """Each edge's key reaches it through a pipe it inherits: while the run goes
    on, and after, no file of the run holds an edge's private key (which would
    let the agent sign blocks into its own record)."""
    import threading
    import time

    runs = setup["tmp"] / "runs"
    seen: list[str] = []
    done = threading.Event()

    def look() -> None:
        while not done.is_set():
            for path in runs.rglob("*") if runs.exists() else []:
                try:
                    text = path.read_text(errors="replace") if path.is_file() else ""
                except OSError:
                    continue
                if '"edge_key"' in text or '"holder_key"' in text:
                    seen.append(str(path))
            time.sleep(0.05)

    watcher = threading.Thread(target=look, daemon=True)
    watcher.start()
    try:
        result = _go(setup, [["model", "fake-tool"], ["tool", "weather.get", WEATHER],
                             ["sleep", 1], ["model", "fake-text"]],
                     scope={"tools": ["weather.get"]})
    finally:
        done.set()
        watcher.join()
    # Every edge still signed with its key: the run verifies, blocks from each.
    assert result.exit_code == 0, result.notes
    assert result.report["verification"] == {"classification": "verified", "codes": []}
    bundle = _bundle(result)
    assert {b["edge"] for b in bundle["blocks"]} >= {"wrapper", "model-gateway", "cmcp"}
    assert seen == []
    assert sorted(p.name for p in (result.directory / "edges").iterdir()) == []


def test_a_run_is_entered_in_its_machines_ledger(setup: dict[str, Any], monkeypatch: Any) -> None:
    """Its start, checkpoints while it goes on, and its end: the ledger verifies,
    and the run stands against it as recorded."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agentrust_trace.ledger import check_run, verify_ledger

    from agentrust_runtime import run as wrapper
    from agentrust_runtime.ledger import Ledger, location, read

    monkeypatch.setattr(wrapper, "LEDGER_EVERY", 0.2)
    runs = setup["tmp"] / "runs"
    book = Ledger(location(runs), Ed25519PrivateKey.generate())
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"], ["sleep", 1.5],
                                           ["tool", "weather.get", WEATHER]])
    result = wrapper.run_agent(_template(), setup["requester"], AGENT, runs_dir=runs,
                               model_upstream=setup["upstream"],
                               cmcp_config=setup["cmcp_config"], ledger=book)
    assert result.exit_code == 0, result.notes
    entries, keys = read(runs)
    verdict = verify_ledger(entries, keys)
    assert verdict["classification"] == "verified", verdict
    events = [e["event"] for e in entries]
    assert events[0] == "start" and events[-1] == "end" and "checkpoint" in events
    assert {e["name"] for e in entries} == {result.directory.name}
    # Kept apart from the runs directory, which holds only runs.
    assert [p.name for p in runs.iterdir()] == [result.directory.name]
    bundle = _bundle(result)
    assert check_run(entries, bundle["blocks"]) == {
        "run": result.run_id, "entered": True, "codes": [], "findings": []}
