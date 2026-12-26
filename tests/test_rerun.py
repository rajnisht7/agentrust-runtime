"""`agentrust rerun`: an ended run's agent, started again as the run's next
attempt, from how the run was started; only when its signed record shows the
agent's command is the one kept."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime import asks
from agentrust_runtime.run import LAUNCH
from tests.test_wrapper import AGENT, _template

CLI = [sys.executable, "-m", "agentrust_runtime.cli"]


def _agentrust(*args: str, cwd: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*CLI, *args], cwd=cwd, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "AGENT_PLAN": "[]",
                               "AGENT_LOG": str(cwd / "agent.log")})


def _first(tmp_path: pathlib.Path, upstream: str | None = None) -> pathlib.Path:
    key = tmp_path / "requester.pem"
    key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (tmp_path / "task.json").write_text(json.dumps(_template()))
    done = _agentrust("run", "--contract", "task.json", "--requester-key", "requester.pem",
                      "--runs-dir", "runs",
                      *(["--model-upstream", upstream] if upstream else []), "--", *AGENT,
                      cwd=tmp_path)
    assert done.returncode == 0, done.stderr[-800:]
    [run] = list((tmp_path / "runs").iterdir())
    return run


def _start(run: pathlib.Path) -> dict:
    blocks = json.loads((run / "bundle.json").read_text())["blocks"]
    return next(b for b in blocks if b["kind"] == "run_start")


def test_an_ended_run_is_re_run_as_its_next_attempt(tmp_path: pathlib.Path, upstream: str) -> None:
    from agentrust_trace.behavior import block_digest

    first = _first(tmp_path, upstream)
    kept = json.loads((first / LAUNCH).read_text())
    assert kept["argv"][0] == "run" and kept["command"] == AGENT and kept["cwd"] == str(tmp_path)
    assert not (first / asks.RESTARTABLE).exists()  # ended: re-run here, not from the page
    # From anywhere: the run's folder; it starts again in its own folder.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    done = _agentrust("rerun", str(first), "--rule", "prefer: be brief", cwd=elsewhere)
    assert done.returncode == 0, done.stderr[-800:]
    assert "re-running" in done.stderr and "be brief" in done.stderr
    [second] = [r for r in (tmp_path / "runs").iterdir() if r != first]
    # From a terminal: by command-line, not asked for a passkey's signature.
    assert _start(second)["body"]["continues"] == {"run": block_digest(_start(first)),
                                                   "by": "command-line"}
    assert json.loads((second / "controls.json").read_text())["run_prefer"] == ["be brief"]
    # Again from the second, with no rules: the first attempt's (none of the second's).
    done = _agentrust("rerun", str(second), cwd=elsewhere)
    assert done.returncode == 0, done.stderr[-800:]
    [third] = [r for r in (tmp_path / "runs").iterdir() if r not in (first, second)]
    assert _start(third)["body"]["continues"]["run"] == block_digest(_start(second))
    assert not (third / "controls.json").exists()
    # The variable that carried the request never reaches the agent.
    assert "AGENTRUST_RERUN" not in (third / "launch.json").read_text()


def test_a_run_is_not_re_run_when_its_kept_command_is_not_the_signed_one(
        tmp_path: pathlib.Path) -> None:
    first = _first(tmp_path)
    kept = json.loads((first / LAUNCH).read_text())
    (first / LAUNCH).write_text(json.dumps({**kept, "command": [*AGENT, "--other"]}))
    done = _agentrust("rerun", str(first), cwd=tmp_path)
    assert done.returncode == 1 and "not the one its record signed" in done.stderr
    assert len(list((tmp_path / "runs").iterdir())) == 1  # nothing started


def test_a_live_run_or_one_not_kept_is_not_re_run(tmp_path: pathlib.Path) -> None:
    first = _first(tmp_path)
    (first / asks.RESTARTABLE).touch()  # as while it goes on
    done = _agentrust("rerun", str(first), cwd=tmp_path)
    assert done.returncode == 1 and "still running" in done.stderr
    (first / asks.RESTARTABLE).unlink()
    (first / LAUNCH).unlink()
    done = _agentrust("rerun", str(first), cwd=tmp_path)
    assert done.returncode == 1 and "has no launch.json" in done.stderr
    done = _agentrust("rerun", "no-such-run", "--runs-dir", "runs", cwd=tmp_path)
    assert done.returncode == 1 and "cannot be re-run" in done.stderr
    assert len(list((tmp_path / "runs").iterdir())) == 1


def test_rules_need_the_model_gateway_that_enforces_them(tmp_path: pathlib.Path) -> None:
    first = _first(tmp_path)  # no model upstream: no gateway
    done = _agentrust("rerun", str(first), "--rule", "prefer: be brief", cwd=tmp_path)
    assert done.returncode == 1 and "no model gateway" in done.stderr
    assert len(list((tmp_path / "runs").iterdir())) == 1
    done = _agentrust("rerun", str(first), cwd=tmp_path)  # without rules, it is
    assert done.returncode == 0, done.stderr[-800:]
    assert len(list((tmp_path / "runs").iterdir())) == 2
