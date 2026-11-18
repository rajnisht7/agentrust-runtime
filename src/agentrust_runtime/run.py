"""The quick-tier wrapper: run an agent as one recorded run.

    agentrust run --contract task.json --requester-key requester.pem \\
        --model-upstream https://api.anthropic.com --cmcp-config cmcp-config.yaml -- claude

For one run it:

1. draws a fresh key for each edge and a commitment key for the run, fills the
   contract's ``edge_keys`` and signs it with the requester's key;
2. writes ``run_start`` naming the contract, then starts each edge as its own
   process with a run file (the model gateway for ``--model-upstream``, cMCP for
   ``--cmcp-config``);
3. runs the agent with its base URLs pointed at the edges;
4. when the agent exits, stops the edges (each writes a last heartbeat), writes
   ``run_end`` after their last blocks, and assembles ``bundle.json``: the
   contract, every block, and the run report (verification and signals);
5. deletes the edge keys, so nobody can add blocks to the run afterwards. The
   commitment key stays in the run directory (0600), to show later what a
   commitment stands for.

The run directory holds secrets until the end and is created 0700.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import pathlib
import secrets
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import FrameType
from typing import Any

from agentrust_trace.contract import contract_digest, sign_contract, verify_contract
from agentrust_trace.edge import (
    HEARTBEAT_EVERY_BLOCKS,
    HEARTBEAT_EVERY_SECONDS,
    JsonlSink,
    LiveEdge,
    TipBoard,
    new_commitment_key,
    read_jsonl,
    start_run,
)
from agentrust_trace.sign import key_to_jwk
from agentrust_trace.signals import run_report
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

logger = logging.getLogger(__name__)

BUNDLE = "agentrust-run-bundle/experimental-v1"
CONTRACT = "agentrust-task-contract/experimental-v1"
#: Exit code when the run could not be set up (BSD EX_SOFTWARE).
EXIT_SETUP = 70
_START_TIMEOUT = 30.0
_STOP_TIMEOUT = 30.0


class RunError(Exception):
    """The run could not be set up. Nothing was started for the agent."""


@dataclass
class Edge:
    name: str
    key: Ed25519PrivateKey
    url: str = ""
    process: subprocess.Popen[bytes] | None = None
    run_file: pathlib.Path | None = None
    stopped_early: int | None = None


@dataclass
class RunResult:
    exit_code: int
    directory: pathlib.Path
    bundle: pathlib.Path | None
    report: dict[str, Any] | None
    notes: list[str] = field(default_factory=list)


def prepare_contract(
    template: dict[str, Any], requester: Ed25519PrivateKey, edge_keys: dict[str, Any]
) -> dict[str, Any]:
    """Sign *template* for this run: the requester's key, the run's edge keys."""
    if not isinstance(template, dict):
        raise RunError("the contract must be a JSON object")
    for member in ("sig", "edge_keys"):
        if member in template:
            raise RunError(f"the contract must not hold {member}: the wrapper sets it for each run")
    requester_part = template.get("requester")
    if not isinstance(requester_part, dict) or set(requester_part) != {"id"}:
        raise RunError('the contract must hold "requester": {"id": ...} and nothing else there')
    contract = {
        "v": CONTRACT,
        "tier": "quick",
        **template,
        "requester": {"id": requester_part["id"], "key": key_to_jwk(requester)},
        "edge_keys": {name: [key_to_jwk(key)] for name, key in edge_keys.items()},
    }
    signed = sign_contract(contract, requester)
    checked = verify_contract(signed)
    if checked["classification"] != "verified":
        raise RunError(f"the contract does not verify: {', '.join(checked['codes'])}")
    return signed


def run(
    template: dict[str, Any],
    requester: Ed25519PrivateKey,
    command: list[str],
    *,
    runs_dir: pathlib.Path,
    model_upstream: str | None = None,
    cmcp_config: pathlib.Path | None = None,
) -> RunResult:
    """Run *command* as one recorded run. See the module docstring."""
    if not command:
        raise RunError("no agent command given")
    names = ["wrapper"]
    if model_upstream is not None:
        names.append("model-gateway")
    if cmcp_config is not None:
        names.append("cmcp")
    edges = {name: Edge(name, Ed25519PrivateKey.generate()) for name in names}
    contract = prepare_contract(template, requester, {n: e.key for n, e in edges.items()})

    directory = _run_directory(runs_dir)
    for sub in ("blocks", "edges", "logs", "tips"):
        (directory / sub).mkdir(mode=0o700)
    _write(directory / "contract.json", json.dumps(contract, indent=2) + "\n", 0o644)
    commitment_key = new_commitment_key()
    _write(directory / "commitment.key", _b64(commitment_key) + "\n", 0o600)

    beat = contract.get("heartbeat", {})
    every_seconds = beat.get("every_seconds", HEARTBEAT_EVERY_SECONDS)
    every_blocks = beat.get("every_blocks", HEARTBEAT_EVERY_BLOCKS)
    tips = TipBoard(directory / "tips")
    chain = start_run(
        edges["wrapper"].key,
        contract=contract_digest(contract),
        manifest=contract.get("manifest"),
        sink=JsonlSink(directory / "blocks" / "wrapper.jsonl"),
    )
    wrapper = LiveEdge(chain, every_seconds=every_seconds, every_blocks=every_blocks, tips=tips)
    assert chain.run_id is not None
    for edge in edges.values():
        if edge.name != "wrapper":
            edge.run_file = directory / "edges" / f"{edge.name}.json"
            _write(edge.run_file, json.dumps({
                "run_id": chain.run_id,
                "edge_key": _b64(edge.key.private_bytes_raw()),
                "commitment_key": _b64(commitment_key),
                "blocks": str(directory / "blocks" / f"{edge.name}.jsonl"),
                "heartbeat": {"every_seconds": every_seconds, "every_blocks": every_blocks},
                "tips": str(directory / "tips"),
            }), 0o600)

    result = RunResult(exit_code=EXIT_SETUP, directory=directory, bundle=None, report=None)
    outcome = "failed"
    try:
        try:
            if "model-gateway" in edges:
                assert model_upstream is not None
                _start_model_gateway(edges["model-gateway"], model_upstream, directory)
            if "cmcp" in edges:
                assert cmcp_config is not None
                _start_cmcp(edges["cmcp"], cmcp_config, directory)
        except RunError as exc:
            result.notes.append(f"setup failed: {exc}")
        else:
            env = {**os.environ, "AGENTRUST_RUN_ID": chain.run_id,
                   "AGENTRUST_RUN_DIR": str(directory)}
            if "model-gateway" in edges:
                env["ANTHROPIC_BASE_URL"] = edges["model-gateway"].url
            if "cmcp" in edges:
                env["AGENTRUST_CMCP_URL"] = edges["cmcp"].url + "/mcp"
            result.exit_code, outcome = _run_agent(command, env)
    finally:
        for edge in edges.values():
            if edge.process is not None:
                note = _stop(edge)
                if note:
                    result.notes.append(note)
        # The edges have written their last blocks; run_end follows all of them.
        wrapper.close()
        last = {name: tip for name, tip in tips.read().items() if name != "wrapper"}
        wrapper.append("run_end", {"outcome": outcome}, parents=sorted(last.values()))
        for edge in edges.values():
            if edge.run_file is not None:
                edge.run_file.unlink(missing_ok=True)  # no one adds blocks to this run now
        result.bundle, result.report = _assemble(directory, contract)
    return result


def _in_terminal_foreground() -> bool:
    """True when this process group owns the terminal, so a Ctrl-C there already
    reaches the agent, which shares the group."""
    try:
        return os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
    except (OSError, ValueError):
        return False


def _run_agent(command: list[str], env: dict[str, str]) -> tuple[int, str]:
    """Run the agent, passing SIGTERM, and SIGINT not sent through the terminal,
    on to it. Returns its exit code (128 + signal when a signal ended it) and the
    run's outcome: killed if a signal ended it or the wrapper was told to stop,
    otherwise completed or failed by its exit code.

    A Ctrl-C at the terminal reaches the agent directly. Passing it on as well
    would deliver it twice, which an interactive agent reads as "quit" rather
    than "interrupt this turn"; and an agent that handles it and carries on has
    not been killed."""
    try:
        agent = subprocess.Popen(command, env=env)
    except OSError as exc:
        logger.error("could not start the agent: %s", exc)
        return 127, "failed"
    interrupted: list[int] = []

    def forward(signum: int, _frame: FrameType | None) -> None:
        interrupted.append(signum)
        if signum == signal.SIGINT and _in_terminal_foreground():
            return
        with contextlib.suppress(ProcessLookupError):
            agent.send_signal(signum)

    previous = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = agent.wait()
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)
    if code < 0:
        return 128 - code, "killed"
    if signal.SIGTERM in interrupted:
        return code if code else 128 + signal.SIGTERM, "killed"
    return code, "completed" if code == 0 else "failed"


def _start_model_gateway(edge: Edge, upstream: str, directory: pathlib.Path) -> None:
    port = _free_port()
    edge.url = f"http://127.0.0.1:{port}"
    assert edge.run_file is not None
    edge.process = _spawn(edge.name, directory, [
        sys.executable, "-m", "agentrust_runtime.model_gateway",
        "--run-file", str(edge.run_file), "--upstream", upstream, "--port", str(port),
    ])
    _wait_until(edge, lambda: _accepts(port))


def _start_cmcp(edge: Edge, config: pathlib.Path, directory: pathlib.Path) -> None:
    import yaml

    try:
        settings = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise RunError(f"cannot read the cMCP config: {exc}") from exc
    if not isinstance(settings, dict):
        raise RunError("the cMCP config must be a mapping")
    port = _free_port()
    edge.url = f"http://127.0.0.1:{port}"
    assert edge.run_file is not None
    settings["listen_addr"] = f"127.0.0.1:{port}"
    settings["behavior_trace"] = {"run_file": str(edge.run_file)}
    derived = directory / "cmcp-config.yaml"
    _write(derived, yaml.safe_dump(settings, sort_keys=True), 0o600)
    # cMCP resolves relative paths in its config from its working directory.
    edge.process = _spawn(edge.name, directory, [
        sys.executable, "-c", "from cmcp_runtime.cli import main; main()",
        "start", "--config", str(derived),
    ], cwd=config.resolve().parent)
    _wait_until(edge, lambda: _healthy(f"{edge.url}/health"))


def _spawn(
    name: str, directory: pathlib.Path, argv: list[str], cwd: pathlib.Path | None = None
) -> subprocess.Popen[bytes]:
    log = (directory / "logs" / f"{name}.log").open("ab")
    try:
        return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, cwd=cwd,
                                start_new_session=True)
    except OSError as exc:
        raise RunError(f"cannot start {name}: {exc}") from exc
    finally:
        log.close()


def _wait_until(edge: Edge, ready: Any) -> None:
    deadline = time.monotonic() + _START_TIMEOUT
    assert edge.process is not None
    while not ready():
        if edge.process.poll() is not None:
            raise RunError(f"{edge.name} exited with {edge.process.returncode} while starting;"
                           f" see logs/{edge.name}.log")
        if time.monotonic() > deadline:
            raise RunError(f"{edge.name} did not start within {_START_TIMEOUT:.0f} s")
        time.sleep(0.05)


def _stop(edge: Edge) -> str | None:
    """Stop an edge so it writes its last heartbeat. A note if it was not running."""
    assert edge.process is not None
    if edge.process.poll() is not None:
        edge.stopped_early = edge.process.returncode
        return f"{edge.name} stopped on its own (exit {edge.process.returncode}); see its log"
    edge.process.send_signal(signal.SIGTERM)
    try:
        edge.process.wait(_STOP_TIMEOUT)
    except subprocess.TimeoutExpired:
        edge.process.kill()
        edge.process.wait()
        return f"{edge.name} did not stop within {_STOP_TIMEOUT:.0f} s and was killed"
    return None


def _assemble(
    directory: pathlib.Path, contract: dict[str, Any]
) -> tuple[pathlib.Path, dict[str, Any]]:
    """bundle.json: the contract, every block written, and the run report."""
    blocks: list[Any] = []
    for path in sorted((directory / "blocks").glob("*.jsonl")):
        blocks.extend(read_jsonl(path))
    report = run_report(blocks, contract)
    bundle = {"bundle": BUNDLE, "contract": contract, "blocks": blocks, "report": report}
    path = directory / "bundle.json"
    _write(path, json.dumps(bundle, indent=1) + "\n", 0o644)
    return path, report


def _run_directory(runs_dir: pathlib.Path) -> pathlib.Path:
    runs_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    directory = runs_dir / f"{stamp}-{secrets.token_hex(4)}"
    directory.mkdir(mode=0o700)
    return directory


def _write(path: pathlib.Path, text: str, mode: int) -> None:
    """Write a whole file with *mode* from the start, replacing it atomically."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def _accepts(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _healthy(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1) as response:  # noqa: S310 - local URL
            return bool(response.status == 200)
    except (urllib.error.URLError, OSError):
        return False
