"""Real agents under `agentrust run`, end to end, and both verifiers on what they leave.

Each agent runs a tool-use loop against the fake model (`fake-agent`): it asks for
the weather tool cMCP offers, the agent runs it through cMCP, and the model answers
with the result. Every bundle must verify, and the TypeScript verifier must
recompute exactly the report the run recorded (G7 across implementations).

Agents that need something not installed are skipped: Node.js with the packages in
tests/agents/ts (`npm ci` there), or Claude Code (`claude`). The TypeScript verifier
is the sibling checkout's trace-spec/trust-record-verify, built (`npm run build`).
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization

from tests import fake_model, tool_server

ROOT = pathlib.Path(__file__).resolve().parents[1]
AGENTS = ROOT / "tests" / "agents"
TS_VERIFIER = ROOT.parent / "trace-spec" / "trust-record-verify" / "dist" / "index.js"
CLI = pathlib.Path(sys.executable).parent / "agentrust"
FORECAST = '{"forecast": "sunny in Paris"}'


def _run(setup: dict[str, Any], agent: list[str], env: dict[str, str] | None = None,
         cwd: pathlib.Path | None = None) -> tuple[subprocess.CompletedProcess[str], pathlib.Path]:
    tmp = setup["tmp"]
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps({"requester": {"id": "workload:e2e"},
                                "task": {"statement_commitment": "sha256:" + "1" * 64},
                                "scope": {"tools": ["weather.get"]}}))
    done = subprocess.run(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(tmp / "runs"), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--", *agent],
        env={**os.environ, **(env or {})}, cwd=cwd, capture_output=True, text=True, timeout=300,
    )
    [bundle] = (tmp / "runs").glob("*/bundle.json")
    return done, bundle


def _check(bundle_path: pathlib.Path) -> dict[str, Any]:
    """The bundle verifies, both verifiers give its recorded report, and the model's
    tool request and cMCP's call commit to the same arguments."""
    bundle = json.loads(bundle_path.read_text())
    assert bundle["report"]["verification"] == {"classification": "verified", "codes": []}
    assert subprocess.run([str(CLI), "verify", str(bundle_path)]).returncode == 0
    if TS_VERIFIER.exists():
        # dist/ is built, not tracked: a build from another branch lacks runReport.
        if "runReport" not in TS_VERIFIER.read_text():
            pytest.fail(f"{TS_VERIFIER} has no runReport: run `npm run build` there on phase2")
        script = (
            'import { readFileSync } from "node:fs";'
            "const [index, path] = process.argv.slice(1);"
            "const { runReport } = await import(index);"
            "const b = JSON.parse(readFileSync(path, 'utf8'));"
            "process.stdout.write(JSON.stringify(await runReport(b.blocks, b.contract)));"
        )
        ts = subprocess.run(["node", "--input-type=module", "-e", script,
                             TS_VERIFIER.as_uri(), str(bundle_path)],
                            capture_output=True, text=True, check=True)
        assert json.loads(ts.stdout) == bundle["report"]
    asked = [t["args"] for b in bundle["blocks"] if b["kind"] == "model_call"
             for t in b["body"].get("requested_tools", [])]
    called = [b["body"]["args"] for b in bundle["blocks"] if b["kind"] == "tool_call"]
    assert called and set(called) <= set(asked)
    return bundle


def _tool_loop_happened(bundle: dict[str, Any]) -> None:
    kinds = [(b["edge"], b["kind"]) for b in bundle["blocks"]]
    assert kinds.count(("model-gateway", "model_call")) == 2
    assert [b["body"]["tool"] for b in bundle["blocks"] if b["kind"] == "tool_call"] == [
        "weather.get"]
    assert {f["signal"] for f in bundle["report"]["signals"]} == {
        "first_touch.tool", "first_touch.model"}


def test_a_python_agent_loop(setup: dict[str, Any]) -> None:
    tool_server.CALLS.clear()
    done, bundle_path = _run(setup, [sys.executable, str(AGENTS / "agent.py")],
                             env={"AGENT_PLAN": json.dumps([["loop", "fake-agent"]])})
    assert done.returncode == 0, done.stderr
    log = [json.loads(line) for line in (setup["tmp"] / "agent.log").read_text().splitlines()]
    assert log[-1] == {"step": "loop", "answer": f"Done. The tool said: {FORECAST}",
                       "called": ["weather.get"]}
    assert tool_server.CALLS == [("weather.get", {"city": "Paris", "days": 3})]
    _tool_loop_happened(_check(bundle_path))


@pytest.mark.skipif(shutil.which("node") is None or not (AGENTS / "ts" / "node_modules").exists(),
                    reason="needs Node.js and `npm ci` in tests/agents/ts")
def test_a_typescript_agent_loop(setup: dict[str, Any]) -> None:
    done, bundle_path = _run(setup, ["node", str(AGENTS / "ts" / "agent.mjs")])
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"answer": f"Done. The tool said: {FORECAST}",
                                       "called": ["weather.get"]}
    _tool_loop_happened(_check(bundle_path))


@pytest.mark.skipif(shutil.which("claude") is None, reason="needs Claude Code (`claude`)")
def test_claude_code(setup: dict[str, Any]) -> None:
    """Claude Code itself, isolated from the user's own configuration: its home and
    config directory are temporary, and every model call goes to the fake model."""
    tmp = setup["tmp"]
    (tmp / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"cmcp": {"type": "http", "url": "${AGENTRUST_CMCP_URL}"}}}))
    home, project = tmp / "home", tmp / "project"
    home.mkdir()
    project.mkdir()
    fake_model.RECEIVED.clear()
    done, bundle_path = _run(setup, [
        "claude", "-p", "What is the weather in Paris?", "--model", "fake-agent",
        "--mcp-config", str(tmp / "mcp.json"), "--strict-mcp-config",
        "--allowedTools", "mcp__cmcp", "--output-format", "json",
    ], env={
        "HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
        "ANTHROPIC_API_KEY": "test-key", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_AUTOUPDATER": "1",
        # Claude Code otherwise defers MCP tools behind its ToolSearch tool, which the
        # fake model does not use.
        "ENABLE_TOOL_SEARCH": "false",
    }, cwd=project)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["result"] == f"Done. The tool said: {FORECAST}"
    # Every model request Claude Code made went through the gateway, streamed.
    requests = [json.loads(b) for p, _, b in fake_model.RECEIVED if p == "/v1/messages"]
    assert requests and all(r.get("stream") for r in requests)
    bundle = _check(bundle_path)
    _tool_loop_happened(bundle)
    asked = [t["tool"] for b in bundle["blocks"] if b["kind"] == "model_call"
             for t in b["body"].get("requested_tools", [])]
    assert asked == ["mcp__cmcp__weather_get"]  # Claude Code's name for cMCP's weather.get
