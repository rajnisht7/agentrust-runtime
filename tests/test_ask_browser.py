"""An agent asks the person running it a question through cMCP's person.ask tool;
the person answers in the dashboard's form, and the agent gets the answer. cMCP
records the question and the answer as the tool's call and result."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import time
from typing import Any

import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright import sync_api

from agentrust_runtime.ask import tool
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture

pytest.importorskip("cmcp_runtime")

AGENTS = pathlib.Path(__file__).resolve().parent / "agents"
SCRIPT = pathlib.Path(sys.executable).parent / "agentrust-ask-tool"
DEMO = pathlib.Path(__file__).resolve().parents[2] / "integrations" / "demos" / \
    "demo-10-model-gateway"
FIELDS = [{"name": "city", "type": "text"}, {"name": "nights", "type": "number"},
          {"name": "breakfast", "type": "yes_no", "label": "Breakfast included"},
          {"name": "stars", "type": "choice", "options": ["3", "4", "5"]}]


def ask_cmcp_setup(directory: pathlib.Path) -> pathlib.Path:
    """A cMCP setup whose one server is the person.ask tool, pinned by its script."""
    policies = directory / "policies"
    policies.mkdir(parents=True)
    (policies / "allow.cedar").write_text(
        '@id("asking-permitted")\npermit (principal, action == Action::"Person.ask", resource);\n')
    for name in ("manifest.json", "schema.cedarschema"):
        (policies / name).write_text((DEMO / "policies" / name).read_text())
    (directory / "servers.yaml").write_text(
        f"servers:\n  - name: Person\n    command: {SCRIPT}\n"
        f"    measure_target: {tool.__file__}\n"
        "    compliance_domain: internal\n    sensitivity_level: public\n"
        "    requires_baa: false\n")
    subprocess.run([sys.executable, "-c", "from cmcp_runtime.cli import main; main()",
                    "catalog", "generate", "--servers", "servers.yaml",
                    "--approved-by", "test-setup"], cwd=directory, check=True,
                   capture_output=True)
    config = directory / "cmcp-config.yaml"
    config.write_text("attestation:\n  provider: auto\n  enforcement_mode: enforcing\n"
                      "  validity_seconds: 3600\n  allow_unmeasured_spawn: false\n"
                      "policy_bundle_path: ./policies/\ncatalog_path: ./catalog.json\n")
    return config


def test_the_agent_asks_and_the_person_answers_in_the_form(page: Any, tmp_path: pathlib.Path,
                                                           monkeypatch: Any) -> None:
    from tests.test_wrapper import AGENT, _template

    cli = pathlib.Path(sys.executable).parent / "agentrust"

    log = tmp_path / "agent.log"
    key = tmp_path / "requester.pem"
    key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp_path / "task.json"
    task.write_text(json.dumps(_template(scope={"tools": ["person.ask"]})))
    runs = tmp_path / "runs"
    process = subprocess.Popen(
        [str(cli), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--cmcp-config", str(ask_cmcp_setup(tmp_path / "cmcp")),
         "--", *AGENT],
        env={**os.environ, "CMCP_DEV_MODE": "1", "AGENT_LOG": str(log),
             "AGENT_PLAN": json.dumps([["tool", "person.ask", {
                 "question": "Where should I look for a hotel?", "fields": FIELDS}]])},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and not (runs.exists() and any(runs.iterdir())):
            time.sleep(0.1)
        [directory] = list(runs.iterdir())
        url, stop = serve(create_app(runs, poll=0.1))
        try:
            _open_run(page, url, directory.name)
            sync_api.expect(page.get_by_test_id("ask-question")).to_have_text(
                "Where should I look for a hotel?", timeout=60000)
            page.get_by_test_id("ask-answer").click()
            sync_api.expect(page.get_by_test_id("question-text")).to_have_text(
                "Where should I look for a hotel?")
            page.get_by_test_id("question-city").fill("Lisbon")
            page.get_by_test_id("question-send").click()
            sync_api.expect(page.get_by_test_id("question-problem")).to_contain_text(
                "give a number")
            page.get_by_test_id("question-nights").fill("3")
            page.get_by_test_id("question-breakfast").check()
            page.get_by_test_id("question-stars").select_option("4")
            page.get_by_test_id("question-send").click()
            assert process.wait(90) == 0, process.communicate()[1][-800:]
            steps = [json.loads(line) for line in log.read_text().splitlines()]
            assert steps[-1]["is_error"] is False, steps[-1]
            assert json.loads(steps[-1]["text"][0]) == {
                "answer": {"city": "Lisbon", "nights": 3, "breakfast": True, "stars": "4"},
                "from": "the person running you"}
            bundle = json.loads((directory / "bundle.json").read_text())
            assert bundle["report"]["verification"]["classification"] == "verified"
            kinds = [(b["edge"], b["kind"]) for b in bundle["blocks"]]
            assert ("cmcp", "tool_call") in kinds and ("cmcp", "tool_result") in kinds
            sync_api.expect(page.get_by_test_id("ask")).to_have_count(0, timeout=15000)
        finally:
            stop()
    finally:
        process.kill()
    assert page.problems == []
