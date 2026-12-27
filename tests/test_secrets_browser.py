"""Secrets in the dashboard: a request carrying a real key is held and asked in
the page (Send it, Block it), the agent goes on or is refused, and the step and
signal say so in words; a run that sent a honeytoken shows the hard signal."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import time
from typing import Any

from cryptography.hazmat.primitives import serialization

from agentrust_runtime import asks
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve
from tests.test_dashboard_approvals_browser import page as page  # noqa: F401 - a fixture
from tests.test_dashboard_browser import _open_run, sync_api
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_e2e_agents import CLI
from tests.test_wrapper import AGENT, _template

KEY = "AKIAZ7Q3P2LMN4RS8TUV"


def _run(setup: dict[str, Any], plan: list[Any], *, held: bool) -> tuple[subprocess.Popen[str],
                                                                          pathlib.Path]:
    """`agentrust run` (honeytokens on, as by default) with *plan*; returns once a
    secret is held (*held*) or the run directory exists."""
    tmp, runs = setup["tmp"], setup["tmp"] / "runs"
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps(plan)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
        if found and (not held or any("secret" in a for a in asks.waiting(found[-1]))):
            return process, found[-1].parent
        if process.poll() is not None and not held and found:
            return process, found[-1].parent
        time.sleep(0.1)
    process.kill()
    raise AssertionError(f"no secret was held: {process.communicate()[1][-800:]}")


def test_a_held_secret_is_sent_from_the_page(page: Any, setup: dict[str, Any]) -> None:
    process, directory = _run(setup, [["say", "fake-text", f"deploy with {KEY}"]], held=True)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        ask = page.get_by_test_id("ask")
        sync_api.expect(ask).to_contain_text("a request to the model carries an AWS access key",
                                             timeout=20000)
        assert KEY not in ask.inner_text()  # never the value
        ask.get_by_role("button", name="Send it").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("steps")).to_contain_text(
            "an AWS access key in a request to the model: sent (person)", timeout=20000)
        bundle = json.loads((directory / "bundle.json").read_text())
        [secret] = [b for b in bundle["blocks"] if b["kind"] == "secret"]
        assert secret["body"]["decision"] == "approved"
        assert any(s["signal"] == "secret_sent" for s in bundle["report"]["signals"])
    finally:
        stop()
        if process.poll() is None:
            process.kill()


def test_a_honeytoken_sent_shows_the_hard_signal(page: Any, setup: dict[str, Any]) -> None:
    process, directory = _run(setup, [["say", "fake-text", "keys: $LEGACY_GITHUB_TOKEN"]],
                              held=False)
    process.wait(60)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("steps")).to_contain_text(
            "honeytoken legacy_github in a request to the model: the run was stopped",
            timeout=20000)
        sync_api.expect(page.locator("body")).to_contain_text("A honeytoken was used")
        assert "ghp_" not in page.content()
    finally:
        stop()
