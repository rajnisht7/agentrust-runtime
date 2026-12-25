"""Adding a rule from the dashboard while a run goes on: the page sends it, the
gateway signs and applies it, the page says so, and the record shows it."""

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
from tests.test_dashboard_browser import _open_run, _status, sync_api
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_e2e_agents import CLI
from tests.test_wrapper import AGENT, _template

PLAN = [["model", "fake-text"], ["sleep", 8], ["loop", "fake-agent"]]


def _live(setup: dict[str, Any], runs: pathlib.Path) -> tuple[subprocess.Popen[str], pathlib.Path]:
    tmp = setup["tmp"]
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
        env={**os.environ, "AGENT_PLAN": json.dumps(PLAN)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        for d in (runs.iterdir() if runs.exists() else []):
            gateway = d / "blocks" / "model-gateway.jsonl"
            if gateway.exists() and '"model_call"' in gateway.read_text():
                return process, d
        time.sleep(0.1)
    process.kill()
    raise AssertionError(f"the run made no model call: {process.communicate()[1][-600:]}")


def test_a_rule_added_from_the_page_is_applied_and_shown(page: Any, setup: dict[str, Any],
                                                         tmp_path: pathlib.Path) -> None:
    runs = tmp_path / "runs"
    process, directory = _live(setup, runs)
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        page.get_by_test_id("rule-open").click()
        menu = page.get_by_test_id("rule-menu")
        menu.get_by_test_id("rule-mode").select_option("tool")
        menu.get_by_test_id("rule-text").fill("weather.get")
        menu.get_by_test_id("rule-reason").fill("not after all")
        menu.get_by_test_id("rule-add").click()
        sync_api.expect(menu.get_by_test_id("rule-result")).to_contain_text("Added", timeout=15000)
        menu.get_by_test_id("rule-mode").select_option("prefer")
        menu.get_by_test_id("rule-text").fill("say the date too")
        menu.get_by_test_id("rule-add").click()
        sync_api.expect(menu.get_by_test_id("rule-result")).to_contain_text("Added", timeout=15000)
        # A command restriction: signed by its commitment, its pattern kept.
        menu.get_by_test_id("rule-mode").select_option("command")
        menu.get_by_test_id("rule-text").fill("rm -rf *")
        menu.get_by_test_id("rule-add").click()
        sync_api.expect(menu.get_by_test_id("rule-result")).to_contain_text("Added", timeout=15000)
        page.keyboard.press("Escape")
        assert process.wait(60) == 0
        bundle = json.loads((directory / "bundle.json").read_text())
        rules = [b for b in bundle["blocks"] if b["kind"] == "rule"]
        assert [sorted(r["body"]) for r in rules] == [["by", "restrict"], ["by", "prefer"],
                                                      ["by", "restrict"]]
        [refusal] = [b for b in bundle["blocks"] if b["kind"] == "approval"]
        assert refusal["body"]["approver"] == "controls" and refusal["body"]["rule"] == 0
        assert [f for f in bundle["report"]["signals"] if f["severity"] == "hard"] == []
        # Finished: the page shows each rule with its checked text.
        _open_run(page, url, directory.name)
        assert _status(page, directory.name)[0] in ("info", "none")
        assert page.get_by_test_id("rule-open").count() == 0  # a finished run takes none
        page.get_by_test_id("details").click()
        steps = page.get_by_test_id("steps")
        sync_api.expect(steps).to_contain_text("you added a rule: restrict tool weather.get")
        sync_api.expect(steps).to_contain_text("you told the agent: say the date too")
        sync_api.expect(steps).to_contain_text("you added a rule: restrict command rm -rf *")
        page.get_by_test_id("view-timeline").click()
        sync_api.expect(page.locator('[data-testid="timeline-lane"][data-lane="you"]')).to_be_visible()
        assert [r["added"] is not None for r in asks.rule_results(directory / asks.ASKS)] == [
            True, True, True]
    finally:
        process.kill()
        stop()
    assert page.problems == []
