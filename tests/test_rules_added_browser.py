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
        sync_api.expect(menu).to_be_visible()
        assert page.get_by_test_id("rerun-open").count() == 1  # re-run is the header's, not here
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


def test_a_restart_from_the_page_links_the_two_runs(page: Any, upstream: str,
                                                    tmp_path: pathlib.Path) -> None:
    import signal

    from agentrust_runtime import launch

    environ = {**os.environ, "ANTHROPIC_BASE_URL": upstream,
               "AGENT_PLAN": json.dumps([["model", "fake-text"], ["sleep", 5],
                                         ["model", "fake-text"]]),
               "AGENT_LOG": str(tmp_path / "agent.log")}
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        environ[name] = str(tmp_path / name.lower())
    runs = launch.data_dir(environ) / "runs"
    process = subprocess.Popen([str(CLI), "--no-open", *AGENT], env=environ,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 60
        first = None
        while time.monotonic() < deadline and first is None:
            for d in (runs.iterdir() if runs.exists() else []):
                gateway = d / "blocks" / "model-gateway.jsonl"
                if gateway.exists() and '"model_call"' in gateway.read_text():
                    first = d
            time.sleep(0.1)
        assert first is not None
        url, stop = serve(create_app(runs, poll=0.1))
        try:
            _open_run(page, url, first.name)
            page.get_by_test_id("rerun-open").click()
            menu = page.get_by_test_id("rerun-live")
            sync_api.expect(page.get_by_test_id("rerun-rules")).to_have_value("")  # none yet
            page.get_by_test_id("rerun-rules").fill("prefer: say the date too")
            page.get_by_test_id("rerun-new").click()
            sync_api.expect(page.get_by_test_id("rerun-new")).to_contain_text("Stop this run")
            page.get_by_test_id("rerun-new").click()  # confirmed
            sync_api.expect(menu.get_by_test_id("rerun-result")).to_contain_text("Re-running")
            assert process.wait(90) == 0, process.communicate()[1][-800:]
            second = next(d for d in runs.iterdir() if d != first)
            # Ended: re-run in a terminal, its rules prefilled for the next attempt.
            page.goto(url + f"/#run={second.name}")
            page.reload()
            sync_api.expect(page.get_by_test_id("status")).to_be_visible(timeout=20000)
            page.get_by_test_id("rerun-open").click()
            sync_api.expect(page.get_by_test_id("rerun-ended")).to_be_visible(timeout=10000)
            sync_api.expect(page.get_by_test_id("rerun-command")).to_have_text(
                f"agentrust rerun {second}")
            sync_api.expect(page.get_by_test_id("rerun-rules")).to_have_value(
                "prefer: say the date too")
            sync_api.expect(page.get_by_test_id("rerun-command-rules")).to_have_text(
                f"agentrust rerun {second} --rule 'prefer: say the date too'")
            page.keyboard.press("Escape")
            assert page.get_by_test_id("run-stop").count() == 0  # nothing to stop
            # One entry in the list, its latest attempt, and Attempt 1 · 2 in the run.
            page.goto(url + f"/#run={first.name}")
            page.reload()
            row = page.get_by_test_id("run-row")
            sync_api.expect(row).to_have_count(1, timeout=20000)
            sync_api.expect(row.get_by_test_id("run-attempts")).to_have_text("2\u00a0attempts")
            attempts = page.get_by_test_id("attempt")
            sync_api.expect(attempts).to_have_text(["Attempt\u00a01", "Attempt\u00a02"])
            sync_api.expect(attempts.nth(0)).to_have_attribute("aria-current", "true")
            attempts.nth(1).click()
            sync_api.expect(page.get_by_test_id("attempt").nth(1)).to_have_attribute(
                "aria-current", "true")
            assert second.name in page.evaluate("location.hash")
            page.go_back()  # each attempt has its own link
            assert first.name in page.evaluate("location.hash")
        finally:
            stop()
    finally:
        process.kill()
        state = launch.state_dir(environ) / "dashboard.json"
        if state.exists():
            try:
                os.kill(json.loads(state.read_text())["pid"], signal.SIGTERM)
            except ProcessLookupError:
                pass
    assert page.problems == []


def test_a_person_stops_the_run_from_the_page(page: Any, setup: dict[str, Any]) -> None:
    """Stop, then again to be sure: the run ends, not blocked, and cMCP signs
    that you stopped it."""
    runs = setup["tmp"] / "runs"
    process, directory = _live(setup, runs)
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        button = page.get_by_test_id("run-stop")
        button.click()
        sync_api.expect(button).to_have_text("Stop now?")
        button.click()
        assert process.wait(60) is not None
        bundle = json.loads((directory / "bundle.json").read_text())
        assert bundle["blocks"][-1]["body"]["outcome"] != "blocked"
        stops = [b["body"] for b in bundle["blocks"]
                 if b["kind"] == "authority" and b["body"].get("change") == "stop"]
        assert [(s["kind"], s["by"]) for s in stops] == [("run", "local-user")]
    finally:
        process.kill()
        stop()
    assert page.problems == []
