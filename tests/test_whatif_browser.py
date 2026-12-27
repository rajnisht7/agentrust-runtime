"""What if, in the dashboard: rules tried on a run list the step they would
have refused, which opens and is marked in the steps; the Controls editor
tries the rules being edited on recent runs before saving."""

from __future__ import annotations

import json
import os
from typing import Any

from agentrust_runtime.dashboard import create_app
from agentrust_runtime.run import run_agent
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run, sync_api
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_wrapper import AGENT, WEATHER, _template


def test_rules_tried_on_a_run_and_on_recent_runs(page: Any, setup: dict[str, Any]) -> None:
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-tool"],
                                           ["tool", "weather.get", WEATHER]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"])
    assert result.exit_code == 0, result.notes
    controls = setup["tmp"] / "controls.md"
    url, stop = serve(create_app(setup["tmp"] / "runs", controls=controls, poll=0.1))
    try:
        _open_run(page, url, result.directory.name)
        page.get_by_test_id("whatif-open-button").click()
        panel = page.get_by_test_id("whatif")
        panel.get_by_test_id("whatif-rules").fill("- restrict tool *weather*: not today")
        panel.get_by_test_id("whatif-try").click()
        sync_api.expect(panel.get_by_test_id("whatif-summary")).to_have_text(
            "1 step would have been refused.", timeout=20000)
        hit = panel.get_by_test_id("whatif-hit")
        sync_api.expect(hit).to_have_attribute("data-then", "went on")
        sync_api.expect(hit).to_contain_text("by the tool *weather* (not today)")
        hit.get_by_test_id("whatif-open").click()
        sync_api.expect(page.get_by_test_id("whatif")).to_have_count(0)
        sync_api.expect(page.get_by_test_id("step-whatif")).to_have_count(1)
        sync_api.expect(page.get_by_test_id("whatif-open-button")).to_have_text("What if (1)")
        # Rules with a mistake say where.
        page.get_by_test_id("whatif-open-button").click()
        page.get_by_test_id("whatif-rules").fill("- restrict nonsense")
        page.get_by_test_id("whatif-try").click()
        sync_api.expect(page.get_by_test_id("whatif-problem")).to_contain_text("line 1:")
        page.keyboard.press("Escape")
        # The Controls editor, before saving.
        page.get_by_test_id("controls-open").click()
        page.get_by_test_id("controls-text").fill("## All agents\n- restrict model `fake-*`\n")
        page.get_by_test_id("controls-try").click()
        tried = page.get_by_test_id("controls-tried")
        sync_api.expect(tried).to_contain_text(
            "Would have refused steps in 1 of your 1 most recent runs", timeout=20000)
        sync_api.expect(page.get_by_test_id("controls-tried-run")).to_contain_text(
            "the model fake-tool")
        assert not controls.exists()  # nothing saved
        # Only the rules with a mistake were refused (400), as they should be.
        assert all("400" in p for p in page.problems), page.problems
    finally:
        stop()
