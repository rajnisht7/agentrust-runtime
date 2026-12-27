"""Each agent's track record in the dashboard: real runs of one agent, then of a
changed copy of its program (a new version), grouped on the Agents page with
its figures, its versions, and how its behaviour changed after the update."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys
from typing import Any

from agentrust_runtime.dashboard import create_app
from agentrust_runtime.run import run_agent
from tests.conftest import serve
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_dashboard_browser import sync_api
from tests.test_wrapper import AGENT, WEATHER, _template


def test_an_agents_record_shows_its_new_version(page: Any, setup: dict[str, Any],
                                                 tmp_path: pathlib.Path) -> None:
    runs = tmp_path / "runs"
    script = tmp_path / "helper.py"
    shutil.copy(AGENT[-1], script)
    for plan in ([["model", "fake-text"]], [["model", "fake-text"]]):
        os.environ["AGENT_PLAN"] = json.dumps(plan)
        assert run_agent(_template(), setup["requester"], [sys.executable, str(script)],
                         runs_dir=runs, model_upstream=setup["upstream"],
                         cmcp_config=setup["cmcp_config"]).exit_code == 0
    script.write_text(script.read_text() + "\n# version 2\n")  # its program changed
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"],
                                           ["tool", "weather.get", WEATHER]])
    assert run_agent(_template(), setup["requester"], [sys.executable, str(script)],
                     runs_dir=runs, model_upstream=setup["upstream"],
                     cmcp_config=setup["cmcp_config"]).exit_code == 0
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        page.goto(url + "/")
        tile = page.get_by_test_id("home-agents")
        sync_api.expect(tile).to_contain_text("1", timeout=30000)
        tile.click()
        card = page.locator('[data-testid="agent-card"][data-agent="helper"]')
        sync_api.expect(card).to_be_visible(timeout=30000)
        sync_api.expect(card.get_by_test_id("agent-figures")).to_contain_text("3runs")
        sync_api.expect(card.get_by_test_id("agent-new-version")).to_contain_text(
            "A new version since your last run of it")
        sync_api.expect(card.get_by_test_id("agent-new-version")).to_contain_text(
            "new tools since: weather.get")
        card.get_by_test_id("agent-more").click()
        sync_api.expect(card.get_by_test_id("agent-versions").locator("li")).to_have_count(2)
        card.get_by_test_id("agent-run").first.click()
        sync_api.expect(page.get_by_test_id("run-title").first).to_be_visible()
        assert "#run=" in page.url
        page.go_back()
        sync_api.expect(page.get_by_test_id("track-record")).to_be_visible()
        assert page.problems == []
    finally:
        stop()
