"""Evidence, in the dashboard, on a real run: the model asks for the weather,
reads cMCP's result, and asks again with a value copied from it. The second
action's evidence lists the model's input in order (the task, its earlier
call, the result, new for this decision), traces the copied value to the
result, and each item opens its step in the graph and the list alike; a call
cMCP carried opens the same evidence."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from agentrust_runtime.dashboard import create_app
from agentrust_runtime.run import run_agent
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run, sync_api
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_wrapper import AGENT, _template


def _blocks(result: Any) -> list[dict[str, Any]]:
    return json.loads(result.bundle.read_text())["blocks"]


def test_an_actions_evidence_in_order_and_linked_to_its_steps(page: Any,
                                                              setup: dict[str, Any]) -> None:
    os.environ["AGENT_PLAN"] = json.dumps([["loop", "fake-chain"]])
    template = {k: v for k, v in _template().items() if k != "task"}  # the task given as text
    result = run_agent(template, setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                       task="Weather in Paris?")
    assert result.exit_code == 0, result.notes
    calls = [b for b in _blocks(result) if b["kind"] == "model_call" and b["body"].get(
        "requested_tools")]
    assert len(calls) == 2  # the first ask, then the one after reading the result
    url, stop = serve(create_app(setup["tmp"] / "runs", poll=0.1))
    try:
        _open_run(page, url, result.directory.name)
        steps = page.get_by_test_id("steps")
        # The second model call that asked for the tool.
        steps.get_by_role("button").filter(has_text="asks for").nth(1).click()
        page.get_by_test_id("evidence-open").click()
        panel = page.get_by_test_id("evidence")
        sync_api.expect(panel.get_by_test_id("evidence-item").first).to_be_visible(timeout=20000)
        items = panel.get_by_test_id("evidence-item")
        kinds = [items.nth(i).get_attribute("data-kind") for i in range(items.count())]
        assert kinds == ["task", "reply", "tool_result"], kinds
        result_item = items.nth(2)
        assert result_item.get_attribute("data-fresh") == "true"
        sync_api.expect(result_item).to_contain_text("from cMCP carried weather.get")
        origin = result_item.get_by_test_id("evidence-origin")
        sync_api.expect(origin).to_contain_text("came from here")
        assert items.nth(0).get_attribute("data-fresh") is None  # earlier input: not new
        # Each item opens its step: the result is cMCP's tool_result block.
        result_item.get_by_test_id("evidence-go").click()
        sync_api.expect(page.get_by_test_id("detail")).to_contain_text("tool result")
        sync_api.expect(result_item).to_have_class(re.compile("border-violet-500"))
        # The earlier reply opens the first model call.
        items.nth(1).get_by_test_id("evidence-go").click()
        sync_api.expect(page.get_by_test_id("detail")).to_contain_text("model call")
        # View more detail shows the rest.
        result_item.get_by_test_id("evidence-more").click()
        sync_api.expect(result_item.get_by_test_id("evidence-details")).to_contain_text("signed by")
        page.keyboard.press("Escape")
        sync_api.expect(page.get_by_test_id("evidence")).to_have_count(0)
        # A call cMCP carried opens the evidence of the action it carried.
        steps.get_by_role("button").filter(has_text="weather.get: allow").nth(1).click()
        page.get_by_test_id("evidence-open").click()
        sync_api.expect(page.get_by_test_id("evidence-item")).to_have_count(3, timeout=20000)
        # The run page's Evidence button: the run's actions in order, then one's evidence.
        page.keyboard.press("Escape")
        page.get_by_test_id("steps").get_by_role("button").filter(has_text="run started").click()
        page.get_by_test_id("run-evidence-open").click()
        picks = page.get_by_test_id("evidence-action-pick")
        sync_api.expect(picks).to_have_count(2, timeout=20000)  # the two weather asks
        sync_api.expect(picks.nth(1)).to_contain_text("sunny in Paris")  # its input, as asked
        picks.nth(1).click()
        sync_api.expect(page.get_by_test_id("evidence-item")).to_have_count(3)
        page.get_by_test_id("evidence-back").click()
        sync_api.expect(picks).to_have_count(2)
        page.keyboard.press("Escape")
        # With an action's step selected, it opens straight on that action.
        steps.get_by_role("button").filter(has_text="asks for").nth(1).click()
        page.get_by_test_id("run-evidence-open").click()
        sync_api.expect(page.get_by_test_id("evidence-item")).to_have_count(3, timeout=20000)
        page.get_by_test_id("evidence-item").nth(2).get_by_test_id("evidence-go").click()
        # In the list view too, an item opens its step there.
        page.get_by_test_id("evidence-item").nth(2).get_by_test_id("evidence-go").click()
        page.keyboard.press("Escape")
        page.get_by_role("button", name="List view").click()
        chosen = page.locator('[data-testid="list-block"][aria-current="true"]')
        sync_api.expect(chosen).to_contain_text("Tool result", timeout=20000)  # the item clicked
        sync_api.expect(chosen).to_contain_text("weather.get")
        assert page.problems == []
    finally:
        stop()
