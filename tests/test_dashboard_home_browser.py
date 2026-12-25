"""The home page and the run list: what needs you, what is running, what went
wrong; search, filters, days; hiding the list (Chromium, real runs)."""

from __future__ import annotations

import os
import pathlib
from collections.abc import Iterator
from typing import Any

import pytest

from agentrust_runtime import asks
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, sign_in_pages
from tests.test_dashboard_approvals_browser import _waiting
from tests.test_dashboard_browser import _status, sync_api
from tests.test_wrapper import WEATHER, _go


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        try:
            launched = p.chromium.launch(executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM"))
        except Exception as exc:  # noqa: BLE001 - no browser here
            pytest.skip(f"no Chromium for Playwright: {exc}")
        yield launched
        launched.close()


@pytest.fixture
def page(browser: Any) -> Iterator[Any]:
    context = browser.new_context()
    opened = context.new_page()
    sign_in_pages(opened)
    opened.problems = []
    opened.on("console", lambda m: m.type == "error" and opened.problems.append(m.text))
    opened.on("pageerror", lambda e: opened.problems.append(str(e)))
    yield opened
    context.close()


@pytest.fixture
def two(setup: dict[str, Any]) -> pathlib.Path:
    """Two finished runs: one fine, one where cMCP refused a tool (a hard rule)."""
    _go(setup, [["model", "fake-text"]], cmcp=False)
    _go(setup, [["tool", "weather.get", WEATHER], ["tool", "admin.delete", {"id": "x"}]],
        model=False, scope={"tools": ["weather.get"]})
    return setup["tmp"] / "runs"


def _checked(page: Any) -> None:
    """Every run in the list verified here (no pill says Checking…)."""
    statuses = page.get_by_test_id("run-status")
    sync_api.expect(statuses.filter(has_text="Checking")).to_have_count(0, timeout=20000)


def test_the_home_page_counts_and_lists_the_runs(page: Any, two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        home = page.get_by_test_id("home")
        sync_api.expect(home).to_be_visible()
        _checked(page)
        counts = home.get_by_test_id("home-counts").inner_text().split()
        # "0 Need you 0 Live 1 Problems 2 Verified 2 All runs" (one with signals is verified)
        assert counts[:2] == ["0", "Need"]
        assert counts[counts.index("Problems") - 1] == "1"
        assert counts[counts.index("All") - 1] == "2"
        problems = home.get_by_test_id("home-problems").get_by_test_id("home-run")
        sync_api.expect(problems).to_have_count(1)
        assert "Hard rule 1" in problems.first.inner_text()
        # The other run, not listed twice.
        assert home.get_by_test_id("home-recent").get_by_test_id("home-run").count() == 1
        assert "agentrust claude" in home.get_by_test_id("home-start").inner_text()
        # A run opens from the home page; the title goes back home.
        problems.first.click()
        _status(page)
        assert page.get_by_test_id("home").count() == 0
        page.get_by_test_id("home-open").click()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
    finally:
        stop()
    assert page.problems == []


def test_an_action_waiting_is_answered_from_the_home_page(page: Any,
                                                         tmp_path: pathlib.Path) -> None:
    held = [{"ask": f"a{i}", "edge": "model-gateway", "call": None, "index": i,
             "tool": "weather_get", "input": {"city": f"City {i}"}} for i in (1, 2)]
    root, path = _waiting(tmp_path, *held)
    # A slow poll: an answered action leaves the page at once, not at the next poll.
    url, stop = serve(create_app(root, poll=5))
    try:
        page.goto(url + "/")
        waiting = page.get_by_test_id("home-waiting")
        sync_api.expect(waiting.get_by_test_id("home-ask")).to_have_count(2, timeout=10000)
        assert "City 1" in waiting.get_by_test_id("home-ask").first.inner_text()
        assert "2" == page.get_by_test_id("home-counts").inner_text().split()[0]
        waiting.get_by_test_id("home-ask").first.get_by_test_id("home-ask-allow").click()
        sync_api.expect(waiting.get_by_test_id("home-ask")).to_have_count(1, timeout=2000)
        waiting.get_by_test_id("home-ask").first.get_by_test_id("home-ask-deny").click()
        sync_api.expect(page.get_by_test_id("home-waiting")).to_have_count(0, timeout=10000)
        answered = [e for e in asks.read(path)[0] if "answer" in e]
        assert [(e["answer"], e["allow"]) for e in answered] == [("a1", True), ("a2", False)]
    finally:
        stop()
    assert page.problems == []


def test_the_run_list_searches_filters_and_heads_each_day(page: Any, two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        _checked(page)
        rows = page.get_by_test_id("run-row")
        sync_api.expect(rows).to_have_count(2)
        assert page.get_by_test_id("runs-day").first.inner_text().lower() == "today"
        # Each row: its title and one short pill, its age and how it ended.
        assert all(s.count("\n") == 0 for s in page.get_by_test_id("run-status").all_inner_texts())
        assert any("just now" in r or "min ago" in r for r in rows.all_inner_texts())
        page.get_by_test_id("runs-filter-problems").click()
        sync_api.expect(rows).to_have_count(1)
        assert "Hard rule" in rows.first.inner_text()
        assert page.get_by_test_id("runs-filter-waiting").is_disabled()
        page.get_by_test_id("runs-filter-all").click()
        page.get_by_test_id("runs-search").fill("no such title")
        sync_api.expect(page.get_by_test_id("runs-empty")).to_be_visible()
        page.get_by_test_id("runs-search").fill("")
        sync_api.expect(rows).to_have_count(2)
    finally:
        stop()
    assert page.problems == []


def test_the_run_list_hides_and_stays_hidden(page: Any, two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("sidebar")).to_be_visible()
        page.get_by_test_id("sidebar-hide").click()
        sync_api.expect(page.get_by_test_id("sidebar")).to_have_count(0)
        sync_api.expect(page.get_by_test_id("sidebar-rail")).to_be_visible()
        page.reload()
        sync_api.expect(page.get_by_test_id("sidebar-rail")).to_be_visible()  # remembered
        page.get_by_test_id("sidebar-show").click()
        sync_api.expect(page.get_by_test_id("sidebar")).to_be_visible()
        notify = page.get_by_test_id("notify")
        assert notify.get_attribute("role") == "switch"
        assert notify.get_attribute("aria-checked") == "false"
    finally:
        stop()
    assert page.problems == []
