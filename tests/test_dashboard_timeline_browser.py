"""The timeline view: the run on a time axis, one row per edge and one for the
time it waited for you."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, sign_in_pages
from tests.test_dashboard_browser import _open_run, _status, sync_api
from tests.test_wrapper import WEATHER, _go


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        launched = p.chromium.launch()
        yield launched
        launched.close()


@pytest.fixture
def page(browser: Any) -> Iterator[Any]:
    context = browser.new_context(viewport={"width": 1400, "height": 900})
    opened = context.new_page()
    sign_in_pages(opened)
    problems: list[str] = []
    opened.on("pageerror", lambda e: problems.append(str(e)))
    opened.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
    opened.problems = problems
    yield opened
    context.close()


def test_a_run_in_time_rows_bars_and_choosing(page: Any, setup: dict[str, Any]) -> None:
    plan = [["model", "fake-text"], ["tool", "weather.get", WEATHER],
            ["tool", "admin.delete", {"id": "x"}]]
    run = _go(setup, plan, scope={"tools": ["weather.get"]}).directory
    url, stop = serve(create_app(run.parent))
    try:
        _open_run(page, url, run.name)
        _status(page)
        page.get_by_test_id("view-timeline").click()
        timeline = page.get_by_test_id("timeline")
        lanes = timeline.get_by_test_id("timeline-lane").evaluate_all(
            "els => els.map(e => e.dataset.lane)")
        assert lanes == ["wrapper", "model-gateway", "cmcp"]
        tools = timeline.locator("[data-testid=timeline-span][data-kind=tool]")
        assert tools.count() == 2  # each call drawn with its result: no bar of its own
        refused = tools.filter(
            has=page.locator("xpath=self::*[contains(@class,'ring-red-600')]"))
        assert refused.count() == 1
        assert "admin.delete: deny" in (refused.get_attribute("aria-label") or "")
        assert refused.get_attribute("data-tone") == "denied"
        assert timeline.locator("[data-testid=timeline-span][data-kind=model]").count() == 1
        # Each row says how many and how long; under the chart, where the time went.
        totals = timeline.get_by_test_id("timeline-lane-total").all_inner_texts()
        assert totals[0].endswith("steps") and totals[2].startswith("2 · ")
        split = timeline.get_by_test_id("timeline-split")
        assert split.locator("[data-kind=tool]").count() == 1 and "%" in split.inner_text()
        # Hovering a bar says what it is.
        tools.first.hover()
        card = page.get_by_test_id("timeline-card")
        sync_api.expect(card).to_contain_text("weather.get: allow")
        sync_api.expect(card).to_contain_text("at +")
        page.mouse.move(5, 5)
        sync_api.expect(card).to_have_count(0)
        # A bar chosen opens its step.
        tools.first.click()
        sync_api.expect(page.get_by_test_id("detail")).to_contain_text("weather.get: allow")
        sync_api.expect(tools.first).to_have_attribute("aria-current", "true")
        # The view is in the link, and kept on a reload.
        assert "view=timeline" in page.evaluate("location.hash")
        page.reload()
        _status(page)
        sync_api.expect(page.get_by_test_id("timeline")).to_be_visible()
        # Zoom in widens it; Fit puts the whole run back in the width.
        scroll = page.get_by_test_id("timeline-scroll")
        before = scroll.evaluate("el => el.scrollWidth")
        for _ in range(4):
            page.get_by_test_id("timeline-zoom-in").click()
        assert scroll.evaluate("el => el.scrollWidth") > before * 1.5
        # Dragging the empty chart moves along the run.
        scroll.evaluate("el => { el.scrollLeft = 0; }")
        box = scroll.bounding_box()
        page.mouse.move(box["x"] + box["width"] - 40, box["y"] + box["height"] - 20)
        page.mouse.down()
        page.mouse.move(box["x"] + box["width"] - 340, box["y"] + box["height"] - 20, steps=5)
        page.mouse.up()
        assert scroll.evaluate("el => el.scrollLeft") > 200
        page.get_by_test_id("timeline-fit").click()
        assert scroll.evaluate("el => el.scrollWidth - el.clientWidth") <= 2
        page.get_by_test_id("view-graph").click()
        sync_api.expect(page.get_by_test_id("timeline")).to_have_count(0)
    finally:
        stop()
    assert page.problems == []


def test_a_question_grows_on_your_row_and_is_answered_from_it(page: Any,
                                                             setup: dict[str, Any]) -> None:
    from tests.test_dashboard_approvals_browser import _held_run

    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        page.get_by_test_id("view-timeline").click()
        waiting = page.locator("[data-testid=timeline-span][data-open=true]")
        sync_api.expect(waiting).to_have_count(1, timeout=20000)
        assert waiting.get_attribute("data-kind") == "wait"
        assert "waiting for you" in (waiting.get_attribute("aria-label") or "")
        you = page.locator("[data-testid=timeline-lane][data-lane=you]")
        sync_api.expect(you).to_be_visible()
        first = waiting.bounding_box()["width"]
        page.wait_for_timeout(2500)
        assert waiting.bounding_box()["width"] >= first  # it grows (or the view refits to now)
        waiting.click()
        page.get_by_test_id("detail-allow").click()
        assert process.wait(60) == 0
        sync_api.expect(waiting).to_have_count(0, timeout=20000)
        answered = page.locator("[data-testid=timeline-lane][data-lane=you]")
        sync_api.expect(answered).to_be_visible()
        done = page.locator("[data-testid=timeline-span][data-kind=wait]")
        assert "allowed by" in (done.first.get_attribute("aria-label") or "")
    finally:
        process.kill()
        stop()
    assert page.problems == []


def test_ctrl_wheel_zooms_the_chart_not_the_page(page: Any, setup: dict[str, Any]) -> None:
    """The chart takes Ctrl + wheel for itself: a listener React registers is
    passive, where preventDefault is ignored (and the browser says so), and the
    whole page would zoom as well."""
    run = _go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER]]).directory
    said: list[str] = []
    page.on("console", lambda m: said.append(m.text))
    url, stop = serve(create_app(run.parent))
    try:
        _open_run(page, url, run.name)
        _status(page)
        page.get_by_test_id("view-timeline").click()
        chart = page.get_by_test_id("timeline").locator(".overflow-auto").first
        sync_api.expect(chart).to_be_visible()
        before = chart.evaluate("el => el.scrollWidth")
        box = chart.bounding_box()
        assert box is not None
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + 40)
        page.keyboard.down("Control")
        page.mouse.wheel(0, -300)
        page.keyboard.up("Control")
        page.wait_for_timeout(400)
        assert chart.evaluate("el => el.scrollWidth") > before  # the chart zoomed in
        assert not [s for s in said if "preventDefault" in s]
    finally:
        stop()
    assert page.problems == []
