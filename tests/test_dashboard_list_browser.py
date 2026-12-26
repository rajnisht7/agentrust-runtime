"""The run as a list: the switch under the graph's legend, and everything the
graph shows and does, in the list (Chromium, real runs)."""

from __future__ import annotations

import json
import os
import pathlib
import sys
from collections.abc import Iterator
from typing import Any

import pytest

from agentrust_runtime import asks
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, sign_in_pages
from tests.test_dashboard_approvals_browser import _held_run, _waiting
from tests.test_dashboard_browser import _open_run, _status, sync_api
from tests.test_dashboard_browser import recorded as recorded  # noqa: F401 - the fixture
from tests.test_delegation import AGENTS, delegation_cmcp_setup
from tests.test_delegation import hosted as hosted  # noqa: F401 - the fixture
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
def denied(setup: dict[str, Any]) -> pathlib.Path:
    """A finished run in which cMCP allowed one tool and denied another."""
    return _go(setup, [["tool", "weather.get", WEATHER], ["tool", "admin.delete", {"id": "x"}]],
               scope={"tools": ["weather.get"]}).directory


def _below(page: Any, upper: str, lower: str) -> None:
    """*lower* sits under *upper*, at the right of the view, as the legend does."""
    a = page.get_by_test_id(upper).bounding_box()
    b = page.get_by_test_id(lower).bounding_box()
    assert a and b and b["y"] >= a["y"] + a["height"] - 1, (a, b)
    assert abs((b["x"] + b["width"]) - (a["x"] + a["width"])) <= 2, (a, b)


def _to_list(page: Any) -> Any:
    page.get_by_test_id("view-list").click()
    listed = page.get_by_test_id("list")
    sync_api.expect(listed).to_be_visible()
    return listed


def test_the_graph_is_the_default_and_the_switch_sits_under_its_legend(
        page: Any, denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        assert page.get_by_test_id("graph").is_visible()
        assert page.get_by_test_id("list").count() == 0
        # The switch (to the list and the timeline) under the folded legend, and the open one.
        _below(page, "legend-open", "view-switch")
        page.get_by_test_id("legend-open").click()
        _below(page, "legend", "view-switch")
        _to_list(page)
        assert page.get_by_test_id("graph").count() == 0
        # In the list, the switch back sits beside its key, in the toolbar.
        key = page.get_by_test_id("list-legend-open").bounding_box()
        back = page.get_by_test_id("view-graph").bounding_box()
        assert key and back and back["x"] >= key["x"] + key["width"] - 1, (key, back)
        page.get_by_test_id("list-legend-open").click()
        legend = page.get_by_test_id("list-legend")
        sync_api.expect(legend).to_contain_text("derived (same content)")
        page.get_by_test_id("list-legend-close").click()
        sync_api.expect(legend).to_have_count(0)
        page.get_by_test_id("view-graph").click()
        sync_api.expect(page.get_by_test_id("graph")).to_be_visible()
        assert page.get_by_test_id("list").count() == 0
    finally:
        stop()
    assert page.problems == []


def test_the_list_holds_every_step_and_choosing_one_works_as_in_the_graph(
        page: Any, denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        steps = page.get_by_test_id("steps").locator("li").count()
        boxes = page.locator(".react-flow__node").count()
        listed = _to_list(page)
        rows = listed.get_by_test_id("list-block")
        assert rows.count() == steps == boxes  # every block, as the graph and the steps hold them
        sections = listed.get_by_test_id("list-section").all_inner_texts()
        assert sections[0] == "Start" and sections[-1] == "End"
        # Each block's kind and words, as its box in the graph says them.
        denial = rows.filter(has_text="admin.delete: deny").first
        # Signals in plain words; their codes on hover.
        signals = denial.get_by_test_id("list-signals")
        assert "Tool outside the contract" in signals.inner_text()
        titles = signals.locator("span").evaluate_all("els => els.map((e) => e.title).join(' ')")
        assert "out_of_scope.tool" in titles
        # Choosing it shows it in the side panel, as clicking its box does.
        denial.click()
        assert denial.get_attribute("aria-current") == "true"
        assert "admin.delete" in page.get_by_test_id("detail").inner_text()
        # Its lines, as tags: one leads to the block at the other end.
        tie = denial.get_by_test_id("list-tie").first
        target = tie.get_attribute("title")
        tie.click()
        chosen = listed.locator("[data-testid=list-block][aria-current=true]")
        sync_api.expect(chosen).to_have_count(1)
        assert chosen.inner_text() != denial.inner_text(), target
        # The choice holds across the switch: the graph shows the same block.
        detail = page.get_by_test_id("detail").inner_text()
        page.get_by_test_id("view-graph").click()
        assert page.get_by_test_id("detail").inner_text() == detail
        # Choosing a block in the step list brings it into view in the list.
        _to_list(page)
        page.get_by_test_id("steps").locator("li").first.click()
        first = listed.locator("[data-testid=list-block][aria-current=true]")
        sync_api.expect(first).to_be_in_viewport()
    finally:
        stop()
    assert page.problems == []


def test_incidents_fade_the_rest_and_details_show_on_hover(page: Any,
                                                           denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        listed = _to_list(page)
        page.get_by_test_id("tab-incidents").click()
        rows = listed.get_by_test_id("list-block")
        count = rows.count()
        faded = [rows.nth(i).evaluate("e => getComputedStyle(e).opacity") for i in range(count)]
        with_signals = [rows.nth(i).get_by_test_id("list-signals").count() > 0
                        for i in range(count)]
        assert faded == ["1" if s else "0.35" for s in with_signals]
        assert any(with_signals) and not all(with_signals)
        page.get_by_test_id("details").click()
        rows.filter(has_text="weather.get").first.hover()
        sync_api.expect(page.get_by_test_id("info-box")).to_be_visible(timeout=5000)
    finally:
        stop()
    assert page.problems == []


def _every_step(page: Any) -> list[str]:
    """The text of every row of the Steps tab: only rows near the view are drawn,
    so the list is read a screen at a time, top to bottom."""
    scroll = page.get_by_test_id("steps-scroll")
    seen: list[str] = []
    top = 0
    while True:
        scroll.evaluate("(el, y) => { el.scrollTop = y; }", top)
        page.wait_for_timeout(100)
        for text in page.get_by_test_id("steps").locator("li").all_inner_texts():
            if text not in seen:
                seen.append(text)
        height, client = scroll.evaluate("el => [el.scrollHeight, el.clientHeight]")
        if top + client >= height:
            return seen
        top += client


def test_a_held_action_is_explored_from_the_list_and_what_never_ran_is_listed(
        page: Any, setup: dict[str, Any]) -> None:
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        listed = _to_list(page)
        ask = listed.get_by_test_id("list-ask")
        sync_api.expect(ask).to_contain_text("Approve?", timeout=10000)
        sync_api.expect(ask).to_be_in_viewport()  # a question comes into view
        ask.get_by_test_id("list-ask-explore").click()
        sync_api.expect(page.get_by_test_id("ways-detail")).to_be_visible(timeout=15000)
        sync_api.expect(listed.get_by_test_id("list-ways")).to_contain_text("2 proposed")
        # Looking at a block closes the ways; choosing them in the list opens them again.
        listed.get_by_test_id("list-block").first.click()
        sync_api.expect(page.get_by_test_id("ways-detail")).to_have_count(0)
        listed.get_by_test_id("list-ways").click()
        sync_api.expect(page.get_by_test_id("ways-detail")).to_be_visible()
        page.get_by_test_id("way-choose").first.click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        never = listed.get_by_test_id("list-never")
        sync_api.expect(never).to_have_count(2, timeout=10000)
        texts = never.all_text_contents()
        assert any("weather_get (denied)" in t for t in texts), texts
        assert any("way 1" in t and "way 0" not in t for t in texts), texts
        # A turn for each model call, as many as the graph has.
        sections = listed.get_by_test_id("list-section").all_inner_texts()
        turns = [s for s in sections if s.startswith("Turn")]
        assert len(turns) >= 2
        # Choosing what never ran chooses the block it branches off.
        never.first.click()
        assert "approval" in page.get_by_test_id("detail").inner_text()
        # With Details, each row says what its block did, as the step list does.
        plain = listed.get_by_test_id("list-text").all_text_contents()
        page.get_by_test_id("details").click()
        sync_api.expect(page.get_by_test_id("details-note")).to_be_visible()
        # Once the kept content is checked, the rows say what was asked.
        sync_api.expect(listed.get_by_test_id("list-text").filter(
            has_text='weather_get(city: "Paris"')).not_to_have_count(0, timeout=10000)
        detailed = listed.get_by_test_id("list-text").all_text_contents()
        # Repeats fold in Steps (and in the list) on their own: open the Steps'
        # groups, then back to the top (only rows near the view are drawn).
        closed = page.get_by_test_id("steps").locator(
            "[data-testid=step-group][aria-expanded=false]")
        while closed.count():
            closed.first.click()
        steps = _every_step(page)
        assert detailed != plain
        for text in detailed[:12]:
            assert any(text in s for s in steps), (text, steps)
    finally:
        stop()
    assert page.problems == []


def test_a_held_action_is_allowed_from_the_list(page: Any, setup: dict[str, Any]) -> None:
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        listed = _to_list(page)
        sync_api.expect(listed.get_by_test_id("list-ask")).to_be_visible(timeout=10000)
        # Still running: said so, and not a missing end (no problem for it).
        sync_api.expect(listed.get_by_test_id("list-running")).to_be_visible()
        assert listed.get_by_test_id("list-open-end").count() == 0
        # The watch's batches fold into one line, which opens on a click.
        machine = listed.get_by_test_id("list-machine").first
        sync_api.expect(machine).to_contain_text("batches")
        # (A live run: a batch that came after the fold may be shown on its own.)
        inside = listed.get_by_test_id("list-block").filter(has_text="on the machine")
        before = inside.count()
        machine.click()
        assert inside.count() >= before + 2
        machine.click()
        sync_api.expect(inside).to_have_count(0)
        # Filtered to the machine, each batch is listed on its own.
        listed.get_by_test_id("list-filter-machine").click()
        assert listed.get_by_test_id("list-machine").count() == 0 and inside.count() >= 2
        listed.get_by_test_id("list-filter-all").click()
        listed.get_by_test_id("list-ask-allow").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        sync_api.expect(listed.get_by_test_id("list-running")).to_have_count(0)
        answered = [e for e in asks.read(directory / asks.ASKS)[0] if "answer" in e]
        assert [e["allow"] for e in answered] == [True]
    finally:
        stop()
    assert page.problems == []


def test_a_held_action_is_denied_from_the_list(page: Any, setup: dict[str, Any]) -> None:
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        listed = _to_list(page)
        sync_api.expect(listed.get_by_test_id("list-ask")).to_be_visible(timeout=10000)
        listed.get_by_test_id("list-ask-deny").click()
        assert process.wait(60) == 0
        answered = [e for e in asks.read(directory / asks.ASKS)[0] if "answer" in e]
        assert [(e["allow"], e.get("explore")) for e in answered] == [(False, None)]
        sync_api.expect(listed.get_by_test_id("list-never")).to_contain_text("(denied)",
                                                                             timeout=15000)
    finally:
        stop()
    assert page.problems == []


def test_a_hand_off_is_answered_from_the_list(page: Any, tmp_path: pathlib.Path) -> None:
    from tests.test_dashboard import NAME

    handed = {"timeout_seconds": 60, "deny_limit": 3}
    held = [{"ask": f"a{i}", "edge": "model-gateway", "call": None, "index": i,
             "tool": "agent_delegate", "input": {"agent": "worker"}, "handover": {"all": handed}}
            for i in (1, 2)]
    root, path = _waiting(tmp_path, *held)
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        listed = _to_list(page)
        rows = listed.get_by_test_id("list-ask")
        sync_api.expect(rows).to_have_count(2, timeout=10000)
        # textContent: a row not drawn yet (content-visibility) has no innerText.
        assert "Hand off?" in (rows.first.text_content() or "")
        # Choose... opens the choice, as the graph's does.
        rows.first.get_by_test_id("list-ask-handover-choose").click()
        sync_api.expect(page.get_by_test_id("handover-all")).to_be_visible()
        rows.nth(1).get_by_test_id("list-ask-allow").click()  # hands over all
        sync_api.expect(rows).to_have_count(1, timeout=10000)
        assert asks.read(path)[0][-1] == {"answer": "a2", "allow": True}
    finally:
        stop()
    assert page.problems == []


def test_a_group_reads_as_one_list_with_each_agent_named(
        page: Any, hosted: dict[str, Any]) -> None:  # noqa: F811 - the fixture above
    from agentrust_runtime.run import run_agent

    tmp = hosted["tmp"]
    parent = run_agent(
        {"requester": {"id": "workload:parent"}, "scope": {"tools": ["agent.delegate", "search"]}},
        hosted["requester"],
        [sys.executable, str(AGENTS / "delegator.py"), "worker", "count the stars"],
        runs_dir=tmp / "runs", cmcp_config=delegation_cmcp_setup(tmp / "cmcp"),
        delegate={"worker": hosted["url"]}, task="Ask the worker to count")
    hosted["host"].wait()
    [child] = [d for d in (tmp / "runs").iterdir() if d != parent.directory]
    url, stop = serve(create_app(tmp / "runs"))
    try:
        page.goto(url + "/")
        rows = page.get_by_role("navigation", name="Runs").get_by_test_id("run-row")
        sync_api.expect(rows).to_have_count(1, timeout=10000)
        rows.nth(0).get_by_test_id("expand").click()
        rows.nth(1).get_by_role("button").click()
        group = page.get_by_test_id("group-view")
        sync_api.expect(group.get_by_test_id("group-verdict")).to_contain_text("group verified",
                                                                               timeout=10000)
        steps = group.get_by_test_id("group-steps").locator("li").count()
        group.get_by_test_id("view-list").click()
        listed = group.get_by_test_id("list")
        sync_api.expect(listed).to_be_visible()
        blocks = listed.get_by_test_id("list-block")
        assert blocks.count() == steps  # every agent's blocks
        text = listed.inner_text()
        assert "workload:parent" in text and "worker" in text
        # The flows between the agents, as the graph's lines name them.
        # (textContent: a row out of view is not drawn, so it has no innerText)
        ties = " ".join(listed.get_by_test_id("list-tie").all_text_contents())
        for words in ("hands to another agent", "handed over", "handed back", "answer returned"):
            assert words in ties, (words, ties)
        group.get_by_test_id("details").click()
        blocks.filter(has_text="worker").first.hover()
        sync_api.expect(page.get_by_test_id("info-box")).to_be_visible(timeout=5000)
        group.get_by_test_id("view-graph").click()
        sync_api.expect(group.get_by_test_id("graph")).to_be_visible()
        assert child.name  # (the child run is in the group shown)
        # The panel below takes more of the height when its divider is dragged.
        _drag_divider(page, group, 100)
        # The group replays as a run does: every agent's steps, the ones to come faint.
        group.get_by_test_id("replay-open").click()
        bar = group.get_by_test_id("replay")
        bar.get_by_test_id("replay-start").click()
        where = bar.get_by_test_id("replay-where")
        total = int(where.inner_text().split(" of ")[1].split()[0])
        assert total == steps  # the group's blocks, each agent's
        later = group.locator(".react-flow__node.replay-later")
        before = later.count()
        assert before > 0
        bar.get_by_test_id("replay-next").click()
        sync_api.expect(where).to_contain_text(f"step 2 of {total}")
        assert later.count() < before
        bar.get_by_test_id("replay-close").click()
        sync_api.expect(later).to_have_count(0)
    finally:
        stop()
    assert page.problems == []


def test_a_live_run_keeps_the_list_at_its_latest_steps(page: Any, setup: dict[str, Any]) -> None:
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        listed = _to_list(page)
        sync_api.expect(listed.get_by_test_id("list-ask")).to_be_visible(timeout=10000)
        listed.get_by_test_id("list-ask-allow").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        last = listed.get_by_test_id("list-block").last
        sync_api.expect(last).to_be_in_viewport()
        assert json.loads((directory / "bundle.json").read_text())["report"]["verification"][
            "classification"] == "verified"
    finally:
        stop()
    assert page.problems == []


def test_a_hole_a_missing_block_and_a_missing_end_are_listed(
        page: Any, recorded: pathlib.Path, tmp_path: pathlib.Path) -> None:  # noqa: F811
    """As the graph draws them: the hole where it is, the missing block in its
    place, and the record stopping with no run_end."""
    from agentrust_runtime.dashboard import STATIC

    bundle = json.loads((recorded / "bundle.json").read_text())
    bundle["blocks"] = [b for b in bundle["blocks"]
                        if not (b["edge"] == "cmcp" and b["seq"] == 1) and b["kind"] != "run_end"]
    bundle["report"] = None
    cut = tmp_path / "cut.json"
    cut.write_text(json.dumps(bundle))
    page.goto((STATIC / "index.html").as_uri())
    page.get_by_test_id("open-bundle").set_input_files(str(cut))
    assert _status(page)[0] == "failed"
    graph_missing = page.locator(".react-flow__node", has_text="missing block").count()
    listed = _to_list(page)
    sync_api.expect(listed.get_by_test_id("list-gap")).to_contain_text("1 block missing from cmcp")
    assert listed.get_by_test_id("list-missing").count() == graph_missing == 1
    sync_api.expect(listed.get_by_test_id("list-open-end")).to_be_visible()
    assert page.problems == []


def test_a_long_live_run_follows_and_brings_a_question_and_a_chosen_step_into_view(
        page: Any, setup: dict[str, Any]) -> None:
    """Longer than the list: it follows the latest steps; read from the top, a
    question to answer comes into view; a step chosen elsewhere does too."""
    import re
    import subprocess
    import time

    from cryptography.hazmat.primitives import serialization

    from tests.test_dashboard_approvals_browser import AGENT, CLI, _template

    tmp, runs = setup["tmp"], setup["tmp"] / "runs"
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))
    plan = [["model", "fake-text"]] * 25 + [["sleep", 4]] + [["model", "fake-text"]] * 10 + [
        ["sleep", 3], ["loop", "fake-agent"]]
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--approvals", "--watch",
         "--approval-timeout", "120", "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps(plan)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    url, stop = serve(create_app(runs, poll=0.1))
    page.set_viewport_size({"width": 1400, "height": 800})
    try:
        deadline = time.monotonic() + 60
        while not (runs.exists() and any(runs.iterdir())) and time.monotonic() < deadline:
            time.sleep(0.1)
        [directory] = list(runs.iterdir())
        _open_run(page, url, directory.name)
        listed = _to_list(page)
        tab = page.get_by_role("tab", name=re.compile(r"^Steps \("))

        def count() -> int:
            found = re.search(r"Steps \((\d+)", tab.inner_text())
            return int(found.group(1)) if found else 0

        deadline = time.monotonic() + 30
        while count() < 25 and time.monotonic() < deadline:
            time.sleep(0.2)
        time.sleep(1)
        scroll = listed.get_by_test_id("list-scroll")
        assert scroll.evaluate("el => el.scrollHeight > el.clientHeight")  # longer than the list
        sync_api.expect(listed.get_by_test_id("list-block").last).to_be_in_viewport()  # following
        # Reading from the top: new steps wait behind a pill, and the question to
        # answer comes into view all the same.
        scroll.evaluate("el => { el.scrollTop = 0; }")
        sync_api.expect(listed.get_by_test_id("list-latest")).to_be_visible(timeout=30000)
        ask = listed.get_by_test_id("list-ask")
        sync_api.expect(ask).to_be_visible(timeout=30000)
        sync_api.expect(ask).to_be_in_viewport()
        ask.get_by_test_id("list-ask-allow").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        # A step chosen in the step list, far below what the list shows, comes into view.
        scroll.evaluate("el => { el.scrollTop = 0; }")
        page.get_by_test_id("steps-scroll").evaluate("el => { el.scrollTop = el.scrollHeight; }")
        time.sleep(0.3)
        page.get_by_test_id("steps").locator("li").last.click()
        chosen = listed.locator("[data-testid=list-block][aria-current=true]")
        sync_api.expect(chosen).to_be_in_viewport()
        assert scroll.evaluate("el => el.scrollTop") > 0
    finally:
        stop()
    assert page.problems == []


def test_search_filters_folding_keys_and_the_next_problem(page: Any, denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        listed = _to_list(page)
        rows = listed.get_by_test_id("list-block")
        every = rows.count()
        # Search: only the steps that say it; nothing for words no step says.
        listed.get_by_test_id("list-search").fill("admin.delete")
        sync_api.expect(rows).to_have_count(1)
        assert "admin.delete" in rows.first.inner_text()
        listed.get_by_test_id("list-search").fill("no step says this")
        sync_api.expect(listed.get_by_test_id("list-empty")).to_be_visible()
        listed.get_by_test_id("list-search").fill("")
        sync_api.expect(rows).to_have_count(every)
        # Filters, with their counts: problems are the hard ones only.
        problems = listed.get_by_test_id("list-filter-problems")
        assert problems.inner_text().split()[-1] == "1"
        problems.click()
        sync_api.expect(rows).to_have_count(1)
        assert "admin.delete: deny" in rows.first.inner_text()
        listed.get_by_test_id("list-filter-tool").click()
        kinds = rows.all_text_contents()
        assert kinds and all(any(w in r for w in ("Tool call", "Tool result", "Policy decision"))
                             for r in kinds), kinds
        assert listed.get_by_test_id("list-filter-waiting").is_disabled()  # nothing waits
        listed.get_by_test_id("list-filter-all").click()
        sync_api.expect(rows).to_have_count(every)
        # Folding: a turn folds to its header; all fold and unfold.
        turns = listed.get_by_test_id("list-turn")
        turns.first.get_by_test_id("list-turn-toggle").click()
        sync_api.expect(turns.first).to_have_attribute("data-folded", "true")
        listed.get_by_test_id("list-collapse-all").click()
        sync_api.expect(rows).to_have_count(0)
        listed.get_by_test_id("list-expand-all").click()
        sync_api.expect(rows).to_have_count(every)
        # The next problem is chosen and shown, its turn unfolded.
        listed.get_by_test_id("list-collapse-all").click()
        listed.get_by_test_id("list-next-problem").click()
        chosen = listed.locator("[data-testid=list-block][aria-current=true]")
        sync_api.expect(chosen).to_contain_text("admin.delete: deny")
        sync_api.expect(chosen).to_be_in_viewport()
        sync_api.expect(chosen.get_by_test_id("list-drawer")).to_contain_text("digest")
        # Keys: down and up move the choice; left folds its turn, right unfolds it.
        listed.get_by_test_id("list-expand-all").click()
        listed.get_by_test_id("list-scroll").focus()
        page.keyboard.press("Home")
        rows.first.click()

        def chosen_key() -> str:
            return str(chosen.evaluate("e => e.closest('[data-key]').dataset.key"))

        first = chosen_key()
        page.keyboard.press("ArrowDown")
        sync_api.expect(chosen).to_have_count(1)
        assert chosen_key() != first
        page.keyboard.press("k")
        sync_api.expect(chosen).to_have_count(1)
        assert chosen_key() == first
        page.keyboard.press("ArrowLeft")
        sync_api.expect(turns.first).to_have_attribute("data-folded", "true")
        page.keyboard.press("ArrowRight")
        sync_api.expect(turns.first).to_have_attribute("data-folded", "false")
        page.keyboard.press("/")
        assert page.evaluate("document.activeElement.dataset.testid") == "list-search"
    finally:
        stop()
    assert page.problems == []


def _drag_divider(page: Any, view: Any, by: int) -> None:
    """Drag the divider above *view*'s panel up by *by* pixels; it grows that much."""
    before = view.get_by_test_id("panel").bounding_box()["height"]
    bar = view.get_by_test_id("divider").bounding_box()
    page.mouse.move(bar["x"] + 40, bar["y"] + bar["height"] / 2)
    page.mouse.down()
    page.mouse.move(bar["x"] + 40, bar["y"] + bar["height"] / 2 - by, steps=5)
    page.mouse.up()
    after = view.get_by_test_id("panel").bounding_box()["height"]
    assert abs(after - before - by) <= 10, (before, after)


@pytest.mark.parametrize("view", ["graph", "list", "timeline"])
def test_the_panel_below_a_run_is_resized_by_dragging_in_each_view(
        page: Any, recorded: pathlib.Path, view: str) -> None:  # noqa: F811 - the fixture
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        _status(page)
        if view != "graph":
            page.get_by_test_id(f"view-{view}").click()
        shown = page.get_by_test_id("run-view")
        _drag_divider(page, shown, 120)
        _drag_divider(page, shown, -80)  # and back down
    finally:
        stop()
    assert page.problems == []


def _later(page: Any, view: str) -> int:
    """How many steps the view shows as still to come."""
    shown = page.get_by_test_id("run-view")
    if view == "graph":
        return shown.locator(".react-flow__node.replay-later").count()
    selector = "list-block" if view == "list" else "timeline-span"
    return shown.locator(f'[data-testid="{selector}"][data-later="true"]').count()


@pytest.mark.parametrize("view", ["graph", "list", "timeline"])
def test_a_run_replays_step_by_step_in_each_view(page: Any, recorded: pathlib.Path,  # noqa: F811
                                                 view: str) -> None:
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        _status(page)
        if view != "graph":
            page.get_by_test_id(f"view-{view}").click()
        page.get_by_test_id("replay-open").click()
        bar = page.get_by_test_id("replay")
        sync_api.expect(bar).to_be_visible()
        where = bar.get_by_test_id("replay-where")
        total = int(where.inner_text().split(" of ")[1].split()[0])
        # Back to the start: every step but the first still to come.
        bar.get_by_test_id("replay-start").click()
        sync_api.expect(where).to_contain_text(f"step 1 of {total}")
        first = _later(page, view)
        assert first > 0
        bar.get_by_test_id("replay-next").click()
        sync_api.expect(where).to_contain_text(f"step 2 of {total}")
        assert _later(page, view) < first
        # The step it is at is the one chosen: its details show.
        sync_api.expect(page.get_by_test_id("detail")).to_be_visible()
        # The link keeps the moment; opened, it replays from there.
        link = page.evaluate("location.hash")
        assert "replay=1" in link and "step=" in link
        page.goto(url + "/" + link)
        page.reload()
        sync_api.expect(page.get_by_test_id("replay-where")).to_contain_text(f"step 2 of {total}",
                                                                              timeout=20000)
        # Played step by step, it reaches the end, and nothing is still to come.
        page.get_by_test_id("replay-speed-steps").click()
        page.get_by_test_id("replay-play").click()
        sync_api.expect(page.get_by_test_id("replay-where")).to_contain_text(
            f"step {total} of {total}", timeout=total * 1500 + 5000)
        assert _later(page, view) == 0
        sync_api.expect(page.get_by_test_id("replay-play")).to_contain_text("Again")
        page.get_by_test_id("replay-close").click()
        sync_api.expect(page.get_by_test_id("replay")).to_have_count(0)
        assert "replay=1" not in page.evaluate("location.hash")
    finally:
        stop()
    assert page.problems == []


def test_menus_and_popovers_close_on_a_click_elsewhere_or_escape(
        page: Any, recorded: pathlib.Path) -> None:  # noqa: F811 - the fixture
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        _status(page)
        title = page.get_by_test_id("run-view").get_by_role("heading").first
        for opener, shown in (("export-open", "export-menu"), ("legend-open", "legend")):
            for close in ("click", "Escape"):
                page.get_by_test_id(opener).click()
                sync_api.expect(page.get_by_test_id(shown)).to_be_visible()
                if close == "click":
                    title.click()
                else:
                    page.keyboard.press("Escape")
                sync_api.expect(page.get_by_test_id(shown)).to_have_count(0)
        # A click inside leaves it open.
        page.get_by_test_id("export-open").click()
        page.get_by_test_id("export-menu").locator("span").first.click()
        sync_api.expect(page.get_by_test_id("export-menu")).to_be_visible()
        page.keyboard.press("Escape")
        page.get_by_test_id("view-list").click()
        for close in ("click", "Escape"):
            page.get_by_test_id("list-legend-open").click()
            sync_api.expect(page.get_by_test_id("list-legend")).to_be_visible()
            if close == "click":
                title.click()
            else:
                page.keyboard.press("Escape")
            sync_api.expect(page.get_by_test_id("list-legend")).to_have_count(0)
    finally:
        stop()
    assert page.problems == []
