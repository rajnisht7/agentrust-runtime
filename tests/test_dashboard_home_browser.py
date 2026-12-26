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
        # "0 Needs you 0 Live 1 Problems 2 Verified 2 All runs" (one with signals is verified)
        assert counts[:2] == ["0", "Needs"]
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
        # Runs, as the run list's "Needs you" counts them: one run holds both.
        assert "1" == page.get_by_test_id("home-counts").inner_text().split()[0]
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


# ── The run page: links, layout, the banner, answers ─────────────────────────


def test_a_link_opens_the_step_tab_and_view_and_follows_them(page: Any, two: pathlib.Path) -> None:
    from tests.test_dashboard_browser import _open_run

    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        _checked(page)
        page.get_by_test_id("runs-filter-problems").click()
        page.get_by_test_id("run-row").first.get_by_role("button").last.click()
        _status(page)
        name = page.evaluate("location.hash").split("=", 1)[1]
        assert page.evaluate("location.hash") == f"#run={name}"  # the run shown is in the link
        # Each step says when it came, from the run's start, its number never
        # parted from its unit (no-break spaces), on one line.
        times = page.get_by_test_id("step-time").all_inner_texts()
        assert times[0] == "+0.0\u00a0s", times
        assert all(x.startswith("+") and x.endswith("\u00a0s") and " " not in x
                   for x in times), times
        heights = page.get_by_test_id("step-time").evaluate_all(
            "cells => cells.map(c => c.getBoundingClientRect().height)")
        assert len(set(heights)) == 1, heights
        # Choose a step, the incidents and the list: the link says so.
        page.get_by_test_id("steps").locator("li").nth(1).click()
        page.get_by_test_id("tab-incidents").click()
        page.get_by_test_id("view-list").click()
        link = page.evaluate("location.hash")
        assert "&step=sha256%3A" in link and "&tab=incidents" in link and "&view=list" in link
        chosen = page.get_by_test_id("detail").inner_text()
        # A new page on that link opens just so.
        page.goto(url + "/?fresh" + link)
        _status(page)
        sync_api.expect(page.get_by_test_id("list")).to_be_visible()
        assert page.get_by_test_id("tab-incidents").get_attribute("aria-selected") == "true"
        assert page.get_by_test_id("detail").inner_text() == chosen
        assert page.get_by_test_id("copy-link").is_visible()
        # Home: the link names no run.
        page.get_by_test_id("home-open").click()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
        assert page.evaluate("location.hash") == ""
        _open_run(page, url, name)  # (the list still opens it)
    finally:
        stop()
    assert page.problems == []


def test_the_panel_drags_freely_and_the_banner_explains_on_request(
        page: Any, two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        page.get_by_test_id("run-row").first.get_by_role("button").last.click()
        _status(page)
        panel = page.get_by_test_id("run-view").get_by_test_id("panel")
        bar = page.get_by_test_id("run-view").get_by_test_id("divider")
        assert page.get_by_test_id("layout-graph").count() == 0  # no preset buttons

        def drag_to(y: float) -> None:
            box = bar.bounding_box()
            page.mouse.move(box["x"] + 60, box["y"] + box["height"] / 2)
            page.mouse.down()
            page.mouse.move(box["x"] + 60, y, steps=6)
            page.mouse.up()

        # Down to nothing: the divider stays, just above the bottom.
        drag_to(page.viewport_size["height"] + 50)
        assert panel.bounding_box()["height"] < 1
        divider = bar.bounding_box()
        assert divider["y"] + divider["height"] <= page.viewport_size["height"] + 1
        # And back up: as high as before, no higher than the window allows.
        drag_to(0)
        assert panel.bounding_box()["height"] == page.viewport_size["height"] - 200
        # The banner: one line; its explanation on request, and remembered.
        assert page.get_by_test_id("trust-explain").count() == 0
        page.get_by_test_id("trust-why").click()
        sync_api.expect(page.get_by_test_id("trust-explain")).to_contain_text("signing key")
        page.reload()
        _status(page)
        sync_api.expect(page.get_by_test_id("trust-explain")).to_be_visible()
    finally:
        stop()
    assert page.problems == []


def test_an_answer_says_it_went_through(page: Any, setup: dict[str, Any]) -> None:
    from tests.test_dashboard_approvals_browser import _held_run
    from tests.test_dashboard_browser import _open_run

    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=10000)
        page.get_by_test_id("ask-allow").click()
        sync_api.expect(page.get_by_test_id("toast")).to_contain_text("Allowed: ")
        assert process.wait(60) == 0
    finally:
        stop()
    assert page.problems == []


# ── Help, and a dashboard without a rules file ──────────────────────────────


def test_help_opens_from_the_button_and_the_key_and_explains(page: Any,
                                                            two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        page.get_by_test_id("help-open").click()
        helped = page.get_by_test_id("help")
        sync_api.expect(helped).to_be_visible()
        assert "next problem" in helped.get_by_test_id("help-keys").inner_text()
        words = helped.get_by_test_id("help-words").inner_text()
        for word in ("Edge", "Contract", "Verified", "Signal", "matches record", "Commitment"):
            assert word in words, word
        page.keyboard.press("Escape")
        sync_api.expect(helped).to_have_count(0)
        page.keyboard.press("?")
        sync_api.expect(page.get_by_test_id("help")).to_be_visible()
        page.get_by_test_id("help-close").click()
        # Typing a "?" in a search box is typing, not asking for help.
        page.get_by_test_id("runs-search").fill("")
        page.get_by_test_id("runs-search").press("?")
        assert page.get_by_test_id("help").count() == 0
    finally:
        stop()
    assert page.problems == []


def test_controls_without_a_rules_file_say_how_to_get_one(page: Any, two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))  # started without a rules file
    try:
        page.goto(url + "/")
        page.get_by_test_id("controls-open").click()
        none = page.get_by_test_id("controls-none")
        sync_api.expect(none).to_contain_text("agentrust dashboard")
        assert "--controls FILE" in none.inner_text()
        assert page.get_by_test_id("controls-text").count() == 0  # no empty editor to type into
    finally:
        stop()
    assert [p for p in page.problems if "404" not in p] == []


# ── The run in brief ─────────────────────────────────────────────────────────


def test_the_brief_counts_the_run_and_leads_to_each_figure(page: Any,
                                                          setup: dict[str, Any]) -> None:
    from tests.test_dashboard_browser import _open_run

    directory = _go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER],
                            ["tool", "admin.delete", {"id": "x"}]],
                    scope={"tools": ["weather.get"]}).directory
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        brief = page.get_by_test_id("brief")
        assert brief.get_by_test_id("brief-model").inner_text().startswith("1 model call")
        assert brief.get_by_test_id("brief-tools").inner_text() == "2 tool calls"
        assert brief.get_by_test_id("brief-refused").inner_text() == "1 refused by policy"
        assert brief.get_by_test_id("brief-look").inner_text() == "1 step with a hard rule"
        assert brief.get_by_test_id("brief-time").inner_text()  # how long it ran
        # A figure leads to its step...
        page.get_by_test_id("tab-contract").click()
        brief.get_by_test_id("brief-refused").click()
        sync_api.expect(page.get_by_test_id("detail")).to_contain_text("admin.delete: deny")
        steps_tab = page.get_by_test_id("tab-steps")
        sync_api.expect(steps_tab).to_have_attribute("aria-selected", "true")
        # ...or to the incidents.
        brief.get_by_test_id("brief-look").click()
        incidents_tab = page.get_by_test_id("tab-incidents")
        sync_api.expect(incidents_tab).to_have_attribute("aria-selected", "true")
    finally:
        stop()
    assert page.problems == []


def test_the_brief_says_what_a_watched_agent_did_on_the_machine(
        page: Any, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agentrust_runtime.run import run_agent
    from agentrust_runtime.watch import Watch, unavailable

    if unavailable() is not None:
        pytest.skip(str(unavailable()))
    home, work = tmp_path / "home", tmp_path / "home" / "project"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_test").write_text("secret")
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(work)
    script = tmp_path / "agent.py"
    script.write_text(f"import subprocess\nopen({str(home / '.ssh' / 'id_test')!r}).read()\n"
                      f"open({str(home / 'outside.txt')!r}, 'w').write('x')\n"
                      "subprocess.run(['/bin/echo', 'hello'], check=True)\n")
    result = run_agent({"requester": {"id": "workload:test"},
                        "task": {"statement_commitment": "sha256:" + "1" * 64}},
                       Ed25519PrivateKey.generate(), [sys.executable, "-I", str(script)],
                       runs_dir=tmp_path / "runs", watch=Watch(work))
    url, stop = serve(create_app(result.directory.parent))
    try:
        page.goto(f"{url}/#run={result.directory.name}")
        _status(page, result.directory.name)
        brief = page.get_by_test_id("brief")
        programs = brief.get_by_test_id("brief-programs").inner_text()
        # Python and echo, at least.
        assert int(programs.split()[0]) >= 2 and programs.endswith("programs run"), programs
        assert brief.get_by_test_id("brief-private").inner_text() == "1 private file read"
        assert brief.get_by_test_id("brief-outside").inner_text() == (
            "1 file changed outside the work folder")
        brief.get_by_test_id("brief-outside").click()
        sync_api.expect(page.get_by_test_id("machine-panel")).to_be_visible()
    finally:
        stop()
    assert page.problems == []


# ── Reviews: your marks and notes on the steps ──────────────────────────────


def test_a_step_is_reviewed_and_the_incidents_count_and_filter_by_review(
        page: Any, setup: dict[str, Any]) -> None:
    import json

    from tests.test_dashboard_browser import _open_run

    plan = [["tool", "weather.get", WEATHER], ["tool", "admin.delete", {"id": "x"}]]
    directory = _go(setup, plan, model=False, scope={"tools": ["weather.get"]}).directory
    bundle_before = (directory / "bundle.json").read_bytes()
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        assert _status(page) == ("hard", "Hard rule fired (1)")
        page.get_by_test_id("tab-incidents").click()
        filters = page.get_by_test_id("review-filters")
        total = len(page.get_by_test_id("incidents").locator("li").all())
        sync_api.expect(filters.get_by_test_id("review-filter-new")).to_have_text(f"New {total}")
        page.get_by_test_id("incidents").locator("li").filter(has_text="admin.delete").get_by_role(
            "button").click()
        box = page.get_by_test_id("review-box")
        box.get_by_test_id("review-note").fill("Expected: the agent was told not to delete.")
        box.get_by_test_id("review-follow_up").click()
        pressed = box.get_by_test_id("review-follow_up")
        sync_api.expect(pressed).to_have_attribute("aria-pressed", "true")
        denial = page.get_by_test_id("incidents").locator("li").filter(has_text="admin.delete")
        mark = denial.get_by_test_id("review-mark")
        sync_api.expect(mark).to_have_attribute("data-mark", "follow_up")
        new = filters.get_by_test_id("review-filter-new")
        sync_api.expect(new).to_have_text(f"New {total - 1}")
        filters.get_by_test_id("review-filter-follow_up").click()
        shown = page.get_by_test_id("incidents").locator("li").all_text_contents()
        assert len(shown) == 1 and "admin.delete" in shown[0], shown
        # Kept beside the run, never in the record; still there after a reload.
        kept = json.loads((directory / "reviews.json").read_text())["reviews"]
        assert [(r["mark"], r["note"]) for r in kept.values()] == [
            ("follow_up", "Expected: the agent was told not to delete.")]
        assert (directory / "bundle.json").read_bytes() == bundle_before
        page.reload()
        assert _status(page) == ("hard", "Hard rule fired (1)")  # verifies as before
        page.get_by_test_id("tab-incidents").click()
        denial = page.get_by_test_id("incidents").locator("li").filter(has_text="admin.delete")
        sync_api.expect(denial.get_by_test_id("review-mark")).to_be_visible()
        denial.get_by_role("button").click()
        box = page.get_by_test_id("review-box")
        sync_api.expect(box.get_by_test_id("review-note")).to_have_value(
            "Expected: the agent was told not to delete.")
        box.get_by_test_id("review-clear").click()
        sync_api.expect(denial.get_by_test_id("review-mark")).to_have_count(0)
        assert not (directory / "reviews.json").exists()
    finally:
        stop()
    assert page.problems == []


# ── Repeats folded ───────────────────────────────────────────────────────────


@pytest.fixture
def repeating(setup: dict[str, Any]) -> pathlib.Path:
    """A finished run that does the same kind of thing five times: a model call,
    then the same tool for another city (the same call each time would be
    flagged as repeating itself, and flagged steps never fold)."""
    plan = [step for city in ("Paris", "Tokyo", "Lima", "Oslo", "Cairo")
            for step in (["model", "fake-text"],
                         ["tool", "weather.get", {**WEATHER, "city": city}])]
    return _go(setup, plan).directory


def test_steps_that_repeat_are_one_line_until_opened(page: Any, repeating: pathlib.Path) -> None:
    from tests.test_dashboard_browser import _open_run

    url, stop = serve(create_app(repeating.parent))
    try:
        _open_run(page, url, repeating.name)
        _status(page)
        steps = page.get_by_test_id("steps")
        groups = steps.get_by_test_id("step-group")
        sync_api.expect(groups).to_have_count(1)
        group = groups.first
        # The first time is flagged (first use) and shown; the four after it fold,
        # read from the model call.
        assert group.get_by_test_id("step-group-count").inner_text() == "×4"
        text = group.inner_text()
        assert "model fake-text" in text.split("→")[0] and "weather.get: allow" in text
        assert text.rstrip().endswith("12 steps")
        assert group.get_attribute("aria-expanded") == "false"
        shown = steps.locator("li").count()
        group.click()
        sync_api.expect(steps.locator("li")).to_have_count(shown + 12)
        group.click()
        sync_api.expect(steps.locator("li")).to_have_count(shown)
        # A step inside the group, chosen from elsewhere (a link to the last tool
        # call), opens it, and is the one chosen.
        import json

        from agentrust_trace.behavior import block_digest

        blocks = json.loads((repeating / "bundle.json").read_text())["blocks"]
        last = block_digest([b for b in blocks if b["kind"] == "tool_call"][-1])
        page.goto(f"{url}/#run={repeating.name}&step={last}")
        page.reload()  # as someone opening the link
        _status(page)
        sync_api.expect(group).to_have_attribute("aria-expanded", "true")
        chosen = steps.locator("li button[aria-current='true']")
        sync_api.expect(chosen).to_contain_text("weather.get: allow")
    finally:
        stop()
    assert page.problems == []


def test_turns_that_repeat_are_one_card_in_the_list(page: Any, repeating: pathlib.Path) -> None:
    from tests.test_dashboard_browser import _open_run

    url, stop = serve(create_app(repeating.parent))
    try:
        _open_run(page, url, repeating.name)
        _status(page)
        page.get_by_test_id("view-list").click()
        repeat = page.get_by_test_id("list-repeat")
        sync_api.expect(repeat).to_have_count(1)
        assert repeat.get_by_test_id("list-repeat-count").inner_text() == "×4"
        assert "4 turns alike" in repeat.inner_text() and "12 steps" in repeat.inner_text()
        cards = page.get_by_test_id("list-turns").locator(":scope > li")
        before = cards.count()
        repeat.get_by_test_id("list-repeat-toggle").click()
        sync_api.expect(cards).to_have_count(before + 4)
        page.get_by_test_id("list-collapse-all").click()
        sync_api.expect(cards).to_have_count(before)
        page.get_by_test_id("list-expand-all").click()
        sync_api.expect(cards).to_have_count(before + 4)
        page.get_by_test_id("list-collapse-all").click()
        # Searching shows every turn, folded or not.
        page.get_by_test_id("list-search").fill("weather.get")
        sync_api.expect(repeat).to_have_count(0)
    finally:
        stop()
    assert page.problems == []


def test_a_live_run_folds_nothing_until_it_ends(page: Any, setup: dict[str, Any]) -> None:
    """Live, the latest turns stay in view as they come; once the run has ended,
    its turns alike fold."""
    import json
    import subprocess
    import time

    from cryptography.hazmat.primitives import serialization

    from tests.test_dashboard_browser import _open_run
    from tests.test_e2e_agents import CLI
    from tests.test_wrapper import AGENT, _template

    tmp, runs = setup["tmp"], setup["tmp"] / "runs"
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))
    plan = [step for city in ("Paris", "Tokyo", "Lima", "Oslo", "Cairo")
            for step in (["model", "fake-text"],
                         ["tool", "weather.get", {**WEATHER, "city": city}])] + [["sleep", 6]]
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps(plan)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        deadline = time.monotonic() + 60
        while not (runs.exists() and any(runs.iterdir())) and time.monotonic() < deadline:
            time.sleep(0.1)
        [directory] = list(runs.iterdir())
        _open_run(page, url, directory.name)
        page.get_by_test_id("view-list").click()
        turns = page.get_by_test_id("list-turns").locator(":scope > li")
        sync_api.expect(turns).to_have_count(6, timeout=30000)  # start, then five turns
        assert page.get_by_test_id("list-repeat").count() == 0  # live: nothing folded
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("list-repeat")).to_have_count(1, timeout=15000)
        assert page.get_by_test_id("list-repeat-count").inner_text() == "×4"
    finally:
        process.kill()
        stop()
    assert page.problems == []


# ── Approvals, across runs ────────────────────────────────────────────────────


def test_your_answers_are_listed_across_runs_and_lead_to_their_step(
        page: Any, setup: dict[str, Any]) -> None:
    from tests.test_dashboard_approvals_browser import _held_run
    from tests.test_dashboard_browser import _open_run

    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=10000)
        page.get_by_test_id("ask-allow").click()
        assert process.wait(60) == 0
        page.get_by_test_id("home-open").click()
        tile = page.get_by_test_id("home-answers")
        sync_api.expect(tile).to_contain_text("1", timeout=20000)  # once the ended run is checked
        tile.click()
        answers = page.get_by_test_id("answers")
        sync_api.expect(answers.get_by_test_id("answers-summary")).to_contain_text(
            "1 across your runs: 1 allowed, 0 denied, 0 not answered in time")
        row = answers.get_by_test_id("answer-row")
        sync_api.expect(row).to_have_count(1)
        assert row.get_attribute("data-kind") == "allowed"
        assert "weather_get" in row.inner_text() and "Allowed" in row.inner_text()
        assert row.locator("td").last.inner_text().strip()  # how long it waited
        answers.get_by_test_id("answers-filter-denied").click()
        sync_api.expect(answers.get_by_test_id("answer-row")).to_have_count(0)
        answers.get_by_test_id("answers-filter-all").click()
        answers.get_by_test_id("answers-search").fill("no such tool")
        sync_api.expect(answers.get_by_test_id("answers-none")).to_be_visible()
        answers.get_by_test_id("answers-search").fill("weather")
        # Home from the sidebar leaves the page; the tile opens it again.
        page.get_by_test_id("home-open").click()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
        page.get_by_test_id("home-answers").click()
        answers.get_by_test_id("answer-row").click()
        # The run opens at that answer.
        sync_api.expect(page.get_by_test_id("detail")).to_contain_text("approved: weather_get")
        page.get_by_test_id("home-open").click()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()  # home, not the answers
    finally:
        process.kill()
        stop()
    assert page.problems == []


def test_answers_in_a_record_that_does_not_verify_are_left_out(
        page: Any, setup: dict[str, Any], tmp_path: pathlib.Path) -> None:
    import json
    import shutil

    from tests.test_dashboard_approvals_browser import _held_run

    process, directory = _held_run(setup)
    [held] = asks.waiting(directory / asks.ASKS)
    assert asks.answer(directory / asks.ASKS, held["ask"], True)
    assert process.wait(60) == 0
    runs = tmp_path / "copies"
    no_key = shutil.ignore_patterns("commitment.key")
    shutil.copytree(directory, runs / directory.name, ignore=no_key)
    tampered = runs / directory.name.replace(directory.name[-8:], "ffffffff")
    shutil.copytree(directory, tampered, ignore=no_key)
    bundle = json.loads((tampered / "bundle.json").read_text())
    approval = next(b for b in bundle["blocks"] if b["kind"] == "approval")
    approval["body"]["decision"] = "rejected"  # the person allowed it; someone edits the record
    (tampered / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(runs))
    try:
        page.goto(url + "/")
        _checked(page)
        tile = page.get_by_test_id("home-answers")
        sync_api.expect(tile).to_contain_text("1")  # the good copy's answer only
        tile.click()
        sync_api.expect(page.get_by_test_id("answers-left")).to_contain_text(
            "1 run whose record did not verify left out")
        rows = page.get_by_test_id("answer-row")
        sync_api.expect(rows).to_have_count(1)
        assert rows.first.get_attribute("data-kind") == "allowed"
    finally:
        process.kill()
        stop()


# ── Searching every run ──────────────────────────────────────────────────────


def test_every_run_is_searched_for_facts_and_checked_kept_text(page: Any,
                                                              two: pathlib.Path) -> None:
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        _checked(page)
        page.get_by_test_id("runs-search").fill("admin.delete")
        page.get_by_test_id("runs-search").press("Enter")
        find = page.get_by_test_id("find")
        sync_api.expect(find).to_be_visible()
        hits = find.get_by_test_id("find-hit")
        sync_api.expect(hits.first).to_be_visible(timeout=10000)
        kinds = set(hits.evaluate_all("els => els.map(e => e.dataset.kind)"))
        assert "tool" in kinds  # "admin.delete: deny", from the verified record
        assert find.get_by_test_id("find-run").count() == 1  # only the run that called it
        # What only the kept content holds (the weather tool's input): found, and
        # shown once checked against the commitment the signed record makes.
        find.get_by_test_id("find-input").fill("Paris")
        kept = find.locator("[data-testid=find-hit][data-kind=kept]")
        sync_api.expect(kept.first).to_be_visible(timeout=15000)
        assert "tool input" in kept.first.inner_text() and "Paris" in kept.first.inner_text()
        # A hit opens its step.
        kept.first.get_by_test_id("find-open").click()
        sync_api.expect(page.get_by_test_id("detail")).to_contain_text("weather.get")
        page.get_by_test_id("home-open").click()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
    finally:
        stop()
    assert page.problems == []


def test_a_run_whose_record_does_not_verify_is_not_searched(page: Any, setup: dict[str, Any],
                                                            tmp_path: pathlib.Path) -> None:
    import json
    import shutil

    run = _go(setup, [["tool", "weather.get", WEATHER]], model=False).directory
    copies = tmp_path / "copies"
    shutil.copytree(run, copies / run.name, ignore=shutil.ignore_patterns("nothing"))
    bundle = json.loads((copies / run.name / "bundle.json").read_text())
    call = next(b for b in bundle["blocks"] if b["kind"] == "tool_call")
    call["body"]["decision"] = "deny"  # someone edits the record
    (copies / run.name / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(copies))
    try:
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("run-status")).to_have_text("Verification failed",
                                                                         timeout=20000)
        page.get_by_test_id("find-open-page").click()
        page.get_by_test_id("find-input").fill("Paris")  # kept, but its record does not verify
        summary = page.get_by_test_id("find-summary")
        sync_api.expect(summary).to_contain_text("1 that did not verify are not searched")
        page.wait_for_timeout(1500)  # the kept search answers, and is not shown
        assert page.get_by_test_id("find-hit").count() == 0
        assert summary.inner_text().startswith("0 found")
    finally:
        stop()
    assert [p for p in page.problems if "404" not in p] == []


# ── Usage charts ─────────────────────────────────────────────────────────────


def test_the_home_page_charts_the_verified_runs_usage(page: Any, two: pathlib.Path) -> None:
    import json
    import shutil

    # A third run whose record was edited: it does not verify, so it adds nothing.
    first = sorted(d for d in two.iterdir() if d.is_dir())[0]
    copy = two / (first.name[:-1] + ("0" if first.name[-1] != "0" else "1"))
    shutil.copytree(first, copy)
    bundle = json.loads((copy / "bundle.json").read_text())
    bundle["blocks"][0]["body"]["note"] = "edited"
    (copy / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        _checked(page)
        statuses = page.get_by_test_id("run-status")
        sync_api.expect(statuses).to_have_count(3)
        sync_api.expect(statuses.filter(has_text="Verification failed")).to_have_count(1)
        usage = page.get_by_test_id("usage")
        sync_api.expect(usage).to_be_visible(timeout=10000)
        assert usage.get_by_test_id("usage-runs").inner_text().split()[-1] == "2"
        assert usage.get_by_test_id("usage-refused").inner_text().split()[-1] == "1"
        tools = usage.get_by_test_id("usage-tools").inner_text()
        assert "weather.get" in tools and "admin.delete" in tools and "1 refused" in tools
        # Hover a day: its figures; the table holds the same.
        runs = usage.get_by_test_id("usage-chart-runs")
        hits = runs.get_by_test_id("usage-hit")
        hits.nth(hits.count() - 1).hover()
        sync_api.expect(runs.get_by_test_id("usage-tooltip")).to_contain_text("completed")
        runs.get_by_test_id("usage-chart-runs-table-switch").click()
        rows = runs.get_by_test_id("usage-chart-runs-table").locator("tbody tr")
        sync_api.expect(rows).to_have_count(30)
        total = sum(int(c) for c in rows.first.locator("td").all_inner_texts()[1:])
        assert total == 2  # both runs today, by how they ended
        # The wait chart has nothing to draw here, and says so.
        sync_api.expect(usage.get_by_test_id("usage-chart-waited").get_by_test_id("usage-none"))\
            .to_be_visible()
    finally:
        stop()
    assert [p for p in page.problems if "404" not in p] == []


# ── Comparing two runs ───────────────────────────────────────────────────────


def test_two_runs_are_compared_side_by_side(page: Any, two: pathlib.Path) -> None:
    first, second = sorted(d.name for d in two.iterdir() if d.is_dir())
    url, stop = serve(create_app(two))
    try:
        page.goto(url + f"/#run={first}")
        _status(page, first)
        page.get_by_test_id("compare-open").click()
        compare = page.get_by_test_id("compare")
        sync_api.expect(compare).to_be_visible()
        compare.get_by_test_id("compare-pick").select_option(second)
        figures = compare.get_by_test_id("compare-figures")
        sync_api.expect(figures).to_be_visible(timeout=20000)
        model = figures.locator('[data-testid=compare-figure][data-key="modelCalls"]')
        # A asked the model; B did not.
        assert model.locator("td").all_inner_texts()[1:] == ["1", "0"]
        refused = figures.locator('[data-key="refused"]')
        assert refused.get_attribute("data-differs") == "true"
        assert refused.locator("td").all_inner_texts()[1:] == ["0", "1"]
        tools = compare.get_by_test_id("compare-tools")
        weather = tools.locator('[data-name="weather.get"]').locator("td").all_inner_texts()
        assert weather[1:] == ["0", "1"]
        # Their contracts differ in scope (B may use weather.get); their keys, as
        # any two runs' do, in one line rather than in the table.
        contract = compare.get_by_test_id("compare-contract")
        assert "scope.tools" in contract.inner_text()
        keys = contract.get_by_test_id("compare-keys")
        sync_api.expect(keys).to_contain_text("signing keys differ")
        assert "edge_keys" not in contract.locator("table").inner_text()
        # Where they part opens that step in its run.
        part = compare.get_by_test_id("compare-part")
        assert part.get_by_test_id("compare-part-step").count() == 2
        part.get_by_test_id("compare-part-open").last.click()
        sync_api.expect(page.get_by_test_id("detail")).to_be_visible(timeout=10000)
        assert second in page.evaluate("location.hash")
    finally:
        stop()
    assert [p for p in page.problems if "404" not in p] == []


def test_a_run_that_does_not_verify_is_not_compared(page: Any, two: pathlib.Path) -> None:
    import json
    import shutil

    first = sorted(d for d in two.iterdir() if d.is_dir())[0]
    copy = two / (first.name[:-1] + ("0" if first.name[-1] != "0" else "1"))
    shutil.copytree(first, copy)
    bundle = json.loads((copy / "bundle.json").read_text())
    bundle["blocks"][0]["body"]["note"] = "edited"
    (copy / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(two))
    try:
        page.goto(url + f"/#run={first.name}")
        _status(page, first.name)
        page.get_by_test_id("compare-open").click()
        page.get_by_test_id("compare-pick").select_option(copy.name)
        sync_api.expect(page.get_by_test_id("compare-unverified")).to_contain_text(
            "B's record does not verify", timeout=20000)
        assert page.get_by_test_id("compare-figures").count() == 0
    finally:
        stop()


# ── Evidence export ──────────────────────────────────────────────────────────


def test_a_run_exports_as_a_page_that_verifies_offline_and_as_json(
        page: Any, two: pathlib.Path, tmp_path: pathlib.Path) -> None:
    import json
    import re

    second = sorted(d.name for d in two.iterdir() if d.is_dir())[1]
    url, stop = serve(create_app(two))
    try:
        page.goto(url + f"/#run={second}")
        state, _ = _status(page, second)
        page.get_by_test_id("export-open").click()
        with page.expect_download() as got:
            page.get_by_test_id("export-html").click()
        html = tmp_path / got.value.suggested_filename
        got.value.save_as(html)
        page.get_by_test_id("export-open").click()
        with page.expect_download() as got:
            page.get_by_test_id("export-json").click()
        data = json.loads(got.value.path().read_text())
    finally:
        stop()
    assert html.name == f"{second}-evidence.html"
    assert data["run"] == second and data["blocks"] and data["contract"]
    assert data["figures"]["toolCalls"] == 2 and data["figures"]["refused"] == 1
    assert data["export"] == "agentrust-incidents/experimental-v1" and "answers" in data
    # Opened from disk, with no service: the run, verified again here.
    offline = page.context.new_page()
    offline.goto(html.as_uri())
    box = offline.get_by_test_id("run-view").get_by_test_id("status")
    sync_api.expect(box).not_to_have_text(re.compile("Verifying"), timeout=20000)
    assert box.get_attribute("data-state") == state
    assert "AgenTrust evidence" in offline.title()
    # A copy whose run was edited does not verify.
    text = html.read_text()
    edited = tmp_path / "edited.html"
    edited.write_text(text.replace('"admin.delete"', '"admin.dele7e"', 1))
    assert edited.read_text() != text
    offline.goto(edited.as_uri())
    box = offline.get_by_test_id("run-view").get_by_test_id("status")
    sync_api.expect(box).to_have_attribute("data-state", "failed", timeout=20000)
    assert page.problems == []


# ── Searching a run's steps ──────────────────────────────────────────────────


def test_the_steps_tab_searches_and_filters_as_the_list_does(page: Any, two: pathlib.Path) -> None:
    second = sorted(d.name for d in two.iterdir() if d.is_dir())[1]
    url, stop = serve(create_app(two))
    try:
        page.goto(url + f"/#run={second}")
        _status(page, second)
        view = page.get_by_test_id("run-view")
        steps = view.get_by_test_id("steps")
        search = view.get_by_test_id("steps-search")
        search.fill("admin.delete")
        found = view.get_by_test_id("steps-found")
        sync_api.expect(found).to_be_visible()
        rows = steps.get_by_role("button")
        sync_api.expect(rows.first).to_contain_text("admin.delete")
        for text in rows.all_inner_texts():
            assert "admin.delete" in text
        assert found.inner_text() == f"{rows.count()} shown"
        search.fill("")
        # Each filter shows as many steps as the list view's does.
        options = view.get_by_test_id("steps-filter").locator("option")
        wanted = {o.get_attribute("value"): int(o.inner_text().rsplit("(", 1)[1].rstrip(")"))
                  for o in options.all()}
        assert wanted["problems"] >= 1 and wanted["tool"] >= 2
        view.get_by_test_id("steps-filter").select_option("problems")
        sync_api.expect(found).to_have_text(f"{wanted['problems']} shown")
        view.get_by_test_id("view-list").click()
        listed = view.get_by_test_id("list")
        for kind in ("problems", "tool"):
            listed.get_by_test_id(f"list-filter-{kind}").click()
            sync_api.expect(listed.get_by_test_id("list-block")).to_have_count(wanted[kind])
    finally:
        stop()
    assert [p for p in page.problems if "404" not in p] == []


# ── Back and Forward ─────────────────────────────────────────────────────────


def test_back_and_forward_move_between_the_pages(page: Any, two: pathlib.Path) -> None:
    first, second = sorted(d.name for d in two.iterdir() if d.is_dir())
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
        page.get_by_test_id("home-run").filter(has_text="").first.click()
        _status(page)
        shown = page.evaluate("location.hash")
        assert shown.startswith("#run=")
        page.get_by_test_id("compare-open").click()
        compare = page.get_by_test_id("compare")
        sync_api.expect(compare).to_be_visible()
        other = second if first in shown else first
        compare.get_by_test_id("compare-pick").select_option(other)
        sync_api.expect(compare.get_by_test_id("compare-part")).to_be_visible(timeout=20000)
        assert "&with=" in page.evaluate("location.hash")
        compare.get_by_test_id("compare-part-open").last.click()
        sync_api.expect(page.get_by_test_id("detail")).to_be_visible(timeout=10000)
        # Back: the comparison as it was, B still chosen; again: the run; again: home.
        page.go_back()
        sync_api.expect(page.get_by_test_id("compare-figures")).to_be_visible(timeout=20000)
        assert page.get_by_test_id("compare-pick").input_value() == other
        page.go_back()
        sync_api.expect(page.get_by_test_id("run-view")).to_be_visible()
        assert page.evaluate("location.hash").startswith(shown.split("&")[0])
        page.go_back()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
        page.go_forward()
        sync_api.expect(page.get_by_test_id("run-view")).to_be_visible()
        # Searching, then a hit, then Back: the search as it was.
        page.get_by_test_id("runs-search").fill("weather")
        page.get_by_test_id("runs-search").press("Enter")
        find = page.get_by_test_id("find")
        sync_api.expect(find.get_by_test_id("find-hit").first).to_be_visible(timeout=15000)
        find.get_by_test_id("find-open").first.click()
        sync_api.expect(page.get_by_test_id("run-view")).to_be_visible()
        # The run list is the run list again, not emptied by the search.
        assert page.get_by_test_id("runs-search").input_value() == ""
        assert page.get_by_role("navigation", name="Runs").get_by_test_id("run-row").count() == 2
        page.go_back()
        sync_api.expect(page.get_by_test_id("find-input")).to_have_value("weather")
        # The approval history has its own link too.
        page.get_by_test_id("home-open").click()
        page.get_by_test_id("home-answers").click()
        assert page.evaluate("location.hash") == "#answers"
        page.go_back()
        sync_api.expect(page.get_by_test_id("home")).to_be_visible()
    finally:
        stop()
    assert [p for p in page.problems if "404" not in p] == []


def test_the_page_never_grows_past_the_window(page: Any, two: pathlib.Path) -> None:
    """A run list longer than the window scrolls inside its panel: nothing in it
    (its labels for screen readers included) makes the page itself taller,
    where the browser could scroll the whole dashboard up when it brings
    something into view."""
    import shutil

    for k, run in enumerate(sorted(two.iterdir()) * 12):
        shutil.copytree(run, two / f"{run.name[:-8]}{k:08d}")
    url, stop = serve(create_app(two))
    try:
        page.goto(url + "/")
        _checked(page)
        sync_api.expect(page.get_by_test_id("run-row")).to_have_count(26, timeout=20000)
        fits = ("() => { const s = document.scrollingElement;"
                " return [s.scrollHeight - s.clientHeight, s.scrollWidth - s.clientWidth]; }")
        assert page.evaluate(fits) == [0, 0]
        page.get_by_test_id("run-row").last.click()
        sync_api.expect(page.get_by_test_id("status")).to_be_visible(timeout=20000)
        assert page.evaluate(fits) == [0, 0]
    finally:
        stop()
    assert page.problems == []


def test_the_tab_row_shows_when_it_has_more_tabs(browser: Any, two: pathlib.Path) -> None:
    """In a narrow window the panel's tabs scroll sideways; the edge with more
    tabs past it fades (data-more), and a window wide enough has no fade."""
    url, stop = serve(create_app(two))
    try:
        for width, want in ((1024, "right"), (1600, None)):
            page = browser.new_page(viewport={"width": width, "height": 760})
            sign_in_pages(page)
            page.goto(url + "/")
            page.get_by_test_id("run-row").first.click()
            row = page.locator("[data-testid=run-view] [role=tablist]")
            sync_api.expect(page.get_by_test_id("status")).to_be_visible(timeout=20000)
            page.wait_for_timeout(300)
            assert row.get_attribute("data-more") == want, width
            if want:
                row.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
                sync_api.expect(row).to_have_attribute("data-more", "left")
                assert row.evaluate("e => getComputedStyle(e).maskImage").startswith(
                    "linear-gradient")
            page.close()
    finally:
        stop()
