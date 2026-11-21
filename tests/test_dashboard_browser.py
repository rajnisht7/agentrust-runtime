"""The dashboard page in a real browser: real runs verify, tampered ones fail,
live runs update, and the page works opened from disk with no service.

Needs the page built (``npm run build`` in ``dashboard/``) and Playwright with a
Chromium; skipped otherwise. ``PLAYWRIGHT_CHROMIUM`` names a Chromium to use
instead of Playwright's own.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
from collections.abc import Iterator
from typing import Any

import pytest

from agentrust_runtime.dashboard import STATIC, create_app
from tests.conftest import serve
from tests.test_wrapper import WEATHER, _go

sync_api = pytest.importorskip("playwright.sync_api")
if not (STATIC / "index.html").is_file():
    pytest.skip("the dashboard page is not built: npm run build in dashboard/",
                allow_module_level=True)

FORBIDDEN = re.compile(r"\b(safe|green|clean|aligned|distracted|deviated)\b", re.IGNORECASE)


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
    opened.problems = []
    opened.on("console", lambda m: m.type == "error" and opened.problems.append(m.text))
    opened.on("pageerror", lambda e: opened.problems.append(str(e)))
    yield opened
    context.close()


@pytest.fixture
def recorded(setup: dict[str, Any]) -> pathlib.Path:
    """A finished run with a model call, a tool call and their first-touch signals."""
    return _go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER]]).directory


def _status(page: Any) -> tuple[str, str]:
    box = page.get_by_test_id("status")
    sync_api.expect(box).not_to_have_text(re.compile("Verifying"), timeout=10000)
    return box.get_attribute("data-state"), box.inner_text()


def _open_run(page: Any, url: str, name: str) -> None:
    page.goto(url + "/")
    page.get_by_role("button", name=re.compile(name)).click()
    sync_api.expect(page.get_by_test_id("status")).to_be_visible(timeout=10000)


def _no_claims(page: Any) -> None:
    text = page.locator("body").inner_text()
    assert not FORBIDDEN.search(text), FORBIDDEN.search(text)


def test_a_recorded_run_verifies_in_the_browser(page: Any, recorded: pathlib.Path) -> None:
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        state, text = _status(page)
        report = json.loads((recorded / "bundle.json").read_text())["report"]
        assert state == "info" and text == f"Informational signals fired ({len(report['signals'])})"
        findings = page.get_by_test_id("findings").inner_text()
        assert "Classification: verified" in findings
        assert "the recorded report matches the one computed here" in findings
        coverage = page.get_by_test_id("coverage").inner_text()
        assert "quick tier" in coverage and "egress not observed" in coverage
        steps = page.get_by_test_id("steps").locator("li")
        assert steps.first.inner_text().strip().startswith("wrapper")
        assert "run ended: completed" in steps.last.inner_text()
        page.get_by_test_id("steps").get_by_text("weather.get: allow").click()
        detail = page.get_by_test_id("detail").inner_text()
        assert "/body/decision" in detail and "no label" in detail and "first_touch.tool" in detail
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []  # no script errors, and nothing the page policy blocked


def test_a_tampered_bundle_is_shown_as_failed(page: Any, recorded: pathlib.Path,
                                              tmp_path: pathlib.Path) -> None:
    copy = tmp_path / "copy" / recorded.name
    shutil.copytree(recorded, copy, ignore=shutil.ignore_patterns("commitment.key"))
    bundle = json.loads((copy / "bundle.json").read_text())
    call = next(b for b in bundle["blocks"] if b["kind"] == "tool_call")
    call["body"]["decision"] = "deny"  # the edge allowed it; someone edits the record
    (copy / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(copy.parent))
    try:
        _open_run(page, url, copy.name)
        state, text = _status(page)
        assert state == "failed" and text.startswith("Verification failed")
        assert "signature_invalid" in text
        _no_claims(page)
    finally:
        stop()


def test_the_page_opened_from_disk_verifies_a_bundle_file(page: Any, recorded: pathlib.Path,
                                                          tmp_path: pathlib.Path) -> None:
    """An auditor with the page and a bundle, and no service at all."""
    page.goto((STATIC / "index.html").as_uri())
    assert "Opened from disk" in page.locator("body").inner_text()
    page.get_by_test_id("open-bundle").set_input_files(str(recorded / "bundle.json"))
    assert _status(page)[0] == "info"
    bundle = json.loads((recorded / "bundle.json").read_text())
    bundle["blocks"] = [b for b in bundle["blocks"] if not (b["edge"] == "cmcp" and b["seq"] == 1)]
    bundle["report"] = None
    cut = tmp_path / "cut.json"
    cut.write_text(json.dumps(bundle))
    page.get_by_test_id("open-bundle").set_input_files(str(cut))
    state, text = _status(page)
    assert state == "failed" and "chain_gap" in text
    junk = tmp_path / "junk.json"
    junk.write_text('{"not": "a bundle"}')
    page.get_by_test_id("open-bundle").set_input_files(str(junk))
    assert "not a run bundle" in page.locator("body").inner_text()
    assert page.problems == []


def test_a_live_run_updates_then_verifies(page: Any, recorded: pathlib.Path,
                                          tmp_path: pathlib.Path) -> None:
    """Replays a real run's files as they were written."""
    live = tmp_path / "live" / recorded.name
    (live / "blocks").mkdir(parents=True)
    shutil.copy(recorded / "contract.json", live / "contract.json")
    files = {p.name: p.read_text().splitlines(keepends=True)
             for p in (recorded / "blocks").glob("*.jsonl")}
    for name, lines in files.items():
        (live / "blocks" / name).write_text("".join(lines[:1]))
    url, stop = serve(create_app(live.parent, poll=0.1))
    try:
        _open_run(page, url, live.name)
        state, text = _status(page)
        assert (state, text) == ("live", "Live, unverified")
        steps = page.get_by_test_id("steps").locator("li")
        before = steps.count()
        for name, lines in files.items():
            with (live / "blocks" / name).open("a") as handle:
                handle.write("".join(lines[1:]))
        sync_api.expect(steps).not_to_have_count(before, timeout=10000)
        assert _status(page)[0] == "live"  # still running: no bundle yet
        shutil.copy(recorded / "bundle.json", live / "bundle.json")
        sync_api.expect(page.get_by_test_id("status")).to_have_attribute("data-state", "info",
                                                                         timeout=10000)
        assert "run ended: completed" in steps.last.inner_text()
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []
