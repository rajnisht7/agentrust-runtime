"""The dashboard page in a real browser: real runs verify, tampered ones fail,
live runs update, and the page works opened from disk with no service.

Needs the page built (``npm run build`` in ``dashboard/``) and Playwright with a
Chromium; skipped otherwise. ``PLAYWRIGHT_CHROMIUM`` names a Chromium to use
instead of Playwright's own.
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import re
import shutil
import time
from collections.abc import Iterator
from typing import Any

import pytest

from agentrust_runtime import dashboard as dashboard_module
from agentrust_runtime.dashboard import STATIC, create_app
from tests.conftest import serve, sign_in_pages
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
    sign_in_pages(opened)
    opened.problems = []
    opened.on("console", lambda m: m.type == "error" and opened.problems.append(m.text))
    opened.on("pageerror", lambda e: opened.problems.append(str(e)))
    yield opened
    context.close()


@pytest.fixture
def recorded(setup: dict[str, Any]) -> pathlib.Path:
    """A finished run with a model call, a tool call and their first-touch signals."""
    return _go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER]]).directory


def _status(page: Any, run: str | None = None) -> tuple[str, str]:
    """The status of the run on screen; with *run*, first wait until that run
    is the one on screen (switching keeps the last run shown until the next is
    drawn)."""
    if run is not None:
        source = page.get_by_test_id("run-view").get_by_test_id("title-source")
        sync_api.expect(source).to_contain_text(run, timeout=10000)
    box = page.get_by_test_id("run-view").get_by_test_id("status")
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
        assert state == "info" and text == f"Worth knowing ({len(report['signals'])})"
        findings = page.get_by_test_id("findings").inner_text()
        assert "Classification: verified" in findings
        assert "the recorded report matches the one computed here" in findings
        coverage = page.get_by_test_id("coverage").inner_text()
        assert "quick tier" in coverage and "egress not observed" in coverage
        steps = page.get_by_test_id("steps").locator("li")
        assert steps.first.inner_text().strip().startswith("wrapper")
        assert "run ended: completed" in steps.last.inner_text()
        page.get_by_test_id("steps").get_by_text("weather.get: allow").click()
        # The step in plain words first; the proof (every signed field) folded below.
        detail = page.get_by_test_id("detail")
        said = detail.inner_text()
        assert "First use of a tool" in said and "first_touch.tool" in said
        assert "/body/decision" not in detail.inner_text()
        detail.get_by_test_id("proof").locator("summary").click()
        assert "/body/decision" in detail.inner_text() and "no label" in detail.inner_text()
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
    state, text = _status(page, "cut.json")
    assert state == "failed" and "chain_gap" in text
    junk = tmp_path / "junk.json"
    junk.write_text('{"not": "a bundle"}')
    page.get_by_test_id("open-bundle").set_input_files(str(junk))
    assert "not a run bundle" in page.locator("body").inner_text()
    assert page.problems == []


@pytest.mark.parametrize("case", ["exited", "backdated"])
def test_a_quiet_run_says_what_is_known_of_its_process(
        page: Any, recorded: pathlib.Path, tmp_path: pathlib.Path, case: str,
        monkeypatch: pytest.MonkeyPatch) -> None:
    """No end, and no block for longer than a missed heartbeat: the page says
    the process has exited only when its lock proves it, else how long nothing
    was written, on the server's clock, and no more."""
    quiet = tmp_path / "quiet" / recorded.name
    (quiet / "blocks").mkdir(mode=0o700, parents=True)
    quiet.chmod(0o700)
    shutil.copy(recorded / "contract.json", quiet / "contract.json")  # signed: names no heartbeat
    if case == "exited":  # a heartbeat missed after 1 s, so the test need not wait long
        monkeypatch.setattr(dashboard_module, "HEARTBEAT_DEFAULTS",
                            {**dashboard_module.HEARTBEAT_DEFAULTS, "every_seconds": 1,
                             "missed_after": 1})
    ten_minutes_ago = time.time() - 600
    for path in (recorded / "blocks").glob("*.jsonl"):
        first = path.read_text().splitlines(keepends=True)[:1]
        (quiet / "blocks" / path.name).write_text("".join(first))
        (quiet / "blocks" / path.name).chmod(0o600)
        if case == "backdated":  # times put back: no longer plainly the file the run wrote
            os.utime(quiet / "blocks" / path.name, (ten_minutes_ago, ten_minutes_ago))
        else:
            os.utime(quiet / "blocks" / path.name)
    if case == "exited":
        time.sleep(1.5)
    url, stop = serve(create_app(quiet.parent, poll=0.1))
    try:
        _open_run(page, url, quiet.name)
        status = page.get_by_test_id("status")
        note = page.get_by_test_id("quiet")
        if case == "exited":
            sync_api.expect(status).to_contain_text("Truncated: no end, and its process has exited",
                                                    timeout=10000)
            sync_api.expect(note).to_contain_text("The lock is free and no end was written")
            sync_api.expect(page.get_by_test_id("run-status")).to_have_text(
                "no end, process exited")
        else:
            sync_api.expect(status).to_contain_text("No end yet: nothing recorded for 10 min",
                                                    timeout=10000)
            sync_api.expect(note).to_contain_text("a heartbeat is missed after 30 s")
            sync_api.expect(note).to_contain_text("cannot be told here")
            sync_api.expect(page.get_by_test_id("run-status")).to_have_text("no end, quiet 10 min")
    finally:
        stop()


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
        page.wait_for_timeout(300)
        for _ in range(3):
            page.get_by_role("button", name="Zoom In").click()
        view = page.locator(".react-flow__viewport")
        zoomed = view.get_attribute("style")
        for name, lines in files.items():
            with (live / "blocks" / name).open("a") as handle:
                handle.write("".join(lines[1:]))
        sync_api.expect(steps).not_to_have_count(before, timeout=10000)
        page.wait_for_timeout(500)
        assert view.get_attribute("style") == zoomed  # new blocks keep the viewer's zoom
        assert page.locator(".react-flow__attribution").count() == 0
        assert _status(page)[0] == "live"  # still running: no bundle yet
        shutil.copy(recorded / "bundle.json", live / "bundle.json")
        sync_api.expect(page.get_by_test_id("status")).to_have_attribute("data-state", "info",
                                                                         timeout=10000)
        assert "run ended: completed" in steps.last.inner_text()
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []


# ── The incident view ────────────────────────────────────────────────────────


@pytest.fixture
def denied(setup: dict[str, Any]) -> pathlib.Path:
    """A finished run in which cMCP denied an out-of-scope tool."""
    return _go(setup, [["tool", "weather.get", WEATHER], ["tool", "admin.delete", {"id": "x"}]],
               scope={"tools": ["weather.get"]}).directory


def test_a_policy_deny_is_a_hard_rule_in_the_incident_view(page: Any, denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        state, text = _status(page)
        assert (state, text) == ("hard", "Hard rule fired (1)")
        page.get_by_test_id("status").click()  # opens the incidents
        rows = page.get_by_test_id("incidents").locator("li")
        denial = rows.filter(has_text="admin.delete")
        assert "hard rule" in denial.inner_text() and "decision: deny" in denial.inner_text()
        assert "Refused by policy" in denial.inner_text()  # in plain words, beside the code
        assert "out_of_scope.tool" in denial.inner_text()
        denial.get_by_role("button").click()
        page.get_by_test_id("detail").get_by_test_id("proof").locator("summary").click()
        detail = page.get_by_test_id("detail").inner_text()
        assert '"deny"' in detail and '"admin.delete"' in detail
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []


def test_an_export_reopens_from_disk_and_is_checked_again(page: Any, denied: pathlib.Path,
                                                         tmp_path: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-incidents").click()
        with page.expect_download() as download:
            page.get_by_test_id("export").click()
        exported = tmp_path / download.value.suggested_filename
        download.value.save_as(exported)
    finally:
        stop()
    assert exported.name == f"{denied.name}-incidents.json"
    data = json.loads(exported.read_text())
    assert data["export"] == "agentrust-incidents/experimental-v1"
    secret = (denied / "commitment.key").read_text().strip()  # never leaves the run directory
    assert secret not in exported.read_text() and '"d":' not in exported.read_text()

    page.goto((STATIC / "index.html").as_uri())  # someone else, with no service
    page.get_by_test_id("open-bundle").set_input_files(str(exported))
    assert _status(page) == ("hard", "Hard rule fired (1)")
    findings = page.get_by_test_id("findings").inner_text()
    assert "the exported incident list matches the one computed here" in findings

    data["incidents"] = [i for i in data["incidents"]
                         if not any(r["type"] == "decision" for r in i["reasons"])]
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(data))
    page.get_by_test_id("open-bundle").set_input_files(str(edited))
    state, text = _status(page, "edited.json")
    assert state == "failed" and "the incident list differs from the one computed here" in text
    assert page.problems == []


def test_export_waits_for_the_end_of_a_live_run(page: Any, recorded: pathlib.Path,
                                               tmp_path: pathlib.Path) -> None:
    live = tmp_path / "live" / recorded.name
    (live / "blocks").mkdir(parents=True)
    shutil.copy(recorded / "contract.json", live / "contract.json")
    shutil.copy(recorded / "blocks" / "wrapper.jsonl", live / "blocks" / "wrapper.jsonl")
    url, stop = serve(create_app(live.parent))
    try:
        _open_run(page, url, live.name)
        page.get_by_test_id("tab-incidents").click()
        assert page.get_by_test_id("export").is_disabled()
    finally:
        stop()


# ── A long run ───────────────────────────────────────────────────────────────


def _long_run(path: pathlib.Path, calls: int, *, pause_after: int | None = None,
              heartbeat: dict[str, int] | None = None) -> None:
    """A valid signed run of *calls* model calls, written as a bundle; with
    *pause_after*, the edge goes quiet for 1.3 s after that many calls."""
    from agentrust_trace.contract import contract_digest
    from agentrust_trace.edge import RunContext, new_commitment_key, start_run
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agentrust_runtime.model_gateway.edge import ModelEdge
    from agentrust_runtime.model_gateway.observe import Observation
    from agentrust_runtime.run import prepare_contract

    wrapper, edge_key, requester = (Ed25519PrivateKey.generate() for _ in range(3))
    template: dict[str, Any] = {"requester": {"id": "workload:test"},
                                "task": {"statement_commitment": "sha256:" + "1" * 64}}
    if heartbeat:
        template["heartbeat"] = heartbeat
    keys = {"wrapper": wrapper, "model-gateway": edge_key}
    contract = prepare_contract(template, requester, keys)
    blocks: list[dict[str, Any]] = []
    chain = start_run(wrapper, contract=contract_digest(contract), sink=blocks.append)
    context = RunContext(run_id=chain.run_id, edge_key=edge_key,
                         commitment_key=new_commitment_key(), blocks=path.with_suffix(".jsonl"),
                         every_seconds=3600, every_blocks=10**9)
    edge = ModelEdge(context, sink=blocks.append, timer=False)
    for i in range(calls):
        if i == pause_after:
            time.sleep(1.3)
        edge.record(b"q%d" % i, b"r", Observation(model="m"))
    chain.append("run_end", {"outcome": "completed"})
    path.write_text(json.dumps({"contract": contract, "blocks": blocks}))


def test_a_long_run_draws_a_window_and_renders_only_rows_in_view(page: Any,
                                                                 tmp_path: pathlib.Path) -> None:
    bundle = tmp_path / "long.json"
    _long_run(bundle, 3000)
    page.goto((STATIC / "index.html").as_uri())
    page.get_by_test_id("open-bundle").set_input_files(str(bundle))
    assert _status(page)[0] == "info"  # first_touch.model, once
    assert "Steps (3002)" in page.get_by_test_id("tab-steps").inner_text()
    # The same step, again and again: one line until opened; opened, only the
    # rows in view are drawn.
    group = page.get_by_test_id("step-group")
    sync_api.expect(group).to_have_count(1)
    group.click()
    assert page.get_by_test_id("steps").locator("li").count() < 60
    window = page.get_by_test_id("graph-window").inner_text()
    assert "positions 0 to 449 of 3000" in window
    assert page.locator(".react-flow__node").count() <= 450
    page.mouse.move(500, 700)
    for _ in range(20):
        page.mouse.wheel(0, 5000)
    page.wait_for_timeout(200)
    page.get_by_test_id("steps").locator("button").nth(3).click()
    window = page.get_by_test_id("graph-window")
    sync_api.expect(window).not_to_contain_text("positions 0 to", timeout=5000)
    assert page.get_by_test_id("steps").locator("li").count() < 60
    assert page.problems == []


# ── Gaps drawn on the graph ──────────────────────────────────────────────────


def _gap_labels(page: Any) -> list[str]:
    return [t.strip() for t in page.locator(".react-flow__edge-text").all_text_contents()]


def test_a_missed_heartbeat_is_drawn_where_the_edge_went_quiet(page: Any,
                                                              tmp_path: pathlib.Path) -> None:
    """A real pause: the verifier in the page finds it from the blocks alone."""
    bundle = tmp_path / "quiet.json"
    _long_run(bundle, 3, pause_after=2, heartbeat={"every_seconds": 1, "missed_after": 1})
    page.goto((STATIC / "index.html").as_uri())
    page.get_by_test_id("open-bundle").set_input_files(str(bundle))
    state, text = _status(page)
    assert state == "hard" and text.startswith("Hard rule fired")
    labels = _gap_labels(page)
    quiet = re.compile(r"no heartbeat from model-gateway for \d+ s")
    assert any(quiet.fullmatch(label) for label in labels), labels
    # The silence over the same two blocks is folded into the missed heartbeat.
    assert not any(label.startswith("silence") for label in labels), labels
    assert page.problems == []


def test_a_missing_block_is_drawn_as_a_placeholder(page: Any, recorded: pathlib.Path,
                                                   tmp_path: pathlib.Path) -> None:
    bundle = json.loads((recorded / "bundle.json").read_text())
    bundle["blocks"] = [b for b in bundle["blocks"] if not (b["edge"] == "cmcp" and b["seq"] == 1)]
    bundle["report"] = None
    cut = tmp_path / "cut.json"
    cut.write_text(json.dumps(bundle))
    page.goto((STATIC / "index.html").as_uri())
    page.get_by_test_id("open-bundle").set_input_files(str(cut))
    assert _status(page)[0] == "failed"
    # The graph draws its labels after the status: wait for this one.
    sync_api.expect(page.locator(".react-flow__edge-text").filter(
        has_text="1 block missing from cmcp")).to_have_count(1, timeout=10000)
    hole = page.locator(".react-flow__node", has_text="missing block")
    assert hole.count() == 1
    page.get_by_test_id("steps").get_by_text("a block the run refers to, not in it").click()
    assert "A block that is not in the run" in page.get_by_test_id("detail").inner_text()
    assert page.problems == []


# ── Details ──────────────────────────────────────────────────────────────────


def _hover_box(page: Any, has_text: str) -> str:
    page.locator(".react-flow__node").filter(has_text=has_text).first.hover()
    box = page.get_by_test_id("info-box")
    sync_api.expect(box).to_be_visible(timeout=5000)
    return box.inner_text()


def _what_it_did(page: Any, has_text: str) -> str:
    """Everything a block did, from the side panel once the block is chosen."""
    page.locator(".react-flow__node").filter(has_text=has_text).first.click()
    did = page.get_by_test_id("what-it-did")
    sync_api.expect(did).to_be_visible(timeout=5000)
    return did.inner_text()


def test_details_show_what_each_block_did_from_checked_content(page: Any,
                                                              setup: dict[str, Any]) -> None:
    directory = _go(setup, [["loop", "fake-agent"]]).directory
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("details").click()
        note = page.get_by_test_id("details-note")
        sync_api.expect(note).to_contain_text("kept values match their signed commitments")
        # By the pointer, one line; everything it did is in the side panel.
        hover = _hover_box(page, "tool_call")
        assert 'weather.get(city: "Paris", days: 3)' in hover and "Click for everything" in hover
        call = _what_it_did(page, "tool_call")
        assert 'city: "Paris", days: 3' in call and "matches record" in call
        assert "asked for by" in call and "have the same commitment, so they are identical" in call
        result = _what_it_did(page, "tool_result")
        assert "after its call (cmcp's clock)" in result
        steps = page.get_by_test_id("steps").inner_text()
        assert 'weather.get(city: "Paris", days: 3): allow' in steps
        # A line's words show for the box looked at, so they do not pile up.
        steps_list = page.get_by_test_id("steps")
        steps_list.get_by_text('weather.get(city: "Paris", days: 3): allow').click()
        asked = page.locator(".react-flow__edge-text", has_text="asked for")
        sync_api.expect(asked).to_have_count(1)
    finally:
        stop()
    assert page.problems == []


def test_details_never_show_content_that_does_not_match(page: Any, setup: dict[str, Any]) -> None:
    directory = _go(setup, [["loop", "fake-agent"]]).directory
    kept = directory / "content" / "cmcp.jsonl"
    lines = [json.loads(line) for line in kept.read_text().splitlines()]
    forged = base64.urlsafe_b64encode(b'{"city":"London","days":3}').decode().rstrip("=")
    lines[0]["data"] = forged  # the tool call's arguments, rewritten on disk
    kept.write_text("".join(json.dumps(line) + "\n" for line in lines))
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("details").click()
        sync_api.expect(page.get_by_test_id("details-note")).to_contain_text(
            "1 did not match and are not shown")
        box = _hover_box(page, "tool_call")
        assert "London" not in box and "London" not in page.locator("body").inner_text()
        # The model gateway kept the same arguments under the same commitment, so
        # they still show, from its copy.
        assert 'city: "Paris", days: 3' in box
    finally:
        stop()


# ── Trust banner ─────────────────────────────────────────────────────────────


def test_the_banner_says_what_protected_the_run(page: Any, recorded: pathlib.Path) -> None:
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        _status(page)
        banner = page.get_by_test_id("trust")
        assert banner.get_attribute("data-attested") == "no"
        page.get_by_test_id("trust-why").click()  # the explanation, behind "Why?"
        text = banner.inner_text()
        assert text.startswith("Not hardware-attested")
        assert "wrapper: none" in text and "model-gateway: none" in text
        assert "cmcp: software-only (development mode)" in text
        assert "key was made on this machine for this run" in text
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []


def test_a_run_whose_edges_stated_nothing_says_so(page: Any) -> None:
    """A bundle recorded before edges stated their attestation."""
    page.goto((STATIC / "index.html").as_uri())
    fixtures = pathlib.Path(__file__).parent.parent / "dashboard" / "tests" / "fixtures"
    page.get_by_test_id("open-bundle").set_input_files(str(fixtures / "agent-loop.json"))
    _status(page)
    text = page.get_by_test_id("trust").inner_text()
    assert text.startswith("Not hardware-attested") and text.count("did not state") == 3


# ── Contract tab ─────────────────────────────────────────────────────────────


def test_the_contract_tab_shows_what_the_run_was_signed_for(page: Any,
                                                             setup: dict[str, Any]) -> None:
    from agentrust_runtime import run_agent
    from tests.test_wrapper import AGENT, _template

    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"], ["tool", "weather.get", WEATHER],
                                           ["tool", "admin.delete", {"id": "x"}]])
    template = _template(scope={"tools": ["weather.get"]}, plan=[{"tool": "weather.get"}],
                         limits={"max_steps": 5, "max_seconds": 600})
    directory = run_agent(template, setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                          model_upstream=setup["upstream"],
                          cmcp_config=setup["cmcp_config"]).directory
    bundle = json.loads((directory / "bundle.json").read_text())
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("tab-contract").click()
        text = page.get_by_test_id("contract").inner_text()
        start = next(b for b in bundle["blocks"] if b["kind"] == "run_start")
        assert "signed by the requester key it names; checked here" in text
        # A digest is shown short; the whole of it is there, on hover and to copy.
        digests = page.get_by_test_id("contract").locator("[data-hash]").evaluate_all(
            "els => els.map((e) => e.dataset.hash)")
        assert start["body"]["contract"] in digests and "yes: run_start names this digest" in text
        assert "workload:test" in text and "who holds this key is not checked here" in text
        assert "admin.delete, weather.get; outside the list: admin.delete" in text
        assert "max steps (tool calls)\n5" in text and "tool calls used\n2" in text
        assert "weather.get" in text and "not in the record" in text
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []


# ── Policies tab ─────────────────────────────────────────────────────────────


def test_the_policies_tab_shows_the_policy_behind_each_decision(page: Any,
                                                               denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-policies").click()
        panel = page.get_by_test_id("policies")
        sync_api.expect(panel).to_contain_text("matches the bundle cMCP signed it enforced")
        text = panel.inner_text()
        stated = {b["body"]["ext"]["policy_bundle"]
                  for b in json.loads((denied / "bundle.json").read_text())["blocks"]
                  if b["edge"] == "cmcp" and b["kind"] == "heartbeat"}
        shown = panel.locator("[data-hash]").evaluate_all("els => els.map((e) => e.dataset.hash)")
        assert len(stated) == 1 and stated.pop() in shown
        assert "weather.get: allow" in text and "decided by\nweather-permitted" in text
        policy = page.get_by_test_id("policy-text").first.inner_text()
        assert 'permit (principal, action == Action::"Weather.get", resource);' in policy
        assert "admin.delete: deny" in text and "none recorded: no policy matched" in text
        _no_claims(page)
    finally:
        stop()
    assert page.problems == []


def test_an_edited_policy_copy_is_never_shown(page: Any, denied: pathlib.Path) -> None:
    kept = next((denied / "policies").glob("*.cedar"))
    kept.write_text(kept.read_text().replace("permit", "permit /* edited */"))
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-policies").click()
        panel = page.get_by_test_id("policies")
        sync_api.expect(panel).to_contain_text(
            "matches no bundle cMCP stated, so its text is not shown")
        assert page.get_by_test_id("policy-text").count() == 0
        assert "edited" not in panel.inner_text()
        assert "decided by\nweather-permitted" in panel.inner_text()  # the signed name still shows
    finally:
        stop()


# ── Catalog tab ──────────────────────────────────────────────────────────────


def test_the_catalog_tab_shows_the_approved_tools(page: Any, denied: pathlib.Path) -> None:
    catalog = json.loads((denied / "catalog.json").read_text())
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-catalog").click()
        panel = page.get_by_test_id("catalog")
        sync_api.expect(panel).to_contain_text("matches the catalog cMCP signed it loaded")
        text = panel.inner_text()
        hashes = panel.locator("[data-hash]").evaluate_all("els => els.map((e) => e.dataset.hash)")
        for entry in catalog:
            assert entry["tool_name"] in text and entry["definition_hash"] in hashes
            assert entry["approved_by"] in text
        weather = next(e for e in catalog if e["tool_name"] == "weather.get")
        assert weather["approved_definition"]["description"] in text
        assert "1 allow" in text  # weather.get, called once
        assert "plain HTTP: no TLS, so nothing is pinned" in text and "undefined" not in text
    finally:
        stop()
    assert page.problems == []


def test_an_edited_catalog_copy_is_never_shown(page: Any, denied: pathlib.Path) -> None:
    catalog = json.loads((denied / "catalog.json").read_text())
    catalog[0]["approved_by"] = "someone-else"
    (denied / "catalog.json").write_text(json.dumps(catalog))
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-catalog").click()
        panel = page.get_by_test_id("catalog")
        sync_api.expect(panel).to_contain_text("matches no catalog cMCP stated, so it is not shown")
        assert "someone-else" not in panel.inner_text()
    finally:
        stop()


# ── cMCP audit tab ───────────────────────────────────────────────────────────


def test_the_audit_tab_checks_cmcps_chain_and_claim(page: Any, denied: pathlib.Path) -> None:
    assert (denied / "cmcp-trace-claim.json").is_file() and (denied / "cmcp-audit.db").is_file()
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-audit").click()
        panel = page.get_by_test_id("audit")
        sync_api.expect(panel).to_contain_text("signed by the key it names")
        text = panel.inner_text()
        for check in ("audit chain", "policy bundle", "tool catalog", "platform", "calls"):
            assert f"{check}\nagrees:" in text, check
        assert "DOES NOT AGREE" not in text
        assert "(closed, claimed)" in text and "all 4 entries recompute and link" in text
        assert "weather.get: allow" in text and "policy weather-permitted" in text
        assert "admin.delete: deny" in text and "policy none" in text
        assert panel.get_by_role("button", name="its block").count() == 2
    finally:
        stop()
    assert page.problems == []


def test_a_crashed_cmcp_leaves_its_chain_and_says_there_is_no_claim(page: Any,
                                                                   setup: dict[str, Any]) -> None:
    """cMCP is killed mid-run (only this run's: its config path is unique)."""
    directory = _go(setup, [["tool", "weather.get", WEATHER],
                            ["shell", 'pkill -KILL -f "$AGENTRUST_RUN_DIR/cmcp-config.yaml"'],
                            ["sleep", 1]], model=False).directory
    assert not (directory / "cmcp-trace-claim.json").exists()
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("tab-audit").click()
        panel = page.get_by_test_id("audit")
        sync_api.expect(panel).to_contain_text("cMCP did not close its session")
        text = panel.inner_text()
        assert "nothing signs it as complete" in text and "(not closed)" in text
        assert "weather.get: allow" in text  # the entry written before the crash survived
        assert "BROKEN" not in text
    finally:
        stop()


# ── Manifest tab ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("version", ["0.2", "0.1"])
def test_the_manifest_tab_checks_the_manifest_cmcp_bound(page: Any, setup: dict[str, Any],
                                                         version: str) -> None:
    from tests import tool_server

    manifest = tool_server.add_agent_manifest(setup["cmcp_config"], version)
    directory = _go(setup, [["tool", "weather.get", WEATHER]], model=False).directory
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("tab-manifest").click()
        panel = page.get_by_test_id("manifest")
        sync_api.expect(panel).to_contain_text("What it declares (signed)")
        text = panel.inner_text()
        assert "the exact bytes cMCP bound" in text
        assert ("COSE_Sign1" if version == "0.2"
                else "json (v0.1 signature)") in text
        assert "verifies here: Ed25519, by a key in the kept trust anchor" in text
        for check in ("issuer", "policy bundle", "tool catalog", "in force", "TRACE claim"):
            assert f"{check}\nagrees:" in text, check
        assert "DOES NOT" not in text
        assert manifest["manifest_id"] in text and tool_server.MANIFEST_AGENT in text
    finally:
        stop()
    assert page.problems == []


def test_a_changed_manifest_copy_is_not_shown(page: Any, setup: dict[str, Any]) -> None:
    from tests import tool_server

    tool_server.add_agent_manifest(setup["cmcp_config"], "0.1")
    directory = _go(setup, [["tool", "weather.get", WEATHER]], model=False).directory
    kept = directory / "agent-manifest"
    kept.write_bytes(kept.read_bytes().replace(b"weather/dev", b"weather/prd"))
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("tab-manifest").click()
        panel = page.get_by_test_id("manifest")
        sync_api.expect(panel).to_contain_text(
            "matches no manifest cMCP stated, so it is not shown")
        assert "weather/prd" not in panel.inner_text()
    finally:
        stop()


def test_the_audit_tab_shows_what_the_claim_states(page: Any, denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        page.get_by_test_id("tab-audit").click()
        calls = page.get_by_test_id("claim-Calls")
        sync_api.expect(calls).to_contain_text("2 total: 1 allowed, 1 denied, 0 faulted")
        assert "in signed claim" in calls.inner_text()
        protection = page.get_by_test_id("claim-Protection").inner_text()
        assert "not enabled on this gateway" in protection and "not stale" in protection
        assert "none detected" in page.get_by_test_id("claim-Catalog").inner_text()
    finally:
        stop()
    assert page.problems == []


def test_a_changed_claim_establishes_nothing(page: Any, denied: pathlib.Path,
                                             tmp_path: pathlib.Path) -> None:
    copy = tmp_path / "changed" / denied.name
    shutil.copytree(denied, copy)
    claim = json.loads((copy / "cmcp-trace-claim.json").read_text())
    claim["gateway"]["call_summary"]["tool_calls_denied"] = 0
    (copy / "cmcp-trace-claim.json").write_text(json.dumps(claim))
    url, stop = serve(create_app(copy.parent))
    try:
        _open_run(page, url, copy.name)
        _status(page)
        page.get_by_test_id("tab-audit").click()
        panel = page.get_by_test_id("audit")
        sync_api.expect(panel).to_contain_text("its signature does not verify")
        calls = page.get_by_test_id("claim-Calls").inner_text()
        assert "did not verify: not established" in calls
        assert "in signed claim" not in panel.inner_text()
    finally:
        stop()


# ── Layout, run list and resizable boxes ─────────────────────────────────────


def test_the_tab_bar_stays_one_line_on_a_laptop_screen(browser: Any,
                                                       denied: pathlib.Path) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        for tab in ("steps", "incidents", "policies", "manifest"):
            page.get_by_test_id(f"tab-{tab}").click()
            tablist = page.get_by_role("tablist")
            bar = tablist.bounding_box()
            assert bar["height"] < 34, (tab, bar)  # one row of tabs, never wrapped
            # and none cut off
            assert tablist.evaluate("el => el.scrollWidth <= el.clientWidth"), tab
        page.get_by_test_id("tab-steps").click()
        toggle = page.get_by_label("heartbeats").bounding_box()
        panel = page.get_by_label("Block").bounding_box()
        assert toggle["x"] + toggle["width"] <= panel["x"]  # inside its own half
    finally:
        stop()
        page.close()


def test_long_values_wrap_inside_their_panel(page: Any, denied: pathlib.Path) -> None:
    url, stop = serve(create_app(denied.parent))
    try:
        _open_run(page, url, denied.name)
        _status(page)
        for tab in ("policies", "catalog", "audit"):
            page.get_by_test_id(f"tab-{tab}").click()
            panel = page.get_by_test_id(tab)
            sync_api.expect(panel).to_contain_text("sha256:")
            assert panel.evaluate("el => el.scrollWidth <= el.clientWidth"), tab
    finally:
        stop()


def test_cmcp_tabs_only_for_a_run_whose_contract_pins_cmcp(page: Any,
                                                          setup: dict[str, Any]) -> None:
    without = _go(setup, [["model", "fake-text"], ["exit", 3]], cmcp=False).directory
    url, stop = serve(create_app(without.parent))
    try:
        _open_run(page, url, without.name)
        _status(page)
        for tab in ("policies", "catalog", "audit", "manifest"):
            assert page.get_by_test_id(f"tab-{tab}").count() == 0, tab
        outcome = page.get_by_test_id("outcome")
        sync_api.expect(outcome).to_have_text("run failed")
    finally:
        stop()


def test_the_run_list_shows_what_was_checked_here(page: Any, setup: dict[str, Any]) -> None:
    _go(setup, [["model", "fake-text"]], cmcp=False)
    _go(setup, [["tool", "weather.get", WEATHER], ["tool", "admin.delete", {"id": "x"}]],
        model=False, scope={"tools": ["weather.get"]})
    url, stop = serve(create_app(setup["tmp"] / "runs"))
    try:
        page.goto(url + "/")
        statuses = page.get_by_test_id("run-status")
        sync_api.expect(statuses).to_have_count(2)
        checking = statuses.filter(has_text=re.compile("checking", re.IGNORECASE))
        sync_api.expect(checking).to_have_count(0, timeout=20000)
        texts = sorted(statuses.all_inner_texts())
        assert texts[0].startswith("Hard rule ") and texts[1].startswith("Worth knowing "), texts
        assert page.get_by_role("navigation", name="Runs").get_by_text("run completed").count() == 2
    finally:
        stop()
    assert page.problems == []


def test_the_divider_shares_the_height_and_is_remembered(page: Any, recorded: pathlib.Path) -> None:
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        _status(page)
        before = page.get_by_test_id("panel").bounding_box()["height"]
        bar = page.get_by_test_id("divider").bounding_box()
        page.mouse.move(bar["x"] + 50, bar["y"] + 2)
        page.mouse.down()
        page.mouse.move(bar["x"] + 50, bar["y"] - 120, steps=5)
        page.mouse.up()
        after = page.get_by_test_id("panel").bounding_box()["height"]
        assert 110 <= after - before <= 130, (before, after)
        page.wait_for_timeout(400)  # saved once it settles
        _open_run(page, url, recorded.name)
        _status(page)
        assert abs(page.get_by_test_id("panel").bounding_box()["height"] - after) < 2
    finally:
        stop()


def test_a_chosen_box_can_be_enlarged_to_show_all_its_text(page: Any,
                                                          recorded: pathlib.Path) -> None:
    url, stop = serve(create_app(recorded.parent))
    try:
        _open_run(page, url, recorded.name)
        _status(page)
        node = page.locator(".react-flow__node").filter(has_text="tool_call").first
        text = node.get_by_test_id("block-text").locator("div").nth(1)
        assert text.evaluate("el => getComputedStyle(el).textOverflow") == "ellipsis"
        corner = page.locator(".react-flow__resize-control.bottom.right")
        assert corner.count() == 0  # only on the chosen box
        node.click()
        sync_api.expect(corner).to_have_count(1)
        # The corner works but draws nothing: no marker on the box.
        assert corner.evaluate("el => [getComputedStyle(el).backgroundColor,"
                               " getComputedStyle(el).borderStyle, el.children.length]") == [
            "rgba(0, 0, 0, 0)", "none", 0]
        # Links stay drawn while the box is resized, never torn down and redrawn.
        page.evaluate("""() => { window.redrawn = 0;
            new MutationObserver((ms) => ms.forEach((m) => window.redrawn += m.removedNodes.length))
              .observe(document.querySelector('.react-flow__edges'), {childList: true}); }""")
        width = node.bounding_box()["width"]
        box = corner.bounding_box()
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        page.mouse.down()
        page.mouse.move(box["x"] + 150, box["y"] + 60, steps=8)
        page.mouse.up()
        assert page.evaluate("window.redrawn") == 0
        assert node.bounding_box()["width"] > width + 60
        # Drawn above its neighbours, which it may now overlap.
        z = page.locator(".react-flow__node").evaluate_all(
            "els => els.map(e => [e.textContent.includes('tool_call'),"
            " +getComputedStyle(e).zIndex])")
        assert max(zi for chosen, zi in z if chosen) > max(zi for chosen, zi in z if not chosen)
        assert text.evaluate("el => getComputedStyle(el).textOverflow") != "ellipsis"
        assert text.evaluate("el => el.scrollWidth <= el.clientWidth")
    finally:
        stop()
    assert page.problems == []


# ── Run names and the owner's label ──────────────────────────────────────────

PARIS = "What is the weather in Paris?"


def _named(setup: dict[str, Any], **names: str) -> pathlib.Path:
    from agentrust_runtime.run import run_agent
    from tests.test_wrapper import AGENT

    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"]])
    return run_agent({"requester": {"id": "workload:test"}}, setup["requester"], AGENT,
                     runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
                     **names).directory


def _titles(page: Any) -> tuple[str, str, str]:
    sync_api.expect(page.get_by_test_id("title-source")).not_to_have_text("", timeout=10000)
    return (page.get_by_test_id("run-title").inner_text(),
            page.get_by_test_id("title").inner_text(),
            page.get_by_test_id("title-source").inner_text())


def test_a_run_is_named_by_its_agent_and_checked_task(page: Any, setup: dict[str, Any]) -> None:
    directory = _named(setup, task=PARIS)
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("run-title")).to_have_text(f"agent: {PARIS}",
                                                                       timeout=10000)
        _, title, source = _titles(page)
        assert title == f"agent: {PARIS}"
        assert source.startswith("task and command, matching the record")
        assert directory.name in source
    finally:
        stop()
    assert page.problems == []


def test_a_signed_name_comes_before_the_task(page: Any, setup: dict[str, Any]) -> None:
    directory = _named(setup, task=PARIS, name="Paris trip")
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("title")).to_have_text("Paris trip", timeout=10000)
        assert page.get_by_test_id("title-source").inner_text().startswith("signed in the contract")
    finally:
        stop()


def test_a_kept_task_that_does_not_match_is_not_shown(page: Any, setup: dict[str, Any]) -> None:
    directory = _named(setup, task=PARIS)
    kept = json.loads((directory / "task.json").read_text())
    (directory / "task.json").write_text(json.dumps({**kept, "statement": "Something else"}))
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("title")).to_have_text("agent", timeout=10000)
        assert "Something else" not in page.locator("body").inner_text()
    finally:
        stop()


def test_a_run_that_fails_verification_gets_no_name(page: Any, setup: dict[str, Any]) -> None:
    directory = _named(setup, task=PARIS, name="Paris trip")
    bundle = json.loads((directory / "bundle.json").read_text())
    bundle["contract"]["name"] = "Forged name"  # breaks the contract's signature
    (directory / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        assert _status(page)[0] == "failed"
        sync_api.expect(page.get_by_test_id("run-status")).to_have_text("Verification failed",
                                                                        timeout=10000)
        assert "Forged name" not in page.locator("body").inner_text()
    finally:
        stop()


def test_a_run_can_be_renamed_and_the_record_is_untouched(page: Any,
                                                         setup: dict[str, Any]) -> None:
    directory = _named(setup, task=PARIS)
    before = (directory / "bundle.json").read_bytes()
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("title")).to_have_text(f"agent: {PARIS}",
                                                                   timeout=10000)
        page.get_by_test_id("rename").click()
        page.get_by_test_id("rename-input").fill("My Paris check")
        page.get_by_test_id("rename-input").press("Enter")
        sync_api.expect(page.get_by_test_id("title")).to_have_text("My Paris check", timeout=10000)
        sync_api.expect(page.get_by_test_id("run-title")).to_have_text("My Paris check")
        source = page.get_by_test_id("title-source").inner_text()
        assert source.startswith(f"your label, not part of the record · record: agent: {PARIS}")
        assert json.loads((directory / "label.json").read_text()) == {"label": "My Paris check"}
        assert (directory / "bundle.json").read_bytes() == before
        # Escape leaves it as it was; an empty label removes it.
        page.get_by_test_id("rename").click()
        page.get_by_test_id("rename-input").fill("ignored")
        page.get_by_test_id("rename-input").press("Escape")
        sync_api.expect(page.get_by_test_id("title")).to_have_text("My Paris check")
        page.get_by_test_id("rename").click()
        page.get_by_test_id("rename-input").fill("")
        page.get_by_test_id("rename-input").press("Enter")
        sync_api.expect(page.get_by_test_id("title")).to_have_text(f"agent: {PARIS}",
                                                                   timeout=10000)
        assert not (directory / "label.json").exists()
    finally:
        stop()
    assert page.problems == []


def test_a_bundle_opened_from_disk_shows_its_signed_name_and_no_rename(
        page: Any, setup: dict[str, Any], tmp_path: pathlib.Path) -> None:
    directory = _named(setup, task=PARIS, name="Paris trip")
    page.goto((STATIC / "index.html").as_uri())
    page.get_by_test_id("open-bundle").set_input_files(str(directory / "bundle.json"))
    sync_api.expect(page.get_by_test_id("title")).to_have_text("Paris trip", timeout=10000)
    assert page.get_by_test_id("rename").count() == 0
    assert PARIS not in page.locator("body").inner_text()  # the task text stays on the machine


def test_the_contract_and_the_start_show_the_name_task_and_command(page: Any,
                                                                  setup: dict[str, Any]) -> None:
    directory = _named(setup, task=PARIS, name="Paris trip")
    url, stop = serve(create_app(directory.parent))
    try:
        _open_run(page, url, directory.name)
        _status(page)
        page.get_by_test_id("tab-contract").click()
        contract = page.get_by_test_id("contract")
        sync_api.expect(contract).to_contain_text(PARIS, timeout=10000)  # once checked
        text = contract.inner_text()
        assert "Paris trip" in text and "not in the record" not in text
        page.get_by_test_id("details").click()
        did = _what_it_did(page, "run_start")
        assert PARIS in did and "agent.py" in did and "not kept" not in did
    finally:
        stop()
    assert page.problems == []


def test_switching_runs_goes_from_one_drawn_run_to_the_next(page: Any,
                                                           setup: dict[str, Any]) -> None:
    """No blank, no "Verifying" and no graph jumping into place: the run on
    screen stays until the next one is verified and drawn."""
    first = _named(setup, task=PARIS, name="First run")
    second = _named(setup, task=PARIS, name="Second run")
    url, stop = serve(create_app(first.parent))
    try:
        _open_run(page, url, first.name)
        _status(page, first.name)
        sync_api.expect(page.get_by_test_id("run-view").locator(".react-flow__node-block").first
                        ).to_be_visible()
        page.evaluate("""() => { window.seen = []; const t0 = performance.now();
          const tick = () => {
            const v = document.querySelector('[data-testid=run-view]');
            const graph = v?.querySelector('.react-flow__node-block')
              ? v.querySelector('[data-testid=title]').innerText + ' @ '
                + v.querySelector('.react-flow__viewport').style.transform
              : 'no graph: '
                + (v?.innerText ?? document.querySelector('main').innerText).slice(0, 60);
            if (window.seen.at(-1) !== graph) window.seen.push(graph);
            if (performance.now() - t0 < 2500) requestAnimationFrame(tick); };
          requestAnimationFrame(tick); }""")
        page.get_by_role("button", name=re.compile(second.name)).click()
        page.wait_for_timeout(2700)
        seen = page.evaluate("window.seen")
        assert len(seen) == 2, seen
        assert seen[0].startswith("First run @ ") and seen[1].startswith("Second run @ ")
        assert page.get_by_test_id("run-view-loading").count() == 0
    finally:
        stop()
    assert page.problems == []


def test_a_live_run_is_named_and_its_details_grow_with_it(page: Any, setup: dict[str, Any],
                                                         tmp_path: pathlib.Path) -> None:
    """Replays a named run's files as they were written: the list names it while
    it runs, and Details reads only what was kept since its last read."""
    done = _named(setup, task=PARIS)
    live = tmp_path / "live" / done.name
    (live / "blocks").mkdir(parents=True)
    (live / "content").mkdir()
    for name in ("contract.json", "task.json", "commitment.key"):
        shutil.copy(done / name, live / name)
    blocks = {p.name: p.read_text().splitlines(keepends=True)
              for p in (done / "blocks").glob("*.jsonl")}
    content = {p.name: p.read_text() for p in (done / "content").glob("*.jsonl")}
    for name, lines in blocks.items():
        (live / "blocks" / name).write_text("".join(lines[:1]))
    shutil.copy(done / "content" / "wrapper.jsonl", live / "content" / "wrapper.jsonl")
    url, stop = serve(create_app(live.parent, poll=0.1))
    asked: list[str] = []
    page.on("request",
            lambda r: "/content" in r.url and "edge=" not in r.url and asked.append(r.url))
    try:
        page.goto(url + "/")
        title = page.get_by_test_id("run-title")
        sync_api.expect(title).to_have_text(f"agent: {PARIS}", timeout=10000)  # named while live
        assert page.get_by_test_id("run-status").inner_text() == "Live"
        _open_run(page, url, live.name)
        page.get_by_test_id("details").click()
        sync_api.expect(page.get_by_test_id("details-note")).to_be_visible()
        for name, lines in blocks.items():
            with (live / "blocks" / name).open("a") as handle:
                handle.write("".join(lines[1:]))
        for name, text in content.items():
            if name != "wrapper.jsonl":
                (live / "content" / name).write_text(text)
        steps = page.get_by_test_id("steps")
        sync_api.expect(steps).to_contain_text("model", timeout=10000)
        sync_api.expect(page.get_by_test_id("details-note")).to_contain_text("kept values match",
                                                                            timeout=10000)
        did = _what_it_did(page, "model_call")
        assert "answered" in did and "not kept" not in did
        assert len(asked) >= 2 and all("after=" in u for u in asked[1:])  # only what is new
        # Local time, with a zone, the same in the panel and in Details.
        page.get_by_test_id("detail").get_by_test_id("proof").locator("summary").click()
        observed = page.get_by_test_id("detail").locator("dd").nth(3).inner_text()
        assert re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} \S+ \(", observed), observed
        assert observed.split(" (")[0] in did
    finally:
        stop()
    assert page.problems == []


# ── Linked runs ──────────────────────────────────────────────────────────────

from tests.test_delegation import AGENTS, delegation_cmcp_setup  # noqa: E402
from tests.test_delegation import hosted as hosted  # noqa: E402,F401 - the fixture


def test_a_delegated_run_sits_under_its_parent_and_the_group_verifies(
        page: Any, hosted: dict[str, Any]) -> None:  # noqa: F811 - the fixture above
    import sys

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
        nav = page.get_by_role("navigation", name="Runs")
        rows = nav.get_by_test_id("run-row")
        # Sub-runs start collapsed under their run, behind its ">" toggle.
        sync_api.expect(rows).to_have_count(1, timeout=10000)
        assert "1 sub-run" in rows.nth(0).inner_text()
        toggle = rows.nth(0).get_by_test_id("expand")
        assert toggle.get_attribute("aria-expanded") == "false"
        toggle.click()
        # The parent first, the child under it, indented.
        sync_api.expect(rows).to_have_count(2)
        assert toggle.get_attribute("aria-expanded") == "true"
        assert rows.nth(0).get_attribute("data-depth") == "0"
        assert rows.nth(1).get_attribute("data-depth") == "1"
        assert child.name in rows.nth(1).inner_text()
        toggle.click()
        sync_api.expect(rows).to_have_count(1)
        toggle.click()
        rows.nth(1).get_by_role("button").click()
        # A run in a group opens on the whole group: each agent its own band.
        group = page.get_by_test_id("group-view")
        sync_api.expect(group.get_by_test_id("group-verdict")).to_contain_text(
            "group verified", timeout=10000)
        agents = group.get_by_test_id("agents").inner_text()
        assert "workload:parent" in agents and "worker" in agents
        lanes = group.get_by_test_id("lane-label").all_inner_texts()
        assert any("workload:parent" in lane and "ca2a" in lane for lane in lanes)
        assert any("worker" in lane and "wrapper" in lane for lane in lanes)
        # Every flow between the two agents is a labelled line: cMCP's call hands
        # the task on (same arguments), the delegation names the child (signed),
        # the child's end comes back (signed) and its answer is the call's result.
        # Each line in its flow's colour, its words hidden until a box is looked
        # at, or all of them with the legend's option.
        assert group.locator("g.react-flow__edge text").all_text_contents() == []
        # The legend starts folded (it would cover boxes) and opens on a click.
        assert group.get_by_test_id("legend").count() == 0
        group.get_by_test_id("legend-open").click()
        group.get_by_test_id("all-labels").check()
        drawn = group.locator("g.react-flow__edge text").all_text_contents()
        for label in ("hands to another agent", "handed over", "handed back", "answer returned",
                      "result", "outcome"):
            assert label in drawn, (label, drawn)
        group.get_by_test_id("all-labels").uncheck()
        # Clicking the open legend's header folds it again.
        group.get_by_test_id("legend-close").click()
        assert group.get_by_test_id("legend").count() == 0
        assert group.get_by_test_id("legend-open").is_visible()
        steps = group.get_by_test_id("group-steps")
        # Hand-overs name the agents; with Details, what each was asked.
        sync_api.expect(steps).to_contain_text("handed a task to worker")
        sync_api.expect(steps).to_contain_text("worker ended: completed")
        group.get_by_test_id("details").click()
        sync_api.expect(group.get_by_test_id("details-note")).to_be_visible()
        sync_api.expect(steps).to_contain_text(
            "started, delegated by workload:parent; asked: count the stars", timeout=10000)
        cursor = page.get_by_test_id("show-run").evaluate("e => getComputedStyle(e).cursor")
        assert cursor == "pointer"
        steps.get_by_text("started, delegated by workload:parent").hover()
        sync_api.expect(page.get_by_test_id("info-box")).to_contain_text("worker: run_start")
        steps.get_by_text("started, delegated by workload:parent").click()
        # The block as signed: the link drawn to the parent's delegation is not in it.
        group.get_by_test_id("detail").get_by_test_id("proof").locator("summary").click()
        detail = group.get_by_test_id("detail").inner_text()
        assert re.search(r"parents\s+none", detail), detail
        page.get_by_test_id("show-run").click()
        _status(page, child.name)
        # Choosing a run in the list opens its whole group again.
        rows.nth(1).get_by_role("button").click()
        sync_api.expect(page.get_by_test_id("group-view")).to_be_visible()
        page.get_by_test_id("show-run").click()
        # The run's graph, laid out while the group covered it, is drawn at its
        # real size once shown (it was blank when hidden with display: none).
        box = page.get_by_test_id("run-view").locator(".react-flow__node").first.bounding_box()
        assert box is not None and box["width"] > 100 and box["height"] > 20, box
        linked = page.get_by_test_id("run-view").get_by_test_id("linked-runs")
        sync_api.expect(linked.get_by_test_id("group-status")).to_have_text(
            "group verified: 2 linked runs agree", timeout=10000)
        assert "Delegated by" in linked.inner_text()
        linked.get_by_test_id("linked-run").click()  # back to the parent
        _status(page, parent.directory.name)
        linked = page.get_by_test_id("run-view").get_by_test_id("linked-runs")
        sync_api.expect(linked).to_contain_text("Delegated to", timeout=10000)
        page.get_by_test_id("steps").get_by_text("handed a task to worker").click()
        page.get_by_test_id("detail").get_by_test_id("proof").locator("summary").click()
        assert "child_run" in page.get_by_test_id("detail").inner_text()
    finally:
        stop()
    assert page.problems == []


def test_a_link_opens_its_run(page: Any, setup: dict[str, Any]) -> None:
    """`#run=NAME`, as `agentrust <agent>` opens the page: that run, no click needed."""
    first = _go(setup, [["model", "fake-text"]]).directory
    second = _go(setup, [["model", "fake-text"]]).directory
    url, stop = serve(create_app(first.parent, poll=0.1))
    try:
        page.goto(f"{url}/#run={second.name}")
        assert _status(page, second.name)[0] == "info"  # verified; first_touch.model
        page.evaluate(f"location.hash = '#run={first.name}'")  # a later link switches to its run
        assert _status(page, first.name)[0] == "info"
        page.goto(f"{url}/?fresh#run=no-such-run")  # a new page: a run that is not there
        sync_api.expect(page.get_by_test_id("home-missing")).to_contain_text("no-such-run")
        assert page.get_by_test_id("run-view").count() == 0
    finally:
        stop()
    # Only the lookup of the run that is not there fails.
    assert [p for p in page.problems if "404" not in p] == []


def test_what_a_watched_agent_did_is_shown(page: Any, tmp_path: pathlib.Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """The run's "On this machine" panel: the programs, by process; the files,
    by place, a private read flagged and system reads folded; the network."""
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
                      "open('made.txt', 'w').write('x')\n"
                      "subprocess.run(['/bin/echo', 'hello'], check=True)\n")
    result = run_agent({"requester": {"id": "workload:test"},
                        "task": {"statement_commitment": "sha256:" + "1" * 64}},
                       Ed25519PrivateKey.generate(), [sys.executable, "-I", str(script)],
                       runs_dir=tmp_path / "runs", watch=Watch(work))
    url, stop = serve(create_app(result.directory.parent, poll=0.1))
    try:
        page.goto(f"{url}/#run={result.directory.name}")
        _status(page, result.directory.name)
        page.get_by_test_id("machine-open").click()
        panel = page.get_by_test_id("machine-panel")
        sync_api.expect(page.get_by_test_id("machine-watched")).to_contain_text(str(work.resolve()))
        programs = page.get_by_test_id("machine-programs")
        sync_api.expect(programs).to_contain_text("/usr/bin/echo")
        sync_api.expect(programs).to_contain_text("hello")  # its arguments
        page.get_by_test_id("machine-tab-files").click()
        places = page.get_by_test_id("machine-place")
        assert places.first.get_attribute("data-place") == "private"
        sync_api.expect(places.first).to_contain_text(str(home.resolve() / ".ssh" / "id_test"))
        sync_api.expect(places.first.get_by_test_id("machine-flag")).to_have_text("private read")
        work_place = page.locator("[data-testid=machine-place][data-place=work]")
        sync_api.expect(work_place).to_contain_text("made.txt")
        system = page.locator("[data-testid=machine-place][data-place=system]")
        assert system.get_by_test_id("machine-entry").count() == 0  # folded until opened
        system.get_by_role("button").click()
        assert system.get_by_test_id("machine-entry").count() > 0
        page.get_by_test_id("machine-tab-network").click()
        sync_api.expect(page.get_by_test_id("machine-network")).to_be_visible()
        page.keyboard.press("Escape")
        sync_api.expect(panel).to_have_count(0)
    finally:
        stop()
    assert page.problems == []


def test_which_action_a_program_ran_for_is_shown(page: Any, setup: dict[str, Any],
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """Under approvals, the program that ran the approved Bash command is shown as
    a tool run for it, and a tool run no action asked for is flagged."""
    from agentrust_runtime.watch import unavailable
    from tests.fake_model import BASH
    from tests.test_programs import _agent_run

    if unavailable() is not None:
        pytest.skip(str(unavailable()))
    result, _ = _agent_run(setup, monkeypatch, True, also="touch extra")
    url, stop = serve(create_app(result.directory.parent, poll=0.1))
    try:
        page.goto(f"{url}/#run={result.directory.name}")
        _status(page, result.directory.name)
        page.get_by_test_id("machine-open").click()
        programs = page.get_by_test_id("machine-programs")
        sync_api.expect(programs.get_by_test_id("machine-tool-run")).to_have_count(2)
        sync_api.expect(programs.get_by_test_id("machine-ran-for")).to_have_text(
            f"ran for Bash: {BASH}")
        sync_api.expect(programs.get_by_test_id("machine-flag")).to_have_text(
            "no approved action asked for this")
        # Any program can become a rule: here the one that ran the approved command.
        programs.get_by_test_id("machine-ran-for").locator("xpath=..") \
            .get_by_test_id("machine-rule").first.click()
        picker = page.get_by_test_id("rule-picker")
        sync_api.expect(picker.get_by_test_id("rule-choices")).to_contain_text(f"command {BASH}")
        sync_api.expect(picker.get_by_test_id("rule-choices")).to_contain_text("program ")
        picker.get_by_test_id("rule-close").click()
        sync_api.expect(picker).to_be_hidden()
    finally:
        stop()


def test_the_rules_file_is_edited_from_the_page(page: Any, tmp_path: pathlib.Path) -> None:
    from agentrust_runtime import controls

    (tmp_path / "runs").mkdir()
    path = tmp_path / "cfg" / controls.FILE
    url, stop = serve(create_app(tmp_path / "runs", controls=path))
    try:
        page.goto(url + "/")
        page.get_by_test_id("controls-open").click()
        panel = page.get_by_test_id("controls-panel")
        sync_api.expect(panel.get_by_test_id("controls-path")).to_contain_text("not made yet")
        text = panel.get_by_test_id("controls-text")
        sync_api.expect(text).to_have_value(controls.TEMPLATE)
        # A rule with a problem is shown, not saved; its line is selected on a click.
        text.fill(controls.TEMPLATE + "- restirct tool WebSearch\n")
        panel.get_by_test_id("controls-save").click()
        problems = panel.get_by_test_id("controls-problems")
        line = len(controls.TEMPLATE.splitlines()) + 1
        sync_api.expect(problems).to_contain_text(f"line {line}: not a rule")
        assert not path.exists()
        problems.get_by_role("button", name=f"line {line}").click()
        selected = page.evaluate("() => { const t = document.querySelector("
                                 "'[data-testid=controls-text]');"
                                 " return t.value.slice(t.selectionStart, t.selectionEnd); }")
        assert selected == "- restirct tool WebSearch"
        text.fill(controls.TEMPLATE + "- restrict tool WebSearch: no web\n")
        panel.get_by_test_id("controls-save").click()
        sync_api.expect(panel.get_by_test_id("controls-saved")).to_be_visible()
        sync_api.expect(panel.get_by_test_id("controls-sections")).to_contain_text(
            "All agents: 1 restrict, 0 prefer")
        assert controls.for_agent(path.read_text(), "x").restrict[0].pattern == "WebSearch"
        # Saved again, against the version the first save gave.
        text.fill(controls.TEMPLATE + "- restrict tool WebSearch: no web\n- prefer: be brief\n")
        panel.get_by_test_id("controls-save").click()
        sync_api.expect(panel.get_by_test_id("controls-sections")).to_contain_text("1 prefer")
        assert path.read_text().endswith("- prefer: be brief\n")
        # Changed on disk meanwhile: the save is refused, the file kept.
        path.write_text(path.read_text() + "- prefer: from elsewhere\n")
        text.fill(controls.TEMPLATE)
        panel.get_by_test_id("controls-save").click()
        sync_api.expect(panel.get_by_test_id("controls-error")).to_contain_text("changed since")
        assert path.read_text().endswith("- prefer: from elsewhere\n")
        page.once("dialog", lambda d: d.accept())
        panel.get_by_test_id("controls-reload").click()
        sync_api.expect(text).to_have_value(re.compile("from elsewhere"))
        panel.get_by_test_id("controls-close").click()
        sync_api.expect(panel).to_be_hidden()
        # Only the two refusals this test made, which the browser logs as such.
        assert [p for p in page.problems if not re.search(r"status of (400|409)\b", p)] == []
        assert len(page.problems) == 2
    finally:
        stop()


def test_a_refusal_by_the_rules_and_a_rule_made_from_the_page(page: Any, setup: dict[str, Any],
                                                              tmp_path: pathlib.Path) -> None:
    """A real run whose action the controls refused: the step says so and which
    rule, the Agents panel lists the rules, and Add to controls writes a new rule."""
    from agentrust_runtime import controls
    from tests.test_controls_run import _rules, _run

    result = _run(setup, [["loop", "fake-agent"]],
                  _rules("- restrict tool weather.get: no weather today\n"))
    assert result.exit_code == 0
    path = tmp_path / "cfg" / controls.FILE
    url, stop = serve(create_app(result.directory.parent, controls=path))
    try:
        page.goto(f"{url}/#run={result.directory.name}")
        _status(page, result.directory.name)
        steps = page.get_by_test_id("steps")
        refusal = steps.locator("li", has_text="refused by your controls: weather_get (rule 0)")
        sync_api.expect(refusal).to_have_count(1)
        refusal.click()  # before Details, which words the steps from their content
        page.get_by_test_id("details").click()
        sync_api.expect(steps.locator("li", has_text="refused by your controls: weather_get(")
                        ).to_have_count(1)
        detail = page.get_by_test_id("what-it-did")
        sync_api.expect(detail).to_contain_text("0: tool weather.get (no weather today)")
        sync_api.expect(detail).to_contain_text("the rules you keep for this agent")
        # The Agents panel lists the rules, and how many it refused.
        page.get_by_test_id("agents-open").click()
        rules = page.get_by_test_id("agent-rules")
        sync_api.expect(rules).to_contain_text(
            "weather.get (no weather today, as kept; not signed)")
        sync_api.expect(rules).to_contain_text("refused in this run")
        page.get_by_test_id("agents-close").click()
        # A rule from the first model call: its action, restricted, for this agent only.
        steps.locator("li", has_text="weather_get").first.click()
        page.get_by_test_id("rule-open").click()
        picker = page.get_by_test_id("rule-picker")
        picker.get_by_test_id("rule-item").select_option(index=0)
        sync_api.expect(picker.get_by_test_id("rule-choices")).to_contain_text(
            "tool weather_get (would have caught 1 in this run)")
        picker.get_by_test_id("rule-reason").fill("ask a person")
        agent = picker.get_by_test_id("rule-section").input_value()
        sync_api.expect(picker.get_by_test_id("rule-line")).to_have_text(
            "- restrict tool weather_get: ask a person")
        picker.get_by_test_id("rule-add").click()
        sync_api.expect(picker.get_by_test_id("rule-result")).to_contain_text(
            f"Added to {agent} in controls.md")
        sections, _ = controls.parse(path.read_text())
        assert [r.pattern for r in sections[agent].restrict] == ["weather_get"]
        assert controls.SHARED not in sections or not sections[controls.SHARED].restrict
        picker.get_by_test_id("rule-add").click()
        sync_api.expect(picker.get_by_test_id("rule-result")).to_contain_text("Already in")
        picker.get_by_test_id("rule-close").click()
        # The whole run, as a preference for every agent.
        page.get_by_test_id("run-rule-open").click()
        picker = page.get_by_test_id("rule-picker")
        sync_api.expect(picker.get_by_test_id("rule-choices")).to_contain_text(
            "the tool weather_get, which this run asked for")
        picker.get_by_test_id("rule-prefer").check()
        picker.get_by_test_id("rule-text").fill("Answer from what you know first.")
        picker.get_by_test_id("rule-section").select_option("All agents")
        picker.get_by_test_id("rule-add").click()
        sync_api.expect(picker.get_by_test_id("rule-result")).to_contain_text("Added to All agents")
        assert controls.for_agent(path.read_text(), "anyone").prefer == (
            "Answer from what you know first.",)
        assert page.problems == []
    finally:
        stop()


def test_a_held_call_is_allowed_from_the_page(page: Any, tmp_path: pathlib.Path) -> None:
    """A watched run reads a file a rule restricts: the call waits, held, in the
    steps; Allow lets it through, and the machine view says so."""
    import subprocess
    import sys

    from agentrust_runtime.watch import unavailable
    from tests.test_watch import READ_KEY, TEMPLATE, _agent

    if unavailable() is not None:
        pytest.skip(str(unavailable()))
    home, work = tmp_path / "home", tmp_path / "home" / "project"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_test").write_text("secret")
    work.mkdir()
    runs = tmp_path / "runs"
    runs.mkdir()
    # Its own process: a run handles signals, which only a main thread may.
    script = f"""
import pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from agentrust_runtime import controls
from agentrust_runtime.run import run_agent
from agentrust_runtime.watch import Watch
run_agent({TEMPLATE!r}, Ed25519PrivateKey.generate(),
          {_agent(tmp_path, READ_KEY)!r}, runs_dir=pathlib.Path({str(runs)!r}),
          model_upstream="http://127.0.0.1:9", watch=Watch(pathlib.Path.cwd(), hold_seconds=60),
          controls=controls.for_agent("## All agents\\n- restrict path `~/.ssh/*`: keys\\n", "x"))
"""
    runner = subprocess.Popen([sys.executable, "-c", script], cwd=work,
                              env={**os.environ, "HOME": str(home)})
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("run-waiting")).to_have_text("Needs you 1",
                                                                       timeout=20000)
        # The home page says it is a held call, answered in the run.
        sync_api.expect(page.get_by_test_id("home-ask-word")).to_have_text("Held:")
        assert page.get_by_test_id("home-ask-allow").count() == 0
        page.get_by_test_id("run-waiting").click()
        ask = page.get_by_test_id("ask")
        sync_api.expect(ask.get_by_test_id("ask-held")).to_contain_text(
            f"read {home.resolve()}/.ssh/id_test", timeout=10000)
        # The graph and the list view offer what the steps do: Allow, Deny.
        box = page.get_by_test_id("graph-ask")
        sync_api.expect(box).to_have_attribute("data-kind", "held")
        assert [box.get_by_test_id(f"graph-ask-{x}").count()
                for x in ("allow", "deny", "explore")] == [1, 1, 0]
        ask.get_by_test_id("ask-held").click()
        sync_api.expect(page.get_by_test_id("held-detail")).to_contain_text(
            "Rule 0: files matching `~/.ssh/*` (keys)")
        page.get_by_test_id("view-list").click()
        card = page.get_by_test_id("list-ask")
        sync_api.expect(card).to_have_attribute("data-kind", "held")
        sync_api.expect(card.get_by_test_id("list-ask-word")).to_have_text("Held:")
        assert card.get_by_test_id("list-ask-explore").count() == 0
        card.get_by_test_id("list-ask-allow").click()
        assert runner.wait(60) == 0
        assert (work / "result.txt").read_text() == "read"
        [run] = runs.iterdir()
        page.goto(f"{url}/#run={run.name}")
        _status(page, run.name)
        page.get_by_test_id("machine-open").click()
        page.get_by_test_id("machine-tab-files").click()
        sync_api.expect(page.get_by_test_id("machine-held")).to_have_text("allowed: by you, rule 0")
        assert page.problems == []
    finally:
        stop()
        if runner.poll() is None:
            runner.kill()


def test_a_browser_not_signed_in_is_read_only(browser: Any, tmp_path: pathlib.Path) -> None:
    """Without signing in the page shows the runs and says it is read only; a
    save is refused with how to sign in; once signed in, the notice is gone."""
    from agentrust_runtime import controls
    from tests.conftest import SIGN_INS

    (tmp_path / "runs").mkdir()
    url, stop = serve(create_app(tmp_path / "runs", controls=tmp_path / "cfg" / controls.FILE))
    context = browser.new_context()
    try:
        page = context.new_page()
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("signed-out")).to_contain_text("agentrust open")
        page.get_by_test_id("controls-open").click()
        panel = page.get_by_test_id("controls-panel")
        text = panel.get_by_test_id("controls-text")
        sync_api.expect(text).to_have_value(controls.TEMPLATE)  # loaded before it is changed
        text.fill(controls.TEMPLATE + "- restrict tool WebSearch\n")
        panel.get_by_test_id("controls-save").click()
        sync_api.expect(panel).to_contain_text("sign in first")
        assert not (tmp_path / "cfg" / controls.FILE).exists()
        page.goto(f"{url}/login?code={SIGN_INS[url].code()}")
        sync_api.expect(page.get_by_role("navigation", name="Runs")).to_be_visible()
        sync_api.expect(page.get_by_test_id("signed-out")).to_have_count(0)
    finally:
        context.close()
        stop()
