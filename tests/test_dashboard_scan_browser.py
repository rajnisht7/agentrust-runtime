"""Scanning a run in the dashboard: whether anything in it changed since it was
recorded, and where, found by this page's verifier (TypeScript) and the
service's (Python), which must agree; a run changed on disk afterwards is found
at the block that was changed; when the two disagree, it says so."""

from __future__ import annotations

import json
import pathlib
import shutil
import time
from typing import Any

import httpx
from playwright import sync_api

from agentrust_runtime.dashboard import create_app
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run, _status
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_dashboard_browser import recorded as recorded  # noqa: F401 - a fixture


def _copy(recorded: pathlib.Path, tmp_path: pathlib.Path) -> pathlib.Path:  # noqa: F811
    runs = tmp_path / "changed"
    runs.mkdir()
    return pathlib.Path(shutil.copytree(recorded, runs / recorded.name))


def _scan(page: Any) -> Any:
    page.get_by_test_id("scan-open").click()
    report = page.get_by_test_id("scan-report")
    sync_api.expect(report.get_by_test_id("scan-verifiers")).not_to_have_attribute(
        "data-agreement", "unknown", timeout=20000)
    return report


def _service_scan(url: str, name: str) -> dict[str, Any]:
    deadline = time.monotonic() + 20
    while True:
        found = next((r for r in httpx.get(f"{url}/api/runs").json() if r["name"] == name), {})
        if "scan" in found or time.monotonic() > deadline:
            return found.get("scan", {})
        time.sleep(0.2)


def test_an_untouched_run_scans_clean_by_both_verifiers(page: Any,
                                                        recorded: pathlib.Path) -> None:  # noqa: F811
    url, stop = serve(create_app(recorded.parent, poll=0.1))
    try:
        # Scanned by the service when it started, before anyone opened it.
        assert _service_scan(url, recorded.name) == {"classification": "verified", "codes": []}
        _open_run(page, url, recorded.name)
        report = _scan(page)
        sync_api.expect(report.get_by_test_id("scan-verdict")).to_have_text(
            "Nothing changed since it was recorded")
        sync_api.expect(report.get_by_test_id("scan-verifiers")).to_have_attribute(
            "data-agreement", "agree")
        assert report.get_by_test_id("scan-finding").count() == 0
        page.get_by_test_id("scan-close").click()
        sync_api.expect(report).to_have_count(0)
    finally:
        stop()
    assert page.problems == []


def test_a_block_changed_after_recording_is_found_where_it_is(
        page: Any, recorded: pathlib.Path, tmp_path: pathlib.Path) -> None:  # noqa: F811
    run = _copy(recorded, tmp_path)
    bundle = json.loads((run / "bundle.json").read_text())
    at = next(i for i, b in enumerate(bundle["blocks"])
              if b["edge"] == "cmcp" and b["kind"] == "tool_call")
    bundle["blocks"][at]["body"]["decision"] = "deny"  # as if the call had been refused
    (run / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(run.parent, poll=0.1))
    try:
        assert _service_scan(url, run.name) == {"classification": "rejected",
                                                "codes": ["signature_invalid"]}
        _open_run(page, url, run.name)
        assert _status(page, run.name)[0] == "failed"
        report = _scan(page)
        sync_api.expect(report.get_by_test_id("scan-verdict")).to_have_text(
            "Changed after it was recorded")
        finding = report.get_by_test_id("scan-finding")
        sync_api.expect(finding).to_have_count(1)
        sync_api.expect(finding).to_have_attribute("data-code", "signature_invalid")
        sync_api.expect(finding).to_contain_text(f"cmcp #{bundle['blocks'][at]['seq']} (tool_call)")
        sync_api.expect(finding).to_contain_text("changed after it was signed")
        # Both verifiers found the same, at the same block.
        sync_api.expect(report.get_by_test_id("scan-verifiers")).to_have_attribute(
            "data-agreement", "agree")
        served = httpx.get(f"{url}/api/runs/{run.name}/scan").json()["result"]
        assert [(f["code"], f["blocks"]) for f in served["findings"]] == [
            ("signature_invalid", [at])]
    finally:
        stop()


def test_a_block_taken_out_is_found(page: Any, recorded: pathlib.Path,
                                    tmp_path: pathlib.Path) -> None:  # noqa: F811
    run = _copy(recorded, tmp_path)
    bundle = json.loads((run / "bundle.json").read_text())
    cmcp = sorted((b for b in bundle["blocks"] if b["edge"] == "cmcp"), key=lambda b: b["seq"])
    gone = cmcp[0]  # the first, so the chain has a gap at #0
    bundle["blocks"] = [b for b in bundle["blocks"] if b is not gone]
    (run / "bundle.json").write_text(json.dumps(bundle))
    url, stop = serve(create_app(run.parent, poll=0.1))
    try:
        _open_run(page, url, run.name)
        report = _scan(page)
        sync_api.expect(report.get_by_test_id("scan-verdict")).to_have_text(
            "Changed after it was recorded")
        gap = report.locator('[data-testid="scan-finding"][data-code="chain_gap"]')
        sync_api.expect(gap).to_contain_text("cmcp: missing #0")
        sync_api.expect(report.get_by_test_id("scan-verifiers")).to_have_attribute(
            "data-agreement", "agree")
    finally:
        stop()


def test_a_run_with_no_end_yet_is_genuine_so_far(page: Any, recorded: pathlib.Path,
                                                 tmp_path: pathlib.Path) -> None:  # noqa: F811
    """As a live run looks: its blocks so far, no bundle, no run_end."""
    run = _copy(recorded, tmp_path)
    (run / "bundle.json").unlink()
    wrapper = run / "blocks" / "wrapper.jsonl"
    lines = [line for line in wrapper.read_text().splitlines()
             if json.loads(line)["kind"] != "run_end"]
    wrapper.write_text("\n".join(lines) + "\n")
    url, stop = serve(create_app(run.parent, poll=0.1))
    try:
        assert _service_scan(url, run.name)["classification"] == "truncated"
        page.goto(f"{url}/#run={run.name}")
        sync_api.expect(page.get_by_test_id("run-view")).to_be_visible(timeout=20000)
        report = _scan(page)
        sync_api.expect(report.get_by_test_id("scan-verdict")).to_contain_text("no end yet")
        sync_api.expect(report.get_by_test_id("scan-verifiers")).to_have_attribute(
            "data-agreement", "agree")
    finally:
        stop()


def test_when_the_two_verifiers_disagree_it_says_so(page: Any, recorded: pathlib.Path,  # noqa: F811
                                                    monkeypatch: Any) -> None:
    """As a tampered service, or a bug in one verifier, would look: the service's
    Python scan finds what this page's does not, in the run list and the report."""
    import agentrust_trace.contract

    other = {"classification": "rejected", "codes": ["fork"],
             "findings": [{"code": "fork", "blocks": [1, 2]}]}
    monkeypatch.setattr(agentrust_trace.contract, "scan_contracted_run", lambda *a, **k: other)
    url, stop = serve(create_app(recorded.parent, poll=0.1))
    try:
        assert _service_scan(url, recorded.name) == {"classification": "rejected",
                                                     "codes": ["fork"]}
        _open_run(page, url, recorded.name)
        sync_api.expect(page.get_by_test_id("run-disagree")).to_be_visible(timeout=20000)
        report = _scan(page)
        sync_api.expect(report.get_by_test_id("scan-verdict")).to_have_text(
            "Nothing changed since it was recorded")  # what this page found
        sync_api.expect(report.get_by_test_id("scan-verifiers")).to_have_attribute(
            "data-agreement", "disagree")
        sync_api.expect(report.get_by_test_id("scan-verifiers")).to_contain_text(
            "The two verifiers disagree")
    finally:
        stop()
