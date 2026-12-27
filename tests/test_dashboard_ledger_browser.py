"""This machine's run ledger in the dashboard: a run as the ledger recorded it; a
run whose folder is gone; a run whose end was cut off; a run not in the ledger;
and a ledger rewritten, even with its own key, after this browser saw it."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright import sync_api

from agentrust_runtime.dashboard import create_app
from agentrust_runtime.ledger import FILE, Ledger, location
from agentrust_runtime.run import run_agent
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_wrapper import AGENT, WEATHER, _template


@pytest.fixture
def entered(setup: dict[str, Any]) -> tuple[pathlib.Path, Ed25519PrivateKey, list[pathlib.Path]]:
    """Two runs, each entered in the runs directory's ledger."""
    runs = setup["tmp"] / "ledgered"
    key = Ed25519PrivateKey.generate()
    book = Ledger(location(runs), key)
    made = []
    for _ in range(2):
        os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"],
                                               ["tool", "weather.get", WEATHER]])
        result = run_agent(_template(), setup["requester"], AGENT, runs_dir=runs,
                           model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                           ledger=book)
        assert result.exit_code == 0, result.notes
        made.append(result.directory)
    return runs, key, made


def _ledger_section(page: Any) -> Any:
    page.get_by_test_id("scan-open").click()
    section = page.get_by_test_id("scan-ledger")
    sync_api.expect(section).to_be_visible(timeout=20000)
    return section


def test_a_run_as_the_ledger_recorded_it(page: Any, entered: Any) -> None:
    runs, _, made = entered
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        _open_run(page, url, made[0].name)
        section = _ledger_section(page)
        sync_api.expect(section).to_have_attribute("data-state", "verified")
        sync_api.expect(section).to_contain_text(
            "Entered in the ledger as it started and as it ended")
        assert page.get_by_test_id("ledger-alarm").count() == 0
    finally:
        stop()
    assert page.problems == []


def test_a_run_whose_folder_is_gone_is_said(page: Any, entered: Any) -> None:
    runs, _, made = entered
    shutil.rmtree(made[1])
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        page.goto(url + "/")
        gone = page.get_by_test_id("home-gone")
        sync_api.expect(gone).to_contain_text("1 run in this machine's ledger is gone",
                                              timeout=20000)
        sync_api.expect(page.get_by_test_id("home-gone-runs")).to_contain_text(made[1].name)
    finally:
        stop()


def test_a_run_whose_end_was_cut_off_is_found(page: Any, entered: Any) -> None:
    runs, _, made = entered
    run = made[0]
    (run / "bundle.json").unlink()
    wrapper = run / "blocks" / "wrapper.jsonl"
    wrapper.write_text("".join(line + "\n" for line in wrapper.read_text().splitlines()
                               if json.loads(line)["kind"] != "run_end"))
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        page.goto(f"{url}/#run={run.name}")
        sync_api.expect(page.get_by_test_id("run-view")).to_be_visible(timeout=20000)
        section = _ledger_section(page)
        codes = section.get_attribute("data-codes") or ""
        assert {"block_missing", "end_missing"} <= set(codes.split()), codes
        sync_api.expect(section).to_contain_text("its end was cut off")
    finally:
        stop()


def test_a_run_not_in_the_ledger_is_said(page: Any, entered: Any, setup: dict[str, Any]) -> None:
    runs, _, _ = entered
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"]])
    stranger = run_agent(_template(), setup["requester"], AGENT, runs_dir=runs,
                         model_upstream=setup["upstream"])  # no ledger
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        _open_run(page, url, stranger.directory.name)
        section = _ledger_section(page)
        sync_api.expect(section).to_have_attribute("data-codes", "not_in_ledger")
        sync_api.expect(section).to_contain_text("not in this machine's run ledger")
    finally:
        stop()


def test_a_ledger_rewritten_after_this_browser_saw_it_is_said(page: Any, entered: Any) -> None:
    runs, key, made = entered
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("run-row")).to_have_count(2, timeout=20000)
        page.wait_for_function("() => localStorage.getItem('agentrust.ledger') !== null")
        # Rewritten with the ledger's own key: the second run taken out of it, and
        # its folder too, so nothing else shows it.
        lines = (location(runs) / FILE).read_text().splitlines()
        second = json.loads(lines[-1])["run"]
        (location(runs) / FILE).unlink()
        book = Ledger(location(runs), key)
        for entry in map(json.loads, lines):
            if entry["run"] != second:
                book.add(entry["event"], entry["run"], entry["name"],
                         **{k: entry[k] for k in ("contract", "tips", "end") if k in entry})
        shutil.rmtree(made[1])
        page.reload()
        alarm = page.get_by_test_id("ledger-alarm")
        sync_api.expect(alarm).to_have_attribute("data-state", "rewritten", timeout=20000)
        sync_api.expect(alarm).to_contain_text("rewritten since this browser last saw it")
        page.get_by_test_id("ledger-accept").click()
        sync_api.expect(alarm).to_have_count(0, timeout=20000)
    finally:
        stop()


def test_timestamps_shown_and_a_rewrite_after_one_alarmed(page: Any, entered: Any,
                                                          tmp_path: pathlib.Path) -> None:
    """The ledger's head stamped by a real RFC 3161 authority (openssl, here):
    the scan report shows it, checked by the service; the ledger rewritten
    after it, even with its own key, raises the stamp alarm."""
    pytest.importorskip("rfc3161_client")
    from agentrust_runtime import timestamps as stamps
    from tests.test_timestamps import running_authority

    runs, key, made = entered
    with running_authority(tmp_path / "tsa") as found:
        config = tmp_path / "config"
        stamps.turn_on(config, found["url"], found["root"])
        assert stamps.stamp(location(runs), config, force=True) is not None
        url, stop = serve(create_app(runs, timestamps=config, poll=0.1))
        try:
            _open_run(page, url, made[0].name)
            stamp = _ledger_section(page).get_by_test_id("scan-stamp")
            sync_api.expect(stamp).to_have_attribute("data-state", "verified")
            sync_api.expect(stamp).to_contain_text("Timestamped by 127.0.0.1")
            assert page.get_by_test_id("stamp-alarm").count() == 0
            # Rewritten with its own key: one run left out of a ledger made again.
            (location(runs) / FILE).unlink()
            book = Ledger(location(runs), key)
            book.add("start", "sha256:" + "9" * 64, "made up", contract="sha256:" + "a" * 64)
            page.reload()
            sync_api.expect(page.get_by_test_id("stamp-alarm")).to_contain_text(
                "rewritten after 127.0.0.1", timeout=20000)
        finally:
            stop()
