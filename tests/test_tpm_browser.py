"""The TPM in the dashboard: an enrollment waiting for your passkey is signed in
the page (Chromium's virtual authenticator) and kept; a run quoted by this
machine's TPM says so in its banner and Scan report, both verifiers agreeing;
a quote that is not the run's says it failed, and why."""

from __future__ import annotations

import json
import os
import pathlib
from typing import Any

import pytest
from agentrust_trace import tpm as attestation

from agentrust_runtime import approvers as passkeys
from agentrust_runtime import tpm
from agentrust_runtime.dashboard import create_app
from agentrust_runtime.run import run_agent
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run, sync_api
from tests.test_passkeys_browser import _set_up_passkey
from tests.test_passkeys_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_passkeys_browser import page as page  # noqa: F401 - a fixture
from tests.test_tpm import VECTOR, needs_tpm
from tests.test_wrapper import AGENT, WEATHER, _template


def test_an_enrollment_is_signed_with_your_passkey_in_the_page(page: Any,
                                                               tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    keys = config / passkeys.FILE
    runs = tmp_path / "runs"
    runs.mkdir(mode=0o700)
    statement = attestation.enrollment_statement(VECTOR["attestation"]["enrollment"])
    tpm.folder(config).mkdir(parents=True)
    (tpm.folder(config) / "pending.json").write_text(json.dumps(statement))
    app = create_app(runs, approvers=keys, config=config, poll=0.1)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")  # passkeys refuse an IP address
    try:
        mine = _set_up_passkey(page, here, app, keys)
        box = page.get_by_test_id("tpm-pending")
        sync_api.expect(box).to_contain_text("Confirm this machine's TPM enrollment", timeout=15000)
        box.get_by_test_id("tpm-sign").click()
        sync_api.expect(page.get_by_test_id("tpm-enrolled")).to_be_visible(timeout=15000)
        kept = tpm.enrolled(config)
        assert kept is not None and kept["by"]["credential"] == mine["credential"]
        assert attestation._signed_by(kept["by"], attestation.enrollment_statement(kept))
        assert tpm.pending(config) is None
        assert page.problems == []
    finally:
        stop()


def _run(setup: dict[str, Any], attest: Any) -> pathlib.Path:
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"],
                                           ["tool", "weather.get", WEATHER]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                       attest=attest)
    assert result.exit_code == 0, result.notes
    return result.directory


@needs_tpm
def test_a_run_quoted_by_this_machines_tpm_says_so(page: Any, setup: dict[str, Any],
                                                   tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    tpm.prepare(config)
    tpm.finish(config, {"kind": "none"})
    directory = _run(setup, tpm.attester(config))
    url, stop = serve(create_app(setup["tmp"] / "runs", poll=0.1))
    try:
        _open_run(page, url, directory.name)
        banner = page.get_by_test_id("trust-tpm")
        sync_api.expect(banner).to_have_attribute("data-state", "attested", timeout=20000)
        sync_api.expect(banner).to_contain_text("Hardware-attested")
        sync_api.expect(banner).to_contain_text("its enrollment was not signed by anyone")
        page.get_by_test_id("scan-open").click()
        report = page.get_by_test_id("scan-tpm")
        sync_api.expect(report).to_have_attribute("data-state", "attested", timeout=20000)
        sync_api.expect(report).to_have_attribute("data-agree", "yes")
        sync_api.expect(report).to_contain_text("No one signed its enrollment.")
    finally:
        stop()


def test_a_quote_that_is_not_the_runs_says_it_failed(page: Any, setup: dict[str, Any]) -> None:
    directory = _run(setup, lambda _contract: VECTOR["attestation"])
    url, stop = serve(create_app(setup["tmp"] / "runs", poll=0.1))
    try:
        _open_run(page, url, directory.name)
        banner = page.get_by_test_id("trust-tpm")
        sync_api.expect(banner).to_have_attribute("data-state", "failed", timeout=20000)
        sync_api.expect(banner).to_contain_text("TPM attestation failed")
        sync_api.expect(banner).to_contain_text("the quote is over another run's contract")
        page.get_by_test_id("scan-open").click()
        report = page.get_by_test_id("scan-tpm")
        sync_api.expect(report).to_have_attribute("data-state", "rejected", timeout=20000)
        sync_api.expect(report).to_have_attribute("data-agree", "yes")
    finally:
        stop()


@pytest.fixture(autouse=True)
def _no_page_errors(page: Any) -> Any:
    yield
    assert page.problems == []
