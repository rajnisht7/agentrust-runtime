"""This machine's TPM (tpm.py; trace-spec docs/rfcs/tpm-attestation.md): an
enrollment signed with your passkey in the dashboard, a run quoted by the TPM
and checked by both verifiers, a quote that is not the run's refused, and the
page's built-in roots held to trace-spec's. Tests that need a real TPM skip
where there is none."""

from __future__ import annotations

import json
import os
import pathlib
import re
from typing import Any

import httpx
import pytest
from agentrust_trace import tpm as attestation
from agentrust_trace.answers import challenge as make_challenge

from agentrust_runtime import approvers as passkeys_file
from agentrust_runtime import tpm
from agentrust_runtime.dashboard import COOKIE, create_app
from agentrust_runtime.run import run_agent
from tests.conftest import serve
from tests.passkeys import Passkey
from tests.test_wrapper import AGENT, WEATHER, _template

ROOT = pathlib.Path(__file__).resolve().parents[1]
VECTOR = json.loads((ROOT.parent / "trace-spec" / "examples" / "tpm-attestation"
                     / "01-attested-passkey.json").read_text(encoding="utf-8"))
needs_tpm = pytest.mark.skipif(tpm.unavailable() is not None,
                               reason=f"no usable TPM here: {tpm.unavailable()}")


def test_the_page_checks_against_trace_specs_roots() -> None:
    built_in = (ROOT / "dashboard" / "src" / "roots.ts").read_text(encoding="utf-8")
    assert re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", built_in,
                      re.S) == attestation.known_roots()


def _signed_in(url: str, app: Any) -> dict[str, str]:
    got = httpx.get(f"{url}/login?code={app.state.sign_in.code()}", follow_redirects=False)
    return {COOKIE: got.cookies[COOKIE]}


def test_an_enrollment_is_kept_only_with_your_passkeys_signature(tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    mine, other = Passkey(), Passkey()
    passkeys_file.save(config / passkeys_file.FILE, [mine.approver()])
    statement = attestation.enrollment_statement(VECTOR["attestation"]["enrollment"])
    folder = tpm.folder(config)
    folder.mkdir(parents=True)
    (folder / "pending.json").write_text(json.dumps(statement))
    (tmp_path / "runs").mkdir()
    app = create_app(tmp_path / "runs", approvers=config / passkeys_file.FILE, config=config)
    url, stop = serve(app)
    challenge = make_challenge(statement)
    headers = {"content-type": "application/json", "origin": url}
    try:
        assert httpx.get(f"{url}/api/tpm").json() == {"pending": statement, "enrolled": None}
        signed_by_other = other.sign_challenge(challenge)
        cookies = _signed_in(url, app)
        assert httpx.post(f"{url}/api/tpm", content=json.dumps(signed_by_other), headers=headers,
                          cookies=cookies).status_code == 403  # not one of yours
        wrong = mine.sign_challenge(make_challenge({**statement, "at": 1}))
        assert httpx.post(f"{url}/api/tpm", content=json.dumps(wrong), headers=headers,
                          cookies=cookies).status_code == 403  # over another statement
        assert httpx.post(f"{url}/api/tpm", content=json.dumps(mine.sign_challenge(challenge)),
                          headers=headers).status_code in (401, 403)  # not signed in
        sent = httpx.post(f"{url}/api/tpm", content=json.dumps(mine.sign_challenge(challenge)),
                          headers=headers, cookies=cookies)
        assert sent.json() == {"enrolled": True}
        got = httpx.get(f"{url}/api/tpm").json()
        assert got["pending"] is None and got["enrolled"]["by"]["kind"] == "passkey"
        kept = tpm.enrolled(config)
        assert kept is not None and kept["by"]["credential"] == mine.credential
        # What was kept verifies as the passkey's signature over the enrollment.
        assert attestation._signed_by(kept["by"], attestation.enrollment_statement(kept))
    finally:
        stop()


@needs_tpm
def test_a_run_is_quoted_by_this_machines_tpm(setup: dict[str, Any],
                                              tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    tpm.prepare(config)
    tpm.finish(config, {"kind": "none"})
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"],
                                           ["tool", "weather.get", WEATHER]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                       attest=tpm.attester(config))
    assert result.exit_code == 0, result.notes
    bundle = json.loads((result.directory / "bundle.json").read_text())
    checked = attestation.verify_attestation(bundle["attestation"], bundle["contract"],
                                             attestation.known_roots())
    assert checked["classification"] == "attested"
    assert checked["codes"] == ["enrollment_unsigned"]
    # The dashboard's own check (Python) says the same.
    app = create_app(setup["tmp"] / "runs")
    url, stop = serve(app)
    try:
        scan = httpx.get(f"{url}/api/runs/{result.directory.name}/scan").json()
        assert scan["attestation"] == checked
    finally:
        stop()


def test_a_run_without_an_enrolled_tpm_is_not_quoted(tmp_path: pathlib.Path) -> None:
    assert tpm.attester(tmp_path / "config") is None
    with pytest.raises(tpm.TpmError, match="not enrolled"):
        tpm.quote(tmp_path / "config", {"v": "x"})


def test_a_tpm_that_cannot_quote_is_noted_and_the_run_goes_on(setup: dict[str, Any]) -> None:
    def broken(_contract: dict[str, Any]) -> dict[str, Any]:
        raise tpm.TpmError("the TPM is busy")

    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                       attest=broken)
    assert result.exit_code == 0
    assert "the TPM did not attest this run: the TPM is busy" in result.notes
    assert "attestation" not in json.loads((result.directory / "bundle.json").read_text())


def test_a_quote_for_another_run_is_refused_by_both_checks(setup: dict[str, Any]) -> None:
    # A real quote, of the vectors' run, put beside this one: its contract differs.
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                       attest=lambda _c: VECTOR["attestation"])
    assert result.exit_code == 0, result.notes
    app = create_app(setup["tmp"] / "runs")
    url, stop = serve(app)
    try:
        scan = httpx.get(f"{url}/api/runs/{result.directory.name}/scan").json()
        # Its EK chains to the vectors' test root, not a real maker's, and it is not this run's.
        assert scan["attestation"]["classification"] == "rejected"
        assert "quote_not_for_run" in scan["attestation"]["codes"]
    finally:
        stop()


def test_another_machine_refuses_an_ek_that_chains_to_no_known_maker() -> None:
    statement = attestation.enrollment_statement(VECTOR["attestation"]["enrollment"])
    with pytest.raises(tpm.TpmError, match="does not chain"):
        tpm.check_statement(statement)  # the vectors' test maker, not a real one
    tpm.check_statement(statement, VECTOR["roots"])  # with its root given, it holds


def test_a_machines_signature_is_kept_only_over_the_pending_statement(
        tmp_path: pathlib.Path) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    config = tmp_path / "config"
    statement = attestation.enrollment_statement(VECTOR["attestation"]["enrollment"])
    tpm.folder(config).mkdir(parents=True)
    (tpm.folder(config) / "pending.json").write_text(json.dumps(statement))
    laptop = Ed25519PrivateKey.generate()
    with pytest.raises(tpm.TpmError, match="does not hold"):
        tpm.finish_by_machine(config, tpm.sign_as_machine({**statement, "at": 1}, laptop))
    with pytest.raises(tpm.TpmError, match="does not hold"):
        tpm.finish_by_machine(config, {"kind": "none"})
    assert tpm.enrolled(config) is None
    kept = tpm.finish_by_machine(config, tpm.sign_as_machine(statement, laptop))
    assert kept["by"]["kind"] == "machine"
    assert attestation._signed_by(kept["by"], attestation.enrollment_statement(kept))
    assert tpm.ak_name(statement)[:2] == b"\x00\x0b" and len(tpm.ak_name(statement)) == 34
