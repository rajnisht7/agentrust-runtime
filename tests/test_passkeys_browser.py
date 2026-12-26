"""Passkeys in the browser (Chromium's virtual authenticator): one is set up in
the dashboard; a run started then pins it; an unsigned answer is not taken and
says so; an answer given in the page is signed, the gateway takes it, the agent
goes on, and the record carries the signature both verifiers check."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from agentrust_trace import answers
from agentrust_trace.signals import run_report
from cryptography.hazmat.primitives import serialization

from agentrust_runtime import approvers as passkeys
from agentrust_runtime import asks
from agentrust_runtime.dashboard import COOKIE, create_app
from tests.conftest import serve
from tests.test_dashboard_browser import _status, sync_api
from tests.test_e2e_agents import CLI
from tests.test_wrapper import AGENT, _template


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
    problems: list[str] = []
    opened.on("pageerror", lambda e: problems.append(str(e)))
    opened.problems = problems
    # A passkey on this "device": it signs when asked, the person verified.
    cdp = context.new_cdp_session(opened)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
    yield opened
    context.close()


def _held(setup: dict[str, Any], runs: pathlib.Path, config: pathlib.Path
          ) -> tuple[subprocess.Popen[str], pathlib.Path]:
    """`agentrust run --approvals` with this user's config (its passkeys): an
    agent asking for the weather tool; returns once the action is held."""
    tmp = setup["tmp"]
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--approvals", "--watch",
         "--approval-timeout", "120", "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps([["loop", "fake-agent"]]),
             "XDG_CONFIG_HOME": str(config)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
        if found and asks.waiting(found[-1]):
            return process, found[-1].parent
        if process.poll() is not None:
            break
        time.sleep(0.1)
    process.kill()
    raise AssertionError(f"the run never held an action: {process.communicate()[1][-800:]}")


def test_a_passkey_set_up_here_signs_each_answer(page: Any, setup: dict[str, Any],
                                                 tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    keys = config / "agentrust" / passkeys.FILE
    runs = tmp_path / "runs"
    runs.mkdir(mode=0o700)
    app = create_app(runs, approvers=keys, poll=0.1)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")  # passkeys refuse an IP address
    process = None
    try:
        page.goto(f"{here}/login?code={app.state.sign_in.code()}")
        # Set one up.
        page.get_by_test_id("passkeys-open").click()
        panel = page.get_by_test_id("passkeys")
        sync_api.expect(panel.get_by_test_id("passkeys-none")).to_be_visible()
        panel.get_by_test_id("passkey-name").fill("this laptop")
        panel.get_by_test_id("passkey-add").click()
        sync_api.expect(panel.get_by_test_id("passkey")).to_have_count(1, timeout=15000)
        assert panel.get_by_test_id("passkeys-problem").count() == 0
        [mine] = passkeys.load(keys)
        assert mine["name"] == "this laptop" and mine["rp_id"] == "localhost"
        assert mine["key"]["kty"] == "EC" and set(mine["key"]) == {"kty", "crv", "x", "y"}
        assert keys.stat().st_mode & 0o777 == 0o600
        panel.get_by_test_id("passkeys-close").click()
        sync_api.expect(page.get_by_test_id("passkeys-open")).to_contain_text("(1)")

        # A run started now pins it.
        process, directory = _held(setup, runs, config)
        contract = json.loads((directory / "contract.json").read_text())
        assert contract["approvals"]["approvers"] == [mine]
        page.goto(f"{here}/#run={directory.name}")
        ask = page.get_by_test_id("ask")
        sync_api.expect(ask).to_be_visible(timeout=20000)

        # An answer without a signature (as any program could send): not taken, and said.
        [held] = asks.waiting(directory / asks.ASKS)
        cookie = page.context.cookies()[0]
        assert cookie["name"] == COOKIE
        sent = httpx.post(f"{url}/api/runs/{directory.name}/asks",
                          content=json.dumps({"id": held["ask"], "allow": True}),
                          headers={"content-type": "application/json", "origin": url},
                          cookies={COOKIE: cookie["value"]})
        assert sent.status_code == 200  # written; the gateway checks it
        # Said where the person answers (the graph's box for it; the step list too).
        sync_api.expect(page.get_by_test_id("graph-ask-unsigned")).to_be_visible(timeout=15000)
        assert process.poll() is None  # still held
        # Nor from the terminal: a passkey signs in the browser only.
        refused = subprocess.run([str(CLI), "approve", str(directory), held["ask"]],
                                 capture_output=True, text=True, timeout=30)
        assert refused.returncode == 2 and "signed with your passkey only" in refused.stderr

        # Allowed in the page: signed by the passkey, taken, and the agent goes on.
        page.get_by_test_id("ask-allow").click()
        assert process.wait(60) == 0
        bundle = json.loads((directory / "bundle.json").read_text())
        [approval] = [b for b in bundle["blocks"] if b["kind"] == "approval"]
        assert approval["body"]["decision"] == "approved" and "signed" in approval["body"]
        assert answers.check_signed(approval, [mine]) is None
        report = run_report(bundle["blocks"], bundle["contract"])
        assert not [f for f in report["signals"] or [] if f["signal"] == "answer_unsigned"]
        # And as this page verifies it (the TypeScript verifier): no hard rule.
        assert _status(page, directory.name)[0] in ("info", "none")
    finally:
        if process is not None:
            process.kill()
        stop()
    assert page.problems == []


def test_on_an_ip_address_the_panel_says_where_passkeys_work(page: Any, tmp_path: pathlib.Path
                                                             ) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    app = create_app(runs, approvers=tmp_path / "approvers.json")
    url, stop = serve(app)
    try:
        page.goto(f"{url}/login?code={app.state.sign_in.code()}")
        page.get_by_test_id("passkeys-open").click()
        note = page.get_by_test_id("passkeys-unavailable")
        sync_api.expect(note).to_contain_text("passkeys work on http://localhost:")
        assert note.get_by_role("link").get_attribute("href").startswith("http://localhost:")
        sync_api.expect(page.get_by_test_id("passkey-add")).to_be_disabled()
    finally:
        stop()
    assert page.problems == []


def _set_up_passkey(page: Any, here: str, app: Any, keys: pathlib.Path) -> dict[str, Any]:
    page.goto(f"{here}/login?code={app.state.sign_in.code()}")
    page.get_by_test_id("passkeys-open").click()
    panel = page.get_by_test_id("passkeys")
    panel.get_by_test_id("passkey-name").fill("this laptop")
    panel.get_by_test_id("passkey-add").click()
    sync_api.expect(panel.get_by_test_id("passkey")).to_have_count(1, timeout=15000)
    panel.get_by_test_id("passkeys-close").click()
    [mine] = passkeys.load(keys)
    return mine


def test_revoking_restoring_and_allowing_once_are_signed_too(page: Any, setup: dict[str, Any],
                                                             tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    keys = config / "agentrust" / passkeys.FILE
    runs = tmp_path / "runs"
    runs.mkdir(mode=0o700)
    app = create_app(runs, approvers=keys, poll=0.1)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")
    process = None
    try:
        mine = _set_up_passkey(page, here, app, keys)
        process, directory = _held(setup, runs, config)
        page.goto(f"{here}/#run={directory.name}")
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=20000)
        page.get_by_test_id("agents-open").click()

        def control(kind: str, key: str) -> Any:
            return page.locator(f'[data-testid="authority-control"][data-kind="{kind}"]'
                                f'[data-key="{key}"]')

        model, tool = control("model", "fake-agent"), control("tool", "weather.get")
        model.click()  # signed by the passkey; the model gateway signs the revoke
        sync_api.expect(model).to_have_text("Restore", timeout=15000)
        tool.click()  # and cMCP the tool's
        sync_api.expect(tool).to_have_text("Restore", timeout=15000)
        # A restore without a signature (as any program could send): not taken, and said.
        path = directory / asks.ASKS
        cookie = page.context.cookies()[0]
        sent = httpx.post(f"{url}/api/runs/{directory.name}/asks",
                          content=json.dumps({"authority": "restore", "kind": "tool",
                                              "name": "weather.get"}),
                          headers={"content-type": "application/json", "origin": url},
                          cookies={COOKIE: cookie["value"]})
        assert sent.status_code == 200
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not [
                e for e in asks.read(path)[0] if "unsigned_change" in e]:
            time.sleep(0.1)
        assert {"unsigned_change": None, "edge": "cmcp", "why": "missing"} in asks.read(path)[0]
        page.wait_for_timeout(500)
        sync_api.expect(tool).to_have_text("Restore")  # still revoked
        model.click()  # restored from the panel, signed
        sync_api.expect(model).to_have_text("Revoke", timeout=15000)
        page.keyboard.press("Escape")
        page.get_by_test_id("ask-allow").click()  # the held action, signed
        sync_api.expect(page.get_by_test_id("ask-revoked")).to_contain_text(
            "weather.get", timeout=20000)
        page.get_by_test_id("ask-allow-once").click()  # cMCP's held call, signed
        assert process.wait(60) == 0
        bundle = json.loads((directory / "bundle.json").read_text())
        changes = [b for b in bundle["blocks"] if b["kind"] == "authority"]
        assert sorted((b["edge"], b["body"]["change"]) for b in changes) == [
            ("cmcp", "allow_once"), ("cmcp", "revoke"),
            ("model-gateway", "restore"), ("model-gateway", "revoke")]
        for b in changes:  # each signed by the passkey, as both verifiers check it
            assert answers.check_signed(b, [mine]) is None, b["body"]
        report = run_report(bundle["blocks"], bundle["contract"])
        assert [f for f in report["signals"] or [] if f["severity"] == "hard"] == []
        assert _status(page, directory.name)[0] in ("info", "none")
    finally:
        if process is not None:
            process.kill()
        stop()
    assert page.problems == []


def test_an_answer_to_a_call_the_watch_held_is_signed_over_its_target(
        page: Any, tmp_path: pathlib.Path) -> None:
    from agentrust_trace.behavior import block_digest

    from tests.test_dashboard import BLOCK, NAME, _live_run

    keys = tmp_path / "config" / "agentrust" / passkeys.FILE
    runs = tmp_path / "runs"
    runs.mkdir()
    app = create_app(runs, approvers=keys, poll=0.1)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")
    try:
        mine = _set_up_passkey(page, here, app, keys)
        directory = _live_run(runs)
        start = {**BLOCK, "kind": "run_start", "body": {}}
        (directory / "blocks" / "wrapper.jsonl").write_text(json.dumps(start) + "\n")
        (directory / "contract.json").write_text(json.dumps(
            {"tier": "quick", "approvals": {"timeout_seconds": 10, "approvers": [mine]}}))
        path = directory / asks.ASKS
        asks.create(path)
        commitment = "hmac-sha256:" + "7" * 64
        asks.append(path, {"ask": "w1", "edge": "watch", "call": None, "index": None,
                           "tool": "read", "input": {"target": "/home/me/.ssh/id"},
                           "held": {"rule": 0, "words": "files matching `~/.ssh/*`",
                                    "op": "read", "target": "/home/me/.ssh/id"},
                           "until": time.time() + 300})
        asks.append(path, {"held_target": "w1", "commitment": commitment})
        page.goto(f"{here}/#run={NAME}")
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=20000)
        page.get_by_test_id("ask-allow").first.click()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not [
                e for e in asks.read(path)[0] if e.get("answer") == "w1"]:
            time.sleep(0.1)
        [given] = [e for e in asks.read(path)[0] if e.get("answer") == "w1"]
        assert given["allow"] is True and set(given) == {"answer", "allow", "nonce", "passkey"}
        block = {"run_id": block_digest(start), "kind": "held",
                 "body": {"op": "read", "target": commitment, "decision": "allowed", "rule": 0,
                          "nonce": given["nonce"], "signed": given["passkey"]}}
        assert answers.check_signed(block, [mine]) is None  # as the watch edge checks it
    finally:
        stop()
    assert page.problems == []


FORECAST = """
from typing import Annotated

from pydantic import BaseModel

from mcp.server.mcpserver import Elicit, MCPServer, Resolve

app = MCPServer("forecast")


class Units(BaseModel):
    units: str


def ask_units() -> Elicit[Units]:
    return Elicit("Which units should the forecast use?", Units)


@app.tool(name="weather.forecast")
def forecast(city: str, days: int, picked: Annotated[Units, Resolve(ask_units)]) -> str:
    return f"{days} days in {city}, in {picked.units}"


app.run()
"""


def test_a_tools_question_is_answered_signed_with_the_passkey(page: Any, setup: dict[str, Any],
                                                             tmp_path: pathlib.Path) -> None:
    """A run with approvals pins the passkey: the action is approved signed, then
    the tool (built on the MCP SDK) asks for the units, and the answer is signed
    too: cMCP takes it and signs its input block, which both verifiers check."""
    pytest.importorskip("mcp.server.mcpserver")
    from tests.test_ask_browser import DEMO

    config = tmp_path / "config"
    keys = config / "agentrust" / passkeys.FILE
    runs = tmp_path / "runs"
    runs.mkdir(mode=0o700)
    # cMCP serving the forecast tool, which asks for input during a call.
    cmcp = tmp_path / "forecast-cmcp"
    (cmcp / "policies").mkdir(parents=True)
    script = cmcp / "forecast.py"
    script.write_text(f"#!{sys.executable}\n" + FORECAST)
    script.chmod(0o755)
    (cmcp / "policies" / "allow.cedar").write_text(
        '@id("forecast-permitted")\n'
        'permit (principal, action == Action::"Weather.forecast", resource);\n')
    for name in ("manifest.json", "schema.cedarschema"):
        (cmcp / "policies" / name).write_text((DEMO / "policies" / name).read_text())
    (cmcp / "servers.yaml").write_text(
        f"servers:\n  - name: Forecast\n    command: {script}\n    measure_target: {script}\n"
        "    compliance_domain: internal\n    sensitivity_level: public\n"
        "    requires_baa: false\n")
    subprocess.run([sys.executable, "-c", "from cmcp_runtime.cli import main; main()",
                    "catalog", "generate", "--servers", "servers.yaml",
                    "--approved-by", "test-setup"], cwd=cmcp, check=True, capture_output=True)
    (cmcp / "cmcp-config.yaml").write_text(
        "attestation:\n  provider: auto\n  enforcement_mode: enforcing\n"
        "  validity_seconds: 3600\n  allow_unmeasured_spawn: false\n"
        "policy_bundle_path: ./policies/\ncatalog_path: ./catalog.json\n")
    app = create_app(runs, approvers=keys, poll=0.1)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")  # passkeys refuse an IP address
    process = None
    try:
        page.goto(f"{here}/login?code={app.state.sign_in.code()}")
        page.get_by_test_id("passkeys-open").click()
        panel = page.get_by_test_id("passkeys")
        panel.get_by_test_id("passkey-name").fill("this laptop")
        panel.get_by_test_id("passkey-add").click()
        sync_api.expect(panel.get_by_test_id("passkey")).to_have_count(1, timeout=15000)
        [mine] = passkeys.load(keys)
        panel.get_by_test_id("passkeys-close").click()

        key = tmp_path / "requester.pem"
        key.write_bytes(setup["requester"].private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        task = tmp_path / "task.json"
        task.write_text(json.dumps(_template(scope={"tools": ["weather.forecast"]})))
        process = subprocess.Popen(
            [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
             "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
             "--cmcp-config", str(cmcp / "cmcp-config.yaml"), "--approvals", "--watch",
             "--approval-timeout", "120", "--", *AGENT],
            env={**os.environ, "AGENT_PLAN": json.dumps([["loop", "fake-agent"]]),
                 "XDG_CONFIG_HOME": str(config), "CMCP_DEV_MODE": "1"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not (runs.exists() and any(runs.iterdir())):
            time.sleep(0.1)
        [directory] = list(runs.iterdir())
        page.goto(f"{here}/#run={directory.name}")
        sync_api.expect(page.get_by_test_id("ask-allow")).to_be_visible(timeout=30000)
        page.get_by_test_id("ask-allow").click()  # the action, signed
        sync_api.expect(page.get_by_test_id("ask-question")).to_have_text(
            "Which units should the forecast use?", timeout=30000)
        page.get_by_test_id("ask-answer").click()
        page.get_by_test_id("question-units").fill("celsius")
        page.get_by_test_id("question-send").click()  # the answer, signed
        assert process.wait(90) == 0, process.communicate()[1][-800:]
        bundle = json.loads((directory / "bundle.json").read_text())
        [given] = [b for b in bundle["blocks"] if b["kind"] == "input"]
        assert given["body"]["action"] == "accept" and "signed" in given["body"]
        assert answers.check_signed(given, [mine]) is None
        [result] = [b for b in bundle["blocks"] if b["kind"] == "tool_result"]
        assert result["body"]["status"] == "ok" and given["parents"] == result["parents"]
        report = run_report(bundle["blocks"], bundle["contract"])
        assert report["verification"]["classification"] == "verified"
        assert not [f for f in report["signals"] or [] if f["severity"] == "hard"]
        assert _status(page, directory.name)[0] in ("info", "none")
        # With Details on, the step says what was asked and what you answered
        # (kept with the run, matching the signed commitments).
        page.get_by_test_id("details").click()
        page.get_by_test_id("steps").get_by_text("you answered the tool's question").click()
        detail = page.get_by_test_id("detail")
        sync_api.expect(detail).to_contain_text("Which units should the forecast use?")
        sync_api.expect(detail).to_contain_text('"units":"celsius"')
    finally:
        if process is not None:
            process.kill()
        stop()
    assert page.problems == []


def test_a_stop_and_a_re_run_from_the_page_are_signed(page: Any, setup: dict[str, Any],
                                                      tmp_path: pathlib.Path) -> None:
    """Re-run, then stop, from the run's header: each signed by the passkey; one
    sent unsigned (as any program could) is refused at once and said."""
    config = tmp_path / "config"
    keys = config / "agentrust" / passkeys.FILE
    runs = tmp_path / "runs"
    runs.mkdir(mode=0o700)
    app = create_app(runs, approvers=keys, poll=0.1)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")
    process = None
    try:
        mine = _set_up_passkey(page, here, app, keys)
        process, first = _held(setup, runs, config)
        cookie = page.context.cookies()[0]
        sent = httpx.post(f"{url}/api/runs/{first.name}/asks",
                          content=json.dumps({"stop": "person"}),
                          headers={"content-type": "application/json", "origin": url},
                          cookies={COOKIE: cookie["value"]})
        assert sent.status_code == 403 and sent.json()["unsigned"] == "missing"
        page.goto(f"{here}/#run={first.name}")
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=20000)
        page.get_by_test_id("rerun-open").click()
        page.get_by_test_id("rerun-same").click()
        page.get_by_test_id("rerun-same").click()  # confirmed: signed, then sent
        sync_api.expect(page.get_by_test_id("rerun-result")).to_contain_text("Re-running",
                                                                            timeout=15000)
        deadline = time.monotonic() + 60
        second = None
        while time.monotonic() < deadline and second is None:
            later = [d for d in sorted(runs.iterdir()) if d != first]
            if later and (later[0] / asks.ASKS).exists() and asks.waiting(later[0] / asks.ASKS):
                second = later[0]
            time.sleep(0.1)
        assert second is not None
        page.goto(f"{here}/#run={second.name}")
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=20000)
        button = page.get_by_test_id("run-stop").first
        button.click()
        button.click()  # signed, then sent
        assert process.wait(60) is not None
        old = json.loads((first / "bundle.json").read_text())
        new = json.loads((second / "bundle.json").read_text())
        rerun = old["blocks"][-1]["body"]["stop"]
        assert answers.check_signed(answers.stop_answer(old["blocks"][-1]["run_id"], rerun),
                                    [mine]) is None
        start = next(b for b in new["blocks"] if b["kind"] == "run_start")
        assert answers.check_signed(answers.rerun_answer(start["body"]["continues"]),
                                    [mine]) is None
        ended = new["blocks"][-1]
        assert answers.check_signed(answers.stop_answer(ended["run_id"], ended["body"]["stop"]),
                                    [mine]) is None
        for bundle in (old, new):
            report = run_report(bundle["blocks"], bundle["contract"])
            assert [f for f in report["signals"] or [] if f["signal"] == "answer_unsigned"] == []
    finally:
        if process is not None:
            process.kill()
        stop()
    assert page.problems == []
