"""Commit Guard in a run (trace-spec docs/rfcs/commit-guard.md): every call
cMCP forwards carries a permit signed with cMCP's claim key, with the contract's
spending cap; the operation is the call's execution_id in cMCP's audit."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from playwright import sync_api
import uvicorn
import yaml
from agentrust_trace import guard as cg
from agentrust_trace.behavior import block_digest
from agentrust_trace.sign import key_to_jwk
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime import asks
from agentrust_runtime.run import Approvals
from agentrust_runtime.run import run_agent as run
from agentrust_runtime.dashboard import create_app
from tests import guarded_server, tool_server
from tests.conftest import serve, sign_in_pages
from tests.test_dashboard_browser import _open_run, _status
from tests.test_wrapper import AGENT, _agent_log, _go, _template

CAP = {"unit": "usd_cents", "max": 8000}


def _cmcp_key(result: Any) -> dict[str, Any]:
    """cMCP's claim key, as its Trust Record for the run states it (cnf.jwk)."""
    claim = json.loads((result.directory / "cmcp-trace-claim.json").read_text())
    return claim["trace"]["cnf"]["jwk"]


def test_a_call_through_cmcp_carries_a_permit_for_it(setup):
    city = {"city": "Permitville", "days": 2}
    result = _go(setup, [["tool", "weather.get", city]], limits={"max_spend": CAP})
    config = yaml.safe_load((result.directory / "cmcp-config.yaml").read_text())
    assert config["behavior_trace"]["commit_guard"] == {"budget": CAP}
    [meta] = [m for (name, args), m in zip(tool_server.CALLS, tool_server.METAS, strict=True)
              if args == city]
    permit = meta[cg.PERMIT_META]
    aud = permit["aud"]
    assert aud.startswith("http://127.0.0.1:") and aud.endswith("/mcp")  # the tool server
    # The service checks it against cMCP's key, which cMCP's own record states.
    assert cg.check_permit(permit, [_cmcp_key(result)], aud=aud, tool="weather.get",
                           arguments=city) == permit
    assert permit["budget"] == CAP
    blocks = json.loads(result.bundle.read_text())["blocks"]
    start = next(b for b in blocks if b["kind"] == "run_start")
    assert permit["run"] == block_digest(start)  # the run's id
    # The operation is the call's execution_id in cMCP's audit.
    with sqlite3.connect(result.directory / "cmcp-audit.db") as db:
        payloads = [json.loads(p) for (p,) in db.execute(
            "SELECT payload FROM audit_entries WHERE entry_type = 'tool_call'")]
    assert [p.get("execution_id") for p in payloads] == [permit["op"]]
    assert result.report["verification"]["classification"] == "verified"


def test_without_a_cap_the_permit_has_none(setup):
    city = {"city": "Capless", "days": 1}
    result = _go(setup, [["tool", "weather.get", city]])
    config = yaml.safe_load((result.directory / "cmcp-config.yaml").read_text())
    assert config["behavior_trace"]["commit_guard"] == {}
    [meta] = [m for (name, args), m in zip(tool_server.CALLS, tool_server.METAS, strict=True)
              if args == city]
    assert "budget" not in meta[cg.PERMIT_META]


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


# ── A guarded service, end to end (PostgreSQL) ───────────────────────────────

DSN = os.environ.get("AGENTRUST_GUARD_PG_DSN")


@pytest.fixture
def pay_service(tmp_path: pathlib.Path) -> Iterator[dict[str, Any]]:
    """The guarded payment service on its own schema, its guard, and a cMCP setup
    in front of it."""
    if not DSN:
        pytest.skip("AGENTRUST_GUARD_PG_DSN is not set")
    psycopg = pytest.importorskip("psycopg")
    schema = "pay_" + uuid.uuid4().hex[:12]
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")

    def connect() -> Any:
        return psycopg.connect(DSN, options=f"-c search_path={schema}")

    holder: dict[str, Any] = {}
    key = Ed25519PrivateKey.generate()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    service = f"http://127.0.0.1:{port}/mcp"
    holder["guard"] = cg.Guard(connect, service=service, key=key, issuers=[])
    holder["guard"].install()
    with connect() as conn:
        conn.execute("CREATE TABLE payments (to_whom text, amount bigint)")
    holder["lose"] = set()
    server = uvicorn.Server(uvicorn.Config(guarded_server.make_app(holder["guard"],
                                                                   holder["lose"]),
                                           host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    holder.update(key=key, connect=connect, service=service,
                  cmcp_config=tool_server.write_cmcp_setup(tmp_path / "pay-cmcp", service,
                                                           guarded_server.POLICY))
    yield holder
    server.should_exit = True
    thread.join(10)
    with psycopg.connect(DSN, autocommit=True) as conn:
        conn.execute(f"DROP SCHEMA {schema} CASCADE")


def _capped(setup: dict[str, Any], pay_service: dict[str, Any]) -> Any:
    """Pay bob 5000 then eve 5000 under a cap of 8000; the time limit stops the run."""
    guard = pay_service["guard"]

    def pin_cmcp(directory: pathlib.Path) -> None:
        """The service pins cMCP's issuer key, as it publishes it (fresh per start here)."""
        listen = yaml.safe_load((directory / "cmcp-config.yaml").read_text())["listen_addr"]
        jwk = httpx.get(f"http://{listen}/commit-guard/issuer", timeout=10).json()["jwk"]
        guard.issuers = [jwk]

    os.environ["AGENT_PLAN"] = json.dumps([
        ["tool", "pay", {"to": "bob", "amount": 5000}],
        ["tool", "pay", {"to": "eve", "amount": 5000}],  # past the cap of 8000
        ["sleep", 30],  # the time limit stops the run here
    ])
    return run(_template(limits={"max_spend": CAP, "max_seconds": 12}), setup["requester"],
               AGENT, runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
               cmcp_config=pay_service["cmcp_config"], on_start=pin_cmcp)


def test_a_guarded_service_pays_once_within_the_cap_and_confirms_the_stop(setup, pay_service):
    guard = pay_service["guard"]
    result = _capped(setup, pay_service)
    # One payment: the second would pass the cap.
    with pay_service["connect"]() as conn:
        assert conn.execute("SELECT to_whom, amount FROM payments").fetchall() == [("bob", 5000)]
    paid, refused = [json.loads(e["text"][0]) for e in _agent_log(setup) if e["step"] == "tool"]
    assert paid["paid"] == 5000 and refused["refused"] == "over_budget"
    # The guard's log: the payment, the refusal, the stop; it verifies, and so does
    # each receipt, under the guard's key.
    log = guard.log()
    assert [r["kind"] for r, _ in log] == ["effect", "refusal", "stop"]
    assert cg.verify_log([r for r, _ in log]) == []
    guard_jwk = key_to_jwk(pay_service["key"])
    for record, receipt in log:
        cg.verify_receipt(receipt, [guard_jwk], record)
    # cMCP attached the payment's receipt to its audit entry, under the call's operation.
    with sqlite3.connect(result.directory / "cmcp-audit.db") as db:
        calls = [json.loads(p) for (p,) in db.execute(
            "SELECT payload FROM audit_entries WHERE entry_type = 'tool_call' ORDER BY rowid")]
    effect, effect_receipt = log[0]
    assert calls[0]["external_execution_evidence"] == effect_receipt
    assert calls[0]["execution_id"] == effect["op"]
    # The stop reached the service, which confirmed it; cMCP noted the receipt.
    [noted] = [e for e in asks.read(result.directory / asks.ASKS)[0] if "stop_receipt" in e]
    assert noted["service"] == pay_service["service"]
    cg.verify_receipt(noted["stop_receipt"], [guard_jwk], noted["record"])
    assert noted["record"]["effects"] == 1
    assert json.loads(result.bundle.read_text())["blocks"][-1]["body"]["outcome"] == "blocked"


def _pay_twice(setup: dict[str, Any], pay_service: dict[str, Any], again: bool) -> Any:
    """A run under approvals whose model pays bob 5000; the first payment's reply
    is lost after it was made, so the model asks again and that ask warns it may
    have happened already; the person answers retry (or, *again*, do it again)."""
    guard = pay_service["guard"]
    pay_service["lose"].add("bob")
    runs = setup["tmp"] / "runs"

    def pin_cmcp(directory: pathlib.Path) -> None:
        listen = yaml.safe_load((directory / "cmcp-config.yaml").read_text())["listen_addr"]
        issuer = httpx.get(f"http://{listen}/commit-guard/issuer", timeout=10).json()
        guard.issuers = [issuer["jwk"]]

    warned: list[bool] = []

    def answer() -> None:
        deadline = time.monotonic() + 90
        path, done = None, set()
        while time.monotonic() < deadline and len(done) < 2:
            found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
            path = found[-1] if found else None
            for entry in asks.waiting(path) if path else []:
                if entry["ask"] not in done:
                    maybe = "maybe_done" in entry
                    warned.append(maybe)
                    asks.answer(path, entry["ask"], True, again=again and maybe)
                    done.add(entry["ask"])
            time.sleep(0.05)

    threading.Thread(target=answer, daemon=True).start()
    os.environ["AGENT_PLAN"] = json.dumps([["loop", "fake-pay"]])
    result = run(_template(limits={"max_spend": {"unit": "usd_cents", "max": 20000}}),
                 setup["requester"], AGENT, runs_dir=runs, model_upstream=setup["upstream"],
                 cmcp_config=pay_service["cmcp_config"], on_start=pin_cmcp,
                 approvals=Approvals(timeout_seconds=60))
    assert warned == [False, True]  # the second ask carried the warning
    return result


def test_retrying_the_same_operation_pays_once(setup, pay_service):
    result = _pay_twice(setup, pay_service, again=False)
    with pay_service["connect"]() as conn:
        assert conn.execute("SELECT to_whom, amount FROM payments").fetchall() == [("bob", 5000)]
    # The retry got the first payment's receipt back, not a second payment.
    [loop] = [e for e in _agent_log(setup) if e["step"] == "loop"]
    assert '\\"replayed\\": true' in loop["answer"] or '"replayed": true' in loop["answer"]
    with sqlite3.connect(result.directory / "cmcp-audit.db") as db:
        ops = [json.loads(p).get("execution_id") for (p,) in db.execute(
            "SELECT payload FROM audit_entries WHERE entry_type = 'tool_call' ORDER BY rowid")]
    [(effect, _)] = [(r, s) for r, s in pay_service["guard"].log() if r["kind"] == "effect"]
    assert ops[-1] == effect["op"]  # the retry carried the lost call's operation
    assert result.report["verification"]["classification"] == "verified"


def test_doing_it_again_pays_twice(setup, pay_service):
    _pay_twice(setup, pay_service, again=True)
    with pay_service["connect"]() as conn:
        assert conn.execute("SELECT to_whom, amount FROM payments").fetchall() == [
            ("bob", 5000), ("bob", 5000)]


def test_the_dashboard_shows_the_guards_receipts_and_the_stop(page, setup, pay_service):

    result = _capped(setup, pay_service)
    url, stop = serve(create_app(result.directory.parent))
    try:
        _open_run(page, url, result.directory.name)
        _status(page)
        page.get_by_test_id("tab-audit").click()
        guard = page.get_by_test_id("audit-guard")
        sync_api.expect(guard).to_contain_text("2 calls with a service's receipt: 1 done, "
                                               "0 replayed", timeout=10000)
        text = guard.inner_text()
        assert "1 refused" in text
        assert f"confirmed at {pay_service['service']}: 1 action committed before it" in text
        assert "does not check the signatures" in text
        marks = page.get_by_test_id("audit-guard-mark").all_inner_texts()
        assert marks == ["guard: done", "guard: refused"]
    finally:
        stop()
    assert page.problems == []


def test_the_dashboard_shows_a_retry_as_replayed(page, setup, pay_service):

    result = _pay_twice(setup, pay_service, again=False)
    url, stop = serve(create_app(result.directory.parent))
    try:
        _open_run(page, url, result.directory.name)
        _status(page)
        page.get_by_test_id("tab-audit").click()
        sync_api.expect(page.get_by_test_id("audit-guard")).to_contain_text(
            "1 call with a service's receipt: 0 done, 1 replayed", timeout=10000)
        assert page.get_by_test_id("audit-guard-mark").all_inner_texts() == ["guard: replayed"]
    finally:
        stop()


def test_the_audit_endpoint_returns_what_each_service_said_to_the_stop(tmp_path):
    from tests.test_dashboard import _live_run

    root = tmp_path / "runs"
    root.mkdir()
    run_dir = _live_run(root)
    path = run_dir / asks.ASKS
    asks.create(path)
    receipt, record = {"evidence_type": "commit-guard/stop"}, {"kind": "stop", "effects": 1}
    for entry in [{"stop_receipt": receipt, "record": record, "service": "http://a/mcp",
                   "request": "r1"},
                  {"stop_unconfirmed": "http://b/mcp", "request": "r2", "why": "x" * 300},
                  {"stop_receipt": "not a receipt", "record": record, "service": "http://c/mcp"},
                  {"stop_receipt": receipt, "service": "http://d/mcp"},  # no record
                  {"answer": "a1", "allow": True}]:
        asks.append(path, entry)
    from agentrust_runtime.dashboard import Runs

    assert Runs(root).audit(run_dir.name)["stops"] == [
        {"service": "http://a/mcp", "receipt": receipt, "record": record},
        {"service": "http://b/mcp", "why": "x" * 100}]
    path.unlink()
    assert Runs(root).audit(run_dir.name)["stops"] == []  # no answer file: none
