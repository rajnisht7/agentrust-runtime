"""A person's answer, signed with their passkey: with approvers in the contract
the model gateway takes an answer only if one of them signed exactly it, records
the signature in the block, and leaves the action open (saying why) otherwise."""

from __future__ import annotations

import pathlib
import threading
import time
from collections.abc import Iterator
from typing import Any

from agentrust_trace import answers
from agentrust_trace.behavior import block_digest

import pytest

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.approvals import Gate, Rules
from tests.conftest import Run, serve
from tests.passkeys import Passkey
from tests.test_approvals import _anthropic, _approvals, _ways

MINE = Passkey()


@pytest.fixture
def gated(upstream: str, openai_upstream: str, tmp_path: pathlib.Path) -> Iterator[Any]:
    """A gateway whose actions wait for a person (as test_approvals.py's)."""
    stops = []

    def make(**rules: Any) -> tuple[str, Run, Gate, pathlib.Path]:
        run = Run(tmp_path)
        path = tmp_path / f"approvals-{len(stops)}.jsonl"
        asks.create(path)
        gate = Gate(Rules(**{"timeout_seconds": 30, **rules}), path, run.edge)
        url, stop = serve(create_app(
            run.edge, {"anthropic": upstream, "openai": openai_upstream + "/v1"}, gate=gate))
        stops.append(stop)
        return url, run, gate, path

    yield make
    for stop in stops:
        stop()


def _next_ask(path: pathlib.Path, done: set[str]) -> dict[str, Any]:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        found = [e for e in asks.waiting(path) if e["ask"] not in done]
        if found:
            return found[0]
        time.sleep(0.05)
    raise AssertionError("no action was held")


def _answer(path: pathlib.Path, ask: dict[str, Any], run_id: str, allow: bool,
            passkey: Passkey | None = MINE, said: bool | None = None, **more: Any) -> None:
    """Answer *ask* as the page does: signed over what it answers (*said*: sign
    another decision than the one sent)."""
    decision = "approved" if (allow if said is None else said) else "rejected"
    signed = passkey.sign("approval", run_id, approves=ask["call"], index=ask["index"],
                          tool=ask["tool"], decision=decision, **more) if passkey else None
    assert asks.answer(path, ask["ask"], allow, passkey=signed,
                       **{k: v for k, v in more.items() if k in ("remember", "explore")})


def test_a_signed_answer_is_taken_and_its_signature_recorded(gated) -> None:
    url, run, _, path = gated(approvers=(MINE.approver(),))
    run_id = run.wrapper.run_id
    thread = threading.Thread(target=lambda: _answer(path, _next_ask(path, set()), run_id, True))
    thread.start()
    response = _anthropic(url, "fake-tool")
    thread.join()
    assert response.status_code == 200
    [approval] = _approvals(run)
    assert approval["body"]["decision"] == "approved"
    assert answers.check_signed(approval, [MINE.approver()]) is None  # as a verifier sees it
    assert run.verify() == {"classification": "verified", "codes": []}


def test_an_answer_not_signed_by_the_person_is_not_taken(gated) -> None:
    """Unsigned, signed by another passkey, or signed over another decision: each
    leaves the action open, says why, and nothing is signed; then the person's
    own signature is taken."""
    url, run, _, path = gated(approvers=(MINE.approver(),))
    run_id = run.wrapper.run_id
    seen: list[str] = []

    def person() -> None:
        ask = _next_ask(path, set())
        for passkey, said, why in ((None, None, "missing"), (Passkey(), None, "invalid"),
                                   (MINE, True, "invalid")):
            _answer(path, ask, run_id, False, passkey=passkey, said=said)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                again = [e for e in asks.waiting(path) if e["ask"] == ask["ask"]]
                if again and again[0].get("unsigned") == why:
                    seen.append(why)
                    break
                time.sleep(0.05)
            assert not _approvals(run)  # nothing signed for it yet
        _answer(path, ask, run_id, False)

    thread = threading.Thread(target=person)
    thread.start()
    response = _anthropic(url, "fake-tool")
    thread.join()
    assert response.status_code == 200
    assert seen == ["missing", "invalid", "invalid"]
    [approval] = _approvals(run)
    assert approval["body"]["decision"] == "rejected"
    assert answers.check_signed(approval, [MINE.approver()]) is None


def test_no_one_answering_needs_no_signature(gated) -> None:
    url, run, _, _ = gated(approvers=(MINE.approver(),), timeout_seconds=1)
    assert _anthropic(url, "fake-tool").status_code == 200
    [approval] = _approvals(run)
    assert approval["body"]["approver"] == "timeout" and "signed" not in approval["body"]


def test_without_approvers_an_answer_needs_no_signature(gated) -> None:
    url, run, _, path = gated()
    thread = threading.Thread(target=lambda: _answer(path, _next_ask(path, set()),
                                                     run.wrapper.run_id, True, passkey=None))
    thread.start()
    assert _anthropic(url, "fake-tool").status_code == 200
    thread.join()
    [approval] = _approvals(run)
    assert "signed" not in approval["body"]


def test_a_way_chosen_is_signed_too(gated) -> None:
    """Denied (signed, asking for other ways), then a way chosen: the ways name
    the alternatives a page signs over; an unsigned choice is not taken."""
    url, run, _, path = gated(approvers=(MINE.approver(),))
    run_id = run.wrapper.run_id
    refused: list[str] = []

    def person() -> None:
        ask = _next_ask(path, set())
        _answer(path, ask, run_id, False, explore=True)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not asks.ways(path):
            time.sleep(0.05)
        [ways] = asks.ways(path)
        assert asks.choose(path, ways["ways"], 0)  # unsigned
        while time.monotonic() < deadline:
            again = [e for e in asks.ways(path) if e["ways"] == ways["ways"]]
            if again and again[0].get("unsigned") == "missing":
                refused.append("missing")
                break
            time.sleep(0.05)
        signed = MINE.sign("path_choice", run_id, alternatives=ways["alternatives"],
                           decision="chosen", index=0)
        assert asks.choose(path, ways["ways"], 0, passkey=signed)

    thread = threading.Thread(target=person)
    thread.start()
    response = _anthropic(url, "fake-tool")
    thread.join()
    assert response.status_code == 200 and refused == ["missing"]
    [listed], [choice] = _ways(run)
    assert choice["body"]["decision"] == "chosen" and choice["body"]["index"] == 0
    assert choice["body"]["alternatives"] == block_digest(listed)
    assert answers.check_signed(choice, [MINE.approver()]) is None


def test_a_passkey_signature_must_have_its_shape() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / "asks.jsonl"
        asks.create(path)
        asks.append(path, {"ask": "a1", "until": time.time() + 60})
        for bad in ({}, {"credential": "x"}, {**MINE.sign("approval", "r", approves="d",
                                                          index=0, tool="t", decision="approved"),
                                              "extra": "y"},
                    dict.fromkeys(("credential", "authenticator_data", "client_data",
                                   "signature"), "has space")):
            status, _ = asks.reply(path, {"id": "a1", "allow": True, "passkey": bad})
            assert status == 400
        assert asks.waiting(path)  # still open


def test_a_tool_whose_name_the_record_hashes_is_signed_as_recorded(gated) -> None:
    """A tool named in no identifier's characters ("météo du jour") is recorded by
    its hash: the ask names it as recorded too, and the page signs over that."""
    url, run, _, path = gated(approvers=(MINE.approver(),))
    run_id = run.wrapper.run_id

    def person() -> None:
        ask = _next_ask(path, set())
        assert ask["tool"] == "météo du jour"
        signed = MINE.sign("approval", run_id, approves=ask["call"], index=ask["index"],
                           tool=ask.get("record_tool", ask["tool"]), decision="approved")
        assert asks.answer(path, ask["ask"], True, passkey=signed)

    thread = threading.Thread(target=person)
    thread.start()
    assert _anthropic(url, "fake-odd-tool").status_code == 200
    thread.join()
    [approval] = _approvals(run)
    assert approval["body"]["tool"].startswith("sha256:")
    assert answers.check_signed(approval, [MINE.approver()]) is None
