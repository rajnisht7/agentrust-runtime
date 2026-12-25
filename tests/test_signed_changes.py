"""A person's changes of authority, signed with their passkey: with approvers in
the contract, the model gateway (models, allowances, exceptions) and the ca2a
edge (agents) take a revoke, restore, allow once or keep only if one of them
signed exactly what the authority block records, with a nonce not used before
(docs/rfcs/signed-answers.md in trace-spec); else the answers file says why."""

from __future__ import annotations

import pathlib
import secrets
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
from agentrust_trace import answers

from agentrust_runtime import asks
from agentrust_runtime.delegation import AgentAuthority
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.authority import Authority
from agentrust_runtime.signed_changes import Changes
from tests.conftest import Run, serve
from tests.passkeys import Passkey, b64
from tests.test_approvals import _anthropic
from tests.test_authority import _authority, _signed
from tests.test_delegation_authority import Signed

MINE = Passkey()


def _change(path: pathlib.Path, run_id: str, how: str, kind: str, name: str,
            passkey: Passkey | None = MINE, nonce: str | None = None,
            said: str | None = None) -> str:
    """Revoke or restore as the page does, signed over what the edge records
    (*said*: sign another change instead)."""
    nonce = nonce or b64(secrets.token_bytes(18))
    if passkey is None:
        asks.change(path, how, kind, name)
    else:
        signature = passkey.sign_change(run_id, change=said or how, kind=kind, name=name,
                                 nonce=nonce)
        asks.change(path, how, kind, name, nonce=nonce, passkey=signature)
    return nonce


def _bodies(run: Any) -> list[dict[str, Any]]:
    return [b["body"] for b in run.blocks if b["kind"] == "authority"]


def _refused(path: pathlib.Path) -> list[tuple[Any, str]]:
    return [(e["unsigned_change"], e["why"]) for e in asks.read(path)[0]
            if "unsigned_change" in e]


def _wait(found: Any) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if found():
            return
        time.sleep(0.02)
    raise AssertionError("it did not happen")


# ── The model gateway ────────────────────────────────────────────────────────


@pytest.fixture
def gateway(upstream: str, tmp_path: pathlib.Path) -> Iterator[tuple[str, Run, Authority,
                                                                    pathlib.Path]]:
    """A gateway whose run pins MINE: (url, run, authority, answers file)."""
    run = Run(tmp_path)
    path = tmp_path / asks.ASKS
    asks.create(path)
    authority = Authority(path, run.edge, wait_seconds=30, approvers=[MINE.approver()])
    url, stop = serve(create_app(run.edge, {"anthropic": upstream}, authority=authority))
    yield url, run, authority, path
    stop()


def test_a_signed_revoke_is_signed_with_the_persons_signature(gateway) -> None:
    _, run, _, path = gateway
    nonce = _change(path, run.edge.run_id, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    [body] = _bodies(run)
    assert body["nonce"] == nonce and "signed" in body
    block = {"run_id": run.edge.run_id, "kind": "authority", "body": body}
    assert answers.check_signed(block, [MINE.approver()]) is None


def test_an_unsigned_bent_or_strangers_change_is_not_taken(gateway) -> None:
    _, run, authority, path = gateway
    _change(path, run.edge.run_id, "revoke", "model", "fake-text", passkey=None)
    bent = _change(path, run.edge.run_id, "revoke", "model", "fake-text", said="restore")
    stranger = _change(path, run.edge.run_id, "revoke", "model", "fake-text", passkey=Passkey())
    _wait(lambda: len(_refused(path)) == 3)
    assert _refused(path) == [(None, "missing"), (bent, "invalid"), (stranger, "invalid")]
    assert _bodies(run) == [] and not authority.revoked("model", "fake-text")


def test_a_signed_restore_used_again_is_not_taken(gateway) -> None:
    _, run, authority, path = gateway
    _change(path, run.edge.run_id, "revoke", "model", "fake-text")
    again = _change(path, run.edge.run_id, "restore", "model", "fake-text")
    _change(path, run.edge.run_id, "revoke", "model", "fake-text")
    entries = [e for e in asks.read(path)[0] if e.get("nonce") == again]
    asks.append(path, entries[0])  # the same signed restore, written again
    _wait(lambda: _refused(path))
    assert _refused(path) == [(again, "invalid")]
    assert [b["change"] for b in _bodies(run)] == ["revoke", "restore", "revoke"]
    assert authority.revoked("model", "fake-text")


def test_a_held_call_waits_for_the_persons_signed_answer(gateway) -> None:
    url, run, _, path = gateway
    _change(path, run.edge.run_id, "revoke", "model", "fake-text")
    _signed(path, "revoke", "model", "fake-text")
    got: list[Any] = []
    call = threading.Thread(target=lambda: got.append(_anthropic(url, "fake-text")), daemon=True)
    call.start()
    _wait(lambda: [e for e in asks.waiting(path) if "authority" in e])
    [ask] = [e["ask"] for e in asks.waiting(path) if "authority" in e]
    asks.answer(path, ask, True, restore=True)  # unsigned: not the person's answer
    _wait(lambda: [e for e in asks.waiting(path) if e.get("unsigned") == "missing"])
    assert call.is_alive() and not got  # the call still waits
    nonce = b64(secrets.token_bytes(18))
    asks.answer(path, ask, True, restore=True, nonce=nonce, passkey=MINE.sign_change(
        run.edge.run_id, change="restore", kind="model", name="fake-text",
        nonce=nonce))
    call.join(20)
    assert got and [b["change"] for b in _bodies(run)] == ["revoke", "restore"]
    assert _bodies(run)[1]["nonce"] == nonce
    assert _authority(run)[1] == ("restore", "model", "local-user")


# ── The ca2a edge ────────────────────────────────────────────────────────────


def test_the_ca2a_edge_takes_only_signed_changes(tmp_path) -> None:
    path = tmp_path / asks.ASKS
    asks.create(path)
    signed = Signed()
    run_id = "sha256:" + "a" * 64
    authority = AgentAuthority(path, signed, changes=Changes(run_id, [MINE.approver()]))
    _change(path, run_id, "revoke", "agent", "worker", passkey=None)
    authority.sync()
    assert signed.blocks == [] and _refused(path) == [(None, "missing")]
    nonce = _change(path, run_id, "revoke", "agent", "worker")
    authority.sync()
    assert signed.blocks == [("revoke", "worker", "local-user")]
    assert signed.signatures[0]["nonce"] == nonce


def test_a_hand_off_held_waits_for_the_persons_signed_answer(tmp_path) -> None:
    path = tmp_path / asks.ASKS
    asks.create(path)
    signed = Signed()
    run_id = "sha256:" + "b" * 64
    authority = AgentAuthority(path, signed, changes=Changes(run_id, [MINE.approver()]))
    _change(path, run_id, "revoke", "agent", "worker")
    authority.sync()
    held = threading.Thread(target=authority.hold, args=("worker",), daemon=True)
    held.start()
    _wait(lambda: [e for e in asks.waiting(path) if "authority" in e])
    [ask] = [e["ask"] for e in asks.waiting(path) if "authority" in e]
    asks.answer(path, ask, True)  # unsigned
    _wait(lambda: [e for e in asks.waiting(path) if e.get("unsigned") == "missing"])
    assert held.is_alive()
    nonce = b64(secrets.token_bytes(18))
    asks.answer(path, ask, True, nonce=nonce, passkey=MINE.sign_change(
        run_id, change="allow_once", kind="agent", name="worker", nonce=nonce))
    held.join(20)
    assert signed.blocks[1] == ("allow_once", "worker", "local-user")
    assert authority.take("worker") and not authority.take("worker")


# ── The answers file ─────────────────────────────────────────────────────────


def test_a_signed_change_must_have_its_shape(tmp_path) -> None:
    path = tmp_path / asks.ASKS
    asks.create(path)
    signature = MINE.sign_change("sha256:" + "c" * 64, change="revoke", kind="tool",
                          name="t", nonce="n" * 16)
    assert asks.reply(path, {"authority": "revoke", "kind": "tool", "name": "t",
                             "nonce": "n" * 16, "passkey": signature})[0] == 200
    for bad in ({"nonce": "short", "passkey": signature}, {"nonce": "n" * 16},
                {"passkey": signature}, {"nonce": "n" * 16, "passkey": {"credential": "x"}}):
        status, said = asks.reply(path, {"authority": "revoke", "kind": "tool", "name": "t",
                                         **bad})
        assert status == 400, bad
    asks.append(path, {"ask": "q1", "edge": "model-gateway", "call": "sha256:" + "d" * 64,
                       "index": 0, "tool": "t", "until": time.time() + 60})
    status, said = asks.reply(path, {"id": "q1", "allow": True, "nonce": "n" * 16,
                                     "passkey": signature})
    assert status == 400 and "nonce" in said["error"]  # a nonce only with a held use
