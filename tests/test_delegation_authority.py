"""Revoking an agent at the ca2a edge: a hand-off to it waits for the person,
and whether it is made is decided with its block (delegation.AgentAuthority)."""

from __future__ import annotations

import json
import pathlib
import threading
import time
from typing import Any

import pytest

from agentrust_runtime import asks
from agentrust_runtime.delegation import AgentAuthority


class Signed:
    """The authority blocks the edge would sign, in order."""

    def __init__(self) -> None:
        self.blocks: list[tuple[str, str, str]] = []
        self.signatures: list[Any] = []

    def __call__(self, how: str, name: str, by: str, signature: Any = None) -> str:
        self.blocks.append((how, name, by))
        self.signatures.append(signature)
        return f"sha256:{len(self.blocks):064x}"


def _authority(tmp_path: pathlib.Path, wait: float = 30) -> tuple[AgentAuthority, Signed, Any]:
    path = tmp_path / asks.ASKS
    asks.create(path)
    signed = Signed()
    return AgentAuthority(path, signed, wait_seconds=wait), signed, path


def _answer(path: pathlib.Path, allow: bool, restore: bool = False) -> threading.Thread:
    def go() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            open_ = [e["ask"] for e in asks.waiting(path) if "authority" in e]
            if open_:
                asks.answer(path, open_[0], allow, restore=restore)
                return
            time.sleep(0.02)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


@pytest.mark.parametrize(("allow", "restore", "change", "takes"), [
    (True, False, "allow_once", [True, False]),
    (True, True, "restore", [True, True]),
    (False, False, "keep", [False, False]),
])
def test_a_hand_off_to_a_revoked_agent_waits_for_the_person(tmp_path, allow, restore, change,
                                                             takes):
    authority, signed, path = _authority(tmp_path)
    asks.change(path, "revoke", "agent", "worker")
    _answer(path, allow, restore)
    authority.hold("worker")
    assert signed.blocks == [("revoke", "worker", "local-user"), (change, "worker", "local-user")]
    assert [authority.take("worker") for _ in takes] == takes
    [ask] = [e for e in asks.read(path)[0] if "ask" in e]
    assert ask["edge"] == "ca2a" and ask["authority"] == {"kind": "agent", "name": "worker"}
    [closed] = [e for e in asks.read(path)[0] if "closed" in e]
    assert closed["allow"] is allow and closed["by"] == "local-user"


def test_no_answer_in_time_keeps_it_revoked(tmp_path):
    authority, signed, path = _authority(tmp_path, wait=0.5)
    asks.change(path, "revoke", "agent", "worker")
    authority.hold("worker")
    assert signed.blocks[-1] == ("keep", "worker", "timeout")
    assert authority.take("worker") is False


def test_restored_from_the_panel_a_held_hand_off_goes_on(tmp_path):
    authority, signed, path = _authority(tmp_path)
    asks.change(path, "revoke", "agent", "worker")

    def restore() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not asks.waiting(path):
            time.sleep(0.02)
        asks.change(path, "restore", "agent", "worker")

    threading.Thread(target=restore, daemon=True).start()
    started = time.monotonic()
    authority.hold("worker")
    assert time.monotonic() - started < 10
    assert signed.blocks == [("revoke", "worker", "local-user"),
                             ("restore", "worker", "local-user")]
    assert authority.take("worker") is True
    [closed] = [e for e in asks.read(path)[0] if "closed" in e]
    assert closed["allow"] is True and closed["authority"] is None


def test_another_agent_is_not_held(tmp_path):
    authority, signed, path = _authority(tmp_path)
    asks.change(path, "revoke", "agent", "worker")
    authority.hold("writer")
    assert authority.take("writer") is True
    assert not any("ask" in e for e in asks.read(path)[0])


def test_a_restore_clears_allow_once(tmp_path):
    """As trace-spec reads the chain: an allow-once does not outlive a restore."""
    authority, signed, path = _authority(tmp_path)
    asks.change(path, "revoke", "agent", "worker")
    _answer(path, True)
    authority.hold("worker")
    asks.change(path, "restore", "agent", "worker")
    asks.change(path, "revoke", "agent", "worker")
    assert authority.take("worker") is False


def test_only_changes_that_change_something_are_signed(tmp_path):
    authority, signed, path = _authority(tmp_path)
    asks.change(path, "restore", "agent", "worker")
    asks.change(path, "revoke", "agent", "worker")
    asks.change(path, "revoke", "agent", "worker")
    asks.change(path, "revoke", "tool", "writer")  # cMCP's, not this edge's
    authority.sync()
    assert signed.blocks == [("revoke", "worker", "local-user")]
    assert [e for e in asks.read(path)[0] if "signed" in e] == [
        {"signed": "revoke", "edge": "ca2a", "kind": "agent", "name": "worker",
         "by": "local-user", "block": "sha256:" + "0" * 63 + "1"}]


def test_no_change_is_signed_while_a_hand_off_is_being_decided(tmp_path):
    authority, signed, path = _authority(tmp_path)
    asks.change(path, "revoke", "agent", "worker")
    with authority.lock:
        signing = threading.Thread(target=authority.sync)
        signing.start()
        signing.join(0.3)
        assert signing.is_alive() and signed.blocks == []
    signing.join(5)
    assert signed.blocks == [("revoke", "worker", "local-user")]


def test_the_watcher_signs_changes_and_stops(tmp_path):
    authority, signed, path = _authority(tmp_path)
    authority.start()
    asks.change(path, "revoke", "agent", "worker")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not signed.blocks:
        time.sleep(0.02)
    assert signed.blocks == [("revoke", "worker", "local-user")]
    authority.stop()
    assert authority._watcher is not None and not authority._watcher.is_alive()


def test_settings_say_whether_the_run_holds_actions(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agentrust_runtime import delegation

    for approvals in (False, True):
        out = tmp_path / f"d{approvals}.json"
        delegation.write_delegate_file(out, Ed25519PrivateKey.generate(),
                                       {"worker": "http://127.0.0.1:9"}, {},
                                       tmp_path / asks.ASKS, approvals=approvals)
        settings = json.loads(out.read_text())
        assert (settings["asks"], settings["approvals"]) == (str(tmp_path / asks.ASKS), approvals)


def test_closing_the_edge_stops_the_watcher_before_the_chain(tmp_path):
    from agentrust_runtime import delegation

    authority, _, _ = _authority(tmp_path)
    authority.start()
    order: list[str] = []
    edge = delegation.DelegationEdge.__new__(delegation.DelegationEdge)
    edge.authority = authority

    class Live:
        def close(self) -> None:
            order.append("alive" if authority._watcher.is_alive() else "stopped")

    edge._live = Live()
    edge.close()
    assert order == ["stopped"]
