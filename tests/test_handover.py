"""Handing a run's approvals to the child run a hand-off starts: what the host
gives the child, and the relay of the child's questions to the parent run's
person (trace-spec docs/rfcs/run-groups.md, child_oversight_lower)."""

from __future__ import annotations

import json
import pathlib
import sys
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

pytest.importorskip("ca2a_runtime")
from agentrust_runtime import asks, delegation  # noqa: E402
from agentrust_runtime.delegation import STATUS_PATH  # noqa: E402
from agentrust_runtime.host import AgentHost, create_app, with_handed  # noqa: E402
from agentrust_runtime.run import RunError  # noqa: E402
from tests.conftest import serve  # noqa: E402

AGENTS = pathlib.Path(__file__).resolve().parent / "agents"
HANDED = {"timeout_seconds": 60, "except": ["search", "fetch"], "deny_limit": 3,
          "aliases": {"web": "search"}, "explore_all": True}


# ── What the child run's contract gets ──────────────────────────────────────


def test_nothing_handed_leaves_the_template():
    template = {"requester": {"id": "w"}}
    assert with_handed(template, None) is template


def test_handed_approvals_become_the_childs_when_the_host_has_none():
    assert with_handed({"requester": {"id": "w"}}, HANDED)["approvals"] == HANDED


def test_the_stricter_of_the_two_for_each():
    own = {"timeout_seconds": 30, "except": ["search", "notes"], "deny_limit": 5,
           "aliases": {"web": "search", "kb": "notes"}}
    merged = with_handed({"approvals": own}, HANDED)["approvals"]
    assert merged == {"timeout_seconds": 30, "except": ["search"], "deny_limit": 3,
                      "aliases": {"web": "search"}, "explore_all": True}


def test_the_host_asking_everything_keeps_asking_everything():
    merged = with_handed({"approvals": {"timeout_seconds": 600}}, HANDED)["approvals"]
    assert merged == {"timeout_seconds": 60, "deny_limit": 3, "explore_all": True}


@pytest.mark.parametrize("handed", [{}, {"timeout_seconds": "60"}, ["timeout_seconds"], 3])
def test_approvals_that_are_not_a_contracts_are_refused(handed):
    with pytest.raises(ValueError):
        with_handed({}, handed)


# ── The host ─────────────────────────────────────────────────────────────────


def _host(tmp_path: pathlib.Path, **kw: Any) -> AgentHost:
    return AgentHost("worker", [sys.executable, str(AGENTS / "worker.py")],
                     {"requester": {"id": "workload:worker-host"}}, Ed25519PrivateKey.generate(),
                     [Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()],
                     runs_dir=tmp_path / "runs", **kw)


def test_the_child_template_narrows_the_scope_and_holds_the_approvals(tmp_path):
    host = _host(tmp_path)
    host.template = {**host.template, "scope": {"tools": ["search", "fetch"]}}
    made = host.child_template({"task": "t", "scope": {"tools": ["search"]}, "approvals": HANDED})
    assert made["scope"] == {"tools": ["search"]} and made["approvals"] == HANDED
    assert "approvals" not in host.child_template({"task": "t"})


def test_a_host_without_a_model_gateway_cannot_hold_the_childs_actions(tmp_path):
    """The child run would ask nothing: the hand-off is refused, not run without."""
    from agentrust_runtime.run import RecordedRun

    host = _host(tmp_path)
    with pytest.raises(RunError, match="model upstream"):
        RecordedRun(with_handed(host.template, HANDED), host.requester,
                    runs_dir=tmp_path / "runs", task="t", command=["true"])


@pytest.fixture
def child(tmp_path: pathlib.Path) -> Any:
    """A host serving one running child run, its approvals.jsonl holding one
    action and one list of ways."""
    host = _host(tmp_path)
    path = tmp_path / "child" / asks.ASKS
    path.parent.mkdir()
    asks.create(path)
    asks.append(path, {"ask": "a1", "edge": "model-gateway", "call": "sha256:" + "c" * 64,
                       "index": 0, "tool": "Bash", "input": {"command": "ls"},
                       "until": time.time() + 60})
    asks.append(path, {"ways": "w1", "edge": "model-gateway", "call": "sha256:" + "c" * 64,
                       "paths": [{"title": "T", "plan": "P", "tools": []}],
                       "until": time.time() + 60})
    run_id = "sha256:" + "1" * 64
    host._runs[run_id] = {"token": "secret", "state": "running", "asks": path}
    url, stop = serve(create_app(host))
    yield {"url": url, "run": run_id, "path": path, "host": host}
    stop()


def _auth(token: str | None) -> dict[str, str]:
    return {"authorization": f"Bearer {token}"} if token is not None else {}


def _asks(child: dict[str, Any], token: str | None = "secret") -> httpx.Response:
    return httpx.get(f"{child['url']}{STATUS_PATH}{child['run']}/asks", headers=_auth(token))


def _reply(child: dict[str, Any], body: Any, token: str | None = "secret") -> httpx.Response:
    return httpx.post(f"{child['url']}{STATUS_PATH}{child['run']}/asks", content=json.dumps(body),
                      headers=_auth(token))


def test_the_host_lists_what_the_child_waits_for(child):
    got = _asks(child).json()
    assert [a["ask"] for a in got["asks"]] == ["a1"]
    assert [w["ways"] for w in got["ways"]] == ["w1"]


@pytest.mark.parametrize("token", ["wrong", None])
def test_only_the_holder_of_the_token_sees_or_answers(child, token):
    assert _asks(child, token).status_code == 404
    assert _reply(child, {"id": "a1", "allow": True}, token).status_code == 404
    assert [e for e in asks.read(child["path"])[0] if "answer" in e] == []


def test_the_host_takes_a_reply_into_the_childs_file(child):
    assert _reply(child, {"id": "a1", "allow": False, "explore": True}).status_code == 200
    assert _reply(child, {"ways": "w1", "path": 0}).status_code == 200
    entries = asks.read(child["path"])[0]
    assert {"answer": "a1", "allow": False, "explore": True} in entries
    assert {"choose": "w1", "path": 0} in entries
    assert _reply(child, {"id": "a1", "allow": True}).status_code == 409  # answered already


@pytest.mark.parametrize("body", [{"id": "a1"}, {"ways": "w1", "path": 5}, "yes", None])
def test_the_host_refuses_a_malformed_reply(child, body):
    assert _reply(child, body).status_code == 400


def test_an_ended_child_waits_for_nothing(child):
    child["host"]._runs[child["run"]]["state"] = "ended"
    assert _asks(child).json() == {"asks": [], "ways": []}
    assert _reply(child, {"id": "a1", "allow": True}).status_code == 409


def test_the_status_never_shows_where_the_childs_file_is(child):
    status = httpx.get(f"{child['url']}{STATUS_PATH}{child['run']}",
                       headers={"authorization": "Bearer secret"}).json()
    assert status == {"state": "running"}


# ── The delegating edge ──────────────────────────────────────────────────────


def _edge(path: pathlib.Path) -> Any:
    edge = delegation.DelegationEdge.__new__(delegation.DelegationEdge)
    edge.asks_path, edge._used = path, set()
    edge.wait_seconds, edge.unreachable_seconds, edge.poll_seconds = 30.0, 5.0, 0.05
    return edge


def test_the_edge_takes_each_hand_off_decision_once(tmp_path):
    path = tmp_path / asks.ASKS
    asks.create(path)
    asks.append(path, {"granted": "g0", "tool": "t", "args": "hmac-sha256:a"})  # no decision
    asks.append(path, {"granted": "g1", "tool": "t", "args": "hmac-sha256:a",
                       "handover": "selected"})  # selected, yet nothing handed: skipped
    asks.append(path, {"granted": "g2", "tool": "t", "args": "hmac-sha256:a",
                       "handover": "all", "handed": HANDED})
    asks.append(path, {"granted": "g3", "tool": "t", "args": "hmac-sha256:a",
                       "handover": "none", "handed": HANDED})
    edge = _edge(path)
    assert edge._handover("hmac-sha256:b") is None  # another hand-off
    assert edge._handover("hmac-sha256:a") == ("all", HANDED)
    assert edge._handover("hmac-sha256:a") == ("none", None)  # handed nothing, whatever it says
    assert edge._handover("hmac-sha256:a") is None  # each decision once


def test_the_relay_carries_questions_and_replies_both_ways(child, tmp_path):
    parent = tmp_path / "parent" / asks.ASKS
    parent.parent.mkdir()
    asks.create(parent)
    relay = delegation._Relay(parent, child["url"], child["run"], "secret", "worker")
    relay.step()
    [ask] = asks.waiting(parent)
    [ways] = asks.ways(parent)
    assert (ask["agent"], ask["child_run"], ask["tool"], ask["input"]) == (
        "worker", child["run"], "Bash", {"command": "ls"})
    assert ways["paths"] == [{"title": "T", "plan": "P", "tools": []}]
    # The person answers in the parent run; the relay carries it to the child.
    asks.answer(parent, ask["ask"], False, explore=True)
    asks.choose(parent, ways["ways"], 0)
    relay.step()
    child_entries = asks.read(child["path"])[0]
    assert {"answer": "a1", "allow": False, "explore": True} in child_entries
    assert {"choose": "w1", "path": 0} in child_entries
    # The child no longer waits: its questions close in the parent too.
    relay.step()
    assert asks.waiting(parent) == [] and asks.ways(parent) == []


def test_a_question_the_child_settled_closes_in_the_parent(child, tmp_path):
    parent = tmp_path / "parent" / asks.ASKS
    parent.parent.mkdir()
    asks.create(parent)
    relay = delegation._Relay(parent, child["url"], child["run"], "secret", "worker")
    relay.step()
    asks.append(child["path"], {"closed": "a1", "allow": False, "by": "timeout"})
    relay.step()
    assert asks.waiting(parent) == [] and len(asks.ways(parent)) == 1
    relay.close()  # the child ended
    assert asks.ways(parent) == []


def test_a_reply_meant_for_the_other_kind_is_not_carried(child, tmp_path):
    parent = tmp_path / "parent" / asks.ASKS
    parent.parent.mkdir()
    asks.create(parent)
    relay = delegation._Relay(parent, child["url"], child["run"], "secret", "worker")
    relay.step()
    [ways] = asks.ways(parent)
    asks.append(parent, {"answer": ways["ways"], "allow": True})  # an answer to a list of ways
    relay.step()
    assert [e for e in asks.read(child["path"])[0] if "answer" in e] == []
    # ... nor does it keep the person's choice for that list from going.
    asks.choose(parent, ways["ways"], 0)
    relay.step()
    assert {"choose": "w1", "path": 0} in asks.read(child["path"])[0]
