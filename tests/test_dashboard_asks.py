"""The dashboard and approvals: what a run holds for a person is listed and
streamed, and the page (only) answers it."""

from __future__ import annotations

import json
import pathlib
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from agentrust_runtime import asks
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, signed_in
from tests.test_dashboard import NAME, _events, _live_run


@pytest.fixture
def dashboard(tmp_path: pathlib.Path) -> Iterator[tuple[str, pathlib.Path]]:
    root = tmp_path / "runs"
    root.mkdir()
    url, stop = serve(create_app(root, static=tmp_path / "static", poll=0.05))
    yield url, root
    stop()


def _holding(root: pathlib.Path, *held: tuple[str, float]) -> pathlib.Path:
    """A live run holding actions: (ask id, seconds until it times out)."""
    directory = _live_run(root)
    path = directory / asks.ASKS
    asks.create(path)
    for i, (ask, seconds) in enumerate(held):
        asks.append(path, {"ask": ask, "edge": "model-gateway", "call": "sha256:" + "c" * 64,
                           "index": i, "tool": "Bash", "input": {"command": f"ls {i}"},
                           "until": time.time() + seconds})
    return directory


def _answer(url: str, body: Any, **headers: str) -> httpx.Response:
    return httpx.post(url + f"/api/runs/{NAME}/asks", content=json.dumps(body),
                      cookies=signed_in(url),
                      headers={"content-type": "application/json", "origin": url, **headers})


def test_what_waits_is_listed_with_the_time_left(dashboard):
    url, root = dashboard
    _holding(root, ("a1", 60), ("a2", -1))  # the second has timed out
    [listed] = httpx.get(url + "/api/runs").json()
    assert listed["waiting"] == 1
    [ask] = httpx.get(url + f"/api/runs/{NAME}/asks").json()["asks"]
    assert {k: ask[k] for k in ("id", "call", "index", "tool", "input")} == {
        "id": "a1", "call": "sha256:" + "c" * 64, "index": 0, "tool": "Bash",
        "input": {"command": "ls 0"}}
    assert 55 <= ask["seconds_left"] <= 60


def test_a_run_without_approvals_has_no_waiting_count(dashboard):
    url, root = dashboard
    _live_run(root)
    [listed] = httpx.get(url + "/api/runs").json()
    assert "waiting" not in listed
    assert httpx.get(url + f"/api/runs/{NAME}/asks").json() == {
        "asks": [], "ways": [], "rules": [], "restartable": False}


@pytest.mark.parametrize("remember", [None, "action", "tool"])
def test_the_page_answers_and_the_answer_reaches_the_file(dashboard, remember):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    body = {"id": "a1", "allow": True, **({"remember": remember} if remember else {})}
    assert _answer(url, body).json() == {"answered": "a1"}
    sent = {"answer": "a1", "allow": True, **({"remember": remember} if remember else {})}
    assert asks.read(directory / asks.ASKS)[0][-1] == sent
    assert httpx.get(url + f"/api/runs/{NAME}/asks").json() == {
        "asks": [], "ways": [], "rules": [], "restartable": False}
    assert _answer(url, {"id": "a1", "allow": False}).status_code == 409  # answered already


@pytest.mark.parametrize("body", [
    {"id": "a1"}, {"allow": True}, {"id": 1, "allow": True}, {"id": "a1", "allow": "yes"},
    {"id": "a1", "allow": True, "remember": "everything"},
    {"id": "a1", "allow": False, "remember": "tool"},  # a denial is not remembered
    {"id": "a1", "allow": True, "extra": 1}, ["a1", True],
])
def test_a_malformed_answer_is_refused(dashboard, body):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    assert _answer(url, body).status_code == 400
    assert [e for e in asks.read(directory / asks.ASKS)[0] if "answer" in e] == []


@pytest.mark.parametrize("headers", [{"origin": "https://evil.example"}, {"origin": "null"},
                                     {"content-type": "text/plain"}])
def test_only_the_page_itself_may_answer(dashboard, headers):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    assert _answer(url, {"id": "a1", "allow": True}, **headers).status_code == 403
    no_origin = httpx.post(url + f"/api/runs/{NAME}/asks", json={"id": "a1", "allow": True})
    assert no_origin.status_code == 403
    assert [e for e in asks.read(directory / asks.ASKS)[0] if "answer" in e] == []


def test_a_finished_run_takes_no_answer(dashboard):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    (directory / "bundle.json").write_text(json.dumps({"blocks": [], "contract": None}))
    assert httpx.get(url + f"/api/runs/{NAME}/asks").json() == {
        "asks": [], "ways": [], "rules": [], "restartable": False}
    assert _answer(url, {"id": "a1", "allow": True}).status_code == 409


def test_the_run_stream_sends_what_waits_as_it_changes(dashboard):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    seen: list[list[str]] = []
    with httpx.stream("GET", url + f"/api/runs/{NAME}/events", timeout=10) as got:
        for event, data in _events(got):
            if event != "asks":
                continue
            seen.append([a["id"] for a in data])
            if len(seen) == 1:
                asks.append(directory / asks.ASKS, {"answer": "a1", "allow": False})
            else:
                break
    assert seen == [["a1"], []]


def test_the_guidance_texts_are_served_for_the_page_to_check(dashboard):
    url, root = dashboard
    directory = _live_run(root)
    (directory / "approvals-rules.json").write_text(json.dumps({
        "timeout_seconds": 60,
        "guidance": {"Bash": {"text": "Describe it instead.", "salt": "c2FsdA",
                              "commitment": "sha256:" + "a" * 64},
                     "bad": {"text": 1, "salt": "x"}},
        "default_guidance": {"text": "Ask first.", "salt": "c2FsdA", "commitment": "x"},
    }))
    assert httpx.get(url + f"/api/runs/{NAME}/inputs").json()["approvals"] == {
        "guidance": {"Bash": {"text": "Describe it instead.", "salt": "c2FsdA"}},
        "default_guidance": {"text": "Ask first.", "salt": "c2FsdA"}}


def test_no_approvals_no_guidance(dashboard):
    url, root = dashboard
    _live_run(root)
    assert "approvals" not in httpx.get(url + f"/api/runs/{NAME}/inputs").json()


WAYS = [{"title": "Use the forecast", "plan": "1. Ask.\n2. Sum up.", "tools": ["get_forecast"]},
        {"title": "Ask the user", "plan": "Ask.", "tools": []}]


def _proposing(root: pathlib.Path, seconds: float = 60) -> pathlib.Path:
    directory = _holding(root)
    asks.append(directory / asks.ASKS, {"ways": "w1", "edge": "model-gateway",
                                        "call": "sha256:" + "c" * 64, "paths": WAYS,
                                        "until": time.time() + seconds})
    return directory


def test_ways_waiting_for_a_choice_are_listed_and_counted_apart(dashboard):
    url, root = dashboard
    _proposing(root)
    [listed] = httpx.get(url + "/api/runs").json()
    assert (listed["waiting"], listed["choosing"]) == (0, 1)
    got = httpx.get(url + f"/api/runs/{NAME}/asks").json()
    assert got["asks"] == []
    [ways] = got["ways"]
    assert {k: ways[k] for k in ("id", "call", "paths")} == {
        "id": "w1", "call": "sha256:" + "c" * 64, "paths": WAYS}
    assert 55 <= ways["seconds_left"] <= 60


@pytest.mark.parametrize("path", [1, None])
def test_the_page_chooses_a_way_or_none(dashboard, path):
    url, root = dashboard
    directory = _proposing(root)
    assert _answer(url, {"ways": "w1", "path": path}).json() == {"chosen": "w1"}
    assert asks.read(directory / asks.ASKS)[0][-1] == {"choose": "w1", "path": path}
    assert _answer(url, {"ways": "w1", "path": 0}).status_code == 409  # chosen already


@pytest.mark.parametrize("body, status", [
    ({"ways": "w1", "path": 2}, 400),        # no such way
    ({"ways": "w1", "path": True}, 400),
    ({"ways": "w1", "path": "1"}, 400),
    ({"ways": 1, "path": 0}, 400),
    ({"ways": "w1"}, 400),
    ({"ways": "nope", "path": 0}, 409),
])
def test_a_malformed_choice_is_refused(dashboard, body, status):
    url, root = dashboard
    directory = _proposing(root)
    assert _answer(url, body).status_code == status
    assert [e for e in asks.read(directory / asks.ASKS)[0] if "choose" in e] == []


def test_the_page_denies_and_explores(dashboard):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    assert _answer(url, {"id": "a1", "allow": False, "explore": True}).status_code == 200
    assert asks.read(directory / asks.ASKS)[0][-1] == {"answer": "a1", "allow": False,
                                                       "explore": True}


@pytest.mark.parametrize("body", [
    {"id": "a1", "allow": True, "explore": True},     # only a denial explores
    {"id": "a1", "allow": False, "explore": False},
    {"id": "a1", "allow": False, "explore": "yes"},
])
def test_explore_only_on_a_denial(dashboard, body):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    assert _answer(url, body).status_code == 400
    assert [e for e in asks.read(directory / asks.ASKS)[0] if "answer" in e] == []


def test_only_the_page_itself_may_choose(dashboard):
    url, root = dashboard
    _proposing(root)
    assert _answer(url, {"ways": "w1", "path": 0}, origin="http://evil.example").status_code == 403


def test_the_run_stream_sends_the_ways_as_they_change(dashboard):
    url, root = dashboard
    directory = _proposing(root)
    seen: list[list[str]] = []
    with httpx.stream("GET", url + f"/api/runs/{NAME}/events", timeout=10) as got:
        for event, data in _events(got):
            if event != "ways":
                continue
            seen.append([w["id"] for w in data])
            if len(seen) == 1:
                assert data[0]["paths"] == WAYS
                asks.append(directory / asks.ASKS, {"choose": "w1", "path": 0})
            else:
                break
    assert seen == [["w1"], []]


def test_a_run_lists_the_runs_its_relayed_questions_come_from(dashboard):
    url, root = dashboard
    directory = _holding(root, ("a1", 60))
    child = "sha256:" + "1" * 64
    asks.append(directory / asks.ASKS, {"ask": "c-a1", "edge": "ca2a", "agent": "worker",
                                        "child_run": child, "call": None, "tool": "Bash",
                                        "input": {}, "until": time.time() + 60})
    asks.append(directory / asks.ASKS, {"ways": "c-w1", "edge": "ca2a", "agent": "worker",
                                        "child_run": child, "call": None, "paths": WAYS,
                                        "until": time.time() + 60})
    [listed] = httpx.get(url + "/api/runs").json()
    assert (listed["waiting"], listed["choosing"]) == (2, 1)
    assert (listed["relayed"], listed["relayed_ways"]) == ([child], [child])
    got = httpx.get(url + f"/api/runs/{NAME}/asks").json()
    relayed = [a for a in got["asks"] if a["id"] == "c-a1"][0]
    assert (relayed["agent"], relayed["child_run"]) == ("worker", child)


def test_what_is_revoked_is_served_with_the_agents_names_only(dashboard):
    url, root = dashboard
    directory = _holding(root)
    (directory / "edges").mkdir(exist_ok=True)
    (directory / "edges" / "ca2a-delegate.json").write_text(json.dumps({
        "peers": {"writer": "http://127.0.0.1:9", "search": "http://127.0.0.1:8"},
        "holder_key": "SECRET-KEY", "token": "SECRET-TOKEN", "chain": []}))
    asks.append(directory / asks.ASKS, {"signed": "revoke", "edge": "cmcp", "kind": "tool",
                                        "name": "search", "by": "local-user", "block": "x"})
    got = httpx.get(url + f"/api/runs/{NAME}/authority")
    assert got.json() == {"revoked": {"cmcp": [{"kind": "tool", "name": "search"}]},
                          "agents": ["search", "writer"], "live": True}
    assert "SECRET" not in got.text
    assert httpx.get(url + "/api/runs/nope/authority").status_code == 404
    (directory / "bundle.json").write_text("{}")  # the run is over: nothing to change
    assert httpx.get(url + f"/api/runs/{NAME}/authority").json()["live"] is False


def test_a_held_use_is_listed_as_what_it_is(dashboard):
    url, root = dashboard
    directory = _holding(root)
    asks.append(directory / asks.ASKS, {"ask": "u1", "edge": "cmcp", "until": time.time() + 60,
                                        "authority": {"kind": "tool", "name": "search"}})
    [held] = httpx.get(url + f"/api/runs/{NAME}/asks").json()["asks"]
    assert (held["id"], held["authority"], held["edge"]) == (
        "u1", {"kind": "tool", "name": "search"}, "cmcp")


def test_the_page_revokes_and_restores(dashboard):
    url, root = dashboard
    directory = _holding(root)
    assert _answer(url, {"authority": "revoke", "kind": "model", "name": "m"}).status_code == 200
    assert _answer(url, {"authority": "revoke", "kind": "model"}).status_code == 400
    assert _answer(url, {"authority": "revoke", "kind": "model", "name": "m"},
                   origin="http://evil.example").status_code == 403
    assert asks.read(directory / asks.ASKS)[0] == [
        {"authority": "revoke", "kind": "model", "name": "m"}]


def test_a_restart_names_rules_the_run_takes(tmp_path):
    from agentrust_runtime import asks

    path = tmp_path / asks.ASKS
    asks.create(path)
    status, said = asks.reply(path, {"restart": ["prefer: be brief"]})
    assert status == 409 and "cannot be re-run" in said["error"]  # not a live run's caller
    (tmp_path / asks.RESTARTABLE).touch()
    # Rules only for a run with the model gateway that enforces them.
    status, said = asks.reply(path, {"restart": ["prefer: be brief"]})
    assert status == 409 and "no model gateway" in said["error"]
    (tmp_path / "contract.json").write_text(json.dumps({"edge_keys": {"model-gateway": {}}}))
    assert asks.reply(path, {"restart": ["prefer: be brief", "restrict tool rm"]}) == (
        200, {"restart": 2})
    assert asks.read(path)[0] == [{"restart": ["prefer: be brief", "restrict tool rm"]}]
    for bad in ({"restart": ["limit 2"]}, {"restart": [5]},
                {"restart": ["prefer: x"], "other": 1}, {"restart": "prefer: x"},
                {"restart": ["prefer: x"] * 33}):
        status, said = asks.reply(path, bad)
        assert status == 400, bad
    assert len(asks.read(path)[0]) == 1  # nothing else written
    # No rules: re-run with the first attempt's rules.
    assert asks.reply(path, {"restart": []}) == (200, {"restart": 0})
    assert asks.read(path)[0][-1] == {"restart": []}


def test_a_person_stops_the_run(tmp_path):
    from agentrust_runtime import asks

    path = tmp_path / asks.ASKS
    asks.create(path)
    assert asks.reply(path, {"stop": "person"}) == (200, {"stop": "person"})
    assert asks.read(path)[0] == [{"stop": "person", "by": "local-user"}]
    # Only that: no other reason, no other member, and not said by someone else.
    for bad in ({"stop": "person", "by": "cmcp"}, {"stop": "deny_limit"}):
        assert asks.reply(path, bad)[0] == 400, bad
    assert len(asks.read(path)[0]) == 1
