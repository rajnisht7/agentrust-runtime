"""The dashboard service: what it serves, what it never serves, and live events."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any

import httpx
from agentrust_trace.behavior import block_digest
import pytest

from agentrust_runtime import dashboard as dashboard_module
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, signed_in
from tests.test_wrapper import WEATHER, _go

NAME = "20261121T072441Z-d7978906"
BLOCK = {"v": "behavior-trace-block/experimental-v1", "edge": "wrapper", "seq": 0}


def _live_run(root: pathlib.Path, name: str = NAME) -> pathlib.Path:
    """A run directory as it looks mid-run, secrets included."""
    directory = root / name
    for sub in ("blocks", "edges", "logs", "tips"):
        (directory / sub).mkdir(parents=True)
    (directory / "contract.json").write_text(json.dumps({"tier": "quick"}))
    (directory / "commitment.key").write_text("c2VjcmV0\n")
    (directory / "edges" / "model-gateway.json").write_text('{"edge_key": "secret"}')
    (directory / "cmcp-config.yaml").write_text("secret: yes\n")
    (directory / "logs" / "cmcp.log").write_text("log\n")
    (directory / "blocks" / "wrapper.jsonl").write_text(json.dumps(BLOCK) + "\n" + '{"half')
    return directory


@pytest.fixture
def dashboard(tmp_path: pathlib.Path) -> Iterator[tuple[str, pathlib.Path]]:
    root = tmp_path / "runs"
    root.mkdir()
    url, stop = serve(create_app(root, static=tmp_path / "static", poll=0.05))
    yield url, root
    stop()


def _events(response: httpx.Response) -> Iterator[tuple[str, Any]]:
    event = None
    for line in response.iter_lines():
        if line.startswith("event: "):
            event = line[7:]
        elif line.startswith("data: ") and event:
            yield event, json.loads(line[6:])
            event = None


# ── What is served ───────────────────────────────────────────────────────────


def test_a_finished_run_is_its_bundle(setup: dict[str, Any], tmp_path: pathlib.Path) -> None:
    result = _go(setup, [["model", "fake-text"], ["tool", "weather.get", WEATHER]])
    url, stop = serve(create_app(result.directory.parent))
    try:
        [listed] = httpx.get(url + "/api/runs").json()
        run = httpx.get(url + f"/api/runs/{result.directory.name}").json()
    finally:
        stop()
    bundle = json.loads(result.bundle.read_text())
    [start] = [b for b in bundle["blocks"] if b["kind"] == "run_start"]
    # The service's own scan, once it has scanned the run (in the background).
    assert listed.pop("scan", {"classification": "verified", "codes": []}) == {
        "classification": "verified", "codes": []}
    assert listed == {"name": result.directory.name, "finished": True, "outcome": "completed",
                      "edges": ["cmcp", "model-gateway", "wrapper"], "label": None,
                      "run_id": block_digest(start), "parent": None}
    assert run == {"name": result.directory.name, "finished": True, "contract": bundle["contract"],
                   "blocks": bundle["blocks"], "report": bundle["report"]}


def test_a_live_run_is_its_complete_lines(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    written = (directory / "blocks" / "wrapper.jsonl").stat().st_mtime
    assert httpx.get(url + "/api/runs").json() == [
        {"name": NAME, "finished": False, "outcome": None, "edges": ["wrapper"], "label": None,
         "run_id": None, "parent": None,  # its one block is not a run_start
         # When it last wrote a block, and when a heartbeat is missed: 10 s x 3.
         "written_at": written, "silent_after": 30}]
    assert httpx.get(url + f"/api/runs/{NAME}").json() == {
        "name": NAME, "finished": False, "contract": {"tier": "quick"}, "blocks": [BLOCK],
        "report": None}


@pytest.mark.parametrize(("beat", "after"), [
    ({"every_seconds": 5}, 15), ({"every_seconds": 2, "missed_after": 4}, 8),
    ({"every_seconds": "5"}, None), ({"every_seconds": 0}, None)])
def test_a_quiet_run_is_reckoned_by_its_contracts_heartbeat(dashboard, beat, after) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "contract.json").write_text(json.dumps({"tier": "quick", "heartbeat": beat}))
    [listed] = httpx.get(url + "/api/runs").json()
    assert listed["silent_after"] == after


def test_a_line_that_is_not_json_is_passed_on_as_null(dashboard) -> None:
    """So the verifier in the page reports it, rather than the service hiding it."""
    url, root = dashboard
    directory = _live_run(root)
    (directory / "blocks" / "wrapper.jsonl").write_text(json.dumps(BLOCK) + "\nnot json\n")
    assert httpx.get(url + f"/api/runs/{NAME}").json()["blocks"] == [BLOCK, None]


def test_runs_are_listed_newest_first_and_other_entries_ignored(dashboard) -> None:
    url, root = dashboard
    _live_run(root, "20261120T000000Z-00000000")
    _live_run(root, "20261121T000000Z-00000000")
    (root / "notes").mkdir()
    (root / "20261122T000000Z-0000000g").mkdir()
    (root / "stray.json").write_text("{}")
    assert [r["name"] for r in httpx.get(url + "/api/runs").json()] == [
        "20261121T000000Z-00000000", "20261120T000000Z-00000000"]


# ── What is never served ─────────────────────────────────────────────────────


def test_no_secret_in_a_run_directory_is_reachable(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    secrets = [p for p in directory.rglob("*") if p.is_file() and p.name != "wrapper.jsonl"
               and p.name != "contract.json"]
    assert len(secrets) == 4
    for path in ["/commitment.key", f"/{NAME}/commitment.key", f"/api/runs/{NAME}/commitment.key",
                 f"/api/runs/{NAME}/edges/model-gateway.json", "/api/runs/..%2F..%2Fetc",
                 f"/api/runs/{NAME}/../../commitment.key", "/static/../commitment.key"]:
        got = httpx.get(url + path)
        assert got.status_code in (404, 405, 503), path
        assert b"secret" not in got.content and b"c2VjcmV0" not in got.content, path
    every = (httpx.get(url + f"/api/runs/{NAME}").content + httpx.get(url + "/api/runs").content
             + httpx.get(url + f"/api/runs/{NAME}/content").content)
    assert b"secret" not in every and b"c2VjcmV0" not in every
    # A run that kept no content gets no key either.
    assert httpx.get(url + f"/api/runs/{NAME}/content").json() == {
        "key": None, "items": [], "task": None, "read": {}}




def test_content_since_what_was_read(dashboard) -> None:
    """A live run's Details asks only for what was kept since its last read."""
    url, root = dashboard
    directory = _live_run(root)
    (directory / "content").mkdir()
    kept = directory / "content" / "cmcp.jsonl"
    kept.write_text(json.dumps(ITEM) + "\n")
    first = httpx.get(url + f"/api/runs/{NAME}/content").json()
    assert first["items"] == [ITEM] and first["read"] == {"cmcp": kept.stat().st_size}
    later = {"commitment": "hmac-sha256:" + "c" * 64, "data": "TGF0ZXI"}
    with kept.open("a") as handle:
        handle.write(json.dumps(later) + "\n" + '{"commitment": "half')  # one line not yet complete
    after = f"cmcp:{first['read']['cmcp']}"
    second = httpx.get(url + f"/api/runs/{NAME}/content", params={"after": after}).json()
    assert second["items"] == [later]
    assert second["read"]["cmcp"] == kept.stat().st_size - len('{"commitment": "half')
    # An offset that cannot be this file's: read it whole, never fail.
    for bad in ("cmcp:999999", "cmcp:-1", "cmcp:x", "nonsense"):
        got = httpx.get(url + f"/api/runs/{NAME}/content", params={"after": bad}).json()
        assert len(got["items"]) == 2


def test_the_list_reads_only_the_end_of_a_long_wrapper_file(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    beat = json.dumps({**BLOCK, "kind": "heartbeat", "body": {"pad": "x" * 500}})
    end = json.dumps({**BLOCK, "kind": "run_end", "body": {"outcome": "completed"}})
    (directory / "blocks" / "wrapper.jsonl").write_text((beat + "\n") * 400 + end + "\n")
    assert (directory / "blocks" / "wrapper.jsonl").stat().st_size > 3 * 64 * 1024
    assert httpx.get(url + "/api/runs").json()[0]["outcome"] == "completed"
    # A last line still being written is not read as the last block.
    with (directory / "blocks" / "wrapper.jsonl").open("a") as handle:
        handle.write('{"kind": "heartb')
    assert httpx.get(url + "/api/runs").json()[0]["outcome"] == "completed"

# ── The task and the owner's label ───────────────────────────────────────────

TASK_KEPT = {"statement": "What is the weather in Tokyo?", "salt": "c2FsdA"}


@pytest.mark.parametrize("kept, served", [
    (TASK_KEPT, TASK_KEPT),
    ({**TASK_KEPT, "extra": 1}, None),
    ({"statement": 1, "salt": "x"}, None),
    (["not", "an", "object"], None),
])
def test_the_kept_task_is_served_only_in_its_shape(dashboard, kept: Any, served: Any) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "task.json").write_text(json.dumps(kept))
    assert httpx.get(url + f"/api/runs/{NAME}/content").json()["task"] == served


def _label(url: str, body: Any, **headers: str) -> httpx.Response:
    return httpx.post(url + f"/api/runs/{NAME}/label", content=json.dumps(body),
                      cookies=signed_in(url),
                      headers={"content-type": "application/json", "origin": url, **headers})


def test_a_label_is_set_listed_and_cleared(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    assert httpx.get(url + "/api/runs").json()[0]["label"] is None
    assert _label(url, {"label": "Tokyo weather"}).json() == {"label": "Tokyo weather"}
    assert (directory / "label.json").stat().st_mode & 0o777 == 0o600
    assert httpx.get(url + "/api/runs").json()[0]["label"] == "Tokyo weather"
    assert _label(url, {"label": ""}).json() == {"label": None}
    assert not (directory / "label.json").exists()
    assert _label(url, {"label": None}).status_code == 200  # clearing twice is fine
    assert [p.name for p in directory.iterdir() if p.name.startswith(".")] == []


@pytest.mark.parametrize("body", [{"label": "x" * 201}, {"label": 7}, {}, {"label": "a", "b": 1},
                                  "label"])
def test_a_bad_label_is_refused(dashboard, body: Any) -> None:
    url, root = dashboard
    _live_run(root)
    assert _label(url, body).status_code == 400
    assert not (root / NAME / "label.json").exists()


@pytest.mark.parametrize("headers", [
    {"origin": "https://evil.example"},
    {"origin": "null"},
    {"content-type": "text/plain"},  # what a cross-site form or no-preflight fetch sends
])
def test_only_the_page_itself_may_set_a_label(dashboard, headers: dict[str, str]) -> None:
    url, root = dashboard
    _live_run(root)
    assert _label(url, {"label": "x"}, **headers).status_code == 403
    no_origin = httpx.post(url + f"/api/runs/{NAME}/label", json={"label": "x"})
    assert no_origin.status_code == 403
    assert not (root / NAME / "label.json").exists()


def test_a_label_replaces_a_planted_symlink_without_following_it(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    outside = tmp_path / "outside.txt"
    outside.write_text("untouched")
    (directory / "label.json").symlink_to(outside)
    assert httpx.get(url + "/api/runs").json()[0]["label"] is None  # not read through it
    assert _label(url, {"label": "mine"}).status_code == 200
    assert outside.read_text() == "untouched"
    assert not (directory / "label.json").is_symlink()
    assert httpx.get(url + "/api/runs").json()[0]["label"] == "mine"


def test_no_label_for_a_run_that_does_not_exist(dashboard) -> None:
    url, _ = dashboard
    got = httpx.post(url + "/api/runs/20991231T000000Z-00000000/label", json={"label": "x"},
                     headers={"origin": url}, cookies=signed_in(url))
    assert got.status_code == 404


# ── Reviews: a mark and a note on a step, beside the run ────────────────────

STEP = "sha256:" + "b" * 64


def _review(url: str, body: Any, **headers: str) -> httpx.Response:
    return httpx.post(url + f"/api/runs/{NAME}/reviews", content=json.dumps(body),
                      cookies=signed_in(url),
                      headers={"content-type": "application/json", "origin": url, **headers})


def test_a_review_is_set_read_changed_and_removed(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    assert httpx.get(url + f"/api/runs/{NAME}/reviews").json() == {"reviews": {}}
    got = _review(url, {"on": STEP, "mark": "follow_up", "note": "ask why"}).json()
    assert got["on"] == STEP
    assert (got["review"]["mark"], got["review"]["note"]) == ("follow_up", "ask why")
    assert isinstance(got["review"]["at"], int)
    assert (directory / "reviews.json").stat().st_mode & 0o777 == 0o600
    assert _review(url, {"on": "run", "mark": "fine", "note": ""}).status_code == 200
    _review(url, {"on": STEP, "mark": "fine", "note": "checked"})
    listed = httpx.get(url + f"/api/runs/{NAME}/reviews").json()["reviews"]
    assert {k: (v["mark"], v["note"]) for k, v in listed.items()} == {STEP: ("fine", "checked"),
                                                                      "run": ("fine", "")}
    _review(url, {"on": STEP, "mark": None, "note": ""})
    assert set(httpx.get(url + f"/api/runs/{NAME}/reviews").json()["reviews"]) == {"run"}
    _review(url, {"on": "run", "mark": None, "note": ""})
    assert not (directory / "reviews.json").exists()  # the last one removed: no file
    assert [p.name for p in directory.iterdir() if p.name.startswith(".")] == []


@pytest.mark.parametrize("body", [
    {"on": STEP, "mark": "ok", "note": ""},                 # not a mark
    {"on": "sha256:" + "b" * 63, "mark": "fine", "note": ""},  # not a digest
    {"on": "../x", "mark": "fine", "note": ""},
    {"on": STEP, "mark": "fine", "note": "x" * 2001},       # too long
    {"on": STEP, "mark": "fine", "note": 7},
    {"on": STEP, "mark": "fine"},                           # a member missing
    {"on": STEP, "mark": "fine", "note": "", "by": "me"},   # one too many
    [STEP],
])
def test_a_bad_review_is_refused(dashboard, body: Any) -> None:
    url, root = dashboard
    _live_run(root)
    assert _review(url, body).status_code == 400
    assert not (root / NAME / "reviews.json").exists()


@pytest.mark.parametrize("headers", [{"origin": "https://evil.example"},
                                     {"content-type": "text/plain"}])
def test_only_the_signed_in_page_may_review(dashboard, headers: dict[str, str]) -> None:
    url, root = dashboard
    _live_run(root)
    body = {"on": STEP, "mark": "fine", "note": ""}
    assert _review(url, body, **headers).status_code == 403
    not_signed_in = httpx.post(url + f"/api/runs/{NAME}/reviews", json=body,
                               headers={"origin": url})
    assert not_signed_in.status_code == 401
    assert not (root / NAME / "reviews.json").exists()


def test_reviews_ignore_what_is_malformed_and_never_follow_a_symlink(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"reviews": {STEP: {"mark": "fine", "note": "", "at": 1}}}))
    (directory / "reviews.json").symlink_to(outside)
    # Not read through it.
    assert httpx.get(url + f"/api/runs/{NAME}/reviews").json() == {"reviews": {}}
    assert _review(url, {"on": STEP, "mark": "fine", "note": ""}).status_code == 200
    assert not (directory / "reviews.json").is_symlink()
    assert json.loads(outside.read_text())["reviews"][STEP]["at"] == 1  # untouched
    good = {"mark": "fine", "note": "", "at": 5}
    (directory / "reviews.json").write_text(json.dumps({"reviews": {
        STEP: good, "run": {**good, "mark": "maybe"}, "../x": good,
        "sha256:" + "c" * 64: {**good, "at": True}}}))
    assert httpx.get(url + f"/api/runs/{NAME}/reviews").json() == {"reviews": {STEP: good}}


def test_reviews_are_capped_and_changes_never_lose_each_other(dashboard, monkeypatch) -> None:
    import concurrent.futures

    from agentrust_runtime import dashboard as module

    url, root = dashboard
    directory = _live_run(root)
    steps = [f"sha256:{i:064x}" for i in range(20)]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:  # at once: none may be lost
        done = list(pool.map(lambda s: _review(url, {"on": s, "mark": "fine", "note": ""}), steps))
    assert all(r.status_code == 200 for r in done)
    assert set(json.loads((directory / "reviews.json").read_text())["reviews"]) == set(steps)
    monkeypatch.setattr(module, "MAX_REVIEWS", 20)
    full = _review(url, {"on": "sha256:" + "f" * 64, "mark": "fine", "note": ""})
    assert full.status_code == 409
    # A change to a review it holds is still taken.
    assert _review(url, {"on": steps[0], "mark": "follow_up", "note": ""}).status_code == 200


def test_no_reviews_for_a_run_that_does_not_exist(dashboard) -> None:
    url, _ = dashboard
    gone = "20991231T000000Z-00000000"
    assert httpx.get(url + f"/api/runs/{gone}/reviews").status_code == 404
    got = httpx.post(url + f"/api/runs/{gone}/reviews",
                     json={"on": "run", "mark": "fine", "note": ""},
                     headers={"origin": url}, cookies=signed_in(url))
    assert got.status_code == 404


# ── Kept content, for the Details view ───────────────────────────────────────

ITEM = {"commitment": "hmac-sha256:" + "a" * 64, "data": "UGFyaXM"}


def test_kept_content_is_served_with_the_key_and_nothing_else(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "content").mkdir()
    (directory / "content" / "cmcp.jsonl").write_text(
        json.dumps(ITEM) + "\n" + "not json\n" + json.dumps({"other": 1}) + "\n")
    private = tmp_path / "private.jsonl"
    private.write_text(json.dumps({"commitment": "x", "data": "a2V5"}) + "\n")
    (directory / "content" / "model-gateway.jsonl").symlink_to(private)
    got = httpx.get(url + f"/api/runs/{NAME}/content").json()
    size = (directory / "content" / "cmcp.jsonl").stat().st_size
    # The symlink is not followed: nothing read from it.
    assert got == {"key": "c2VjcmV0", "items": [ITEM], "task": None,
                   "read": {"cmcp": size, "model-gateway": 0}}
    assert b"edge_key" not in httpx.get(url + f"/api/runs/{NAME}/content").content
    assert httpx.get(url + "/api/runs/20991231T000000Z-00000000/content").status_code == 404
    # One edge's items only, for naming a run without downloading the rest.
    other = {"commitment": "hmac-sha256:" + "b" * 64, "data": "d3JhcHBlcg"}
    (directory / "content" / "wrapper.jsonl").write_text(json.dumps(other) + "\n")
    assert httpx.get(url + f"/api/runs/{NAME}/content", params={"edge": "wrapper"}).json()[
        "items"] == [other]
    for edge in ("../commitment", "nothing", ""):
        got = httpx.get(url + f"/api/runs/{NAME}/content", params={"edge": edge}).json()
        assert got["items"] == ([ITEM, other] if edge == "" else [])
    assert httpx.get(url + f"/api/runs/{NAME}/content",
                     headers={"host": "evil.example"}).status_code == 400


def test_symlinks_planted_by_the_agent_are_not_followed(dashboard, tmp_path) -> None:
    """The agent knows its run directory, so it could link a block file to a
    private file of the user's."""
    url, root = dashboard
    directory = _live_run(root)
    private = tmp_path / "private.jsonl"
    private.write_text('{"private": "key material"}\n')
    (directory / "blocks" / "model-gateway.jsonl").symlink_to(private)
    (directory / "contract.json").unlink()
    (directory / "contract.json").symlink_to(private)
    (root / "20261122T000000Z-11111111").symlink_to(directory)
    run = httpx.get(url + f"/api/runs/{NAME}").json()
    assert run["blocks"] == [BLOCK] and run["contract"] is None
    assert [r["name"] for r in httpx.get(url + "/api/runs").json()] == [NAME]
    assert httpx.get(url + "/api/runs/20261122T000000Z-11111111").status_code == 404


def test_a_fifo_or_directory_planted_as_a_block_file_is_skipped(dashboard) -> None:
    """Opening a FIFO for reading would wait for a writer and hang the service."""
    url, root = dashboard
    directory = _live_run(root)
    os.mkfifo(directory / "blocks" / "model-gateway.jsonl")
    (directory / "blocks" / "cmcp.jsonl").mkdir()
    os.mkfifo(directory / "contract.json.fifo")
    started = time.monotonic()
    run = httpx.get(url + f"/api/runs/{NAME}", timeout=5).json()
    assert run["blocks"] == [BLOCK] and time.monotonic() - started < 3
    with httpx.stream("GET", url + f"/api/runs/{NAME}/events", timeout=5) as got:
        assert next(_events(got))[1]["blocks"] == [BLOCK]


def test_a_bundle_planted_as_a_symlink_is_not_read(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    fake = tmp_path / "fake.json"
    fake.write_text(json.dumps({"contract": {"private": 1}, "blocks": [], "report": None}))
    (directory / "bundle.json").symlink_to(fake)
    run = httpx.get(url + f"/api/runs/{NAME}").json()
    assert run["contract"] == {"tier": "quick"} and run["finished"] is False


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1.evil.example", "attacker:8700"])
def test_only_loopback_names_are_answered(dashboard, host) -> None:
    """A page elsewhere could point its own name at 127.0.0.1 (DNS rebinding)."""
    url, root = dashboard
    _live_run(root)
    got = httpx.get(url + "/api/runs", headers={"host": host})
    assert got.status_code == 400 and NAME.encode() not in got.content
    assert httpx.get(url + "/api/runs", headers={"host": "localhost:8700"}).status_code == 200


# ── Live events ──────────────────────────────────────────────────────────────


def test_a_live_run_streams_its_snapshot_new_blocks_then_its_bundle(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    wrapper = directory / "blocks" / "wrapper.jsonl"
    with httpx.stream("GET", url + f"/api/runs/{NAME}/events", timeout=10) as got:
        assert got.headers["content-type"].startswith("text/event-stream")
        events = _events(got)
        event, run = next(events)
        assert event == "run" and run["blocks"] == [BLOCK] and run["finished"] is False
        second = {**BLOCK, "seq": 1}
        with wrapper.open("a") as handle:  # completes the half line, then one more
            handle.write('": 1}\n' + json.dumps(second) + "\n")
        assert next(events) == ("blocks", [{"half": 1}, second])
        cmcp = {**BLOCK, "edge": "cmcp"}
        (directory / "blocks" / "cmcp.jsonl").write_text(json.dumps(cmcp) + "\n")
        assert next(events) == ("blocks", [cmcp])
        bundle = {"contract": {"tier": "quick"}, "blocks": [BLOCK], "report": {"r": 1}}
        (directory / "bundle.json").write_text(json.dumps(bundle))
        event, run = next(events)
        assert event == "finished" and run["report"] == {"r": 1} and run["finished"] is True
        assert list(events) == []  # the stream ends


def test_a_finished_run_streams_only_its_bundle(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "bundle.json").write_text(json.dumps({"contract": {}, "blocks": [], "report": {}}))
    with httpx.stream("GET", url + f"/api/runs/{NAME}/events", timeout=10) as got:
        assert [e for e, _ in _events(got)] == ["finished"]


def test_symlinked_block_files_stay_out_of_the_stream(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    private = tmp_path / "private.jsonl"
    private.write_text('{"private": "key material"}\n')
    with httpx.stream("GET", url + f"/api/runs/{NAME}/events", timeout=10) as got:
        events = _events(got)
        next(events)
        (directory / "blocks" / "model-gateway.jsonl").symlink_to(private)
        with (directory / "blocks" / "wrapper.jsonl").open("a") as handle:
            handle.write('": 2}\n')
        assert next(events) == ("blocks", [{"half": 2}])


def test_the_run_list_streams_changes(dashboard) -> None:
    url, root = dashboard
    with httpx.stream("GET", url + "/api/events", timeout=10) as got:
        raw = _events(got)

        def events():  # each list comes just after the server's clock
            while True:
                event, now = next(raw)
                assert event == "now" and abs(now - time.time()) < 5
                yield next(raw)

        listed_events = events()
        assert next(listed_events) == ("runs", [])
        _live_run(root)
        event, listed = next(listed_events)
        while not listed:  # the directory can be seen before its block file
            event, listed = next(listed_events)
        assert event == "runs" and listed[0]["name"] == NAME
        (root / NAME / "bundle.json").write_text("{}")
        assert next(listed_events)[1][0]["finished"] is True


def test_an_unknown_run_is_a_404(dashboard) -> None:
    url, _ = dashboard
    for path in (f"/api/runs/{NAME}", f"/api/runs/{NAME}/events", "/api/runs/nope/events"):
        assert httpx.get(url + path).status_code == 404


# ── The page ─────────────────────────────────────────────────────────────────


def test_an_unbuilt_page_says_how_to_build_it(dashboard) -> None:
    url, _ = dashboard
    got = httpx.get(url + "/")
    assert got.status_code == 503 and "npm run build" in got.text


def test_the_page_is_served_with_a_strict_policy(tmp_path) -> None:
    static = tmp_path / "static"
    static.mkdir()
    script = b"console.log(1)"
    (static / "index.html").write_bytes(b'<!doctype html><script type="module">' + script
                                        + b"</script><title>t</title>")
    url, stop = serve(create_app(tmp_path, static=static))
    try:
        got = httpx.get(url + "/")
    finally:
        stop()
    assert got.status_code == 200 and got.text.startswith("<!doctype html>")
    policy = got.headers["content-security-policy"]
    digest = base64.b64encode(hashlib.sha256(script).digest()).decode()
    assert f"script-src 'sha256-{digest}';" in policy
    assert "unsafe-inline" not in policy.split("style-src")[0]
    assert "default-src 'none'" in policy and "connect-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy


def test_the_cli_serves_a_runs_directory(tmp_path) -> None:
    root = tmp_path / "runs"
    _live_run(root)
    with __import__("socket").socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen([sys.executable, "-m", "agentrust_runtime.cli", "dashboard",
                             "--runs-dir", str(root), "--port", str(port)],
                            stderr=subprocess.PIPE, text=True, env=os.environ.copy())
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                got = httpx.get(f"http://127.0.0.1:{port}/api/runs")
                break
            except httpx.HTTPError:
                assert time.monotonic() < deadline and proc.poll() is None
                time.sleep(0.1)
        assert [r["name"] for r in got.json()] == [NAME]
    finally:
        proc.terminate()
        _, err = proc.communicate(timeout=10)
    assert f"http://localhost:{port}" in err  # as the browser opens it (passkeys need a name)


def test_the_kept_policies_and_catalog_are_served_without_following_links(dashboard,
                                                                        tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "policies" / "sub").mkdir(parents=True)
    (directory / "policies" / "allow.cedar").write_text("permit (principal, action, resource);\n")
    more = directory / "policies" / "sub" / "more.cedar"
    more.write_text("forbid (principal, action, resource);\n")
    secret = tmp_path / "secret.cedar"
    secret.write_text("secret policy")
    (directory / "policies" / "linked.cedar").symlink_to(secret)
    (directory / "catalog.json").write_text('{"version": "1"}')
    (directory / "agent-manifest").write_bytes(b"\xd2\x84\x40\xa0\x42{}\x40")  # binary: COSE
    (directory / "agent-manifest-trust-anchor.json").write_text('{"keys": []}')
    got = httpx.get(url + f"/api/runs/{NAME}/inputs").json()
    assert got == {"policies": {"allow.cedar": "permit (principal, action, resource);\n",
                                "sub/more.cedar": "forbid (principal, action, resource);\n"},
                   "catalog": {"version": "1"},
                   "manifest": base64.urlsafe_b64encode(b"\xd2\x84\x40\xa0\x42{}\x40")
                   .rstrip(b"=").decode(),
                   "trust_anchor": {"keys": []}}


def test_a_symlinked_manifest_is_not_read(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    secret = tmp_path / "secret"
    secret.write_bytes(b"secret")
    (directory / "agent-manifest").symlink_to(secret)
    assert httpx.get(url + f"/api/runs/{NAME}/inputs").json()["manifest"] is None


def test_a_symlinked_policy_folder_is_not_read(dashboard, tmp_path) -> None:
    url, root = dashboard
    directory = _live_run(root)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "x.cedar").write_text("secret policy")
    (directory / "policies").symlink_to(elsewhere)
    assert httpx.get(url + f"/api/runs/{NAME}/inputs").json() == {
        "policies": {}, "catalog": None, "manifest": None, "trust_anchor": None}


def test_a_stopped_edges_log_tail_is_served_and_names_are_checked(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "logs" / "cmcp.log").write_text("x" * 5000 + "\nstarting\nTraceback: boom\n")
    got = httpx.get(url + f"/api/runs/{NAME}/log/cmcp").json()
    assert got["edge"] == "cmcp" and got["tail"].endswith("Traceback: boom\n")
    assert len(got["tail"]) <= 4096 and not got["tail"].startswith("x")  # whole lines only
    assert httpx.get(url + f"/api/runs/{NAME}/log/model-gateway").json() == {
        "edge": "model-gateway", "tail": None}
    for bad in ("..%2Fcontract", "wrapper", "cmcp.log"):
        assert httpx.get(url + f"/api/runs/{NAME}/log/{bad}").status_code == 404


# ── Whether the process recording a quiet run is still there ─────────────────


def _record(root: pathlib.Path) -> pathlib.Path:
    """A run directory as the wrapper makes it: 0700 folders, a 0600 record."""
    directory = root / NAME
    (directory / "blocks").mkdir(mode=0o700, parents=True)
    directory.chmod(0o700)
    record = directory / "blocks" / "wrapper.jsonl"
    record.write_text(json.dumps(BLOCK) + "\n")
    record.chmod(0o600)
    os.utime(record)  # its last write after the chmod, as an append leaves it
    return directory


def test_a_free_lock_on_a_local_disk_means_the_process_is_gone(tmp_path: pathlib.Path) -> None:
    assert dashboard_module.recording_process(_record(tmp_path)) == "gone"


def test_a_held_lock_means_the_record_is_still_locked(tmp_path: pathlib.Path) -> None:
    directory = _record(tmp_path)
    fd = os.open(directory / "blocks" / "wrapper.jsonl", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        assert dashboard_module.recording_process(directory) == "held"
    finally:
        os.close(fd)
    assert dashboard_module.recording_process(directory) == "gone"  # the probe let go too


@pytest.mark.parametrize("tamper", ["network", "group-writable", "symlink", "backdated",
                                    "not-a-file", "missing"])
def test_a_lock_that_cannot_be_trusted_is_never_read_as_gone(
        tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, tamper: str) -> None:
    directory = _record(tmp_path)
    record = directory / "blocks" / "wrapper.jsonl"
    if tamper == "network":
        monkeypatch.setattr(dashboard_module, "filesystem", lambda _path: "nfs4")
    elif tamper == "group-writable":
        directory.chmod(0o770)
    elif tamper == "symlink":
        elsewhere = tmp_path / "elsewhere.jsonl"
        elsewhere.write_text("")
        record.unlink()
        record.symlink_to(elsewhere)
    elif tamper == "backdated":  # a copy with its old times put back
        os.utime(record, (time.time() - 600, time.time() - 600))
    elif tamper == "not-a-file":
        record.unlink()
        os.mkfifo(record, 0o600)
    else:
        record.unlink()
    assert dashboard_module.recording_process(directory) == "unknown"


def test_the_filesystem_is_read_from_the_mount_table(
        tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    table = tmp_path / "mountinfo"
    table.write_text(
        "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
        "40 22 0:50 / /mnt/my\\040runs rw shared:20 - nfs4 server:/export rw\n"
        "41 22 0:51 / /mnt/my\\040runs/local rw shared:21 - xfs /dev/sdb1 rw\n"
        "42 22 0:52 / /mnt/myother rw shared:22 - tmpfs tmpfs rw\n")
    monkeypatch.setattr(dashboard_module, "_MOUNTINFO", table)
    kinds = {p: dashboard_module.filesystem(pathlib.Path(p)) for p in
             ("/mnt/my runs/x", "/mnt/my runs/local/y", "/mnt/myrunsx", "/mnt/myother/z", "/home")}
    assert kinds == {"/mnt/my runs/x": "nfs4", "/mnt/my runs/local/y": "xfs",
                     "/mnt/myrunsx": "ext4", "/mnt/myother/z": "tmpfs", "/home": "ext4"}
    monkeypatch.setattr(dashboard_module, "_MOUNTINFO", tmp_path / "none")
    assert dashboard_module.filesystem(pathlib.Path("/home")) is None  # not Linux: never gone


def test_a_quiet_run_says_what_could_be_told_of_its_process(dashboard) -> None:
    url, root = dashboard
    directory = _live_run(root)
    (directory / "contract.json").write_text(
        json.dumps({"tier": "quick", "heartbeat": {"every_seconds": 1, "missed_after": 1}}))
    directory.chmod(0o700)
    (directory / "blocks").chmod(0o700)
    record = directory / "blocks" / "wrapper.jsonl"
    record.chmod(0o600)
    os.utime(record)
    [listed] = httpx.get(url + "/api/runs").json()
    assert "process" not in listed  # not quiet yet: the lock is not asked
    fd = os.open(record, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        time.sleep(1.2)
        assert httpx.get(url + "/api/runs").json()[0]["process"] == "held"
    finally:
        os.close(fd)
    assert httpx.get(url + "/api/runs").json()[0]["process"] == "gone"


def test_search_finds_kept_content_and_refuses_odd_queries(dashboard, tmp_path) -> None:
    import base64

    url, root = dashboard
    directory = _live_run(root)
    (directory / "content").mkdir(exist_ok=True)
    item = {"commitment": "hmac-sha256:" + "a" * 64,
            "data": base64.urlsafe_b64encode(b"git push --force").rstrip(b"=").decode()}
    (directory / "content" / "watch.jsonl").write_text(json.dumps(item) + "\n")
    (directory / "commitment.key").write_text("a2V5")
    got = httpx.get(url + "/api/search", params={"q": "PUSH --f"}).json()["results"]
    assert got == [{"run": NAME, "key": "a2V5", "hits": [item]}]
    assert httpx.get(url + "/api/search", params={"q": "nowhere"}).json() == {"results": []}
    for odd in ("x", "y" * 201):
        assert httpx.get(url + "/api/search", params={"q": odd}).status_code == 400
