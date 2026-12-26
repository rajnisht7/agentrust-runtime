"""The heads a machine keeps of others' run ledgers (witness.py), and the page's
way to leave one (signed in only)."""

from __future__ import annotations

import json
import pathlib

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime import ledger as runs_ledger
from agentrust_runtime.dashboard import COOKIE, create_app
from agentrust_runtime.witness import Witness, WitnessError, holds_all
from tests.conftest import serve

RUN = "sha256:" + "1" * 64


def _ledger(at: pathlib.Path, key: Ed25519PrivateKey, *names: str) -> tuple[list, list]:
    book = runs_ledger.Ledger(at, key)
    for name in names:
        book.add("start", RUN.replace("1", str(len(name) % 10)), name,
                 contract="sha256:" + "a" * 64)
    entries = [json.loads(line) for line in (at / runs_ledger.FILE).read_text().splitlines()]
    return entries, [json.loads((at / runs_ledger.PUBLIC).read_text())]


def test_a_servers_ledger_is_held_to_the_head_kept_of_it(tmp_path: pathlib.Path) -> None:
    kept = Witness(tmp_path / "witnessed.json")
    key = Ed25519PrivateKey.generate()
    entries, keys = _ledger(tmp_path / "l1", key, "a")
    assert kept.see("srv", [], []) == "none"
    assert kept.see("srv", entries, keys) == "verified"
    grown, _ = _ledger(tmp_path / "l1", key, "bb")  # one entry more
    assert kept.see("srv", grown, keys) == "verified"
    # Rewritten with its own key (another history from seq 0): not the head kept.
    other, _ = _ledger(tmp_path / "l2", key, "ccc", "dddd")
    assert kept.see("srv", other, keys) == "rewritten"
    assert kept.see("srv", grown, [json.loads(json.dumps(keys[0]))]) == "verified"
    stranger = Ed25519PrivateKey.generate()
    signed_by_other, other_keys = _ledger(tmp_path / "l3", stranger, "a")
    assert kept.see("srv", signed_by_other, other_keys) == "key-changed"
    kept.forget("srv")  # a person takes it as it is now
    assert kept.see("srv", signed_by_other, other_keys) == "verified"
    broken = [dict(e, name="changed") for e in grown]
    assert kept.see("other", broken, keys) == "rejected"


def test_every_head_left_is_kept_and_none_taken_back(tmp_path: pathlib.Path) -> None:
    kept = Witness(tmp_path / "witnessed.json")
    key = Ed25519PrivateKey.generate()
    entries, keys = _ledger(tmp_path / "l1", key, "a", "bb")
    from agentrust_trace.ledger import verify_ledger

    head = verify_ledger(entries, keys)["head"]
    first = {"seq": 0, "digest": verify_ledger(entries[:1], keys)["head"]["digest"]}
    assert kept.deposit("kid", first, "laptop") == 1
    assert kept.deposit("kid", head, "laptop") == 2
    assert kept.deposit("kid", head, "laptop") == 2  # the same head once
    assert holds_all(entries, kept.deposits("kid")) == "verified"
    # A rewrite sends a new head: the earlier ones are still kept, and not held.
    other, _ = _ledger(tmp_path / "l2", key, "x")
    assert kept.deposit("kid", verify_ledger(other, keys)["head"], "laptop") == 3
    assert holds_all(other, kept.deposits("kid")) == "rewritten"
    for bad in ((5, head, "x"), ("kid", {"seq": True, "digest": head["digest"]}, "x"),
                ("kid", {"seq": 0, "digest": "md5:1"}, "x"), ("kid", head, "")):
        with pytest.raises(ValueError):
            kept.deposit(*bad)


def test_what_cannot_be_read_is_never_started_over(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "witnessed.json"
    path.write_text("{not json")
    kept = Witness(path)
    entries, keys = _ledger(tmp_path / "l1", Ed25519PrivateKey.generate(), "a")
    assert kept.see("srv", entries, keys) == "unreadable"
    with pytest.raises(WitnessError):
        kept.deposit("kid", {"seq": 0, "digest": "sha256:" + "0" * 64}, "x")
    assert path.read_text() == "{not json"  # untouched


def test_only_a_signed_in_page_leaves_a_head(tmp_path: pathlib.Path) -> None:
    (tmp_path / "runs").mkdir()
    app = create_app(tmp_path / "runs", witnessed=tmp_path / "witnessed.json")
    url, stop = serve(app)
    head = {"seq": 0, "digest": "sha256:" + "0" * 64}
    body = json.dumps({"kid": "kid", "head": head, "from": "laptop"})
    headers = {"content-type": "application/json", "origin": url}
    try:
        assert httpx.post(f"{url}/api/witness", content=body, headers=headers).status_code in (
            401, 403)
        cookies = {COOKIE: httpx.get(f"{url}/login?code={app.state.sign_in.code()}",
                                     follow_redirects=False).cookies[COOKIE]}
        assert httpx.post(f"{url}/api/witness", content=body, headers=headers,
                          cookies=cookies).json() == {"kept": 1}
        got = httpx.get(f"{url}/api/witness", params={"kid": "kid"}).json()["deposits"]
        assert [d["head"] for d in got] == [head]
    finally:
        stop()
