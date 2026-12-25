"""Your passkeys file (approvers.py): only public keys for the dashboard's
relying party, kept readable by you only."""

from __future__ import annotations

import json

import pytest

from agentrust_runtime import approvers as passkeys
from tests.passkeys import Passkey


def test_a_passkey_is_kept_as_its_public_half_only() -> None:
    mine = Passkey().approver()
    assert passkeys.check({**mine, "name": "laptop"}) == {**mine, "name": "laptop"}
    ed = {"credential": "A" * 22, "key": {"kty": "OKP", "crv": "Ed25519", "x": "B" * 43},
          "rp_id": "localhost"}
    assert passkeys.check(ed) == ed
    rsa = {"credential": "A" * 22, "key": {"kty": "RSA", "n": "C" * 342, "e": "AQAB"},
           "rp_id": "localhost"}
    assert passkeys.check(rsa) == rsa


@pytest.mark.parametrize("bend", [
    lambda e: {**e, "key": {**e["key"], "d": "x" * 43}},          # a private key
    lambda e: {**e, "rp_id": "evil.example"},                     # another site
    lambda e: {**e, "rp_id": "127.0.0.1"},
    lambda e: {**e, "credential": "short"},
    lambda e: {**e, "credential": "has space" * 3},
    lambda e: {**e, "key": {**e["key"], "crv": "P-384"}},
    lambda e: {**e, "key": {**e["key"], "x": "x" * 42}},
    lambda e: {**e, "name": ""},
    lambda e: {**e, "name": "n" * 129},
    lambda e: {**e, "extra": 1},
    lambda e: {k: v for k, v in e.items() if k != "key"},
    lambda e: "not a passkey",
])
def test_anything_else_is_refused(bend) -> None:
    with pytest.raises(passkeys.ApproversError):
        passkeys.check(bend(Passkey().approver()))


def test_the_file_is_yours_only_and_holds_each_passkey_once(tmp_path) -> None:
    path = tmp_path / "agentrust" / passkeys.FILE
    assert passkeys.load(path) == []
    a, b = Passkey().approver(), Passkey().approver()
    passkeys.save(path, [a, b])
    assert path.stat().st_mode & 0o777 == 0o600
    assert passkeys.load(path) == [a, b]
    assert passkeys.merged([a, b], [{**a, "name": "renamed"}]) == [{**a, "name": "renamed"}, b]
    passkeys.save(path, [])
    assert not path.exists()  # none: answers are no longer signed
    path.write_text(json.dumps({"approvers": [a, a]}))
    with pytest.raises(passkeys.ApproversError, match="each once"):
        passkeys.load(path)
    path.write_text(json.dumps({"approvers": [Passkey().approver() for _ in range(17)]}))
    with pytest.raises(passkeys.ApproversError, match="at most 16"):
        passkeys.load(path)
    with pytest.raises(passkeys.ApproversError, match="at most 16"):
        passkeys.merged([], [Passkey().approver() for _ in range(17)])
    path.write_text("not json")
    with pytest.raises(passkeys.ApproversError, match=str(path)):
        passkeys.load(path)
