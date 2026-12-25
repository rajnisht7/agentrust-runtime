"""Your passkeys, whose signatures each answer must carry (docs/rfcs/signed-answers.md
in trace-spec): ``approvers.json`` in the config folder, set up in the dashboard.
Every run started with approvals pins them in its contract; then the model
gateway takes only answers they signed. A watched agent may not change the file
(it is guarded like the rules), or it could add a key of its own."""

from __future__ import annotations

import json
import os
import pathlib
import re
import secrets
from collections.abc import Iterable
from typing import Any

FILE = "approvers.json"
#: The relying party of the dashboard a run opens: passkeys refuse an IP address.
RP_ID = "localhost"
MAX_APPROVERS = 16
_B64 = re.compile(r"^[A-Za-z0-9_-]+$")


class ApproversError(ValueError):
    pass


def _b64(value: Any, low: int, high: int) -> bool:
    return isinstance(value, str) and low <= len(value) <= high and bool(_B64.match(value))


def check(entry: Any) -> dict[str, Any]:
    """*entry* as kept, if it is one passkey's public half: ``credential``, a
    public ``key`` (EC P-256, OKP Ed25519 or RSA, no private member), ``rp_id``,
    and an optional ``name``. Raises ApproversError."""
    if not isinstance(entry, dict) or not set(entry) <= {"credential", "key", "rp_id", "name"}:
        raise ApproversError("a passkey is {credential, key, rp_id, name}")
    key = entry.get("key")
    good_key = isinstance(key, dict) and (
        (key.get("kty") == "EC" and key.get("crv") == "P-256"
         and set(key) == {"kty", "crv", "x", "y"}
         and _b64(key["x"], 43, 43) and _b64(key["y"], 43, 43))
        or (key.get("kty") == "OKP" and key.get("crv") == "Ed25519"
            and set(key) == {"kty", "crv", "x"} and _b64(key["x"], 43, 43))
        or (key.get("kty") == "RSA" and set(key) == {"kty", "n", "e"}
            and _b64(key["n"], 342, 683) and _b64(key["e"], 1, 8)))
    if not good_key:
        raise ApproversError("a passkey's key is a public EC P-256, Ed25519 or RSA key")
    if not _b64(entry.get("credential"), 16, 1366):
        raise ApproversError("a passkey's credential id is base64url, 16 to 1366 characters")
    if entry.get("rp_id") != RP_ID:
        raise ApproversError(f"a passkey for the dashboard belongs to {RP_ID}")
    name = entry.get("name")
    if name is not None and not (isinstance(name, str) and 1 <= len(name) <= 128):
        raise ApproversError("a passkey's name is 1 to 128 characters")
    return {k: entry[k] for k in ("credential", "key", "rp_id", "name") if k in entry}


def load(path: pathlib.Path) -> list[dict[str, Any]]:
    """The passkeys in *path* (none if it is not there). Raises ApproversError."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    try:
        listed = json.loads(text)["approvers"]
        if not isinstance(listed, list):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        raise ApproversError(f"{path}: not a passkeys file ({{\"approvers\": [...]}})") from None
    try:
        found = [check(e) for e in listed]
    except ApproversError as exc:
        raise ApproversError(f"{path}: {exc}") from None
    if len(found) > MAX_APPROVERS or len({e["credential"] for e in found}) != len(found):
        raise ApproversError(f"{path}: at most {MAX_APPROVERS} passkeys, each once")
    return found


def save(path: pathlib.Path, approvers: Iterable[dict[str, Any]]) -> None:
    """Write *approvers* to *path*, readable by you only, replacing it whole
    (an empty list removes the file: answers are no longer signed)."""
    listed = [check(e) for e in approvers]
    if not listed:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"approvers": listed}, handle, indent=1)
            handle.write("\n")
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def merged(old: Iterable[dict[str, Any]], new: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """*old* with each of *new* added or (by its credential) replaced."""
    found = {e["credential"]: e for e in old}
    for e in new:
        found[e["credential"]] = check(e)
    if len(found) > MAX_APPROVERS:
        raise ApproversError(f"at most {MAX_APPROVERS} passkeys")
    return list(found.values())
