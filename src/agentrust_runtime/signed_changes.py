"""A person's signed changes of authority, as an edge takes them.

When the run's contract pins approvers (docs/rfcs/signed-answers.md in
trace-spec), a revoke, restore, allow once or keep a person makes counts only
with their passkey's signature over what the edge's ``authority`` block will
record, and a nonce the edge has not taken before. An edge checks each before
it signs, so a change the agent wrote into the run's answers file is not taken.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import re
from collections.abc import Mapping, Sequence
from typing import Any

import rfc8785
from agentrust_trace.answers import check_signed
from agentrust_trace.behavior import block_digest

from agentrust_runtime import asks


class Changes:
    """Checks one edge's changes against the run's *approvers* (none: every
    change counts unsigned, as before)."""

    def __init__(self, run_id: str, approvers: Sequence[Mapping[str, Any]] = ()) -> None:
        self.run_id = run_id
        self.approvers = [dict(a) for a in approvers]
        self._nonces: set[str] = set()

    def members(self, entry: Mapping[str, Any]) -> dict[str, Any]:
        """What an authority block records of the signature in *entry* (an
        answers-file line): ``nonce`` and ``signed``, when it has them."""
        out: dict[str, Any] = {}
        if self.approvers and isinstance(entry.get("nonce"), str):
            out["nonce"] = entry["nonce"]
            if isinstance(entry.get("passkey"), dict):
                out["signed"] = entry["passkey"]
        return out

    def why(self, body: Mapping[str, Any]) -> str | None:
        """Why the change an authority *body* records (with ``nonce`` and
        ``signed`` from ``members``) does not count (``missing``, ``invalid``),
        or None: it does, and its nonce is taken."""
        if not self.approvers:
            return None
        nonce = body.get("nonce")
        if "signed" not in body:
            return "missing"
        if not isinstance(nonce, str) or nonce in self._nonces:
            return "invalid"
        why = check_signed({"run_id": self.run_id, "kind": "authority", "body": dict(body)},
                           self.approvers)
        if why is None:
            self._nonces.add(nonce)
        return why

    @staticmethod
    def refuse(path: pathlib.Path, edge: str, entry: Mapping[str, Any], why: str) -> None:
        """Say in the answers file that a change or answer was not taken."""
        if isinstance(entry.get("answer"), str):
            asks.append(path, {"unsigned": entry["answer"], "why": why, "edge": edge})
        else:
            nonce = entry.get("nonce")
            asks.append(path, {"unsigned_change": nonce if isinstance(nonce, str) else None,
                               "edge": edge, "why": why})


#: A salt as a page sends it: 16 to 64 bytes, base64url.
_SALT = re.compile(r"[A-Za-z0-9_-]{22,86}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")


def rules_commitment(rules: Sequence[str], salt: str) -> str:
    """What a re-run's signature binds of the next attempt's own *rules*:
    ``sha256:`` and the hex SHA-256 of the *salt*'s bytes, then the RFC 8785
    bytes of the list of rule lines (docs/rfcs/signed-answers.md in trace-spec)."""
    if not isinstance(salt, str) or not _SALT.fullmatch(salt):
        raise ValueError("a salt is 16 to 64 bytes, base64url")
    raw = base64.urlsafe_b64decode(salt + "=" * (-len(salt) % 4))
    return "sha256:" + hashlib.sha256(raw + rfc8785.dumps(list(rules))).hexdigest()


def run_signing(directory: pathlib.Path) -> tuple[str | None, list[dict[str, Any]]]:
    """The run in *directory*: its id (its run_start's digest) and the
    approvers its contract pins (none: nothing it is asked is signed)."""
    try:
        contract = json.loads((directory / "contract.json").read_text(encoding="utf-8"))
        approvers = (contract.get("approvals") or {}).get("approvers") or []
    except (OSError, ValueError, AttributeError):
        return None, []
    try:
        first = (directory / "blocks" / "wrapper.jsonl").read_text(encoding="utf-8").splitlines()[0]
        run_id: str | None = block_digest(json.loads(first))
    except (OSError, ValueError, IndexError):
        run_id = None
    return run_id, [dict(a) for a in approvers if isinstance(a, Mapping)]


def request(run_id: str | None, approvers: Sequence[Mapping[str, Any]],
            entry: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """A person's stop (``{"stop": "person"}``) or re-run (``{"restart": rules}``)
    in *entry*, as the wrapper takes it: what run_end's ``stop`` (and, for a
    re-run, the next attempt's ``continues``) records of its signature, and why
    it is not taken (``missing``, ``invalid``), or None. Without *approvers*
    nothing is asked: the re-run's rules are still committed when it has a salt."""
    rules = entry.get("restart")
    salt = entry.get("salt")
    nonce = entry.get("nonce")
    signed = entry.get("passkey")
    recorded: dict[str, Any] = {}
    try:
        if isinstance(rules, list) and isinstance(salt, str):
            recorded["rerun"] = rules_commitment(rules, salt)
    except ValueError:
        return None, "invalid"
    if isinstance(nonce, str) and _NONCE.fullmatch(nonce):
        recorded["nonce"] = nonce
    if isinstance(signed, dict):
        recorded["signed"] = signed
    if not approvers:
        return recorded, None
    if "signed" not in recorded:
        return None, "missing"
    if run_id is None or "nonce" not in recorded or (
            isinstance(rules, list) and "rerun" not in recorded):
        return None, "invalid"
    body = {"nonce": recorded["nonce"], "signed": recorded["signed"],
            **({"rules": recorded["rerun"]} if "rerun" in recorded else {})}
    why = check_signed({"run_id": run_id, "kind": "rerun" if "rerun" in recorded else "stop",
                        "body": body}, list(approvers))
    return (recorded, None) if why is None else (None, why)
