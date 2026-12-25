"""A person's signed changes of authority, as an edge takes them.

When the run's contract pins approvers (docs/rfcs/signed-answers.md in
trace-spec), a revoke, restore, allow once or keep a person makes counts only
with their passkey's signature over what the edge's ``authority`` block will
record, and a nonce the edge has not taken before. An edge checks each before
it signs, so a change the agent wrote into the run's answers file is not taken.
"""

from __future__ import annotations

import pathlib
from collections.abc import Mapping, Sequence
from typing import Any

from agentrust_trace.answers import check_signed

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
