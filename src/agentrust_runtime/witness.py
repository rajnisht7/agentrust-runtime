"""Machines witnessing each other's run ledgers (trace-spec docs/rfcs/run-ledger.md,
section 5.1).

A ledger is only as hard to rewrite as the heads kept of it are to reach. Each
dashboard keeps, in its state directory, the last head it verified of each
connected server's ledger (``seen``), and the heads other machines left with it
of theirs (``deposits``), every one of them: a machine that later sends another
cannot take back what it sent before. A ledger that no longer holds a head kept
of it was rewritten since, even if signed again with its own key.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
import threading
import time
from typing import Any

from agentrust_trace.ledger import holds_to, verify_ledger
from agentrust_trace.sign import jwk_thumbprint

FILE = "witnessed.json"
#: The most heads kept for one ledger another machine left here.
MAX_DEPOSITS = 10_000


class WitnessError(ValueError):
    """The heads kept here cannot be read: nothing is checked or kept until they can."""


class Witness:
    """The heads this machine keeps of others' ledgers, in *path* (0600)."""

    def __init__(self, path: pathlib.Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict[str, Any]:
        try:
            found = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"seen": {}, "deposits": {}}
        except (OSError, ValueError) as exc:
            # Never started over: that would forget every head kept, as a rewrite wants.
            raise WitnessError(f"{self.path} cannot be read: {exc}") from exc
        if not isinstance(found, dict):
            raise WitnessError(f"{self.path} is not what this machine keeps")
        found.setdefault("seen", {})
        found.setdefault("deposits", {})
        return found

    def _save(self, kept: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=self.path.parent, prefix=".witnessed-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(kept, handle)
            os.chmod(name, 0o600)
            os.replace(name, self.path)
        except BaseException:
            pathlib.Path(name).unlink(missing_ok=True)
            raise

    def see(self, name: str, entries: list[Any], keys: list[Any]) -> str:
        """Check server *name*'s ledger against the head kept of it, and keep its
        new head when it holds the old one: ``verified``, ``none`` (no ledger
        there), ``rejected`` (it fails as a ledger), ``rewritten`` (it no longer
        holds the head kept), ``key-changed`` (signed by another key) or
        ``unreadable`` (what this machine kept cannot be read)."""
        if not entries and not keys:
            return "none"
        try:
            kid = jwk_thumbprint(keys[0])
            result = verify_ledger(entries, keys)
        except (ValueError, TypeError, IndexError):
            return "rejected"
        with self._lock:
            try:
                kept = self._load()
            except WitnessError:
                return "unreadable"
            before = kept["seen"].get(name)
            if before and before.get("kid") != kid:
                return "key-changed"
            if result["classification"] != "verified":
                return "rejected"
            if before and before.get("head") and not holds_to(entries, before["head"]):
                return "rewritten"
            if result["head"] is not None:
                kept["seen"][name] = {"kid": kid, "head": result["head"],
                                      "at": int(time.time() * 1000)}
                self._save(kept)
            return "verified"

    def forget(self, name: str) -> None:
        """Take a server's ledger as it is now (a person said so)."""
        with self._lock:
            kept = self._load()
            kept["seen"].pop(name, None)
            self._save(kept)

    def deposit(self, kid: Any, head: Any, sender: Any) -> int:
        """Keep a head another machine left of its ledger (signed by the key
        whose thumbprint is *kid*); how many are kept of it."""
        if not isinstance(kid, str) or not 1 <= len(kid) <= 128:
            raise ValueError("kid: the ledger key's thumbprint")
        if (not isinstance(head, dict) or isinstance(head.get("seq"), bool)
                or not isinstance(head.get("seq"), int) or not isinstance(head.get("digest"), str)
                or not head["digest"].startswith("sha256:") or len(head["digest"]) != 71):
            raise ValueError("head: {seq: a whole number, digest: a sha256 digest}")
        if not isinstance(sender, str) or not 1 <= len(sender) <= 128:
            raise ValueError("from: the machine that leaves it")
        with self._lock:
            kept = self._load()
            heads = kept["deposits"].setdefault(kid, [])
            if not any(h["head"] == {"seq": head["seq"], "digest": head["digest"]} for h in heads):
                if len(heads) >= MAX_DEPOSITS:
                    raise ValueError(f"at most {MAX_DEPOSITS} heads of one ledger")
                heads.append({"head": {"seq": head["seq"], "digest": head["digest"]},
                              "from": sender, "at": int(time.time() * 1000)})
                self._save(kept)
            return len(heads)

    def deposits(self, kid: str) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._load()["deposits"].get(kid, []))


def holds_all(entries: list[Any], deposits: list[dict[str, Any]]) -> str:
    """Whether a ledger holds every head another machine kept of it:
    ``verified`` or ``rewritten``."""
    for kept in deposits:
        if not holds_to(entries, kept["head"]):
            return "rewritten"
    return "verified"
