"""What a person revoked, at the model gateway: models, allowances, exceptions.

A person revokes or restores through ``approvals.jsonl`` (agentrust_runtime.asks).
The gateway signs each change as an ``authority`` block on its own chain before
it decides the next use of what changed (docs/rfcs/behavior-trace.md):

- a model: each call the agent makes to it is held before it reaches the model
  and asked (Allow once, Restore, Keep revoked); kept revoked, the agent gets an
  error. The gateway's own calls (going on after a denial, exploring) are not
  asked: with the model revoked, the agent's turn ends with its denials.
- an allowance (a person's answer allowing an action or tool for the run): the
  action is asked again (approvals.Gate).
- an exception (a tool the contract lets run without asking): its actions are
  asked (approvals.Gate), as of the model call that asked for them.

A model call is signed when its response ends, so a revoke of a model waits
until the calls to it that went ahead before are recorded (each holds a
Ticket), and calls after the revoke wait for it.
"""

from __future__ import annotations

import asyncio
import logging
import pathlib
import secrets
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.edge import ModelEdge
from agentrust_runtime.signed_changes import Changes

logger = logging.getLogger(__name__)

EDGE = "model-gateway"
#: Who signed a change, as an authority block's ``by`` names it.
PERSON = "local-user"
TIMEOUT = "timeout"
SHUTDOWN = "shutdown"


class Ticket:
    """A model call that went ahead, until it is recorded."""

    def __init__(self, owner: Authority, requested: str) -> None:
        self._owner = owner
        self._requested = requested
        self._done = False

    def done(self, recorded: str | None = None) -> None:
        """The call is recorded (as model *recorded*), or failed before it could be."""
        if not self._done:
            self._done = True
            self._owner._landed(self._requested, recorded)


class Authority:
    """What a person revoked of one run's models, allowances and exceptions."""

    KINDS = ("model", "allowance", "exception")
    #: How often the file is read while a use waits, in seconds.
    POLL_SECONDS = 0.2
    #: The longest a call to a revoked model waits for a person. Nothing can go
    #: to the client before the call is made, and clients give up after 600 s.
    HOLD_SECONDS = 300

    def __init__(
        self,
        asks_path: pathlib.Path,
        edge: ModelEdge,
        *,
        wait_seconds: int = HOLD_SECONDS,
        clock: Callable[[], float] = time.time,
        approvers: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """*approvers*: the contract's; with them, a person's change counts only
        signed by one (signed_changes)."""
        self.asks_path = asks_path
        self.edge = edge
        self.changes = Changes(edge.run_id, approvers)
        self.wait_seconds = min(wait_seconds, self.HOLD_SECONDS)
        self._clock = clock
        #: Held while anything is signed whose meaning depends on what is revoked.
        self.lock = threading.RLock()
        self._offset = 0
        # (revoke|restore, kind, key, the answers-file line), in order.
        self._queue: list[tuple[str, str, str, dict[str, Any]]] = []
        self._revoked: set[tuple[str, str]] = set()
        # Each revoke and restore signed: (seq on the chain, how, kind, key).
        self._history: list[tuple[int, str, str, str]] = []
        # ask -> (allow, restore, the answers-file line).
        self._answers: dict[str, tuple[bool, bool, dict[str, Any]]] = {}
        self._flying: Counter[str] = Counter()  # model asked for -> calls not yet recorded
        self._resolves: defaultdict[str, set[str]] = defaultdict(set)  # recorded -> asked for
        self._run_stopped = False  # the wrapper wrote that the run is stopped
        self._asked_stop = False
        #: Takes a rule a person added during the run (approvals.Gate.add_rule).
        self.on_rule: Callable[[dict[str, Any]], Any] | None = None

    def sync(self) -> None:
        """Read what was written since; sign the person's changes in order. A
        revoke of a model waits while calls to it are not yet recorded."""
        with self.lock:
            entries, self._offset = asks.read(self.asks_path, self._offset)
            for entry in entries:
                how, kind = entry.get("authority"), entry.get("kind")
                key = entry.get("approval") if kind == "allowance" else entry.get("name")
                if how in ("revoke", "restore") and kind in self.KINDS and isinstance(key, str) \
                        and key:
                    self._queue.append((how, kind, key, entry))
                if isinstance(entry.get("stopped"), str):
                    self._run_stopped = True
                if isinstance(entry.get("rule"), str) and self.on_rule is not None:
                    try:
                        self.on_rule(entry)
                    except Exception:  # noqa: BLE001 - one bad rule must not stop the others
                        logger.exception("authority: could not add a rule")
                ask = entry.get("answer")
                if isinstance(ask, str) and isinstance(entry.get("allow"), bool) and (
                        ask not in self._answers):
                    allow = entry["allow"]
                    self._answers[ask] = (allow, allow and entry.get("restore") is True, entry)
            while self._queue:
                how, kind, key, entry = self._queue[0]
                if how == "revoke" and (kind, key) not in self._revoked:
                    if kind == "model" and self._in_flight(key):
                        return
                    self._take(how, kind, key, entry)
                elif how == "restore" and (kind, key) in self._revoked:
                    self._take(how, kind, key, entry)
                self._queue.pop(0)

    def _take(self, how: str, kind: str, key: str, entry: dict[str, Any]) -> bool:
        """Sign a person's change, if it counts (signed, when the run pins
        approvers); else say it was not taken. Whether it was signed."""
        signature = self.changes.members(entry)
        why = self.changes.why(self._body(how, kind, key, signature))
        if why is not None:
            Changes.refuse(self.asks_path, EDGE, entry, why)
            return False
        self._sign(how, kind, key, PERSON, signature)
        return True

    def _body(self, how: str, kind: str, key: str, signature: Mapping[str, Any]
              ) -> dict[str, Any]:
        return self.edge.authority_body(
            how, kind, PERSON, signature=signature,
            **({"approval": key} if kind == "allowance" else {"name": key}))

    def run_stopped(self) -> bool:
        """Whether the wrapper stopped the run: no more model calls then."""
        self.sync()
        with self.lock:
            return self._run_stopped

    def ask_stop(self, entry: dict[str, Any]) -> None:
        """Ask the wrapper, once, to stop the run (*entry*: ``{"stop": why, ...}``)."""
        with self.lock:
            if self._asked_stop:
                return
            self._asked_stop = True
        try:
            asks.append(self.asks_path, {**entry, "by": EDGE})
        except OSError:
            logger.exception("model gateway: could not ask the wrapper to stop the run")

    def revoked(self, kind: str, key: str) -> bool:
        self.sync()
        with self.lock:
            return (kind, key) in self._revoked

    def lifted(self, kind: str, before: int | None = None) -> set[str]:
        """What of *kind* is revoked now, or (with *before*) as signed before the
        block with that seq on the gateway's chain."""
        self.sync()
        with self.lock:
            if before is None:
                return {key for k, key in self._revoked if k == kind}
            gone: set[str] = set()
            for seq, how, k, key in self._history:
                if seq >= before:
                    break
                if k == kind:
                    (gone.add if how == "revoke" else gone.discard)(key)
            return gone

    def try_begin(self, model: str) -> Ticket | None:
        """A call the gateway makes itself to *model*: it goes ahead (a Ticket)
        unless the model is revoked or a revoke of it waits; it is never asked."""
        self.sync()
        with self.lock:
            if self._target(model) is not None or self._waiting(model):
                return None
            self._flying[model] += 1
            return Ticket(self, model)

    async def begin(self, model: str, left: Callable[[], Awaitable[bool]] | None = None
                    ) -> Ticket | None:
        """A call the agent makes to *model*: it goes ahead at once when the model
        is not revoked; else a person is asked. None: it was kept revoked, or the
        agent left while it waited (*left* says whether it has)."""
        while True:
            await asyncio.to_thread(self.sync)
            with self.lock:
                target = self._target(model)
                if target is None and not self._waiting(model):
                    self._flying[model] += 1
                    return Ticket(self, model)
            if target is not None:
                return await self._ask(model, target, left)
            # A revoke of it waits for the calls already made: this one follows it.
            await asyncio.sleep(self.POLL_SECONDS)

    async def watch(self) -> None:
        """Sign the person's changes as they come, while the gateway runs."""
        while True:
            try:
                await asyncio.to_thread(self.sync)
            except Exception:
                logger.exception("authority: could not sign a change")
            await asyncio.sleep(self.POLL_SECONDS)

    async def _ask(self, model: str, target: str,
                   left: Callable[[], Awaitable[bool]] | None) -> Ticket | None:
        ask = secrets.token_hex(8)
        until = self._clock() + self.wait_seconds
        asks.append(self.asks_path, {"ask": ask, "edge": EDGE,
                                     "authority": {"kind": "model", "name": target},
                                     "until": round(until, 3)})
        try:
            while True:
                await asyncio.to_thread(self.sync)
                with self.lock:
                    given = self._answers.get(ask)
                    back = ("model", target) not in self._revoked
                    signature: dict[str, Any] = {}
                    if given is not None:
                        how = "restore" if given[1] else "allow_once" if given[0] else "keep"
                        signature = self.changes.members(given[2])
                        why = self.changes.why(self._body(how, "model", target, signature))
                        if why is not None:  # not the person's answer: the use still waits
                            del self._answers[ask]
                            Changes.refuse(self.asks_path, EDGE, given[2], why)
                            given = None
                if back or given is not None:
                    how, by = (how, PERSON) if given is not None else ("allow_once", PERSON)
                    break
                if self._clock() >= until:
                    how, by = "keep", TIMEOUT
                    break
                if left is not None and await left():
                    how, by = "keep", SHUTDOWN  # no one waits for this call any more
                    break
                await asyncio.sleep(self.POLL_SECONDS)
        except BaseException:
            # The request ended first: the model stays revoked, and the ask is closed.
            try:
                self._settle(ask, model, target, "keep", SHUTDOWN)
            except Exception:
                logger.exception("authority: could not sign a shutdown keep")
            raise
        return await asyncio.to_thread(self._settle, ask, model, target, how, by, signature)

    def _settle(self, ask: str, model: str, target: str, how: str, by: str,
                signature: Mapping[str, Any] | None = None) -> Ticket | None:
        """Sign the answer to a held use and let the call go ahead or not. When a
        person restored the model meanwhile, nothing is signed for this use."""
        with self.lock:
            revoked = ("model", target) in self._revoked
            digest = None
            if by == SHUTDOWN:
                # The request is gone: nothing goes ahead.
                go = False
                if revoked:
                    digest = self._sign("keep", "model", target, by)
            elif revoked:
                digest = self._sign(how, "model", target, by, signature)
                go = how != "keep"
            else:
                # Restored meanwhile: it goes ahead, unless the person refused this use.
                go = not (how == "keep" and by == PERSON)
            if go:
                self._flying[model] += 1
            asks.append(self.asks_path, {"closed": ask, "allow": go, "by": by,
                                         "authority": digest})
            return Ticket(self, model) if go else None

    def _sign(self, how: str, kind: str, key: str, by: str,
              signature: Mapping[str, Any] | None = None) -> str:
        digest, seq = self.edge.authority(
            how, kind, by, signature=signature,
            **({"approval": key} if kind == "allowance" else {"name": key}))
        if how == "revoke":
            self._revoked.add((kind, key))
        elif how == "restore":
            self._revoked.discard((kind, key))
        if how in ("revoke", "restore"):
            self._history.append((seq, how, kind, key))
        asks.append(self.asks_path, {
            "signed": how, "edge": EDGE, "kind": kind,
            ("approval" if kind == "allowance" else "name"): key, "by": by, "block": digest})
        return digest

    def _target(self, model: str) -> str | None:
        """The revoked model a call asking for *model* would be."""
        for kind, key in self._revoked:
            if kind == "model" and (key == model or model in self._resolves[key]):
                return key
        return None

    def _waiting(self, model: str) -> bool:
        """Whether a revoke of *model* waits for calls in flight."""
        return any(how == "revoke" and kind == "model"
                   and (key == model or model in self._resolves[key])
                   for how, kind, key, _ in self._queue)

    def _in_flight(self, model: str) -> bool:
        return any(self._flying[asked] for asked in {model, *self._resolves[model]})

    def _landed(self, requested: str, recorded: str | None) -> None:
        with self.lock:
            self._flying[requested] -= 1
            if self._flying[requested] <= 0:
                del self._flying[requested]
            if recorded and recorded != requested:
                self._resolves[recorded].add(requested)
