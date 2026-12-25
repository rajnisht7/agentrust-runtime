"""Approvals at the model gateway: each action a model call asks for is held
until a person answers it, and the answer is signed.

The run's contract has ``approvals`` (docs/rfcs/task-contract.md). For each
action the client would run, outside ``except``, the gateway writes an ask to
``approvals.jsonl`` (agentrust_runtime.asks) and waits: for an answer, or for
``timeout_seconds``, which is a denial. Each answer becomes an ``approval``
block naming the action exactly. Approved actions reach the agent as the model
asked; a denied one is replaced by the text of its guidance. When a person
denied every action of a call, the gateway asks the model to go on (app.py), so
it takes another way in the same turn; otherwise, with no action left, the turn
ends. After ``deny_limit``
denials the gateway asks the wrapper to stop the run and refuses every later
model call.

What a person revoked (authority.Authority) narrows this: an exception revoked
is asked like any action, as of the model call that asked for it, and an
allowance revoked no longer answers for the person.

The contract's ``controls`` (controls.py, restrict.py) come first, with or
without approvals: an action a restriction names is refused at once, signed as
an approval by ``controls`` naming the restriction (``rule``), and the model is
asked to go on as after a person's denial (or, with ``explore``, to propose
other ways). After ``limit`` refusals the run is stopped. Without approvals
(``ask`` false) nothing else is held.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import pathlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from agentrust_trace.answers import check_signed
from agentrust_trace.signals import same_tool

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.edge import ModelEdge, Recorded
from agentrust_runtime.model_gateway.observe import RequestedTool
from agentrust_runtime.model_gateway.restrict import Restriction, action_rule, named

if TYPE_CHECKING:
    from agentrust_runtime.model_gateway.authority import Authority

logger = logging.getLogger(__name__)

#: Who answered, as an approval's ``approver`` names it.
PERSON = "local-user"
#: Beside the run: each rule a person added during it, with its text and the
#: salt its commitments are made with (for the run's owner; never signed).
RULES_KEPT = "rules-added.jsonl"
TIMEOUT = "timeout"
REMEMBERED = "remembered"
SHUTDOWN = "shutdown"
#: The approver of a refusal by the run's controls (agentrust_trace.signals.CONTROLS).
CONTROLS = "controls"


@dataclass(frozen=True)
class Guidance:
    """Text sent back with a denial, and its commitment in the contract."""

    text: str
    commitment: str


@dataclass
class Denials:
    """The answers to one call's held actions that were not approvals."""

    #: By position: the text the agent gets in the action's place.
    texts: dict[int, str] = field(default_factory=dict)
    #: By position: the approval, when a person denied it (not a timeout or shutdown).
    by_person: dict[int, str] = field(default_factory=dict)
    #: Whether a person denying asked for other ways.
    explore: bool = False
    #: Whether the controls refused any of the actions.
    restricted: bool = False


@dataclass(frozen=True)
class Rules:
    """The contract's approvals, with the guidance texts the contract commits to."""

    timeout_seconds: int
    except_tools: frozenset[str] = frozenset()
    deny_limit: int | None = None
    guidance: dict[str, Guidance] = field(default_factory=dict)
    default_guidance: Guidance | None = None
    #: Every action a person denies is explored.
    explore_all: bool = False
    #: A model's tool name to cMCP's (the contract's aliases).
    aliases: dict[str, str] = field(default_factory=dict)
    #: The hand-off tool, as cMCP names it, when the run delegates: allowing a
    #: call of it, the person chooses what of the approvals the child gets.
    handoff: str | None = None
    #: Whether a person is asked for each action (the contract has approvals);
    #: without, only what the controls refuse is held.
    ask: bool = True
    #: The contract's controls: restrictions (their position is their rule), the
    #: refusals the run takes before it stops, whether a refusal is explored, the
    #: text added to each model call, and the folder the agent works in.
    restrict: tuple[Restriction, ...] = ()
    limit: int | None = None
    controls_explore: bool = False
    instructions: str | None = None
    cwd: str = "/"
    #: The person's passkeys (the contract's approvers): with them, an answer a
    #: person gives counts only signed by one (docs/rfcs/signed-answers.md).
    approvers: tuple[dict[str, Any], ...] = ()
    #: The contract's controls are locked: no rule may be added during the run.
    locked: bool = False

    @classmethod
    def load(cls, path: pathlib.Path) -> Rules:
        """Read the rules file the wrapper writes (``approvals-rules.json``)."""
        data = json.loads(path.read_text(encoding="utf-8"))

        def guide(value: Any) -> Guidance | None:
            return Guidance(value["text"], value["commitment"]) if value else None

        controls = data.get("controls") or {}
        return cls(
            ask=data.get("ask", True) is True,
            restrict=tuple(Restriction(r["kind"], r["pattern"], r.get("reason"))
                           for r in controls.get("restrict", [])),
            limit=controls.get("limit"),
            controls_explore=controls.get("explore") is True,
            instructions=controls.get("instructions"),
            cwd=controls.get("cwd") or "/",
            timeout_seconds=int(data["timeout_seconds"]),
            except_tools=frozenset(data.get("except", [])),
            deny_limit=data.get("deny_limit"),
            guidance={tool: Guidance(g["text"], g["commitment"])
                      for tool, g in data.get("guidance", {}).items()},
            default_guidance=guide(data.get("default_guidance")),
            explore_all=data.get("explore_all") is True,
            aliases=dict(data.get("aliases", {})),
            handoff=data.get("handoff"),
            approvers=tuple(data.get("approvers", [])),
            locked=controls.get("locked") is True,
        )

    def guide(self, tool: str) -> Guidance | None:
        return self.guidance.get(tool, self.default_guidance)


class Gate:
    """Holds actions for a person to answer, for one run's model gateway."""

    #: How often answers are looked for, in seconds.
    POLL_SECONDS = 0.2

    def __init__(
        self,
        rules: Rules,
        asks_path: pathlib.Path,
        edge: ModelEdge,
        *,
        clock: Callable[[], float] = time.time,
        authority: Authority | None = None,
    ) -> None:
        self.rules = rules
        self.asks_path = asks_path
        self.edge = edge
        self.authority = authority
        if authority is not None:
            authority.on_rule = self.add_rule  # rules a person adds while the run goes on
        self._clock = clock
        self._offset = 0
        self._answers: dict[str, dict[str, Any]] = {}
        # ways -> the path a person chose, and their passkey signature over it.
        self._choices: dict[str, tuple[int | None, dict[str, Any] | None]] = {}
        # What a person said to allow again: (tool, args commitment) or tool,
        # mapped to the approvals that said so, in order.
        self._actions: dict[tuple[str, str], list[str]] = {}
        self._tools: dict[str, list[str]] = {}
        self._denied = 0
        self._refused = 0
        self.stopped: str | None = None
        # Answers are settled on worker threads, concurrent calls at once.
        self._lock = threading.Lock()
        self._rule_nonces: set[str] = set()
        #: Calls cMCP made whose outcome is unknown (the reply was lost): the
        #: tool as it carried it, the arguments' commitment, and the call's digest.
        self._unknown: list[tuple[str, str, str]] = []
        #: Of those, the ones a person has since allowed again, knowing.
        self._retried: set[str] = set()
        self._maybe: dict[str, str] = {}  # ask -> the unknown call it warns of

    def needs(self, call: Recorded, tools: list[RequestedTool]) -> bool:
        """Whether any of these actions (asked for by *call*) is held for an
        answer, or refused by the controls."""
        return any(t.client and (self.restriction(t) is not None or (
            self.rules.ask and not self._exempt(t.name, call))) for t in tools)

    def restriction(self, tool: RequestedTool) -> int | None:
        """The rule (a restriction's position) that refuses action *tool*, or None."""
        return action_rule(self.rules.restrict, tool.name, tool.args, self.rules.aliases,
                           self.rules.cwd)

    #: Kinds of restriction the gateway applies; a path, host or program one is the watch's.
    _ADDED_KINDS = ("tool", "model", "agent", "command")

    def add_rule(self, entry: dict[str, Any]) -> str | None:
        """A rule a person added during the run (an answers-file line ``{"rule":
        line, "salt", "nonce", "passkey"}``, *line* as in controls.md): signed as
        a ``rule`` block and applied from the next model call, a restriction
        numbered after the contract's, a preference added to the instructions.
        Its text and salt are kept beside the run. Returns the block's digest, or
        None when it is not taken (said in the answers file: ``rule_refused``)."""
        from agentrust_runtime import controls as rules_file

        nonce = entry.get("nonce") if isinstance(entry.get("nonce"), str) else None

        def refuse(why: str) -> None:
            line = entry.get("rule")
            asks.append(self.asks_path, {"rule_refused": nonce, "why": why,
                                         **({"line": line} if isinstance(line, str) else {})})

        if self.rules.locked:
            refuse("this run keeps the rules it was started with (its controls are locked)")
            return None
        try:
            found = rules_file.one_rule(str(entry.get("rule", "")))
        except rules_file.ControlsError as exc:
            refuse(str(exc))
            return None
        if isinstance(found, rules_file.Restriction) and found.kind not in self._ADDED_KINDS:
            refuse(f"a {found.kind} rule is kept by the watch, from the run's start: add it to "
                   "controls.md or give it with --rule")
            return None
        try:
            salt = (_unb64(entry["salt"]) if isinstance(entry.get("salt"), str)
                    else secrets.token_bytes(32))
        except ValueError:
            refuse("the salt is not base64url")
            return None
        if len(salt) < 16:
            refuse("the salt is too short")
            return None
        body: dict[str, Any] = {"by": PERSON}
        if isinstance(found, rules_file.Restriction):
            body["restrict"] = ({"kind": found.kind, "pattern": found.pattern}
                                if found.kind != "command"
                                else {"kind": "command",
                                      "commitment": _commit(found.pattern, salt)})
        else:
            body["prefer"] = _commit(found, salt)
        signature: dict[str, Any] = {}
        if self.rules.approvers:
            if nonce is None or not isinstance(entry.get("passkey"), dict):
                refuse("missing")
                return None
            signature = {"nonce": nonce, "signed": entry["passkey"]}
            why = ("invalid" if nonce in self._rule_nonces else check_signed(
                {"run_id": self.edge.run_id, "kind": "rule", "body": {**body, **signature}},
                list(self.rules.approvers)))
            if why is not None:
                refuse(why)
                return None
            self._rule_nonces.add(nonce)
        with self._lock:
            digest = self.edge.rule({**body, **signature})
            if isinstance(found, rules_file.Restriction):
                added = Restriction(found.kind, found.pattern, found.reason)
                said = f"Also, for this run, do not use: {added.words()}."
                self.rules = replace(self.rules, restrict=(*self.rules.restrict, added))
            else:
                said = f"Also, for this run: {found}"
            self.rules = replace(self.rules, instructions="\n".join(
                x for x in (self.rules.instructions, said) if x))
        keep = self.asks_path.parent / RULES_KEPT
        _append_private(keep, {"block": digest, "salt": _b64(salt), "rule": entry.get("rule")})
        asks.append(self.asks_path, {"rule_added": digest, "line": entry.get("rule"),
                                     "nonce": nonce})
        return digest

    def model_rule(self, model: str) -> Restriction | None:
        """The restriction a call to *model* breaks, or None."""
        n = named(self.rules.restrict, "model", model)
        return self.rules.restrict[n] if n is not None else None

    def provider_rule(self, tools: list[str]) -> tuple[str, Restriction] | None:
        """A tool the provider would run itself (it runs before anyone could
        refuse it) that a restriction names, and the restriction; or None."""
        for tool in tools:
            n = action_rule(self.rules.restrict, tool, None, self.rules.aliases, self.rules.cwd)
            if n is not None:
                return tool, self.rules.restrict[n]
        return None

    def _exempt(self, tool: str, call: Recorded) -> bool:
        """Whether *tool* runs without asking: an exception not revoked as of *call*."""
        return tool in self.rules.except_tools and (
            self.authority is None or tool not in self.authority.lifted("exception", call.seq))

    def _signing(self) -> contextlib.AbstractContextManager[Any]:
        """Held while an answer is decided and signed, so no revoke falls between."""
        return self.authority.lock if self.authority is not None else contextlib.nullcontext()

    def hands_off(self, tool: str) -> bool:
        """Whether a call of *tool* (as the model names it) hands a task to another agent."""
        from agentrust_trace.signals import same_tool

        return self.rules.handoff is not None and same_tool(tool, self.rules.handoff,
                                                            self.rules.aliases)

    def handed(self, handover: str, keep: Any = None) -> dict[str, Any] | None:
        """The approvals a hand-off gives the child run: all of the run's (its
        wait, deny limit, exploring, aliases, and as exceptions its own and the
        tools a person allowed for the run), none, or of all only the items
        *keep* names (the wait always: keeping none of the asking is "none")."""
        if handover == "none":
            return None
        lifted = self.authority.lifted("exception") if self.authority is not None else set()
        taken = self.authority.lifted("allowance") if self.authority is not None else set()
        with self._lock:
            free = sorted({*(self.rules.except_tools - lifted),
                           *(t for t, by in self._tools.items() if set(by) - taken)})
        rules = self.rules
        whole: dict[str, Any] = {"timeout_seconds": rules.timeout_seconds}
        if rules.deny_limit is not None:
            whole["deny_limit"] = rules.deny_limit
        if rules.explore_all:
            whole["explore_all"] = True
        if rules.aliases:
            whole["aliases"] = dict(rules.aliases)
        if free:
            whole["except"] = free
        if handover == "all":
            return whole
        kept = set(keep) if isinstance(keep, list) else set()
        out = {"timeout_seconds": whole["timeout_seconds"]}
        out.update({k: whole[k] for k in ("deny_limit", "explore_all", "aliases")
                    if k in whole and k in kept})
        chosen = [t for t in free if f"except:{t}" in kept]
        if chosen:
            out["except"] = chosen
        return out

    def goes_on(self, tools: list[RequestedTool], denials: Denials) -> bool:
        """Whether to ask the model to go on: a person denied every action the
        call asked for, and the run was not stopped."""
        return bool(tools) and self.stopped is None and len(denials.by_person) == len(tools)

    async def choose(self, call: Recorded, alternatives: str, paths: list[dict[str, Any]]
                     ) -> tuple[int | None, str]:
        """Wait for a person to choose one of *paths* (the ways signed as
        *alternatives*, for model call *call*), or none; sign the choice.
        Returns the path chosen (None: declined) and the choice's digest."""
        ways = secrets.token_hex(8)
        until = self._clock() + self.rules.timeout_seconds
        asks.append(self.asks_path, {"ways": ways, "edge": "model-gateway", "call": call.digest,
                                     "alternatives": alternatives, "paths": paths,
                                     "until": round(until, 3)})
        signed: dict[str, Any] | None = None
        try:
            while True:
                self._read()
                if ways in self._choices:
                    given, signed = self._choices[ways]
                    index = given if given is not None and given < len(paths) else None
                    by = PERSON
                    why = self._unsigned("path_choice",
                                         self.edge.choice_body(alternatives, by, index), signed)
                    if why is None:
                        break
                    # Not the person's signature: as if not answered, and said why.
                    del self._choices[ways]
                    asks.append(self.asks_path, {"unsigned": ways, "why": why})
                    signed = None
                if self._clock() >= until:
                    index, by = None, TIMEOUT
                    break
                await asyncio.sleep(self.POLL_SECONDS)
        except BaseException:
            # The request ended first: the ways are declined, so none is left unanswered.
            try:
                self._chose(ways, alternatives, SHUTDOWN, None)
            except Exception:
                logger.exception("approvals: could not sign a shutdown choice")
            raise
        digest = await asyncio.to_thread(self._chose, ways, alternatives, by, index,
                                         signed if by == PERSON else None)
        return index, digest

    def _unsigned(self, kind: str, body: dict[str, Any], signed: Any) -> str | None:
        """Why a person's answer of *kind* with *body* is not signed by one of
        the contract's approvers (``missing``, ``invalid``), or None: it is, or
        the contract pins no approvers."""
        if not self.rules.approvers:
            return None
        block = {"run_id": self.edge.run_id, "kind": kind,
                 "body": {**body, **({"signed": signed} if signed is not None else {})}}
        return check_signed(block, list(self.rules.approvers))

    def _chose(self, ways: str, alternatives: str, by: str, index: int | None,
               signed: dict[str, Any] | None = None) -> str:
        digest = self.edge.choose(alternatives, by, index, signed)
        asks.append(self.asks_path, {"chosen": ways, "path": index, "by": by, "choice": digest})
        return digest

    async def answer(self, call: Recorded, tools: list[RequestedTool]) -> Denials:
        """Answer each held action of *call*, signing each answer. Returns the
        ones not approved."""
        pending: dict[str, tuple[int, RequestedTool, float]] = {}
        denied = Denials()
        try:
            for i, tool in enumerate(tools):
                if not tool.client:
                    continue
                rule = self.restriction(tool)
                if rule is not None:
                    await asyncio.to_thread(self._refuse, call, i, tool, rule, denied)
                    continue
                if not self.rules.ask or self._exempt(tool.name, call):
                    continue
                # A hand-off is always asked (it is never remembered: see _settle).
                handoff = self.hands_off(tool.name)
                # The same action may have taken effect already: asked, even when
                # allowed for the run, with the warning.
                maybe = self._maybe_done(call, i)
                if maybe is None and await asyncio.to_thread(self._repeat, call, i, tool.name):
                    continue
                ask = secrets.token_hex(8)
                until = self._clock() + self.rules.timeout_seconds
                pending[ask] = (i, tool, until)
                if maybe is not None:
                    self._maybe[ask] = maybe
                asks.append(self.asks_path, {
                    "ask": ask, "edge": "model-gateway", "call": call.digest, "index": i,
                    "tool": tool.name, "input": _shown(tool.args), "until": round(until, 3),
                    # The name as the approval records it (a hash for a name that is
                    # no identifier): what a person's signature is over.
                    "record_tool": call.requested[i]["tool"],
                    **({"handover": {"all": self.handed("all")}} if handoff else {}),
                    **({"maybe_done": maybe} if maybe is not None else {}),
                })
            while pending:
                self._read()
                now = self._clock()
                for ask, (i, tool, until) in list(pending.items()):
                    given = self._answers.get(ask)
                    signed = None
                    if given is not None:
                        allow, by, remember = given["allow"] is True, PERSON, given["remember"]
                        explore, handing = given["explore"], given["handover"]
                        again, signed = given["again"], given["signed"]
                        why = self._unsigned("approval", self.edge.answer_body(
                            call, i, approver=PERSON, allow=allow,
                            **self._recorded(tool, allow, PERSON, remember, explore, handing)),
                            signed)
                        if why is not None:
                            # Not the person's signature: as if not answered, and said why.
                            del self._answers[ask]
                            asks.append(self.asks_path, {"unsigned": ask, "why": why})
                            continue
                    elif now >= until:
                        allow, by, remember, explore, handing = False, TIMEOUT, None, False, None
                        again = False
                    else:
                        continue
                    # Out of pending first: once its answer is being signed, a
                    # cancellation must not sign a second one.
                    del pending[ask]
                    warned = self._maybe.pop(ask, None)
                    if allow and warned is not None:  # allowed again, knowing
                        self._retried.add(warned)
                        if not again:
                            # The same operation: cMCP gives the next call of this
                            # action the lost call's operation id, so a service with
                            # a Commit Guard returns its receipt if it took effect.
                            asks.append(self.asks_path, {"retry": warned})
                    await asyncio.to_thread(
                        self._settle, call, ask, i, tool, allow, by, remember, denied, explore,
                        handing, signed)
                if pending:
                    await asyncio.sleep(self.POLL_SECONDS)
        except BaseException:
            # The request ended first (the agent left, or the run is stopping):
            # each action still held is denied, so none is left unanswered.
            for ask, (i, tool, _) in pending.items():
                try:
                    self._settle(call, ask, i, tool, False, SHUTDOWN, None, denied)
                except Exception:
                    logger.exception("approvals: could not sign a shutdown denial")
            raise
        return denied

    def _refuse(self, call: Recorded, index: int, tool: RequestedTool, rule: int,
                denied: Denials) -> None:
        """Refuse action *index* of *call* by restriction *rule*: signed, and its
        text for the agent; after the controls' limit, the run is stopped."""
        restriction = self.rules.restrict[rule]
        with self._signing():
            digest = self.edge.approve(call, index, allow=False, approver=CONTROLS, rule=rule)
        denied.texts[index] = (f"Refused: {tool.name} breaks a rule the person running you set: "
                               f"{restriction.words()}. Do the task another way without it, or "
                               "stop if there is none.")
        denied.by_person[index] = digest  # a deliberate refusal: the model goes on after it
        denied.restricted = True
        asks.append(self.asks_path, {"refused": digest, "tool": tool.name, "rule": rule})
        with self._lock:
            self._refused += 1
            limit = self.rules.limit
            if limit is not None and self._refused >= limit and self.stopped is None:
                self.stopped = (f"{self._refused} actions broke the agent's controls (the run "
                                f"allows {limit})")
                asks.append(self.asks_path, {"stop": "controls_limit", "by": "model-gateway",
                                             "refused": self._refused})

    def _repeat(self, call: Recorded, index: int, tool: str) -> bool:
        """Approve action *index* again when a person said to allow it for the run
        and that allowance is not revoked; whether it was."""
        with self._signing():
            taken = self.authority.lifted("allowance") if self.authority is not None else set()
            with self._lock:
                said = [*self._actions.get((tool, call.requested[index]["args"]), []),
                        *self._tools.get(tool, [])]
            source = next((s for s in said if s not in taken), None)
            if source is None:
                return False
            digest = self.edge.approve(call, index, allow=True, approver=REMEMBERED,
                                       source=source)
        self._granted(call, index, digest)
        return True

    def _settle(
        self, call: Recorded, ask: str, index: int, tool: RequestedTool, allow: bool, by: str,
        remember: Any, denied: Denials, explore: bool = False,
        handing: tuple[str, Any] | None = None, signed: dict[str, Any] | None = None,
    ) -> None:
        with self._signing():
            self._settle_locked(call, ask, index, tool, allow, by, remember, denied, explore,
                                handing, signed)

    def _recorded(self, tool: RequestedTool, allow: bool, by: str, remember: Any, explore: bool,
                  handing: tuple[str, Any] | None) -> dict[str, Any]:
        """What an answer's approval records of what the person chose: guidance,
        explore, remember and handover, as signed (and as their signature covers)."""
        guide = None if allow else self.rules.guide(tool.name)
        handoff = allow and by == PERSON and self.hands_off(tool.name)
        # Allowing a hand-off with no choice of what it hands over hands over all.
        handover = (handing or ("all", None))[0] if handoff else None
        return {"guidance": guide.commitment if guide else None,
                "explore": explore and not allow and by == PERSON,
                # A hand-off is never allowed again unasked: what it hands over is a choice.
                "remember": remember if allow and by == PERSON and not handoff else None,
                "handover": handover}

    def _settle_locked(
        self, call: Recorded, ask: str, index: int, tool: RequestedTool, allow: bool, by: str,
        remember: Any, denied: Denials, explore: bool, handing: tuple[str, Any] | None,
        signed: dict[str, Any] | None = None,
    ) -> None:
        guide = None if allow else self.rules.guide(tool.name)
        recorded = self._recorded(tool, allow, by, remember, explore, handing)
        explore, remember = recorded["explore"], recorded["remember"]
        handover = recorded["handover"]
        handoff = handover is not None
        keep = (handing or ("all", None))[1] if handoff else None
        digest = self.edge.approve(call, index, allow=allow, approver=by,
                                   signed=signed if by == PERSON else None, **recorded)
        asks.append(self.asks_path, {"closed": ask, "allow": allow, "by": by, "approval": digest})
        if allow:
            self._granted(call, index, digest, handover,
                          self.handed(handover, keep) if handover is not None else None)
        if not allow:
            denied.texts[index] = _denial(tool.name, by, self.rules.timeout_seconds, guide)
            if by == PERSON:
                denied.by_person[index] = digest
                denied.explore = denied.explore or explore
        with self._lock:
            if allow:
                if remember == "action":
                    self._actions.setdefault((tool.name, call.requested[index]["args"]),
                                             []).append(digest)
                elif remember == "tool":
                    self._tools.setdefault(tool.name, []).append(digest)
                return
            if by == SHUTDOWN:
                return
            self._denied += 1
            limit = self.rules.deny_limit
            if limit is not None and self._denied >= limit and self.stopped is None:
                self.stopped = f"{self._denied} actions were not approved (the run allows {limit})"
                asks.append(self.asks_path, {"stop": "deny_limit", "by": "model-gateway",
                                             "denied": self._denied})

    def _granted(self, call: Recorded, index: int, digest: str, handover: str | None = None,
                 handed: dict[str, Any] | None = None) -> None:
        """Tell the run's other gates (cMCP, the ca2a edge) the action is approved,
        before the agent gets it: the tool and arguments commitment, as the
        approval names them; for a hand-off, what it hands the child run."""
        action = call.requested[index]
        asks.append(self.asks_path, {
            "granted": digest, "tool": action["tool"], "args": action["args"],
            **({"handover": handover} if handover is not None else {}),
            **({"handed": handed} if handed is not None else {})})

    def _maybe_done(self, call: Recorded, index: int) -> str | None:
        """The digest of a call cMCP made of the same action as action *index* of
        *call* (the same tool, by the naming rule, and equal arguments) whose
        outcome is unknown and that no one has allowed again since; or None."""
        self._read()
        asked = call.requested[index]
        for tool, args, digest in self._unknown:
            if (digest not in self._retried and args == asked["args"]
                    and same_tool(asked["tool"], tool, dict(self.rules.aliases))):
                return digest
        return None

    def _read(self) -> None:
        entries, self._offset = asks.read(self.asks_path, self._offset)
        for entry in entries:
            if all(isinstance(entry.get(k), str) for k in ("unknown", "tool", "args")):
                self._unknown.append((entry["tool"], entry["args"], entry["unknown"]))
            ask = entry.get("answer")
            if isinstance(ask, str) and isinstance(entry.get("allow"), bool) and (
                    ask not in self._answers):
                remember = entry.get("remember")
                handover = entry.get("handover")
                self._answers[ask] = {
                    "allow": entry["allow"],
                    "remember": remember if remember in asks.REMEMBER and entry["allow"] else None,
                    "explore": entry.get("explore") is True and not entry["allow"],
                    "handover": (handover, entry.get("keep")) if (
                        handover in asks.HANDOVER and entry["allow"]) else None,
                    "again": entry.get("again") is True,  # used only when allowed
                    "signed": entry["passkey"] if isinstance(entry.get("passkey"), dict) else None,
                }
            ways = entry.get("choose")
            path = entry.get("path")
            if isinstance(ways, str) and ways not in self._choices and (
                    path is None or (isinstance(path, int) and not isinstance(path, bool)
                                     and path >= 0)):
                self._choices[ways] = (
                    path, entry["passkey"] if isinstance(entry.get("passkey"), dict) else None)


def _denial(tool: str, by: str, timeout: int, guide: Guidance | None) -> str:
    why = {PERSON: "the person approving this run's actions denied it",
           TIMEOUT: f"no one answered within {timeout} seconds",
           SHUTDOWN: "the run ended before it was answered"}[by]
    text = f"Not approved: {tool} ({why})."
    return f"{text} {guide.text}" if guide else text


def _shown(args: Any) -> Any:
    """The action's input as the person deciding sees it: JSON as it is, bytes
    that are not JSON as text."""
    if isinstance(args, (bytes, bytearray)):
        return bytes(args).decode("utf-8", "replace")
    return args


def _commit(text: str, salt: bytes) -> str:
    """A commitment as the contract's controls make one: SHA-256 of salt and text."""
    return "sha256:" + hashlib.sha256(salt + text.encode("utf-8")).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    if not text or not text.replace("-", "").replace("_", "").isalnum() or not text.isascii():
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _append_private(path: pathlib.Path, entry: dict[str, Any]) -> None:
    """One JSON line at the end of *path*, a file only its owner can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as out:
        out.write(json.dumps(entry, ensure_ascii=False) + "\n")
