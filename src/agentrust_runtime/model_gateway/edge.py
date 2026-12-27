"""The model-gateway edge of one run: one signed model_call block per call."""

from __future__ import annotations

import contextvars
import json
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agentrust_trace.behavior import block_digest
from agentrust_trace.edge import (
    ATTESTATION,
    RunContext,
    Sink,
    committer_for,
    identifier,
    open_edge,
)

from agentrust_runtime.model_gateway.commands import commands
from agentrust_runtime.model_gateway.observe import Observation

_MAX_SAFE = 2**53 - 1


@dataclass(frozen=True)
class Recorded:
    """A signed model_call: its digest, and its requested_tools as signed (an
    approval names one of them exactly)."""

    digest: str
    requested: list[dict[str, str]] = field(default_factory=list)
    #: Its place on the gateway's chain.
    seq: int = -1


#: The host of the upstream the current request goes to (set by the gateway for
#: each request; every call it records for that request names it).
PROVIDER: contextvars.ContextVar[str | None] = contextvars.ContextVar("provider", default=None)


class ModelEdge:
    """Signs a model_call block for each model call of one run.

    Thread-safe: concurrent calls (an agent's subagents, side requests) share
    one chain.
    """

    def __init__(
        self,
        run: RunContext,
        *,
        sink: Sink | None = None,
        timer: bool = True,
    ) -> None:
        self.run_id = run.run_id
        # Keeps what it commits to when the run file names a content file.
        self._commit = committer_for(run)
        # Heartbeats on the run's settings, and tips shared with the run's other edges.
        # This gateway attests nothing: it says so in every heartbeat.
        self._live = open_edge(run, "model-gateway", sink=sink, timer=timer,
                               ext={ATTESTATION: "none"})
        #: The text the gateway adds to each call's instructions (the contract's
        #: controls.prefer), as JSON writes it: a call whose request carries it
        #: is signed ``preferred``.
        self._instructions: tuple[bytes, ...] = ()
        #: The contract's token limits (max_input_tokens, max_output_tokens), and
        #: the tokens the model calls signed so far used, as trace-spec adds them.
        self.limits: dict[str, int] = {}
        self._used = {"input_tokens": 0, "output_tokens": 0}
        self._used_lock = threading.Lock()

    def reached(self) -> tuple[str, int] | None:
        """The first token limit the calls signed so far reached (its name and
        size), or None. A call's use is known only when it ends, so a limit
        can be passed by the calls under way when it is reached."""
        with self._used_lock:
            for limit, member in (("max_input_tokens", "input_tokens"),
                                  ("max_output_tokens", "output_tokens")):
                of = self.limits.get(limit)
                if of is not None and self._used[member] >= of:
                    return limit, of
        return None

    def instruct(self, text: str) -> None:
        """Calls whose request carries *text* (as the adapters write JSON) are
        signed ``preferred``."""
        self._instructions = tuple(
            json.dumps(text, ensure_ascii=ascii)[1:-1].encode("utf-8", "surrogatepass")
            for ascii in (False, True))

    def close(self) -> None:
        """Stop heartbeats and write the last one. Call once no call is in flight."""
        self._live.close()

    def record(
        self, request: bytes, response: bytes, seen: Observation, duration_ms: int | None = None,
        *, continues: str | None = None, explores: str | None = None,
        after: tuple[str, ...] = (),
    ) -> Recorded:
        """Sign one call: the request as sent upstream, the response as the
        upstream sent it, what the adapter read from them, and how long the call
        took (from receiving the request to the end of the response).
        *continues*: this gateway made the call itself, *after* (its parents) a
        person's denials of every action of that call, or after their choice of
        a way (a path_choice); *explores*: likewise, after the denials, to ask
        the model for other ways."""
        body: dict[str, Any] = {
            "model": "",
            "request": self._commit.bytes(request),
            "response": self._commit.bytes(response),
        }
        provenance: dict[str, str] = {}
        body["model"], hashed = identifier(seen.model or "unknown")
        if hashed:
            provenance["/body/model"] = "derived"
        if seen.tools:
            body["requested_tools"] = []
            for i, tool in enumerate(seen.tools):
                name, hashed = identifier(tool.name)
                if hashed:
                    provenance[f"/body/requested_tools/{i}/tool"] = "derived"
                action: dict[str, Any] = {"tool": name, "args": self._args(tool.args)}
                if tool.client:
                    lines, opaque = commands(tool.name, tool.args)
                    if lines:
                        action["commands"] = [
                            self._commit.bytes(line.encode("utf-8", "surrogatepass"))
                            for line in lines]
                    if opaque:
                        action["opaque"] = True
                body["requested_tools"].append(action)
        if seen.returned:
            # Under the run's key, as cMCP commits a result: equal text, equal commitment.
            body["returned"] = [self._commit.bytes(t.encode("utf-8", "surrogatepass"))
                                for t in seen.returned[:256]]
        usage = {
            k: v
            for k, v in (("input_tokens", seen.input_tokens), ("output_tokens", seen.output_tokens))
            if v is not None and 0 <= v <= _MAX_SAFE
        }
        if usage:
            body["usage"] = usage
        if seen.status is not None and 100 <= seen.status <= 599:
            body["status"] = seen.status
            body["error"] = seen.error
        if continues is not None:
            body["continues"] = continues
        if explores is not None:
            body["explores"] = explores
        if self._instructions and any(text in request for text in self._instructions):
            body["preferred"] = True
        host = PROVIDER.get()
        if host:  # where the call went: the upstream's host
            body["provider"] = identifier(host)[0]
        block = self._live.append(
            "model_call", body, parents=after, provenance=provenance or None,
            duration_ms=duration_ms,
        )
        with self._used_lock:
            for member, count in usage.items():
                self._used[member] += count
        return Recorded(block_digest(block), list(body.get("requested_tools", [])), block["seq"])

    def answer_body(
        self,
        call: Recorded,
        index: int,
        *,
        allow: bool,
        approver: str,
        guidance: str | None = None,
        explore: bool = False,
        remember: str | None = None,
        handover: str | None = None,
        rule: int | None = None,
    ) -> dict[str, Any]:
        """The body of the approval answering action *index* of *call*, as
        ``approve`` signs it (without ``signed``): what a person's passkey
        signature is checked against."""
        action = call.requested[index]
        body: dict[str, Any] = {
            "approver": approver,
            "approves": call.digest,
            "decision": "approved" if allow else "rejected",
            "index": index,
            "tool": action["tool"],
            "args": action["args"],
        }
        if guidance is not None and not allow:
            body["guidance"] = guidance
        if explore and not allow:
            body["explore"] = True
        if remember is not None and allow:
            body["remember"] = remember
        if handover is not None and allow:
            body["handover"] = handover
        if rule is not None and not allow:
            body["rule"] = rule
        return body

    def approve(
        self,
        call: Recorded,
        index: int,
        *,
        allow: bool,
        approver: str,
        guidance: str | None = None,
        source: str | None = None,
        explore: bool = False,
        remember: str | None = None,
        handover: str | None = None,
        rule: int | None = None,
        signed: dict[str, Any] | None = None,
    ) -> str:
        """Sign the answer to action *index* of *call*: an approval naming it, after
        the call. *guidance*, on a denial, is the contract's guidance commitment
        whose text went back to the agent; *source*, for a remembered answer, the
        approval it repeats; *explore*, on a person's denial, that they asked for
        other ways. Allowing: *remember*, the person allowed this action or tool
        for the rest of the run; *handover*, allowing a hand-off, what of the
        run's approvals they handed over. *rule*, on a refusal by the controls,
        the restriction's position. *signed*: the person's passkey signature
        over it, as checked. Returns the block digest."""
        body = self.answer_body(call, index, allow=allow, approver=approver, guidance=guidance,
                                explore=explore, remember=remember, handover=handover, rule=rule)
        if signed is not None:
            body["signed"] = signed
        parents = [call.digest] + ([source] if source is not None else [])
        return block_digest(self._live.append("approval", body, parents=parents))

    def alternatives(self, explored: Recorded, paths: list[dict[str, Any]]) -> str:
        """Sign the ways the model proposed in *explored* (each ``{title, plan,
        tools}``): the texts as commitments, the tools as identifiers."""
        listed = []
        provenance: dict[str, str] = {}
        for i, path in enumerate(paths):
            tools = []
            for j, tool in enumerate(path["tools"]):
                name, hashed = identifier(tool)
                if hashed:
                    provenance[f"/body/paths/{i}/tools/{j}"] = "derived"
                tools.append(name)
            listed.append({"title": self._text(path["title"]), "plan": self._text(path["plan"]),
                           "tools": tools})
        block = self._live.append("alternatives", {"explored": explored.digest, "paths": listed},
                                  parents=[explored.digest], provenance=provenance or None)
        return block_digest(block)

    def _text(self, text: str) -> str:
        return self._commit.bytes(text.encode("utf-8", "surrogatepass"))

    def rule(self, body: Mapping[str, Any]) -> str:
        """Sign a rule a person added during the run (a ``rule`` block: its
        ``restrict`` or ``prefer``, ``by``, and their ``nonce`` and ``signed``).
        Returns its digest."""
        return block_digest(self._live.append("rule", dict(body)))

    @staticmethod
    def authority_body(change: str, kind: str, by: str, *, name: str | None = None,
                       approval: str | None = None, signature: Mapping[str, Any] | None = None
                       ) -> dict[str, Any]:
        """The body of an ``authority`` block for a change (*signature*: the
        person's ``nonce`` and ``signed``, docs/rfcs/signed-answers.md)."""
        body: dict[str, Any] = {"change": change, "kind": kind, "by": by}
        if approval is not None:
            body["approval"] = approval
        else:
            body["name"] = identifier(name or "")[0]
        body.update(signature or {})
        return body

    def authority(self, change: str, kind: str, by: str, *, name: str | None = None,
                  approval: str | None = None, signature: Mapping[str, Any] | None = None
                  ) -> tuple[str, int]:
        """Sign a change to what the agent may do (an ``authority`` block): *name*
        the model or excepted tool, or for an allowance its *approval* (digest);
        *signature*, the person's. Returns the block digest and its seq."""
        body = self.authority_body(change, kind, by, name=name, approval=approval,
                                   signature=signature)
        hashed = approval is None and identifier(name or "")[1]
        block = self._live.append("authority", body,
                                  provenance={"/body/name": "derived"} if hashed else None)
        return block_digest(block), block["seq"]

    def content(self, raw: bytes) -> str:
        """The run's commitment to a request or reply, as a model call makes it."""
        return self._commit.bytes(raw)

    @staticmethod
    def secret_body(where: str, kinds: list[str], content: str, decision: str, approver: str,
                    *, honeytoken: str | None = None,
                    signature: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The body of a ``secret`` block (*signature*: the person's ``nonce``
        and ``signed``, docs/rfcs/signed-answers.md)."""
        body: dict[str, Any] = {"in": where, "kinds": list(kinds), "content": content,
                                "decision": decision, "approver": approver}
        if honeytoken is not None:
            body["honeytoken"] = honeytoken
        body.update(signature or {})
        return body

    def secret(self, body: Mapping[str, Any]) -> str:
        """Sign a secret found in a request or reply (a ``secret`` block). Returns its digest."""
        return block_digest(self._live.append("secret", dict(body)))

    @staticmethod
    def choice_body(alternatives: str, approver: str, index: int | None) -> dict[str, Any]:
        """The body of the path_choice answering *alternatives*, as ``choose``
        signs it (without ``signed``)."""
        body: dict[str, Any] = {"approver": approver, "alternatives": alternatives,
                                "decision": "declined" if index is None else "chosen"}
        if index is not None:
            body["index"] = index
        return body

    def choose(self, alternatives: str, approver: str, index: int | None,
               signed: dict[str, Any] | None = None) -> str:
        """Sign the answer to *alternatives*: path *index* chosen, or none;
        *signed*, the person's passkey signature over it, as checked."""
        body = self.choice_body(alternatives, approver, index)
        if signed is not None:
            body["signed"] = signed
        return block_digest(self._live.append("path_choice", body, parents=[alternatives]))

    def _args(self, args: Any) -> str:
        if isinstance(args, (bytes, bytearray)):
            return self._commit.bytes(bytes(args))
        try:
            # Canonical form: the same input commits the same, streamed or not.
            return self._commit.json(args)
        except ValueError:
            # Valid JSON that has no canonical form (an integer beyond 2^53).
            text = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            return self._commit.bytes(text.encode("utf-8", "surrogatepass"))
