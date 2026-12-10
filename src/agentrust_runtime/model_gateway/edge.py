"""The model-gateway edge of one run: one signed model_call block per call."""

from __future__ import annotations

import json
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

from agentrust_runtime.model_gateway.observe import Observation

_MAX_SAFE = 2**53 - 1


@dataclass(frozen=True)
class Recorded:
    """A signed model_call: its digest, and its requested_tools as signed (an
    approval names one of them exactly)."""

    digest: str
    requested: list[dict[str, str]] = field(default_factory=list)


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

    def close(self) -> None:
        """Stop heartbeats and write the last one. Call once no call is in flight."""
        self._live.close()

    def record(
        self, request: bytes, response: bytes, seen: Observation, duration_ms: int | None = None,
        *, continues: str | None = None, denials: tuple[str, ...] = (),
    ) -> Recorded:
        """Sign one call: the request as sent upstream, the response as the
        upstream sent it, what the adapter read from them, and how long the call
        took (from receiving the request to the end of the response).
        *continues*: this gateway made the call itself, after a person's
        *denials* (approvals, its parents) of every action of that call."""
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
                body["requested_tools"].append({"tool": name, "args": self._args(tool.args)})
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
        block = self._live.append(
            "model_call", body, parents=denials, provenance=provenance or None,
            duration_ms=duration_ms,
        )
        return Recorded(block_digest(block), list(body.get("requested_tools", [])))

    def approve(
        self,
        call: Recorded,
        index: int,
        *,
        allow: bool,
        approver: str,
        guidance: str | None = None,
        source: str | None = None,
    ) -> str:
        """Sign the answer to action *index* of *call*: an approval naming it, after
        the call. *guidance*, on a denial, is the contract's guidance commitment
        whose text went back to the agent; *source*, for a remembered answer, the
        approval it repeats. Returns the block digest."""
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
        parents = [call.digest] + ([source] if source is not None else [])
        return block_digest(self._live.append("approval", body, parents=parents))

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
