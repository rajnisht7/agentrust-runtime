"""The model-gateway edge of one run: one signed model_call block per call."""

from __future__ import annotations

import json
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
        self, request: bytes, response: bytes, seen: Observation, duration_ms: int | None = None
    ) -> str:
        """Sign one call: the request as sent upstream, the response as the
        upstream sent it, what the adapter read from them, and how long the call
        took (from receiving the request to the end of the response). Returns
        the block digest."""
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
        block = self._live.append(
            "model_call", body, provenance=provenance or None, duration_ms=duration_ms
        )
        return block_digest(block)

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
