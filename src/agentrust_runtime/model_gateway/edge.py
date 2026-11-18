"""The model-gateway edge of one run: one signed model_call block per call."""

from __future__ import annotations

import json
import threading
from typing import Any

from agentrust_trace.behavior import block_digest
from agentrust_trace.edge import Committer, EdgeChain, JsonlSink, RunContext, Sink, identifier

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
        heartbeat_every_blocks: int = 10,
        sink: Sink | None = None,
    ) -> None:
        if isinstance(heartbeat_every_blocks, bool) or not isinstance(
            heartbeat_every_blocks, int
        ) or heartbeat_every_blocks < 1:
            raise ValueError("heartbeat_every_blocks must be a positive integer")
        self.run_id = run.run_id
        self._commit = Committer(run.commitment_key)
        self._chain = EdgeChain(
            "model-gateway",
            run.edge_key,
            run_id=run.run_id,
            sink=sink if sink is not None else JsonlSink(run.blocks),
        )
        self._every = heartbeat_every_blocks
        self._since_heartbeat = 0
        self._lock = threading.Lock()

    def record(self, request: bytes, response: bytes, seen: Observation) -> str:
        """Sign one call: the request as sent upstream, the response as the
        upstream sent it, and what the adapter read from them. Returns the block
        digest."""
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
        usage = {
            k: v
            for k, v in (("input_tokens", seen.input_tokens), ("output_tokens", seen.output_tokens))
            if v is not None and 0 <= v <= _MAX_SAFE
        }
        if usage:
            body["usage"] = usage
        with self._lock:
            block = self._chain.append("model_call", body, provenance=provenance or None)
            self._since_heartbeat += 1
            if self._since_heartbeat >= self._every:
                self._since_heartbeat = 0
                # Until edges exchange tips, the one peer known is the wrapper's run_start.
                self._chain.heartbeat({"wrapper": self.run_id})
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
