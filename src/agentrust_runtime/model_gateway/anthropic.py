"""Anthropic Messages (POST /v1/messages), streamed or not.

Holding: actions come only from ``tool_use`` blocks, which the client runs. So
text and thinking stream live, and everything from the first ``tool_use`` block
on, plus ``message_stop``, waits until the call is recorded. Server tools
(``server_tool_use``, ``mcp_tool_use``) run at the provider, so they are
recorded but not held.
"""

from __future__ import annotations

import json
from typing import Any

from agentrust_runtime.model_gateway.observe import (
    Action,
    Observation,
    RequestedTool,
    StreamObserver,
    text_of,
)

#: Content blocks in which the model asks for a tool.
_TOOL_BLOCKS = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})
#: Of those, the ones the client executes.
_CLIENT_TOOL_BLOCKS = frozenset({"tool_use"})


class MessagesAdapter:
    name = "anthropic"

    def request_model(self, body: bytes) -> str | None:
        value = _object(body)
        model = value.get("model") if value is not None else None
        return model if isinstance(model, str) and model else None

    def request_returned(self, body: bytes) -> list[str]:
        """The tool_result blocks of the last message, when it is the user's."""
        messages = (_object(body) or {}).get("messages")
        last = messages[-1] if isinstance(messages, list) and messages else None
        if not isinstance(last, dict) or last.get("role") != "user":
            return []
        content = last.get("content")
        blocks = content if isinstance(content, list) else []
        texts = [text_of(b.get("content")) for b in blocks
                 if isinstance(b, dict) and b.get("type") == "tool_result"]
        return [t for t in texts if t is not None]

    def response(self, body: bytes) -> Observation:
        message = _object(body)
        seen = Observation()
        if message is None or message.get("type") != "message":
            return seen  # an error, or not a Messages response
        seen.model = _str(message.get("model"))
        content = message.get("content")
        for block in content if isinstance(content, list) else []:
            if isinstance(block, dict) and block.get("type") in _TOOL_BLOCKS:
                name = _str(block.get("name"))
                if name is not None:
                    seen.tools.append(RequestedTool(name, block.get("input", {})))
        _usage(seen, message.get("usage"))
        return seen

    def stream(self) -> StreamObserver:
        return _MessagesStream()


class _MessagesStream:
    def __init__(self) -> None:
        self._seen = Observation()
        # index -> [name, input from content_block_start, partial_json pieces]
        self._tools: dict[int, tuple[str, Any, list[str]]] = {}

    def event(self, name: str | None, data: bytes) -> Action:
        event = _object(data)
        if event is None:
            return "forward"
        kind = event.get("type")
        if kind == "ping":
            return "now"
        if kind == "message_start":
            message = event.get("message")
            if isinstance(message, dict):
                self._seen.model = _str(message.get("model"))
                _usage(self._seen, message.get("usage"))
        elif kind == "content_block_start":
            block = event.get("content_block")
            index = event.get("index")
            if (
                isinstance(block, dict)
                and isinstance(index, int)
                and block.get("type") in _TOOL_BLOCKS
            ):
                tool = _str(block.get("name"))
                if tool is not None:
                    self._tools[index] = (tool, block.get("input", {}), [])
                if block.get("type") in _CLIENT_TOOL_BLOCKS:
                    return "hold"
        elif kind == "content_block_delta":
            delta = event.get("delta")
            index = event.get("index")
            if (
                isinstance(delta, dict)
                and delta.get("type") == "input_json_delta"
                and index in self._tools
                and isinstance(delta.get("partial_json"), str)
            ):
                self._tools[index][2].append(delta["partial_json"])
        elif kind == "message_delta":
            _usage(self._seen, event.get("usage"))
        elif kind == "message_stop":
            return "hold"
        elif kind == "error":
            self._seen.error = True
        return "forward"

    def finish(self) -> Observation:
        self._seen.tools = [
            RequestedTool(name, _parse_input("".join(pieces)) if pieces else start)
            for name, start, pieces in self._tools.values()
        ]
        return self._seen


def _parse_input(raw: str) -> Any:
    """The streamed input as JSON, or its bytes when it is not valid JSON (eager
    input streaming does not validate, and a stream can be cut off)."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return raw.encode("utf-8", "surrogatepass")


def _object(data: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _usage(seen: Observation, usage: Any) -> None:
    """Take token counts as they arrive. message_delta's counts are cumulative,
    so a later value replaces an earlier one."""
    if not isinstance(usage, dict):
        return
    for member in ("input_tokens", "output_tokens"):
        value = usage.get(member)
        if isinstance(value, int) and not isinstance(value, bool):
            setattr(seen, member, value)
