"""Anthropic Messages (POST /v1/messages), streamed or not.

Holding: actions come only from ``tool_use`` blocks, which the client runs. So
text and thinking stream live, and everything from the first ``tool_use`` block
on, plus ``message_stop``, waits until the call is recorded. Server tools
(``server_tool_use``, ``mcp_tool_use``) run at the provider, so they are
recorded but not held.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from agentrust_runtime.model_gateway import explore
from agentrust_runtime.model_gateway.observe import (
    Action,
    Observation,
    RequestedTool,
    StreamObserver,
    event_fields,
    text_of,
)

#: Content blocks in which the model asks for a tool.
_TOOL_BLOCKS = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})
#: Of those, the ones the client executes.
_CLIENT_TOOL_BLOCKS = frozenset({"tool_use"})
#: Tool definitions the client runs (their calls come back as tool_use): plain
#: ones, and Anthropic's typed client tools. Any other typed tool is run by the
#: provider, or unknown, and is refused while actions need approval.
_CLIENT_TOOL_TYPES = ("bash_", "text_editor_", "computer_", "memory_")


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
                    client = block.get("type") in _CLIENT_TOOL_BLOCKS
                    seen.tools.append(RequestedTool(name, block.get("input", {}), client))
        _usage(seen, message.get("usage"))
        return seen

    def reply(self, body: bytes) -> dict[str, Any] | None:
        return _object(body)

    def kept(self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
             ) -> tuple[str, list[dict[str, Any]]] | None:
        return None  # the agent sends the whole conversation each time

    def resumed(self, body: bytes, threads: Mapping[str, tuple[str, list[dict[str, Any]]]]
                ) -> bytes | None:
        return None

    def stream(self) -> StreamObserver:
        return _MessagesStream()

    def rewrite(self, body: bytes, denied: Mapping[int, str]) -> bytes:
        """Each denied tool block, counted as response() counts them, becomes a
        text block; with no tool_use left, the turn ends (stop_reason end_turn)."""
        message = _object(body)
        if message is None or not isinstance(message.get("content"), list):
            return body
        content: list[Any] = message["content"]
        position = -1
        for i, block in enumerate(content):
            if isinstance(block, dict) and block.get("type") in _TOOL_BLOCKS and _str(
                    block.get("name")) is not None:
                position += 1
                if position in denied:
                    content[i] = {"type": "text", "text": denied[position]}
        left = any(isinstance(b, dict) and b.get("type") in _CLIENT_TOOL_BLOCKS for b in content)
        if not left and message.get("stop_reason") == "tool_use":
            message["stop_reason"] = "end_turn"
        return _dumps(message)

    def continuation(
        self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str],
        note: str | None = None,
    ) -> bytes | None:
        params = _object(request)
        content = reply.get("content")
        if params is None or not isinstance(params.get("messages"), list) or not isinstance(
                content, list):
            return None
        results = []
        position = -1
        for block in content:
            if isinstance(block, dict) and block.get("type") in _TOOL_BLOCKS and _str(
                    block.get("name")) is not None:
                position += 1
                if (block.get("type") not in _CLIENT_TOOL_BLOCKS or position not in denied
                        or _str(block.get("id")) is None):
                    return None
                results.append({"type": "tool_result", "tool_use_id": block["id"],
                                "content": denied[position], "is_error": True})
        if not results:
            return None
        if note is not None:
            results.append({"type": "text", "text": note})
        params["messages"] = [*params["messages"], {"role": "assistant", "content": content},
                              {"role": "user", "content": results}]
        params.pop("stream", None)
        return _dumps(params)

    def exploration(
        self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
    ) -> bytes | None:
        following = self.continuation(request, reply, denied, explore.INSTRUCTION)
        params = _object(following) if following is not None else None
        if params is None:
            return None
        tools: list[Any] = params["tools"] if isinstance(params.get("tools"), list) else []
        params["tools"] = [*tools, {"name": explore.PROPOSE, "description": explore.DESCRIPTION,
                                    "input_schema": explore.SCHEMA}]
        thinking = params.get("thinking")
        if isinstance(thinking, dict) and thinking.get("type") not in (None, "disabled"):
            params["tool_choice"] = {"type": "auto"}  # a forced tool is refused with thinking
        else:
            params["tool_choice"] = {"type": "tool", "name": explore.PROPOSE}
        return _dumps(params)

    def proposed(self, body: bytes) -> list[dict[str, Any]] | None:
        message = _object(body)
        content = message.get("content") if message is not None else None
        for block in content if isinstance(content, list) else []:
            if (isinstance(block, dict) and block.get("type") == "tool_use"
                    and block.get("name") == explore.PROPOSE):
                return explore.paths(block.get("input"))
        return None

    def merged(self, first: bytes, later: list[bytes]) -> bytes:
        message = _object(first)
        replies = _replies(later)
        if message is None or not isinstance(message.get("content"), list) or not replies:
            return first
        for reply in replies:
            message["content"] = [*message["content"], *reply["content"]]
        last = replies[-1]
        for member in ("stop_reason", "stop_sequence", "usage"):
            if member in last:
                message[member] = last[member]
        return _dumps(message)

    def instructed(self, body: bytes, text: str) -> bytes | None:
        return _instructed(body, text)

    def provider_tools(self, body: bytes) -> list[str]:
        request = _object(body) or {}
        found = []
        for tool in request.get("tools") or []:
            kind = tool.get("type") if isinstance(tool, dict) else None
            if kind not in (None, "custom") and not (
                    isinstance(kind, str) and kind.startswith(_CLIENT_TOOL_TYPES)):
                found.append(str(tool.get("name") or kind))
        if request.get("mcp_servers"):
            found.append("mcp_servers")
        return found


def _instructed(body: bytes, text: str) -> bytes | None:
    params = _object(body)
    if params is None:
        return None
    system = params.get("system")
    if isinstance(system, list):
        params["system"] = [*system, {"type": "text", "text": text}]
    elif isinstance(system, str) and system:
        params["system"] = f"{system}\n\n{text}"
    else:
        params["system"] = text
    return _dumps(params)


class _MessagesStream:
    def __init__(self) -> None:
        self._seen = Observation()
        # index -> [name, input from content_block_start, partial_json pieces, client]
        self._tools: dict[int, tuple[str, Any, list[str], bool]] = {}
        # index -> the content block as the deltas build it (for message())
        self._blocks: dict[int, dict[str, Any]] = {}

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
            if isinstance(block, dict) and isinstance(index, int):
                self._blocks[index] = dict(block)
            if (
                isinstance(block, dict)
                and isinstance(index, int)
                and block.get("type") in _TOOL_BLOCKS
            ):
                tool = _str(block.get("name"))
                client = block.get("type") in _CLIENT_TOOL_BLOCKS
                if tool is not None:
                    self._tools[index] = (tool, block.get("input", {}), [], client)
                if client:
                    return "hold"
        elif kind == "content_block_delta":
            delta = event.get("delta")
            index = event.get("index")
            _build(self._blocks.get(index) if isinstance(index, int) else None, delta)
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
            RequestedTool(name, _parse_input("".join(pieces)) if pieces else start, client)
            for name, start, pieces, client in self._tools.values()
        ]
        return self._seen

    def message(self) -> dict[str, Any] | None:
        content = []
        for index in sorted(self._blocks):
            block = dict(self._blocks[index])
            if index in self._tools:
                name, start, pieces, _ = self._tools[index]
                block["input"] = _parse_input("".join(pieces)) if pieces else start
                if isinstance(block["input"], bytes):
                    return None  # input that is not JSON cannot be sent back
            content.append(block)
        return {"content": content}

    def continued(self, held: list[bytes], later: list[bytes]) -> list[bytes]:
        replies = _replies(later)
        if not replies:
            return held
        out = []
        for raw in held:
            event = _object(_data(raw))
            if event is None or event.get("type") not in ("message_delta", "message_stop"):
                out.append(raw)
        index = max(self._blocks) + 1 if self._blocks else 0
        for reply in replies:
            for block in reply["content"]:
                if isinstance(block, dict):
                    out.extend(_block_events(index, block))
                    index += 1
        last = replies[-1]
        usage = last.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        out.append(_event("message_delta", {
            "type": "message_delta",
            "delta": {"stop_reason": last.get("stop_reason"),
                      "stop_sequence": last.get("stop_sequence")},
            "usage": {"output_tokens": usage.get("output_tokens", 0)}}))
        out.append(_event("message_stop", {"type": "message_stop"}))
        return out

    def rewrite(self, held: list[bytes], denied: Mapping[int, str]) -> list[bytes]:
        """Each denied tool block becomes a text block at the same index, holding
        its text; with no tool_use left, the turn ends (stop_reason end_turn)."""
        position = {index: n for n, index in enumerate(self._tools)}
        gone = {index for index, n in position.items() if n in denied}
        left = any(entry[3] for index, entry in self._tools.items() if index not in gone)
        out: list[bytes] = []
        for raw in held:
            event = _object(_data(raw))
            index = event.get("index") if event is not None else None
            kind = event.get("type") if event is not None else None
            if kind == "content_block_start" and index in gone:
                text = denied[position[index]]
                out.append(_event("content_block_start", {
                    "type": "content_block_start", "index": index,
                    "content_block": {"type": "text", "text": ""}}))
                out.append(_event("content_block_delta", {
                    "type": "content_block_delta", "index": index,
                    "delta": {"type": "text_delta", "text": text}}))
            elif kind == "content_block_delta" and index in gone:
                continue
            elif kind == "message_delta" and not left and event is not None and isinstance(
                    event.get("delta"), dict) and event["delta"].get("stop_reason") == "tool_use":
                event["delta"]["stop_reason"] = "end_turn"
                out.append(_event("message_delta", event))
            else:
                out.append(raw)
        return out


def _build(block: dict[str, Any] | None, delta: Any) -> None:
    """Apply one content_block_delta to the block it extends, as the SDKs do."""
    if block is None or not isinstance(delta, dict):
        return
    kind = delta.get("type")
    if kind == "text_delta" and isinstance(delta.get("text"), str):
        block["text"] = str(block.get("text") or "") + delta["text"]
    elif kind == "thinking_delta" and isinstance(delta.get("thinking"), str):
        block["thinking"] = str(block.get("thinking") or "") + delta["thinking"]
    elif kind == "signature_delta" and isinstance(delta.get("signature"), str):
        block["signature"] = delta["signature"]
    elif kind == "citations_delta" and isinstance(delta.get("citation"), dict):
        block["citations"] = [*(block.get("citations") or []), delta["citation"]]


def _block_events(index: int, block: dict[str, Any]) -> list[bytes]:
    """A complete content block as the stream events that build it."""
    kind = block.get("type")
    deltas: list[dict[str, Any]] = []
    if kind == "text":
        start: dict[str, Any] = {"type": "text", "text": ""}
        if block.get("citations"):
            start["citations"] = []
            deltas += [{"type": "citations_delta", "citation": c} for c in block["citations"]]
        deltas.insert(0, {"type": "text_delta", "text": block.get("text", "")})
    elif kind == "thinking":
        start = {"type": "thinking", "thinking": "", "signature": ""}
        deltas = [{"type": "thinking_delta", "thinking": block.get("thinking", "")},
                  {"type": "signature_delta", "signature": block.get("signature", "")}]
    elif kind == "tool_use":
        start = {**block, "input": {}}
        deltas = [{"type": "input_json_delta",
                   "partial_json": json.dumps(block.get("input", {}), ensure_ascii=False)}]
    else:
        start = block
    events = [_event("content_block_start", {"type": "content_block_start", "index": index,
                                              "content_block": start})]
    events += [_event("content_block_delta", {"type": "content_block_delta", "index": index,
                                              "delta": d}) for d in deltas]
    events.append(_event("content_block_stop", {"type": "content_block_stop", "index": index}))
    return events


def _replies(later: list[bytes]) -> list[dict[str, Any]]:
    """The complete responses, each with its content; none if any is not one."""
    parsed = [_object(body) for body in later]
    replies = [r for r in parsed if r is not None and isinstance(r.get("content"), list)]
    return replies if len(replies) == len(later) else []


def _dumps(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8", "surrogatepass")


def _parse_input(raw: str) -> Any:
    """The streamed input as JSON, or its bytes when it is not valid JSON (eager
    input streaming does not validate, and a stream can be cut off)."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return raw.encode("utf-8", "surrogatepass")


def _data(raw: bytes) -> bytes:
    return event_fields(raw)[1]


def _event(name: str, value: dict[str, Any]) -> bytes:
    return (f"event: {name}\ndata: ".encode() + json.dumps(value, ensure_ascii=False).encode(
        "utf-8", "surrogatepass") + b"\n\n")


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
