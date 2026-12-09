"""OpenAI Chat Completions (POST .../chat/completions), streamed or not.

What vLLM, Ollama, OpenRouter, Groq, Together, LiteLLM, Azure OpenAI and most
OpenAI-compatible servers speak. A stream is server-sent ``data:`` events, each
a ``chat.completion.chunk``, ending with ``data: [DONE]``.

Holding, as for Anthropic: the client runs the tool calls the model asks for, so
text streams live, and everything from the first chunk carrying a tool call,
plus ``[DONE]``, waits until the call is recorded.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from agentrust_runtime.model_gateway.observe import (
    Action,
    Observation,
    RequestedTool,
    StreamObserver,
    event_fields,
    text_of,
)


class ChatCompletionsAdapter:
    name = "openai"

    def request_model(self, body: bytes) -> str | None:
        value = _object(body)
        model = value.get("model") if value is not None else None
        return model if isinstance(model, str) and model else None

    def request_returned(self, body: bytes) -> list[str]:
        """The tool messages at the end of the conversation, in order."""
        messages = _list((_object(body) or {}).get("messages"))
        texts: list[str] = []
        for message in reversed(messages):
            if not isinstance(message, dict) or message.get("role") != "tool":
                break
            text = text_of(message.get("content"))
            if text is not None:
                texts.insert(0, text)
        return texts

    def response(self, body: bytes) -> Observation:
        completion = _object(body)
        seen = Observation()
        if completion is None or completion.get("object") != "chat.completion":
            return seen  # an error, or not a Chat Completions response
        seen.model = _str(completion.get("model"))
        for choice in _list(completion.get("choices")):
            message = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(message, dict):
                continue
            for call in _list(message.get("tool_calls")):
                function = call.get("function") if isinstance(call, dict) else None
                if isinstance(function, dict) and _str(function.get("name")):
                    seen.tools.append(RequestedTool(
                        function["name"], _arguments(function.get("arguments"))
                    ))
            legacy = message.get("function_call")  # the pre-tools form
            if isinstance(legacy, dict) and _str(legacy.get("name")):
                arguments = _arguments(legacy.get("arguments"))
                seen.tools.append(RequestedTool(legacy["name"], arguments))
        _usage(seen, completion.get("usage"))
        return seen

    def stream(self) -> StreamObserver:
        return _ChatStream()

    def rewrite(self, body: bytes, denied: Mapping[int, str]) -> bytes:
        """Each denied call, counted as response() counts them, leaves its
        message, its text going into the message's content; a choice left with
        no call finishes with stop."""
        completion = _object(body)
        if completion is None or completion.get("object") != "chat.completion":
            return body
        position = -1
        for choice in _list(completion.get("choices")):
            message = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(message, dict):
                continue
            texts: list[str] = []
            calls = message.get("tool_calls")
            if isinstance(calls, list):
                kept = []
                for call in calls:
                    function = call.get("function") if isinstance(call, dict) else None
                    if isinstance(function, dict) and _str(function.get("name")):
                        position += 1
                        if position in denied:
                            texts.append(denied[position])
                            continue
                    kept.append(call)
                if len(kept) != len(calls):
                    if kept:
                        message["tool_calls"] = kept
                    else:
                        del message["tool_calls"]
            legacy = message.get("function_call")
            if isinstance(legacy, dict) and _str(legacy.get("name")):
                position += 1
                if position in denied:
                    texts.append(denied[position])
                    del message["function_call"]
            if texts:
                message["content"] = _joined(message.get("content"), texts)
                if ("tool_calls" not in message and "function_call" not in message
                        and choice.get("finish_reason") in ("tool_calls", "function_call")):
                    choice["finish_reason"] = "stop"
        return json.dumps(completion, ensure_ascii=False).encode("utf-8", "surrogatepass")

    def provider_tools(self, body: bytes) -> list[str]:
        request = _object(body) or {}
        found = ["web_search_options"] if "web_search_options" in request else []
        for tool in _list(request.get("tools")):
            kind = tool.get("type") if isinstance(tool, dict) else None
            if kind not in (None, "function", "custom"):
                found.append(str(kind))
        return found


class _ChatStream:
    def __init__(self) -> None:
        self._seen = Observation()
        # (choice index, tool call index) -> [name, argument pieces]
        self._calls: dict[tuple[Any, Any], list[Any]] = {}

    def event(self, name: str | None, data: bytes) -> Action:
        if data.strip() == b"[DONE]":
            return "hold"
        chunk = _object(data)
        if chunk is None:
            return "forward"
        if "error" in chunk:
            self._seen.error = True
        self._seen.model = _str(chunk.get("model")) or self._seen.model
        _usage(self._seen, chunk.get("usage"))
        asks = False
        for choice in _list(chunk.get("choices")):
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if not isinstance(delta, dict):
                continue
            for call in _list(delta.get("tool_calls")):
                if not isinstance(call, dict):
                    continue
                asks = True
                key = (choice.get("index", 0), call.get("index", 0))
                entry = self._calls.setdefault(key, ["", []])
                function = call.get("function")
                if isinstance(function, dict):
                    if _str(function.get("name")):
                        entry[0] = function["name"]
                    if isinstance(function.get("arguments"), str):
                        entry[1].append(function["arguments"])
            legacy = delta.get("function_call")
            if isinstance(legacy, dict):
                asks = True
                entry = self._calls.setdefault((choice.get("index", 0), "function_call"), ["", []])
                if _str(legacy.get("name")):
                    entry[0] = legacy["name"]
                if isinstance(legacy.get("arguments"), str):
                    entry[1].append(legacy["arguments"])
        return "hold" if asks else "forward"

    def finish(self) -> Observation:
        self._seen.tools = [
            RequestedTool(name, _arguments("".join(pieces)))
            for name, pieces in self._calls.values()
            if name
        ]
        return self._seen

    def rewrite(self, held: list[bytes], denied: Mapping[int, str]) -> list[bytes]:
        """Each denied call's pieces leave the chunks, the calls left keep
        contiguous indexes, and one chunk per choice carries the denied calls'
        text, before the choice finishes (stop, when no call is left)."""
        named = [key for key, (name, _) in self._calls.items() if name]
        gone = {key for n, key in enumerate(named) if n in denied}
        texts: dict[Any, list[str]] = {}
        for n, key in enumerate(named):
            if n in denied:
                texts.setdefault(key[0], []).append(denied[n])
        left: dict[Any, list[Any]] = {}
        for key in self._calls:
            if key not in gone and key[1] != "function_call":
                left.setdefault(key[0], []).append(key[1])
        has_left = {key[0] for key in self._calls if key not in gone}
        template: dict[str, Any] = {}
        out: list[bytes] = []
        for raw in held:
            data = event_fields(raw)[1]
            chunk = _object(data)
            if chunk is None:
                if data.strip() == b"[DONE]":
                    out.extend(_chunk(template, c, t) for c, t in texts.items())
                    texts = {}
                out.append(raw)
                continue
            template = template or {k: chunk[k] for k in ("id", "created", "model") if k in chunk}
            changed = False
            for choice in _list(chunk.get("choices")):
                if not isinstance(choice, dict):
                    continue
                c = choice.get("index", 0)
                delta = choice.get("delta")
                if isinstance(delta, dict):
                    calls = delta.get("tool_calls")
                    if isinstance(calls, list) and calls:
                        kept = []
                        for call in calls:
                            if isinstance(call, dict):
                                slot = (c, call.get("index", 0))
                                if slot in gone:
                                    continue
                                if slot[1] in left.get(c, []):
                                    call = {**call, "index": left[c].index(slot[1])}
                            kept.append(call)
                        if kept != calls:
                            changed = True
                            if kept:
                                delta["tool_calls"] = kept
                            else:
                                del delta["tool_calls"]
                    if (c, "function_call") in gone and "function_call" in delta:
                        del delta["function_call"]
                        changed = True
                if choice.get("finish_reason") in ("tool_calls", "function_call"):
                    if c in texts:
                        out.append(_chunk(template, c, texts.pop(c)))
                    if c not in has_left:
                        choice["finish_reason"] = "stop"
                        changed = True
            if changed:
                out.append(b"data: " + json.dumps(chunk, ensure_ascii=False).encode(
                    "utf-8", "surrogatepass") + b"\n\n")
            else:
                out.append(raw)
        out.extend(_chunk(template, c, t) for c, t in texts.items())  # no [DONE] came
        return out


def _chunk(template: dict[str, Any], choice: Any, texts: list[str]) -> bytes:
    """A chunk that hands choice *choice* the text of its denied calls."""
    body = {**template, "object": "chat.completion.chunk",
            "choices": [{"index": choice, "delta": {"content": "\n\n".join(texts)},
                         "finish_reason": None}]}
    return b"data: " + json.dumps(body, ensure_ascii=False).encode(
        "utf-8", "surrogatepass") + b"\n\n"


def _joined(existing: Any, texts: list[str]) -> str:
    joined = "\n\n".join(texts)
    return f"{existing}\n\n{joined}" if isinstance(existing, str) and existing else joined


def _arguments(raw: Any) -> Any:
    """Tool arguments arrive as a JSON string: parsed when valid, else its bytes
    (a stream cut off, or a model that wrote invalid JSON)."""
    if not isinstance(raw, str):
        return raw if raw is not None else {}
    try:
        return json.loads(raw) if raw else {}
    except (ValueError, RecursionError):
        return raw.encode("utf-8", "surrogatepass")


def _object(data: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _usage(seen: Observation, usage: Any) -> None:
    if not isinstance(usage, dict):
        return
    pairs = (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens"))
    for member, field in pairs:
        value = usage.get(member)
        if isinstance(value, int) and not isinstance(value, bool):
            setattr(seen, field, value)
