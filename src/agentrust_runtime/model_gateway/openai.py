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

from agentrust_runtime.model_gateway import explore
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

    def reply(self, body: bytes) -> dict[str, Any] | None:
        return _object(body)

    def kept(self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
             ) -> tuple[str, list[dict[str, Any]]] | None:
        return None  # the agent sends the whole conversation each time

    def resumed(self, body: bytes, threads: Mapping[str, tuple[str, list[dict[str, Any]]]]
                ) -> bytes | None:
        return None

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
        return _dumps(completion)

    def continuation(
        self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str],
        note: str | None = None,
    ) -> bytes | None:
        """Only for one reply (no ``n`` above 1) whose actions are tool_calls."""
        params = _object(request)
        message = _only_message(reply)
        if (params is None or not isinstance(params.get("messages"), list) or message is None
                or params.get("n", 1) != 1 or "function_call" in message):
            return None
        calls = _list(message.get("tool_calls"))
        results = []
        for position, call in enumerate(calls):
            function = call.get("function") if isinstance(call, dict) else None
            if (not isinstance(function, dict) or _str(function.get("name")) is None
                    or _str(call.get("id")) is None or position not in denied):
                return None
            results.append({"role": "tool", "tool_call_id": call["id"],
                            "content": denied[position]})
        if not results:
            return None
        assistant = {"role": "assistant", "content": message.get("content"), "tool_calls": calls}
        params["messages"] = [*params["messages"], assistant, *results]
        if note is not None:
            params["messages"].append({"role": "user", "content": note})
        params.pop("stream", None)
        params.pop("stream_options", None)
        return _dumps(params)

    def exploration(
        self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
    ) -> bytes | None:
        following = self.continuation(request, reply, denied, explore.INSTRUCTION)
        params = _object(following) if following is not None else None
        if params is None:
            return None
        params["tools"] = [*_list(params.get("tools")), {"type": "function", "function": {
            "name": explore.PROPOSE, "description": explore.DESCRIPTION,
            "parameters": explore.SCHEMA}}]
        params["tool_choice"] = {"type": "function", "function": {"name": explore.PROPOSE}}
        return _dumps(params)

    def proposed(self, body: bytes) -> list[dict[str, Any]] | None:
        completion = _object(body)
        message = _only_message(completion) if completion is not None else None
        for call in _list(message.get("tool_calls")) if message is not None else []:
            function = call.get("function") if isinstance(call, dict) else None
            if isinstance(function, dict) and function.get("name") == explore.PROPOSE:
                return explore.paths(_arguments(function.get("arguments")))
        return None

    def merged(self, first: bytes, later: list[bytes]) -> bytes:
        completion = _object(first)
        message = _only_message(completion) if completion is not None else None
        replies = [_object(body) for body in later]
        messages = [_only_message(r) if r is not None else None for r in replies]
        if completion is None or message is None or not later or None in messages:
            return first
        texts = [message.get("content"), *(m.get("content") for m in messages if m)]
        message["content"] = "\n\n".join(x for x in texts if isinstance(x, str) and x) or None
        last, last_message = replies[-1], messages[-1]
        if last is None or last_message is None:
            return first
        if last_message.get("tool_calls"):
            message["tool_calls"] = last_message["tool_calls"]
        else:
            message.pop("tool_calls", None)
        completion["choices"][0]["finish_reason"] = last["choices"][0].get("finish_reason")
        if "usage" in last:
            completion["usage"] = last["usage"]
        return _dumps(completion)

    def instructed(self, body: bytes, text: str) -> bytes | None:
        return _instructed(body, text)

    def provider_tools(self, body: bytes) -> list[str]:
        request = _object(body) or {}
        found = ["web_search_options"] if "web_search_options" in request else []
        for tool in _list(request.get("tools")):
            kind = tool.get("type") if isinstance(tool, dict) else None
            if kind not in (None, "function", "custom"):
                found.append(str(kind))
        return found


def _instructed(body: bytes, text: str) -> bytes | None:
    params = _object(body)
    messages = params.get("messages") if params is not None else None
    if params is None or not isinstance(messages, list):
        return None
    # After the leading instructions, so theirs come first.
    at = 0
    while at < len(messages) and isinstance(messages[at], dict) and messages[at].get(
            "role") in ("system", "developer"):
        at += 1
    params["messages"] = [*messages[:at], {"role": "system", "content": text}, *messages[at:]]
    return _dumps(params)


class _ChatStream:
    def __init__(self) -> None:
        self._seen = Observation()
        # (choice index, tool call index) -> [name, argument pieces]
        self._calls: dict[tuple[Any, Any], list[Any]] = {}
        # For message(): each call's id, the text, the choices seen, a usage chunk.
        self._ids: dict[tuple[Any, Any], str] = {}
        self._text: dict[Any, list[str]] = {}  # choice index -> its text pieces
        self._choices: set[Any] = set()
        self.usage_chunk = False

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
        if chunk.get("usage") is not None and not _list(chunk.get("choices")):
            self.usage_chunk = True
        asks = False
        for choice in _list(chunk.get("choices")):
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if not isinstance(delta, dict):
                continue
            self._choices.add(choice.get("index", 0))
            if isinstance(delta.get("content"), str):
                self._text.setdefault(choice.get("index", 0), []).append(delta["content"])
            for call in _list(delta.get("tool_calls")):
                if not isinstance(call, dict):
                    continue
                asks = True
                key = (choice.get("index", 0), call.get("index", 0))
                if _str(call.get("id")):
                    self._ids[key] = call["id"]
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

    def message(self) -> dict[str, Any] | None:
        if len(self._choices) > 1 or any(key[1] == "function_call" for key in self._calls):
            return None
        calls = [{"id": self._ids.get(key), "type": "function",
                  "function": {"name": name, "arguments": "".join(pieces)}}
                 for key, (name, pieces) in sorted(self._calls.items(), key=lambda kv: kv[0][1])]
        text = "".join(self._text.get(0, [])) or None
        message: dict[str, Any] = {"role": "assistant", "content": text}
        if calls:
            message["tool_calls"] = calls
        return {"object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}]}

    def continued(self, held: list[bytes], later: list[bytes]) -> list[bytes]:
        replies = [_object(body) for body in later]
        messages = [_only_message(r) if r is not None else None for r in replies]
        last = replies[-1] if replies else None
        if not later or None in messages or last is None:
            return held
        template: dict[str, Any] = {}
        out: list[bytes] = []
        for raw in held:
            data = event_fields(raw)[1]
            if data.strip() == b"[DONE]":
                continue
            chunk = _object(data)
            if chunk is None:
                out.append(raw)
                continue
            template = template or {k: chunk[k] for k in ("id", "created", "model") if k in chunk}
            choices = _list(chunk.get("choices"))
            if not choices:
                continue  # the first reply's usage; the last reply's ends the stream
            if any(isinstance(c, dict) and c.get("finish_reason") for c in choices):
                for c in choices:
                    if isinstance(c, dict):
                        c["finish_reason"] = None
                out.append(_data_event(chunk))
            else:
                out.append(raw)
        for m in messages:
            # After the first reply's text (its denials, at least), as merged() joins them.
            if m is not None and isinstance(m.get("content"), str) and m["content"]:
                out.append(_chunk(template, 0, ["\n\n" + m["content"]]))
        last_message = messages[-1]
        calls = _list(last_message.get("tool_calls")) if last_message else []
        if calls:
            out.append(_data_event({**template, "object": "chat.completion.chunk", "choices": [
                {"index": 0, "delta": {"tool_calls": [{"index": i, **call}
                                                      for i, call in enumerate(calls)]},
                 "finish_reason": None}]}))
        finish = _list(last.get("choices"))[0].get("finish_reason")
        out.append(_data_event({**template, "object": "chat.completion.chunk",
                                "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}))
        if self.usage_chunk and "usage" in last:
            out.append(_data_event({**template, "object": "chat.completion.chunk",
                                    "choices": [], "usage": last["usage"]}))
        out.append(b"data: [DONE]\n\n")
        return out

    def _after(self, choice: Any) -> bool:
        """Whether the choice has text already."""
        return bool("".join(self._text.get(choice, [])))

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
                    out.extend(_chunk(template, c, t, self._after(c)) for c, t in texts.items())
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
                        out.append(_chunk(template, c, texts.pop(c), self._after(c)))
                    if c not in has_left:
                        choice["finish_reason"] = "stop"
                        changed = True
            if changed:
                out.append(_data_event(chunk))
            else:
                out.append(raw)
        out.extend(_chunk(template, c, t, self._after(c))  # no [DONE] came
                   for c, t in texts.items())
        return out


def _chunk(template: dict[str, Any], choice: Any, texts: list[str], after: bool = False) -> bytes:
    """A chunk that hands choice *choice* the text of its denied calls; *after*
    text it already has, separated as _joined separates them."""
    text = ("\n\n" if after else "") + "\n\n".join(texts)
    body = {**template, "object": "chat.completion.chunk",
            "choices": [{"index": choice, "delta": {"content": text},
                         "finish_reason": None}]}
    return b"data: " + json.dumps(body, ensure_ascii=False).encode(
        "utf-8", "surrogatepass") + b"\n\n"


def _only_message(completion: dict[str, Any]) -> dict[str, Any] | None:
    """The message of a completion with exactly one choice."""
    choices = _list(completion.get("choices"))
    if len(choices) != 1 or not isinstance(choices[0], dict):
        return None
    message = choices[0].get("message")
    return message if isinstance(message, dict) else None


def _data_event(value: dict[str, Any]) -> bytes:
    return b"data: " + _dumps(value) + b"\n\n"


def _dumps(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8", "surrogatepass")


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
