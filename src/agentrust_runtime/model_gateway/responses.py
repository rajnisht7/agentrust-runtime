"""OpenAI Responses (POST .../responses), streamed or not.

What Codex CLI and newer OpenAI SDK code speak. A reply is a list of ``output``
items. The client runs some of them on this machine: ``function_call``,
``custom_tool_call``, ``local_shell_call`` and ``computer_call``. The provider
runs the others itself (``web_search_call``, ``file_search_call``,
``code_interpreter_call``, ``image_generation_call``, ``mcp_call``, ...). A
stream is typed server-sent events (``response.created``, ...,
``response.completed``).

Holding, as for the other formats: text streams live; everything from the first
item the client runs, and the stream's end, waits until the call is recorded.

Approvals: a denied call becomes a message holding its text. To go on, the
gateway asks again with the reply's items (only the members a request takes, as
Codex sends them back) and a result for each denied call. It keeps the agent's
``stream`` (ChatGPT's Codex backend answers only streamed requests), ``store``
and ``previous_response_id``. Only function and custom tool calls can be
denied this way; a shell or computer action ends the turn with its denial.

A conversation the provider keeps (``store``, ``previous_response_id``) still
has each denied call, and no result for it. The reply the agent gets keeps its
first ``id`` (SDKs refuse a stream whose id changes), so when the agent goes on
from it, the gateway points the request at where the conversation now stands
and adds the results it lacks (kept() and resumed()).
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
    event_fields,
    text_of,
)

#: Items the client runs, each with the member that holds what it was asked to do.
CLIENT_ITEMS = {
    "function_call": "arguments",
    "custom_tool_call": "input",
    "local_shell_call": "action",
    "computer_call": "action",
}
#: The items that hand back what the client ran, in a request's input.
RESULT_ITEMS = ("function_call_output", "custom_tool_call_output", "local_shell_call_output",
                "computer_call_output")
#: Where a stream says it ended, and whether in an error.
ENDS = {"response.completed": False, "response.incomplete": False, "response.failed": True}
#: The members an output item takes when it is sent back as input, by its type
#: (a reply's own extras, such as ``metadata``, are left out).
INPUT_MEMBERS = {
    "message": ("type", "id", "role", "content", "status", "phase"),
    "reasoning": ("type", "id", "summary", "content", "encrypted_content"),
    "function_call": ("type", "id", "call_id", "name", "arguments", "status"),
    "custom_tool_call": ("type", "id", "call_id", "name", "input", "status"),
}
#: The item that hands back a denied call, by the call's type.
DENIED_RESULT = {"function_call": "function_call_output",
                 "custom_tool_call": "custom_tool_call_output"}


class ResponsesAdapter:
    name = "openai"

    def request_model(self, body: bytes) -> str | None:
        value = _object(body)
        model = value.get("model") if value is not None else None
        return model if isinstance(model, str) and model else None

    def request_returned(self, body: bytes) -> list[str]:
        """The results handed back after the model's last item, in order (a
        message from the user after them, such as the way a person chose, aside)."""
        items = _list((_object(body) or {}).get("input"))
        texts: list[str] = []
        for item in reversed(items):
            if (isinstance(item, dict) and item.get("type", "message") == "message"
                    and item.get("role") in ("user", "system", "developer") and not texts):
                continue
            if not isinstance(item, dict) or item.get("type") not in RESULT_ITEMS:
                break
            output = item.get("output")
            text = text_of(output) if not isinstance(output, dict) else json.dumps(output)
            if text is not None:
                texts.insert(0, text)
        return texts

    def response(self, body: bytes) -> Observation:
        if _streamed(body):  # the gateway's own call, streamed as the agent's was
            reader = _ResponsesStream()
            for name, data in _events(body):
                reader.event(name, data)
            seen = reader.finish()
            seen.error = seen.error or reader.ended is None
            return seen
        reply = _object(body)
        seen = Observation()
        if reply is None or reply.get("object") != "response":
            return seen  # an error, or not a Responses reply
        _read(seen, reply)
        return seen

    def reply(self, body: bytes) -> dict[str, Any] | None:
        return _reply(body)

    def stream(self) -> _ResponsesStream:
        return _ResponsesStream()

    def instructed(self, body: bytes, text: str) -> bytes | None:
        return _instructed(body, text)

    def provider_tools(self, body: bytes) -> list[str]:
        found = []
        for tool in _list((_object(body) or {}).get("tools")):
            kind = tool.get("type") if isinstance(tool, dict) else None
            if kind not in (None, "function", "custom", "local_shell", "computer_use_preview",
                            "computer"):
                found.append(str(kind))
        return found

    def rewrite(self, body: bytes, denied: Mapping[int, str]) -> bytes:
        """Each denied action, counted as response() counts them, becomes a message
        holding its text (a streamed reply comes back as one complete reply)."""
        reply = _reply(body)
        if reply is None:
            return body
        reply["output"] = _without(reply["output"], denied)
        return _dumps(reply)

    def continuation(self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str],
                     note: str | None = None) -> bytes | None:
        params = _object(request)
        output = reply.get("output")
        if params is None or not isinstance(output, list):
            return None
        given = params.get("input", [])
        if isinstance(given, str):
            given = [{"role": "user", "content": given}]
        if not isinstance(given, list):
            return None
        stored = params.get("store") is not False
        items: list[dict[str, Any]] = []
        results = _results(output, denied)
        for item in output:
            kind = item.get("type") if isinstance(item, dict) else None
            if not isinstance(kind, str) or kind not in INPUT_MEMBERS:
                return None  # an item it cannot send back: the turn ends
            if kind in DENIED_RESULT and not any(
                    r["call_id"] == item.get("call_id") for r in results):
                return None  # an action allowed, or one it cannot answer
            if kind == "reasoning" and not stored and not item.get("encrypted_content"):
                continue  # kept nowhere: it cannot be sent back
            items.append({m: item[m] for m in INPUT_MEMBERS[kind]
                          if m in item and not (m == "content" and not item[m])})
        if not results:
            return None
        if note is not None:
            results.append({"role": "user", "content": note})
        params["input"] = [*given, *items, *results]
        return _dumps(params)

    def exploration(self, request: bytes, reply: dict[str, Any],
                    denied: Mapping[int, str]) -> bytes | None:
        following = self.continuation(request, reply, denied, explore.INSTRUCTION)
        params = _object(following) if following is not None else None
        if params is None:
            return None
        # strict is on unless said: the schema is not written for it.
        params["tools"] = [*_list(params.get("tools")), {
            "type": "function", "name": explore.PROPOSE, "description": explore.DESCRIPTION,
            "parameters": explore.SCHEMA, "strict": False}]
        params["tool_choice"] = {"type": "function", "name": explore.PROPOSE}
        return _dumps(params)

    def proposed(self, body: bytes) -> list[dict[str, Any]] | None:
        reply = _reply(body)
        for item in reply["output"] if reply is not None else []:
            if (isinstance(item, dict) and item.get("type") == "function_call"
                    and item.get("name") == explore.PROPOSE):
                return explore.paths(_arguments(item.get("arguments")))
        return None

    def kept(self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
             ) -> tuple[str, list[dict[str, Any]]] | None:
        params = _object(request)
        ident = _str(reply.get("id"))
        if params is None or params.get("store") is False or ident is None:
            return None  # nothing kept: the agent sends what it saw each time
        return ident, _results(_list(reply.get("output")), denied)

    def resumed(self, body: bytes, threads: Mapping[str, tuple[str, list[dict[str, Any]]]]
                ) -> bytes | None:
        params = _object(body)
        after = params.get("previous_response_id") if params is not None else None
        if params is None or not isinstance(after, str) or after not in threads:
            return None
        given = params.get("input", [])
        if isinstance(given, str):
            given = [{"role": "user", "content": given}]
        if not isinstance(given, list):
            return None
        ident, owed = threads[after]
        params["previous_response_id"] = ident
        params["input"] = [*owed, *given]
        return _dumps(params)

    def merged(self, first: bytes, later: list[bytes]) -> bytes:
        reply = _reply(first)
        replies = _replies(later)
        if reply is None or not replies:
            return first
        return _dumps(_joined(reply, replies))


def _instructed(body: bytes, text: str) -> bytes | None:
    params = _object(body)
    if params is None:
        return None
    given = params.get("instructions")
    params["instructions"] = f"{given}\n\n{text}" if isinstance(given, str) and given else text
    return _dumps(params)


class _ResponsesStream:
    def __init__(self) -> None:
        self._seen = Observation()
        self.ended: dict[str, Any] | None = None  # the final response, when one came
        self._items: dict[Any, dict[str, Any]] = {}  # output index -> the item as done

    def event(self, name: str | None, data: bytes) -> Action:
        value = _object(data)
        if value is None:
            return "forward"
        kind = value.get("type") if isinstance(value.get("type"), str) else name
        if kind == "error":
            self._seen.error = True
            return "forward"
        response = value.get("response")
        if isinstance(response, dict):
            self._seen.model = _str(response.get("model")) or self._seen.model
        if kind in ENDS:
            self._seen.error = self._seen.error or ENDS[kind]
            if isinstance(response, dict):
                self.ended = response
            return "hold"
        item = value.get("item")
        if kind in ("response.output_item.added", "response.output_item.done") and isinstance(
                item, dict):
            if kind == "response.output_item.done":
                self._items[value.get("output_index", len(self._items))] = item
            return "hold" if item.get("type") in CLIENT_ITEMS else "forward"
        if kind is not None and (kind.startswith("response.function_call_arguments.")
                                 or kind.startswith("response.custom_tool_call_input.")):
            return "hold"
        return "forward"

    def finish(self) -> Observation:
        if self.ended is not None:
            _read(self._seen, self.ended)
        if not self._seen.tools:  # no final response (cut off): the items that finished
            self._seen.tools = _tools([self._items[k] for k in sorted(self._items, key=str)])
        return self._seen

    def rewrite(self, held: list[bytes], denied: Mapping[int, str]) -> list[bytes]:
        """The held events with each denied call's events replaced by those of a
        message holding its text, at the same output index; numbered again."""
        output = _list(self.ended.get("output")) if self.ended is not None else [
            self._items[k] for k in sorted(self._items, key=str)]
        indices = [i for i, item in enumerate(output) if _acts(item)]
        gone = {indices[n]: text for n, text in denied.items()
                if 0 <= n < len(indices) and output[indices[n]].get("type") in CLIENT_ITEMS}
        events: list[dict[str, Any] | bytes] = []
        first: int | None = None  # the number the held events began at
        for raw in held:
            event = _object(event_fields(raw)[1])
            if event is None or not isinstance(event.get("type"), str):
                events.append(raw)
                continue
            if first is None and isinstance(event.get("sequence_number"), int):
                first = event["sequence_number"]
            index = event.get("output_index")
            if index in gone and not isinstance(index, bool):
                if event["type"] == "response.output_item.added":
                    events.extend(_item_events(index, _said(gone[index])))
                continue  # the call's own events go
            if event["type"] in ENDS and isinstance(event.get("response"), dict):
                event["response"]["output"] = _without(
                    _list(event["response"].get("output")), denied)
            events.append(event)
        return _numbered(events, first)

    def message(self) -> dict[str, Any] | None:
        if self.ended is None or not isinstance(self.ended.get("output"), list):
            return None
        copied: dict[str, Any] = json.loads(json.dumps(self.ended))
        return copied

    def continued(self, held: list[bytes], later: list[bytes]) -> list[bytes]:
        """*held* without its ending, then each item of the replies in *later*,
        then one ending: the replies joined, as the last one ended."""
        replies = _replies(later)
        if not replies:
            return held
        kept: list[bytes] = []
        ended: dict[str, Any] | None = None
        last = None
        for raw in held:
            event = _object(event_fields(raw)[1])
            if event is not None and event.get("type") in ENDS and isinstance(
                    event.get("response"), dict):
                ended = event["response"]
                continue
            if event is not None and isinstance(event.get("sequence_number"), int):
                last = event["sequence_number"]
            kept.append(raw)
        base = ended if ended is not None else self.message()
        if base is None:
            return held
        index = len(_list(base.get("output")))
        added: list[dict[str, Any] | bytes] = []
        for reply in replies:
            for item in reply["output"]:
                added.extend(_item_events(index, item))
                index += 1
        joined = _joined(base, replies)
        kind = {"incomplete": "response.incomplete", "failed": "response.failed"}.get(
            str(joined.get("status")), "response.completed")
        added.append({"type": kind, "response": joined})
        return [*kept, *_numbered(added, last + 1 if last is not None else None)]


def _acts(item: Any) -> bool:
    """Whether an output item is an action, as _tools counts them."""
    kind = item.get("type") if isinstance(item, dict) else None
    return isinstance(kind, str) and (kind in CLIENT_ITEMS or kind.endswith("_call"))


def _said(text: str) -> dict[str, Any]:
    """A message from the model holding *text*: what a denied call becomes."""
    return {"type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}


def _without(output: list[Any], denied: Mapping[int, str]) -> list[Any]:
    """*output* with each denied action (by its position among the actions) a
    message holding its text."""
    out = []
    position = -1
    for item in output:
        if _acts(item):
            position += 1
            if position in denied and item.get("type") in CLIENT_ITEMS:
                out.append(_said(denied[position]))
                continue
        out.append(item)
    return out


def _results(output: list[Any], denied: Mapping[int, str]) -> list[dict[str, Any]]:
    """A result for each denied call in *output* (by its position among the
    actions) that can be answered: a function or custom tool call."""
    out = []
    position = -1
    for item in output:
        if _acts(item):
            position += 1
            if (position in denied and item.get("type") in DENIED_RESULT
                    and _str(item.get("call_id")) is not None):
                out.append({"type": DENIED_RESULT[item["type"]], "call_id": item["call_id"],
                            "output": denied[position]})
    return out


def _joined(first: dict[str, Any], replies: list[dict[str, Any]]) -> dict[str, Any]:
    """*first* with the items of *replies* after its own, ending as the last one
    did; under first's id (see resumed())."""
    joined = dict(first)
    joined["output"] = [*_list(first.get("output")),
                        *(item for reply in replies for item in reply["output"])]
    for member in ("status", "usage", "incomplete_details", "error", "completed_at"):
        if member in replies[-1]:
            joined[member] = replies[-1][member]
    return joined


def _item_events(index: int, item: dict[str, Any]) -> list[dict[str, Any]]:
    """The stream events that build *item* at output *index*, as the API sends
    them (numbered later)."""
    kind = item.get("type")
    ident = item.get("id", "")
    at = {"output_index": index}
    on = {"item_id": ident, "output_index": index}
    if kind == "message" and isinstance(item.get("content"), list):
        events: list[dict[str, Any]] = [{"type": "response.output_item.added", **at, "item": {
            **item, "status": "in_progress", "content": []}}]
        for n, part in enumerate(item["content"]):
            if not isinstance(part, dict):
                continue
            where = {**on, "content_index": n}
            if part.get("type") == "output_text" and isinstance(part.get("text"), str):
                events += [
                    {"type": "response.content_part.added", **where, "part": {**part, "text": ""}},
                    {"type": "response.output_text.delta", **where, "delta": part["text"],
                     "logprobs": []},
                    {"type": "response.output_text.done", **where, "text": part["text"],
                     "logprobs": []}]
            else:
                events.append({"type": "response.content_part.added", **where, "part": part})
            events.append({"type": "response.content_part.done", **where, "part": part})
        return [*events, {"type": "response.output_item.done", **at, "item": item}]
    if kind == "function_call" and isinstance(item.get("arguments"), str):
        return [{"type": "response.output_item.added", **at, "item": {**item, "arguments": ""}},
                {"type": "response.function_call_arguments.delta", **on,
                 "delta": item["arguments"]},
                {"type": "response.function_call_arguments.done", **on,
                 "arguments": item["arguments"]},
                {"type": "response.output_item.done", **at, "item": item}]
    if kind == "custom_tool_call" and isinstance(item.get("input"), str):
        return [{"type": "response.output_item.added", **at, "item": {**item, "input": ""}},
                {"type": "response.custom_tool_call_input.delta", **on, "delta": item["input"]},
                {"type": "response.custom_tool_call_input.done", **on, "input": item["input"]},
                {"type": "response.output_item.done", **at, "item": item}]
    return [{"type": "response.output_item.added", **at, "item": item},
            {"type": "response.output_item.done", **at, "item": item}]


def _numbered(events: list[dict[str, Any] | bytes], start: int | None) -> list[bytes]:
    """Each event as a server-sent event; numbered in order from *start* when the
    stream numbers its events (bytes, such as comments, pass as they are)."""
    out = []
    number = start
    for event in events:
        if isinstance(event, bytes):
            out.append(event)
            continue
        if number is not None:
            event["sequence_number"] = number
            number += 1
        out.append(b"event: " + event["type"].encode() + b"\ndata: " + _dumps(event) + b"\n\n")
    return out


def _streamed(body: bytes) -> bool:
    """Whether *body* is a stream of server-sent events, not one JSON reply."""
    return body.lstrip().startswith((b"event:", b"data:", b":"))


def _events(body: bytes) -> list[tuple[str | None, bytes]]:
    blocks = body.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n\n")
    return [event_fields(block + b"\n\n") for block in blocks if block.strip()]


def _reply(body: bytes) -> dict[str, Any] | None:
    """A complete reply, from its JSON or from the final event of its stream;
    None for an error or anything else."""
    reply: dict[str, Any] | None = None
    if _streamed(body):
        for _, data in _events(body):
            event = _object(data)
            if event is not None and event.get("type") in ENDS and isinstance(
                    event.get("response"), dict):
                reply = event["response"]
    else:
        reply = _object(body)
    if reply is None or reply.get("object") != "response" or not isinstance(
            reply.get("output"), list):
        return None
    return reply


def _replies(later: list[bytes]) -> list[dict[str, Any]]:
    """The complete replies; none if any is not one."""
    replies = [_reply(body) for body in later]
    return [r for r in replies if r is not None] if all(replies) else []


def _dumps(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def _read(seen: Observation, reply: dict[str, Any]) -> None:
    seen.model = _str(reply.get("model")) or seen.model
    seen.tools = _tools(_list(reply.get("output")))
    if reply.get("status") == "failed" or reply.get("error"):
        seen.error = True
    usage = reply.get("usage")
    if isinstance(usage, dict):
        for field in ("input_tokens", "output_tokens"):
            value = usage.get(field)
            if isinstance(value, int) and not isinstance(value, bool):
                setattr(seen, field, value)


def _tools(items: list[Any]) -> list[RequestedTool]:
    """The actions in output *items*: those the client runs, and those the
    provider ran (client=False), named as the reply names them."""
    out = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("type"), str):
            continue
        kind = item["type"]
        if kind in CLIENT_ITEMS:
            name = _str(item.get("name")) or kind.removesuffix("_call")
            given = item.get(CLIENT_ITEMS[kind])
            # Only a function call's arguments are JSON text; a custom tool's input
            # is free text, a shell or computer action an object: kept as they are.
            out.append(RequestedTool(name, _arguments(given) if kind == "function_call"
                                     else (given if given is not None else {})))
        elif kind.endswith("_call"):
            out.append(RequestedTool(_str(item.get("name")) or kind.removesuffix("_call"),
                                     item.get("arguments", item.get("action", {})), client=False))
    return out


def _arguments(raw: Any) -> Any:
    """A function call's arguments arrive as a JSON string: parsed when valid, else
    its bytes (a stream cut off, or a model that wrote invalid JSON)."""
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
