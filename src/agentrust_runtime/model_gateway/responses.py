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

Approvals do not cover this format yet: the gateway refuses a call in a run that
holds actions for a person, rather than letting its actions through unasked.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from agentrust_runtime.model_gateway.observe import Action, Observation, RequestedTool, text_of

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


class ResponsesAdapter:
    name = "openai"

    def request_model(self, body: bytes) -> str | None:
        value = _object(body)
        model = value.get("model") if value is not None else None
        return model if isinstance(model, str) and model else None

    def request_returned(self, body: bytes) -> list[str]:
        """The results the client hands back at the end of the input, in order."""
        items = _list((_object(body) or {}).get("input"))
        texts: list[str] = []
        for item in reversed(items):
            if not isinstance(item, dict) or item.get("type") not in RESULT_ITEMS:
                break
            output = item.get("output")
            text = text_of(output) if not isinstance(output, dict) else json.dumps(output)
            if text is not None:
                texts.insert(0, text)
        return texts

    def response(self, body: bytes) -> Observation:
        reply = _object(body)
        seen = Observation()
        if reply is None or reply.get("object") != "response":
            return seen  # an error, or not a Responses reply
        _read(seen, reply)
        return seen

    def stream(self) -> _ResponsesStream:
        return _ResponsesStream()

    def provider_tools(self, body: bytes) -> list[str]:
        found = []
        for tool in _list((_object(body) or {}).get("tools")):
            kind = tool.get("type") if isinstance(tool, dict) else None
            if kind not in (None, "function", "custom", "local_shell", "computer_use_preview",
                            "computer"):
                found.append(str(kind))
        return found

    # Approvals do not cover this format yet (the gateway refuses such a run's
    # calls), so these are never asked for; each leaves the reply as it is.

    def rewrite(self, body: bytes, denied: Mapping[int, str]) -> bytes:
        return body

    def continuation(self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str],
                     note: str | None = None) -> bytes | None:
        return None

    def exploration(self, request: bytes, reply: dict[str, Any],
                    denied: Mapping[int, str]) -> bytes | None:
        return None

    def proposed(self, body: bytes) -> list[dict[str, Any]] | None:
        return None

    def merged(self, first: bytes, later: list[bytes]) -> bytes:
        return first


class _ResponsesStream:
    def __init__(self) -> None:
        self._seen = Observation()
        self._ended: dict[str, Any] | None = None  # the final response, when one came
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
                self._ended = response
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
        if self._ended is not None:
            _read(self._seen, self._ended)
        if not self._seen.tools:  # no final response (cut off): the items that finished
            self._seen.tools = _tools([self._items[k] for k in sorted(self._items, key=str)])
        return self._seen

    # Approvals do not cover this format yet: never asked for.

    def rewrite(self, held: list[bytes], denied: Mapping[int, str]) -> list[bytes]:
        return held

    def message(self) -> dict[str, Any] | None:
        return None

    def continued(self, held: list[bytes], later: list[bytes]) -> list[bytes]:
        return held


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
