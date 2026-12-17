"""What a provider adapter reports about one model call, independent of provider.

The gateway forwards bytes unchanged. An adapter only reads them: the model the
provider names, the tools the model asked for, and token usage. For a stream it
also says which events to hold back until the call is recorded.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

#: What to do with one stream event.
#: "forward": send it on now, unless an earlier event is held (order is kept).
#: "hold": keep it, and everything after it, until the call is recorded.
#: "now": send it on at once even while holding; it carries no content (keepalives).
Action = Literal["forward", "hold", "now"]
_LINE = re.compile(rb"\r\n|\r|\n")


def event_fields(raw: bytes) -> tuple[str | None, bytes]:
    """A server-sent event's ``event:`` name and its ``data:`` lines joined (WHATWG SSE)."""
    name: str | None = None
    data: list[bytes] = []
    for line in _LINE.split(raw):
        field_name, _, value = line.partition(b":")
        value = value[1:] if value.startswith(b" ") else value
        if field_name == b"event":
            name = value.decode("utf-8", "replace")
        elif field_name == b"data":
            data.append(value)
    return name, b"\n".join(data)


@dataclass(frozen=True)
class RequestedTool:
    """A tool the model asked to call. ``args`` is the parsed JSON input, or the
    raw bytes when the input was not valid JSON. ``client`` is False for a tool
    the provider runs itself (it ran before the gateway saw it)."""

    name: str
    args: Any
    client: bool = True


@dataclass
class Observation:
    model: str | None = None
    tools: list[RequestedTool] = field(default_factory=list)
    input_tokens: int | None = None
    output_tokens: int | None = None
    #: The tool results the request handed back in its last turn, as text.
    returned: list[str] = field(default_factory=list)
    #: The provider's HTTP status, and whether it answered with an error (a
    #: status of 400 or more, an error event in a stream, a stream cut off).
    status: int | None = None
    error: bool = False


def text_of(content: Any) -> str | None:
    """A tool result's content as the text the model gets: a string as it is,
    a list of parts as its text parts joined with newlines (as cMCP joins an MCP
    result's text). None for anything else."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [p.get("text") for p in content if isinstance(p, dict) and p.get("type") == "text"]
        return "\n".join(p for p in parts if isinstance(p, str))
    return None


class StreamObserver(Protocol):
    def event(self, name: str | None, data: bytes) -> Action:
        """Read one server-sent event (its ``event:`` name and joined ``data:``)."""
        ...

    def finish(self) -> Observation:
        """What the stream showed, once it has ended or been cut off."""
        ...

    def rewrite(self, held: list[bytes], denied: Mapping[int, str]) -> list[bytes]:
        """The held events with each denied action (by its position in
        ``finish().tools``) replaced by its text, after finish()."""
        ...

    def message(self) -> dict[str, Any] | None:
        """The streamed reply as the provider's complete response would be (for
        Adapter.continuation), after finish(); None if it cannot be rebuilt."""
        ...

    def continued(self, held: list[bytes], later: list[bytes]) -> list[bytes]:
        """*held* (rewritten) without its ending, then the content of each
        complete response in *later*, ending as the last one ends."""
        ...


class Adapter(Protocol):
    """One provider wire format, such as Anthropic Messages."""

    #: The provider name a named upstream is given (``anthropic=...``).
    name: str

    def request_model(self, body: bytes) -> str | None:
        """The model the request names, used when the response names none."""
        ...

    def request_returned(self, body: bytes) -> list[str]:
        """The tool results the request hands back in its last turn, as text."""
        ...

    def response(self, body: bytes) -> Observation:
        """Read a complete, non-streamed response body (success or error)."""
        ...

    def reply(self, body: bytes) -> dict[str, Any] | None:
        """A complete response as the object continuation() takes; None if it is
        not one (an error, or not this format)."""
        ...

    def kept(self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
             ) -> tuple[str, list[dict[str, Any]]] | None:
        """Where the provider keeps the conversation after *reply* (made for
        *request*), and the results for *denied* it never got; None when the
        provider keeps none."""
        ...

    def resumed(self, body: bytes, threads: Mapping[str, tuple[str, list[dict[str, Any]]]]
                ) -> bytes | None:
        """*body* set straight when it goes on from a reply in *threads* (what
        kept() said, by the id the agent saw); None to send it as it is."""
        ...

    def stream(self) -> StreamObserver:
        """A fresh reader for one streamed response."""
        ...

    def rewrite(self, body: bytes, denied: Mapping[int, str]) -> bytes:
        """A complete response with each denied action (by its position in
        ``response(body).tools``) replaced by its text."""
        ...

    def continuation(
        self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str],
        note: str | None = None,
    ) -> bytes | None:
        """The request again, followed by *reply* (a complete response) and, for
        each action it asked for, a tool result saying it was not approved (its
        text in *denied*, by position), then *note* from the user if given; not
        streamed. None when that cannot be built (an action with no id, a form
        without one reply)."""
        ...

    def exploration(
        self, request: bytes, reply: dict[str, Any], denied: Mapping[int, str]
    ) -> bytes | None:
        """As continuation(), asking the model to propose other ways through the
        gateway's own tool (explore.PROPOSE), added to the tools it has."""
        ...

    def proposed(self, body: bytes) -> list[dict[str, Any]] | None:
        """The ways a complete response proposed through explore.PROPOSE, or None."""
        ...

    def merged(self, first: bytes, later: list[bytes]) -> bytes:
        """*first* (rewritten), then the content of each complete response in
        *later*, ending as the last one ends: one response for the agent."""
        ...

    def provider_tools(self, body: bytes) -> list[str]:
        """Tools in the request that the provider would run itself, which no one
        could approve before they ran."""
        ...

    def instructed(self, body: bytes, text: str) -> bytes | None:
        """The request with *text* added after its own instructions (the system
        prompt), as JSON; None when it is not a request of this format."""
        ...
