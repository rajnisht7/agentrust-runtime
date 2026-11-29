"""What a provider adapter reports about one model call, independent of provider.

The gateway forwards bytes unchanged. An adapter only reads them: the model the
provider names, the tools the model asked for, and token usage. For a stream it
also says which events to hold back until the call is recorded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

#: What to do with one stream event.
#: "forward": send it on now, unless an earlier event is held (order is kept).
#: "hold": keep it, and everything after it, until the call is recorded.
#: "now": send it on at once even while holding; it carries no content (keepalives).
Action = Literal["forward", "hold", "now"]


@dataclass(frozen=True)
class RequestedTool:
    """A tool the model asked to call. ``args`` is the parsed JSON input, or the
    raw bytes when the input was not valid JSON."""

    name: str
    args: Any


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

    def stream(self) -> StreamObserver:
        """A fresh reader for one streamed response."""
        ...
