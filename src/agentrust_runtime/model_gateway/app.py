"""The model gateway: a reverse proxy that is the model-gateway edge of a run.

The agent's client points its base URL here. Requests and responses pass through
byte for byte (while events are held, a keepalive ping may go ahead of them); each
model call is recorded as one signed model_call block. A
call that cannot be recorded does not reach the agent: a buffered response
becomes a 502, and a stream ends with an error event in place of anything held
back (see the adapter for what is held).

Other paths (token counting, model listing) are passed through unrecorded:
they produce no model output for the agent to act on.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from agentrust_runtime.model_gateway.anthropic import MessagesAdapter
from agentrust_runtime.model_gateway.edge import ModelEdge
from agentrust_runtime.model_gateway.observe import Adapter

logger = logging.getLogger(__name__)

#: Recorded routes: (method, path) -> the wire format spoken there.
ADAPTERS: dict[tuple[str, str], Adapter] = {("POST", "/v1/messages"): MessagesAdapter()}

# Hop-by-hop headers (RFC 9110 section 7.6.1) and those httpx sets itself. The
# client's accept-encoding is dropped so the upstream compresses only in ways
# httpx decodes; responses are passed on decoded.
_DROP_REQUEST = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailer", "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding",
})
_DROP_RESPONSE = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailer", "transfer-encoding", "upgrade", "content-length", "content-encoding",
})
_EVENT_END = re.compile(rb"\r\n\r\n|\n\n|\r\r")
_LINE = re.compile(rb"\r\n|\r|\n")
_UNRECORDED = "the model call could not be recorded"


def create_app(
    edge: ModelEdge,
    upstream: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Starlette:
    """The gateway for one run, forwarding to *upstream* (such as
    ``https://api.anthropic.com``)."""
    base = upstream.rstrip("/")
    state: dict[str, httpx.AsyncClient] = {}

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        timeout = httpx.Timeout(connect=10.0, read=600.0, write=60.0, pool=10.0)
        async with httpx.AsyncClient(transport=transport, timeout=timeout) as client:
            state["client"] = client
            yield
        # Uvicorn has finished the requests in flight: the last heartbeat follows them.
        try:
            await asyncio.to_thread(edge.close)
        except Exception:
            logger.exception("model gateway: could not close the edge")

    async def proxy(request: Request) -> Response:
        adapter = ADAPTERS.get((request.method, request.url.path))
        body = await request.body()
        url = base + request.url.path + (f"?{request.url.query}" if request.url.query else "")
        client = state["client"]
        outgoing = client.build_request(
            request.method, url, headers=_keep(request.headers, _DROP_REQUEST), content=body
        )
        try:
            upstream_response = await client.send(outgoing, stream=True)
        except httpx.HTTPError as exc:
            logger.warning("model gateway: upstream unavailable: %s", exc)
            return _error(502, "upstream unavailable")
        headers = _keep(upstream_response.headers, _DROP_RESPONSE)
        status = upstream_response.status_code
        if adapter is None:
            return StreamingResponse(
                _relay(upstream_response), status_code=status, headers=headers
            )
        if upstream_response.headers.get("content-type", "").startswith("text/event-stream"):
            return StreamingResponse(
                _stream(edge, adapter, body, upstream_response),
                status_code=status,
                headers=headers,
            )
        try:
            data = await upstream_response.aread()
        except httpx.HTTPError as exc:
            logger.warning("model gateway: upstream response failed: %s", exc)
            return _error(502, "upstream response failed")
        finally:
            await upstream_response.aclose()
        seen = adapter.response(data)
        seen.model = seen.model or adapter.request_model(body)
        try:
            await asyncio.to_thread(edge.record, body, data, seen)
        except Exception:
            logger.exception("model gateway: %s", _UNRECORDED)
            return _error(502, _UNRECORDED, retry=False)
        return Response(data, status_code=status, headers=headers)

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    return Starlette(routes=[Route("/{path:path}", proxy, methods=methods)], lifespan=lifespan)


async def _relay(response: httpx.Response) -> AsyncIterator[bytes]:
    try:
        async for chunk in response.aiter_bytes():
            yield chunk
    finally:
        await response.aclose()


async def _stream(
    edge: ModelEdge, adapter: Adapter, request: bytes, response: httpx.Response
) -> AsyncIterator[bytes]:
    """Pass a stream on event by event, holding back what the adapter says to,
    and release it only once the call is recorded."""
    observer = adapter.stream()
    received = bytearray()
    pending = b""
    held: list[bytes] = []
    attempted = False

    def record() -> None:
        seen = observer.finish()
        seen.model = seen.model or adapter.request_model(request)
        edge.record(request, bytes(received), seen)

    try:
        try:
            async for chunk in response.aiter_bytes():
                received += chunk
                pending += chunk
                events, pending = _split(pending)
                for raw in events:
                    action = observer.event(*_fields(raw))
                    if action == "now" or (action == "forward" and not held):
                        yield raw
                    else:
                        held.append(raw)
        except httpx.HTTPError as exc:
            # The upstream broke off. Record what arrived; the client sees the
            # stream end without message_stop, which SDKs report as an error.
            logger.warning("model gateway: upstream stream failed: %s", exc)
        if pending:
            held.append(pending)  # an unterminated last event, passed on as it came
        attempted = True
        try:
            await asyncio.to_thread(record)
        except Exception:
            logger.exception("model gateway: %s", _UNRECORDED)
            yield _error_event(_UNRECORDED)
            return
        for raw in held:
            yield raw
    finally:
        if not attempted:
            # The client went away mid-stream: record what the model had sent.
            try:
                record()
            except Exception:
                logger.exception("model gateway: %s", _UNRECORDED)
        await response.aclose()


def _split(buffer: bytes) -> tuple[list[bytes], bytes]:
    """Complete events (each with its terminating blank line) and the rest."""
    events = []
    start = 0
    while (end := _EVENT_END.search(buffer, start)) is not None:
        events.append(buffer[start : end.end()])
        start = end.end()
    return events, buffer[start:]


def _fields(raw: bytes) -> tuple[str | None, bytes]:
    """An event's ``event:`` name and its ``data:`` lines joined (WHATWG SSE)."""
    name: str | None = None
    data: list[bytes] = []
    for line in _LINE.split(raw):
        field, _, value = line.partition(b":")
        value = value[1:] if value.startswith(b" ") else value
        if field == b"event":
            name = value.decode("utf-8", "replace")
        elif field == b"data":
            data.append(value)
    return name, b"\n".join(data)


def _keep(headers: Mapping[str, str], drop: frozenset[str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def _error(status: int, message: str, *, retry: bool = True) -> Response:
    """An error in the Anthropic shape, which the SDKs raise as an API error.

    ``retry=False`` sets ``x-should-retry: false``, which the SDKs honour: when
    recording fails, a retry would be another billed call that fails the same way.
    """
    body = {"type": "error", "error": {"type": "api_error", "message": message}}
    headers = None if retry else {"x-should-retry": "false"}
    return Response(
        json.dumps(body), status_code=status, media_type="application/json", headers=headers
    )


def _error_event(message: str) -> bytes:
    body = {"type": "error", "error": {"type": "api_error", "message": message}}
    return b"event: error\ndata: " + json.dumps(body).encode() + b"\n\n"
