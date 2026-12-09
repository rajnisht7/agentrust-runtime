"""The model gateway: a reverse proxy that is the model-gateway edge of a run.

Upstreams are named per provider (``anthropic=https://api.anthropic.com``,
``openai=https://api.openai.com/v1``), each the base URL that provider's SDK
would use. A named provider is reached under its own prefix: point the
Anthropic SDK at ``<gateway>/anthropic`` and the OpenAI SDK at
``<gateway>/openai``. A bare URL is the upstream for every unprefixed path.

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
import contextlib
import json
import logging
import re
import time
from collections.abc import AsyncIterator, Iterable, Mapping
from urllib.parse import urlsplit
from contextlib import asynccontextmanager

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from agentrust_runtime.model_gateway.anthropic import MessagesAdapter
from agentrust_runtime.model_gateway.approvals import Gate
from agentrust_runtime.model_gateway.edge import ModelEdge, Recorded
from agentrust_runtime.model_gateway.observe import Adapter, Observation, RequestedTool
from agentrust_runtime.model_gateway.observe import event_fields as _fields
from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter

logger = logging.getLogger(__name__)

#: The wire formats recorded, each with the path its calls are POSTed to (after
#: the provider prefix and the SDK's base path).
ADAPTERS: tuple[tuple[str, Adapter], ...] = (
    ("/v1/messages", MessagesAdapter()),
    ("/chat/completions", ChatCompletionsAdapter()),
)
PROVIDERS = tuple(adapter.name for _, adapter in ADAPTERS)
#: The key of the bare upstream, for every path without a provider prefix.
DEFAULT = "*"


def parse_upstreams(values: Iterable[str]) -> dict[str, str]:
    """``[provider=]URL`` values (as given on a command line) as a mapping."""
    upstreams: dict[str, str] = {}
    for value in values:
        name, sep, url = value.partition("=")
        if not sep or "://" in name:
            name, url = DEFAULT, value
        if name != DEFAULT and name not in PROVIDERS:
            raise ValueError(f"unknown provider {name!r}; one of {', '.join(PROVIDERS)}")
        if name in upstreams:
            raise ValueError(f"two upstreams for {'the bare URL' if name == DEFAULT else name}")
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).netloc:
            raise ValueError(f"upstream {url!r} must be an http or https URL")
        upstreams[name] = url.rstrip("/")
    if not upstreams:
        raise ValueError("no upstream given")
    return upstreams


def _route(
    upstreams: Mapping[str, str], method: str, path: str
) -> tuple[str, str, Adapter | None] | None:
    """(upstream base, path to forward, adapter to record with) for a request,
    or None when no upstream serves the path. The wire format comes from the
    path alone: a provider may speak another's (Anthropic serves Chat
    Completions too)."""
    base = upstreams.get(DEFAULT)
    for name in PROVIDERS:
        prefix = f"/{name}"
        if name in upstreams and (path == prefix or path.startswith(prefix + "/")):
            base, path = upstreams[name], path[len(prefix):] or "/"
            break
    if base is None:
        return None
    adapter = next((a for suffix, a in ADAPTERS if path.endswith(suffix)), None)
    return base, path, adapter if method == "POST" else None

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
_UNRECORDED = "the model call could not be recorded"
#: While an action waits for a person, something is sent this often so the
#: client does not give up: an SSE comment in a stream, leading whitespace (which
#: JSON allows) before a buffered response.
KEEPALIVE_SECONDS = 10.0


def create_app(
    edge: ModelEdge,
    upstreams: str | Mapping[str, str],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    gate: Gate | None = None,
) -> Starlette:
    """The gateway for one run. *upstreams* maps a provider (or ``*``, the bare
    upstream) to its base URL; a string is the bare upstream alone. With a
    *gate*, each action a model call asks for waits for a person's answer."""
    routes = parse_upstreams(
        [upstreams] if isinstance(upstreams, str)
        else [f"{name}={url}" if name != DEFAULT else url for name, url in upstreams.items()]
    )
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
        started = time.monotonic()
        route = _route(routes, request.method, request.url.path)
        if route is None:
            return _error(404, "no upstream is configured for this path")
        base, path, adapter = route
        body = await request.body()
        if gate is not None and adapter is not None:
            if gate.stopped is not None:
                return _error(403, f"this run was stopped: {gate.stopped}", retry=False)
            provider = adapter.provider_tools(body)
            if provider:
                return _error(400, "every action in this run needs a person's approval, and "
                              f"{', '.join(provider)} would run at the provider before anyone "
                              "could approve it", retry=False)
        url = base + path + (f"?{request.url.query}" if request.url.query else "")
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
                _stream(edge, adapter, body, upstream_response, started, gate),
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
        seen.status, seen.error = status, status >= 400
        seen.model = seen.model or adapter.request_model(body)
        seen.returned = adapter.request_returned(body)
        try:
            recorded = await asyncio.to_thread(edge.record, body, data, seen, _since(started))
        except Exception:
            logger.exception("model gateway: %s", _UNRECORDED)
            return _error(502, _UNRECORDED, retry=False)
        if gate is None or not gate.needs(seen.tools):
            return Response(data, status_code=status, headers=headers)
        return StreamingResponse(
            _answered(gate, adapter, recorded, seen.tools, data), status_code=status,
            headers=headers)

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    return Starlette(routes=[Route("/{path:path}", proxy, methods=methods)], lifespan=lifespan)


async def _waiting(
    gate: Gate, recorded: Recorded, tools: list[RequestedTool], keepalive: bytes
) -> AsyncIterator[bytes | dict[int, str]]:
    """Answer the held actions, sending *keepalive* while a person decides; the
    last item is the denied actions."""
    task = asyncio.ensure_future(gate.answer(recorded, tools))
    try:
        while True:
            done, _ = await asyncio.wait({task}, timeout=KEEPALIVE_SECONDS)
            if done:
                break
            yield keepalive
        yield task.result()
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task


async def _answered(
    gate: Gate, adapter: Adapter, recorded: Recorded, tools: list[RequestedTool],
    data: bytes,
) -> AsyncIterator[bytes]:
    """A buffered response whose actions wait for a person."""
    async for item in _waiting(gate, recorded, tools, b" "):
        if isinstance(item, dict):
            yield adapter.rewrite(data, item) if item else data
        else:
            yield item


async def _relay(response: httpx.Response) -> AsyncIterator[bytes]:
    try:
        async for chunk in response.aiter_bytes():
            yield chunk
    finally:
        await response.aclose()


def _since(started: float) -> int:
    """Whole milliseconds since *started* (a time.monotonic() reading)."""
    return int((time.monotonic() - started) * 1000)


async def _stream(
    edge: ModelEdge, adapter: Adapter, request: bytes, response: httpx.Response, started: float,
    gate: Gate | None = None,
) -> AsyncIterator[bytes]:
    """Pass a stream on event by event, holding back what the adapter says to,
    and release it only once the call is recorded."""
    observer = adapter.stream()
    received = bytearray()
    pending = b""
    held: list[bytes] = []
    attempted = False
    broke = False

    def record() -> tuple[Recorded, Observation]:
        seen = observer.finish()
        seen.status = response.status_code
        seen.error = seen.error or broke or response.status_code >= 400
        seen.model = seen.model or adapter.request_model(request)
        seen.returned = adapter.request_returned(request)
        return edge.record(request, bytes(received), seen, _since(started)), seen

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
            broke = True
        if pending:
            held.append(pending)  # an unterminated last event, passed on as it came
        attempted = True
        try:
            recorded, seen = await asyncio.to_thread(record)
        except Exception:
            logger.exception("model gateway: %s", _UNRECORDED)
            yield _error_event(_UNRECORDED)
            return
        if gate is not None and gate.needs(seen.tools):
            async for item in _waiting(gate, recorded, seen.tools, b": waiting for approval\n\n"):
                if isinstance(item, dict):
                    if item:
                        held = observer.rewrite(held, item)
                else:
                    yield item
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
