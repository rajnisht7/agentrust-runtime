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
import io
import json
import logging
import re
import time
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Generic, TypeVar
from urllib.parse import urlsplit
from contextlib import asynccontextmanager

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from agentrust_runtime.model_gateway import explore
from agentrust_runtime.model_gateway.anthropic import MessagesAdapter
from agentrust_runtime.model_gateway.approvals import Denials, Gate
from agentrust_runtime.model_gateway.authority import Authority, Ticket
from agentrust_runtime.model_gateway.edge import PROVIDER, ModelEdge, Recorded
from agentrust_runtime.model_gateway.leaks import Leaks
from agentrust_runtime.model_gateway.observe import Adapter, Observation, RequestedTool
from agentrust_runtime.model_gateway.observe import event_fields as _fields
from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter
from agentrust_runtime.model_gateway.responses import ResponsesAdapter

logger = logging.getLogger(__name__)
T = TypeVar("T")
#: The gateway's own call upstream: a request body to (status, response body).
Send = Callable[[bytes], Awaitable[tuple[int, bytes]]]

#: The wire formats recorded, each with the path its calls are POSTed to (after
#: the provider prefix and the SDK's base path).
ADAPTERS: tuple[tuple[str, Adapter], ...] = (
    ("/v1/messages", MessagesAdapter()),
    ("/chat/completions", ChatCompletionsAdapter()),
    ("/responses", ResponsesAdapter()),
)
PROVIDERS = tuple(dict.fromkeys(adapter.name for _, adapter in ADAPTERS))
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
    authority: Authority | None = None,
    leaks: Leaks | None = None,
) -> Starlette:
    """The gateway for one run. *upstreams* maps a provider (or ``*``, the bare
    upstream) to its base URL; a string is the bare upstream alone. With a
    *gate*, each action a model call asks for waits for a person's answer. With
    *authority*, what a person revoked is held (authority.py)."""
    routes = parse_upstreams(
        [upstreams] if isinstance(upstreams, str)
        else [f"{name}={url}" if name != DEFAULT else url for name, url in upstreams.items()]
    )
    state: dict[str, httpx.AsyncClient] = {}
    # A reply's id the agent saw -> where the provider keeps that conversation now,
    # and the results it still lacks (approvals changed what the agent saw).
    threads: dict[str, tuple[str, list[dict[str, Any]]]] = {}

    def keep(adapter: Adapter, request: bytes, shown: dict[str, Any],
             last: tuple[dict[str, Any], Mapping[int, str]] | None) -> None:
        kept = adapter.kept(request, *last) if last is not None else None
        ident = shown.get("id")
        if kept is not None and isinstance(ident, str) and kept != (ident, []):
            threads[ident] = kept

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        timeout = httpx.Timeout(connect=10.0, read=600.0, write=60.0, pool=10.0)
        async with httpx.AsyncClient(transport=transport, timeout=timeout) as client:
            state["client"] = client
            watching = asyncio.ensure_future(authority.watch()) if authority else None
            try:
                yield
            finally:
                if watching is not None:
                    watching.cancel()
                    with contextlib.suppress(BaseException):
                        await watching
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
        PROVIDER.set(urlsplit(base).hostname)
        sent = await request.body()
        # What is recorded and read is the request as JSON; what goes upstream is
        # what the agent sent, compressed or not.
        encoding = request.headers.get("content-encoding", "")
        body = _decoded(sent, encoding) if adapter is not None else sent
        resumed = adapter.resumed(body, threads) if adapter is not None and threads else None
        # Whether the gateway changed the request: then it goes upstream as plain JSON.
        rewritten = resumed is not None
        if resumed is not None:  # goes on from a reply approvals changed: set straight
            body = sent = resumed
        if adapter is not None:
            held = _past_end(edge, authority)
            if held is not None:
                return _error(403, held, retry=False)
        if gate is not None and adapter is not None:
            if gate.stopped is not None:
                return _error(403, f"this run was stopped: {gate.stopped}", retry=False)
            provider = adapter.provider_tools(body)
            if provider and gate.rules.ask:
                return _error(400, "every action in this run needs a person's approval, and "
                              f"{', '.join(provider)} would run at the provider before anyone "
                              "could approve it", retry=False)
            banned = gate.provider_rule(provider) if provider else None
            if banned is not None:
                return _error(400, f"{banned[0]} would run at the provider, and it breaks a rule "
                              f"the person running you set: {banned[1].words()}", retry=False)
            model = adapter.request_model(body) or ""
            refused = gate.model_rule(model)
            if refused is not None:
                return _error(403, f"the model {model} breaks a rule the person running you set: "
                              f"{refused.reason or 'it is restricted'}", retry=False)
            told = gate.rules.instructions
            instructed = adapter.instructed(body, told) if told else None
            if instructed is not None:  # the rules go to the model with every call
                body = sent = instructed
                rewritten = True
        if leaks is not None and adapter is not None:
            # A secret in what goes to the model: a honeytoken stops the run, a real
            # key waits for a person (leaks.py).
            kept = await leaks.check(body, left=request.is_disconnected)
            if kept is not None:
                return _error(403, kept, retry=False)
        ticket: Ticket | None = None
        if authority is not None and adapter is not None:
            model = adapter.request_model(body) or ""
            ticket = await authority.begin(model, left=request.is_disconnected)
            if ticket is None:
                return _error(403, f"the model {model} was revoked for this run, and the person "
                              "did not allow it back", retry=False)
        url = base + path + (f"?{request.url.query}" if request.url.query else "")
        client = state["client"]
        forwarded = _keep(request.headers, _DROP_REQUEST)
        if rewritten:
            forwarded = {k: v for k, v in forwarded.items() if k.lower() != "content-encoding"}
        outgoing = client.build_request(request.method, url, headers=forwarded, content=sent)
        # The gateway's own calls send JSON as it is.
        own = {k: v for k, v in forwarded.items() if k.lower() != "content-encoding"}

        async def send(following: bytes) -> tuple[int, bytes]:
            """The gateway's own call to the same upstream, as the agent's was sent."""
            answer = await client.post(url, headers=own, content=following)
            return answer.status_code, answer.content

        try:
            upstream_response = await client.send(outgoing, stream=True)
        except httpx.HTTPError as exc:
            logger.warning("model gateway: upstream unavailable: %s", exc)
            if ticket is not None:
                ticket.done()
            return _error(502, "upstream unavailable")
        headers = _keep(upstream_response.headers, _DROP_RESPONSE)
        status = upstream_response.status_code
        if adapter is None:
            return StreamingResponse(
                _relay(upstream_response), status_code=status, headers=headers
            )
        kind = upstream_response.headers.get("content-type", "")
        # A stream says so; some servers name no type, and then the request decides.
        if kind.startswith("text/event-stream") or (
                not kind and "text/event-stream" in request.headers.get("accept", "")):
            return StreamingResponse(
                _stream(edge, adapter, body, upstream_response, started, gate, send, ticket,
                        keep),
                status_code=status,
                headers=headers,
            )
        try:
            data = await upstream_response.aread()
        except httpx.HTTPError as exc:
            logger.warning("model gateway: upstream response failed: %s", exc)
            if ticket is not None:
                ticket.done()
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
        finally:
            if ticket is not None:
                ticket.done(seen.model)
        if gate is None or not gate.needs(recorded, seen.tools):
            return Response(data, status_code=status, headers=headers)
        return StreamingResponse(
            _answered(gate, adapter, edge, send, body, recorded, seen.tools, data, keep),
            status_code=status, headers=headers)

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    return Starlette(routes=[Route("/{path:path}", proxy, methods=methods)], lifespan=lifespan)


async def _keeping(work: Awaitable[T], keepalive: bytes) -> AsyncIterator[bytes | Done[T]]:
    """Run *work*, yielding *keepalive* while it lasts; the last item is its result."""
    task = asyncio.ensure_future(work)
    try:
        while True:
            done, _ = await asyncio.wait({task}, timeout=KEEPALIVE_SECONDS)
            if done:
                break
            yield keepalive
        yield Done(task.result())
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task


@dataclass(frozen=True)
class Done(Generic[T]):
    value: T


async def _go_on(
    gate: Gate, adapter: Adapter, edge: ModelEdge, send: Send, request: bytes,
    reply: dict[str, Any], recorded: Recorded, denials: Denials, keepalive: bytes,
) -> AsyncIterator[bytes | Done[tuple[list[bytes], Last]]]:
    """After a person denied every action of *reply* (the response to *request*,
    recorded as *recorded*), ask the model to go on: the same request, then the
    reply and a tool result for each action saying it was not approved. The
    agent gets what the model answers. Its actions are held in turn, and while a
    person keeps denying all of them, the model is asked again. Yields
    *keepalive* meanwhile; the last item is the replies after *reply*, each with
    its own denials in place, or none when the model could not be asked; and
    the last reply the provider made with the denials it never got (Last).

    When the contract explores every denial, or the person denying asked to,
    the model first proposes other ways and the person chooses one (_explore);
    it then goes on with that way, and a declined list ends the turn."""
    later: list[bytes] = []
    last: Last = (reply, denials.texts)
    while True:
        note: str | None = None
        after = tuple(denials.by_person[i] for i in sorted(denials.by_person))
        if gate.rules.explore_all or denials.explore or (
                gate.rules.controls_explore and denials.restricted):
            outcome: tuple[str, str] | str | None = None
            async for step in _explore(gate, adapter, edge, send, request, reply, recorded,
                                       denials, keepalive):
                if isinstance(step, Done):
                    outcome = step.value
                else:
                    yield step
            if outcome == _DECLINED:
                break  # the agent gets the denial, and its turn ends
            if isinstance(outcome, tuple):
                note, choice = outcome
                after = (choice,)
        following = adapter.continuation(request, reply, denials.texts, note)
        if following is None:
            break
        ahead, ticket = _own_call(gate, adapter, edge, following)
        if not ahead:
            break  # the model was revoked: the agent gets the denial, and its turn ends
        started = time.monotonic()
        try:
            async for item in _keeping(send(following), keepalive):
                if isinstance(item, Done):
                    status, data = item.value
                else:
                    yield item
        except httpx.HTTPError as exc:
            logger.warning("model gateway: could not ask the model to go on: %s", exc)
            if ticket is not None:
                ticket.done()
            break
        seen = adapter.response(data)
        seen.status, seen.error = status, status >= 400 or seen.error
        seen.model = seen.model or adapter.request_model(following)
        seen.returned = adapter.request_returned(following)
        try:
            again = await asyncio.to_thread(
                edge.record, following, data, seen, _since(started), continues=recorded.digest,
                after=after)
        except Exception:
            logger.exception("model gateway: %s", _UNRECORDED)
            break
        finally:
            if ticket is not None:
                ticket.done(seen.model)
        if seen.error:
            break  # the agent gets the denial, and its turn ends
        answered = Denials()
        if gate.needs(again, seen.tools):
            async for waited in _keeping(gate.answer(again, seen.tools), keepalive):
                if isinstance(waited, Done):
                    answered = waited.value
                else:
                    yield waited
        later.append(adapter.rewrite(data, answered.texts) if answered.texts else data)
        parsed = adapter.reply(data)
        last = (parsed, answered.texts) if parsed is not None else None
        if not gate.goes_on(seen.tools, answered) or parsed is None:
            break
        request, reply, recorded, denials = following, parsed, again, answered
    yield Done((later, last))


#: The person declined every way proposed (or no one chose in time).
_DECLINED = "declined"

#: The last reply the provider made, with the denials of its actions it never got
#: (none once a call to go on carried them); None when it cannot be read.
Last = tuple[dict[str, Any], Mapping[int, str]] | None
#: Notes where a conversation the provider keeps stands (create_app's keep).
Keep = Callable[[Adapter, bytes, dict[str, Any], Last], None]


def _past_end(edge: ModelEdge, authority: Authority | None) -> str | None:
    """Why no more model calls go ahead in this run, or None: the wrapper
    stopped it, or a token limit was reached (then the wrapper is asked to stop
    it). The call that reaches a limit has gone ahead, its use known only at its end."""
    if authority is not None and authority.run_stopped():
        return "this run was stopped; no more model calls in it"
    reached = edge.reached()
    if reached is None:
        return None
    limit, of = reached
    if authority is not None:
        authority.ask_stop({"stop": "token_limit", "limit": limit, "of": of})
    kind = "input" if limit == "max_input_tokens" else "output"
    return f"this run reached its limit of {of} {kind} tokens; no more model calls in it"


def _own_call(gate: Gate, adapter: Adapter, edge: ModelEdge, request: bytes
              ) -> tuple[bool, Ticket | None]:
    """For a call the gateway makes itself: whether it goes ahead (not when its
    model is revoked, the run is stopped or a token limit was reached), and its
    Ticket (none when nothing can be revoked)."""
    if _past_end(edge, gate.authority) is not None:
        return False, None
    if gate.authority is None:
        return True, None
    ticket = gate.authority.try_begin(adapter.request_model(request) or "")
    return ticket is not None, ticket


async def _explore(
    gate: Gate, adapter: Adapter, edge: ModelEdge, send: Send, request: bytes,
    reply: dict[str, Any], recorded: Recorded, denials: Denials, keepalive: bytes,
) -> AsyncIterator[bytes | Done[tuple[str, str] | str | None]]:
    """Ask the model for other ways after the denials of *reply*'s actions, and
    the person to choose one. Yields *keepalive* meanwhile; the last item is
    (what to tell the model, the choice's digest) for a way chosen, _DECLINED,
    or None when no ways came (then the model is simply asked to go on)."""
    asking = adapter.exploration(request, reply, denials.texts)
    if asking is None:
        yield Done(None)
        return
    ahead, ticket = _own_call(gate, adapter, edge, asking)
    if not ahead:
        yield Done(None)  # the model was revoked: going on is refused in turn
        return
    started = time.monotonic()
    try:
        async for item in _keeping(send(asking), keepalive):
            if isinstance(item, Done):
                status, data = item.value
            else:
                yield item
    except httpx.HTTPError as exc:
        logger.warning("model gateway: could not ask the model for other ways: %s", exc)
        if ticket is not None:
            ticket.done()
        yield Done(None)
        return
    seen = adapter.response(data)
    seen.status, seen.error = status, status >= 400 or seen.error
    seen.model = seen.model or adapter.request_model(asking)
    seen.returned = adapter.request_returned(asking)
    after = tuple(denials.by_person[i] for i in sorted(denials.by_person))
    try:
        explored = await asyncio.to_thread(edge.record, asking, data, seen, _since(started),
                                           explores=recorded.digest, after=after)
    except Exception:
        logger.exception("model gateway: %s", _UNRECORDED)
        yield Done(None)
        return
    finally:
        if ticket is not None:
            ticket.done(seen.model)
    ways = None if seen.error else adapter.proposed(data)
    if not ways:
        yield Done(None)
        return
    try:
        listed = await asyncio.to_thread(edge.alternatives, explored, ways)
    except Exception:
        logger.exception("model gateway: could not record the ways the model proposed")
        yield Done(None)
        return
    async for waited in _keeping(gate.choose(recorded, listed, ways), keepalive):
        if isinstance(waited, Done):
            index, choice = waited.value
        else:
            yield waited
    yield Done(_DECLINED if index is None else (explore.chosen_note(ways[index]), choice))


async def _answered(
    gate: Gate, adapter: Adapter, edge: ModelEdge, send: Send, request: bytes,
    recorded: Recorded, tools: list[RequestedTool], data: bytes, keep: Keep | None = None,
) -> AsyncIterator[bytes]:
    """A buffered response whose actions wait for a person."""
    denials = Denials()
    async for item in _keeping(gate.answer(recorded, tools), b" "):
        if isinstance(item, Done):
            denials = item.value
        else:
            yield item
    out = adapter.rewrite(data, denials.texts) if denials.texts else data
    reply = adapter.reply(data)
    last: Last = (reply, denials.texts) if reply is not None else None
    if reply is not None and gate.goes_on(tools, denials):
        async for went in _go_on(gate, adapter, edge, send, request, reply, recorded, denials,
                                 b" "):
            if isinstance(went, Done):
                later, last = went.value
                if later:
                    out = adapter.merged(out, later)
            else:
                yield went
    if keep is not None and reply is not None:
        keep(adapter, request, reply, last)  # before the agent can go on from it
    yield out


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
    gate: Gate | None = None, send: Send | None = None, ticket: Ticket | None = None,
    keep: Keep | None = None,
) -> AsyncIterator[bytes]:
    """Pass a stream on event by event, holding back what the adapter says to,
    and release it only once the call is recorded (and its *ticket* done)."""
    observer = adapter.stream()
    received = bytearray()
    pending = b""
    held: list[bytes] = []
    attempted = False
    broke = False
    landed: str | None = None  # the model the call was recorded as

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
            landed = seen.model
        except Exception:
            logger.exception("model gateway: %s", _UNRECORDED)
            yield _error_event(_UNRECORDED)
            return
        finally:
            if ticket is not None:
                ticket.done(landed)
        if gate is not None and gate.needs(recorded, seen.tools):
            keepalive = b": waiting for approval\n\n"
            denials = Denials()
            async for item in _keeping(gate.answer(recorded, seen.tools), keepalive):
                if isinstance(item, Done):
                    denials = item.value
                else:
                    yield item
            if denials.texts:
                first = observer.rewrite(held, denials.texts)
                held = first
                reply = observer.message()
                last: Last = (reply, denials.texts) if reply is not None else None
                if reply is not None and send is not None and gate.goes_on(seen.tools, denials):
                    async for went in _go_on(gate, adapter, edge, send, request, reply,
                                             recorded, denials, keepalive):
                        if isinstance(went, Done):
                            later, last = went.value
                            if later:
                                held = observer.continued(first, later)
                        else:
                            yield went
                if keep is not None and reply is not None:
                    keep(adapter, request, reply, last)  # before the agent can go on
        for raw in held:
            yield raw
    finally:
        if not attempted:
            # The client went away mid-stream: record what the model had sent.
            try:
                landed = record()[1].model
            except Exception:
                logger.exception("model gateway: %s", _UNRECORDED)
        if ticket is not None:
            ticket.done(landed)
        await response.aclose()


def _split(buffer: bytes) -> tuple[list[bytes], bytes]:
    """Complete events (each with its terminating blank line) and the rest."""
    events = []
    start = 0
    while (end := _EVENT_END.search(buffer, start)) is not None:
        events.append(buffer[start : end.end()])
        start = end.end()
    return events, buffer[start:]


#: The most a compressed request is expanded to for reading; past it, the request
#: is recorded as it was sent.
_DECODED_MAX = 64 << 20


def _decoded(body: bytes, encoding: str) -> bytes:
    """*body* without its content encoding (zstd, gzip, deflate), for reading and
    recording; as it is when it has none, another, or does not decode within
    _DECODED_MAX."""
    codings = [c.strip().lower() for c in encoding.split(",") if c.strip()]
    if not codings or codings == ["identity"]:
        return body
    data = body
    try:
        for coding in reversed(codings):  # the last applied comes off first
            if coding == "zstd":
                data = _unzstd(data)
            elif coding in ("gzip", "x-gzip", "deflate"):
                inflate = zlib.decompressobj(zlib.MAX_WBITS | 32 if coding != "deflate" else 0)
                data = inflate.decompress(data, _DECODED_MAX + 1)
                if inflate.unconsumed_tail:
                    return body
            elif coding != "identity":
                return body
            if len(data) > _DECODED_MAX:
                return body
    except (zlib.error, ValueError, OSError):
        return body
    return data


def _unzstd(data: bytes) -> bytes:
    try:
        from compression import zstd  # type: ignore[import-not-found]  # Python 3.14
    except ImportError:
        import zstandard

        reader = zstandard.ZstdDecompressor().stream_reader(data)
        out = reader.read(_DECODED_MAX + 1)
        return bytes(out)
    with zstd.ZstdFile(io.BytesIO(data)) as handle:
        return bytes(handle.read(_DECODED_MAX + 1))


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
