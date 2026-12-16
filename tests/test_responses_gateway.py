"""The OpenAI Responses API through the model gateway: recorded, passed on byte
for byte, streamed or not. The upstream answers with replies captured from a real
provider (Groq, openai/gpt-oss-120b, December 2026)."""

from __future__ import annotations

import json
import pathlib
from collections.abc import Iterator
from typing import Any

import httpx
import openai
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from agentrust_trace.edge import Committer

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.approvals import Gate, Rules
from agentrust_runtime.model_gateway.responses import ResponsesAdapter
from tests.conftest import Run, serve

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "responses"
BUFFERED = (FIXTURES / "groq-buffered.json").read_bytes()
STREAMED = (FIXTURES / "groq-streamed.sse").read_bytes()
TOOLS = [{"type": "function", "name": "get_weather", "description": "Weather for a city",
          "parameters": {"type": "object", "properties": {"city": {"type": "string"}},
                         "required": ["city"]}}]


@pytest.fixture
def upstream() -> Iterator[dict[str, Any]]:
    """Answers POST /v1/responses with the captured replies; keeps each request."""
    seen: list[dict[str, Any]] = []

    async def responses(request: Request) -> Response:
        raw = await request.body()
        seen.append({"raw": raw, "encoding": request.headers.get("content-encoding")})
        streamed = "text/event-stream" in request.headers.get("accept", "")
        if request.headers.get("x-test-no-type"):  # as ChatGPT's Codex backend answers
            response = Response(STREAMED if streamed else BUFFERED)
            del response.headers["content-type"]
            return response
        if streamed or (not request.headers.get("content-encoding")
                        and json.loads(raw).get("stream")):
            return Response(STREAMED, media_type="text/event-stream")
        return Response(BUFFERED, media_type="application/json")

    url, stop = serve(Starlette(routes=[Route("/v1/responses", responses, methods=["POST"])]))
    yield {"url": url, "seen": seen}
    stop()


@pytest.fixture
def gateway(upstream: dict[str, Any], tmp_path: pathlib.Path) -> Iterator[Any]:
    stops = []

    def make(gate: Gate | None = None) -> tuple[str, Run]:
        run = Run(tmp_path)
        url, stop = serve(create_app(run.edge, {"openai": upstream["url"] + "/v1"}, gate=gate))
        stops.append(stop)
        return url, run

    yield make
    for stop in stops:
        stop()


def _post(url: str, **body: Any) -> httpx.Response:
    return httpx.post(url + "/openai/responses", timeout=60, json={
        "model": "openai/gpt-oss-120b", "input": "What is the weather in Paris?",
        "tools": TOOLS, **body})


@pytest.mark.parametrize("stream", [False, True])
def test_a_call_is_recorded_and_passed_on_unchanged(gateway, stream):
    url, run = gateway()
    response = _post(url, **({"stream": True} if stream else {}))
    assert response.status_code == 200
    assert response.content == (STREAMED if stream else BUFFERED)
    [call] = run.calls()
    assert call["body"]["model"] == "openai/gpt-oss-120b"
    assert [t["tool"] for t in call["body"]["requested_tools"]] == ["get_weather"]
    assert call["body"]["usage"]["input_tokens"] == 129


def test_the_sdk_reads_what_comes_back(gateway):
    url, run = gateway()
    client = openai.OpenAI(base_url=url + "/openai", api_key="k", max_retries=0)
    reply = client.responses.create(model="openai/gpt-oss-120b", input="Weather in Paris?",
                                    tools=TOOLS)
    [call] = [item for item in reply.output if item.type == "function_call"]
    assert (call.name, json.loads(call.arguments)) == ("get_weather", {"city": "Paris"})
    with client.responses.stream(model="openai/gpt-oss-120b", input="Weather in Paris?",
                                 tools=TOOLS) as events:
        final = events.get_final_response()
    assert [item.type for item in final.output] == ["reasoning", "function_call"]
    assert len(run.calls()) == 2


def test_the_same_call_commits_the_same_streamed_or_not(gateway):
    url, run = gateway()
    _post(url)
    _post(url, stream=True)
    buffered, streamed = run.calls()
    assert buffered["body"]["requested_tools"] == streamed["body"]["requested_tools"]


def test_tool_results_handed_back_are_recorded(gateway):
    url, run = gateway()
    _post(url, input=[
        {"role": "user", "content": "Weather in Paris?"},
        {"type": "function_call", "call_id": "c1", "name": "get_weather",
         "arguments": '{"city":"Paris"}'},
        {"type": "function_call_output", "call_id": "c1", "output": "Sunny, 21 C"},
    ])
    [call] = run.calls()
    assert len(call["body"]["returned"]) == 1


@pytest.mark.parametrize("tool", ["web_search", "code_interpreter", "mcp"])
def test_a_run_that_holds_actions_refuses_a_tool_the_provider_runs(gateway, upstream, tmp_path,
                                                                  tool):
    path = tmp_path / asks.ASKS
    asks.create(path)
    run_for_gate = Run(tmp_path / "g")
    gate = Gate(Rules(timeout_seconds=30), path, run_for_gate.edge)
    url, run = gateway(gate)
    response = _post(url, tools=[*TOOLS, {"type": tool}])
    assert response.status_code == 400
    assert f"{tool} would run at the provider before anyone could approve it" in response.text
    assert upstream["seen"] == [] and run.calls() == []  # nothing went out unasked


# ── The adapter on its own ───────────────────────────────────────────────────


def test_items_the_provider_ran_are_not_the_clients():
    reply = {"object": "response", "model": "m", "output": [
        {"type": "web_search_call", "id": "w", "action": {"query": "x"}},
        {"type": "custom_tool_call", "name": "shell", "input": "ls -la", "call_id": "c"},
        {"type": "local_shell_call", "action": {"command": ["ls"]}, "call_id": "d"},
        {"type": "message", "content": [{"type": "output_text", "text": "hi"}]},
    ]}
    seen = ResponsesAdapter().response(json.dumps(reply).encode())
    assert [(t.name, t.args, t.client) for t in seen.tools] == [
        ("web_search", {"query": "x"}, False),
        ("shell", "ls -la", True),              # a custom tool's input stays text
        ("local_shell", {"command": ["ls"]}, True),
    ]


def test_a_reply_that_is_not_a_response_reads_as_nothing():
    for body in (b"not json", b"[]", b'{"object": "chat.completion"}'):
        seen = ResponsesAdapter().response(body)
        assert (seen.model, seen.tools) == (None, [])


def test_a_failed_stream_is_an_error():
    stream = ResponsesAdapter().stream()
    # The event says it failed, even with no status in the response it carries.
    assert stream.event("response.failed", json.dumps(
        {"type": "response.failed", "response": {"object": "response", "model": "m",
                                                 "output": []}}).encode()) == "hold"
    assert stream.finish().error is True
    other = ResponsesAdapter().stream()
    assert other.event("error", b'{"type": "error", "message": "x"}') == "forward"
    assert other.finish().error is True


def test_text_streams_live_and_actions_wait():
    stream = ResponsesAdapter().stream()
    text = {"type": "response.output_item.added", "item": {"type": "message"}}
    call = {"type": "response.output_item.added", "item": {"type": "function_call",
                                                            "name": "f"}}
    assert stream.event(None, json.dumps(text).encode()) == "forward"
    assert stream.event(None, b'{"type": "response.output_text.delta", "delta": "hi"}') == \
        "forward"
    assert stream.event(None, json.dumps(call).encode()) == "hold"
    assert stream.event(None, b'{"type": "response.function_call_arguments.delta"}') == "hold"


def test_a_cut_off_stream_keeps_the_calls_that_finished():
    stream = ResponsesAdapter().stream()
    done = {"type": "response.output_item.done", "output_index": 0,
            "item": {"type": "function_call", "name": "f", "arguments": '{"a": 1}'}}
    stream.event(None, json.dumps(done).encode())
    assert [(t.name, t.args) for t in stream.finish().tools] == [("f", {"a": 1})]


def test_provider_tools_are_named():
    body = json.dumps({"tools": [{"type": "function", "name": "f"}, {"type": "web_search"},
                                 {"type": "custom", "name": "c"}, {"type": "mcp"}]}).encode()
    assert ResponsesAdapter().provider_tools(body) == ["web_search", "mcp"]


# ── Compressed requests, untyped streams ─────────────────────────────────────

REQUEST = {"model": "openai/gpt-oss-120b", "tools": TOOLS, "input": [
    {"role": "user", "content": "Weather in Paris?"},
    {"type": "function_call", "call_id": "c1", "name": "get_weather",
     "arguments": '{"city":"Paris"}'},
    {"type": "function_call_output", "call_id": "c1", "output": "Sunny, 21 C"},
]}


def _compressed(encoding: str) -> bytes:
    plain = json.dumps(REQUEST).encode()
    if encoding == "zstd":
        import zstandard

        return bytes(zstandard.ZstdCompressor().compress(plain))
    import gzip

    return gzip.compress(plain)


@pytest.mark.parametrize("encoding", ["zstd", "gzip"])
def test_a_compressed_request_goes_on_as_sent_and_is_read(gateway, upstream, encoding):
    url, run = gateway()
    sent = _compressed(encoding)
    response = httpx.post(url + "/openai/responses", content=sent, timeout=60, headers={
        "content-type": "application/json", "content-encoding": encoding})
    assert response.status_code == 200
    assert upstream["seen"][-1] == {"raw": sent, "encoding": encoding}  # untouched
    [call] = run.calls()
    assert call["body"]["model"] == "openai/gpt-oss-120b"
    assert len(call["body"]["returned"]) == 1  # read from inside the compressed request


def test_a_request_that_expands_too_far_is_recorded_as_sent(gateway, upstream, monkeypatch):
    from agentrust_runtime.model_gateway import app

    monkeypatch.setattr(app, "_DECODED_MAX", 100)
    url, run = gateway()
    sent = _compressed("zstd")
    assert httpx.post(url + "/openai/responses", content=sent, timeout=60, headers={
        "content-type": "application/json", "content-encoding": "zstd"}).status_code == 200
    assert upstream["seen"][-1]["raw"] == sent
    [call] = run.calls()
    assert "returned" not in call["body"]  # not read, but recorded, and passed on
    # Recorded as it was sent, not as far as it was expanded.
    assert call["body"]["request"] == Committer(run.commitment_key).bytes(sent)


def test_a_request_under_an_unknown_encoding_is_recorded_as_sent(gateway, upstream):
    """gzip over br: the gzip comes off, the br cannot: the request as it was sent."""
    import gzip

    url, run = gateway()
    sent = gzip.compress(b"bytes br made")
    httpx.post(url + "/openai/responses", content=sent, timeout=60, headers={
        "content-type": "application/json", "content-encoding": "br, gzip",
        "x-test-no-type": "1"})
    [call] = run.calls()
    assert call["body"]["request"] == Committer(run.commitment_key).bytes(sent)


def test_an_encoding_not_known_is_recorded_as_sent(gateway, upstream):
    url, run = gateway()
    response = httpx.post(url + "/openai/responses", content=b"\x00\x01opaque", timeout=60,
                          headers={"content-type": "application/json",
                                   "content-encoding": "br", "x-test-no-type": "1"})
    assert response.status_code == 200 and len(run.calls()) == 1


@pytest.mark.parametrize("accept", ["text/event-stream", "*/*"])
def test_a_stream_with_no_type_is_read_as_one_when_asked_for(gateway, accept):
    url, run = gateway()
    response = httpx.post(url + "/openai/responses", timeout=60, json=REQUEST, headers={
        "accept": accept, "x-test-no-type": "1"})
    streamed = accept == "text/event-stream"
    assert response.content == (STREAMED if streamed else BUFFERED)
    [call] = run.calls()
    assert call["body"]["model"] == "openai/gpt-oss-120b"
    assert call["body"]["usage"]["input_tokens"] == 129
    assert [t["tool"] for t in call["body"]["requested_tools"]] == ["get_weather"]


@pytest.mark.parametrize(("encoding", "value"), [
    ("", b"x"), ("identity", b"x"), ("gzip, zstd", None), ("x-gzip", None)])
def test_decoding(encoding, value):
    from agentrust_runtime.model_gateway.app import _decoded

    import gzip

    import zstandard

    plain = b'{"a": 1}'
    if value is not None:
        assert _decoded(value, encoding) == value
        return
    if encoding == "gzip, zstd":  # gzip first, then zstd: zstd comes off first
        body = zstandard.ZstdCompressor().compress(gzip.compress(plain))
    else:
        body = gzip.compress(plain)
    assert _decoded(body, encoding) == plain
    assert _decoded(b"not compressed", "gzip") == b"not compressed"


@pytest.mark.parametrize(("tail", "count"), [
    ([], 1), ([{"role": "user", "content": "and Rome?"}], 1),
    ([{"role": "assistant", "content": "Sunny."}, {"role": "user", "content": "Rome?"}], 0),
])
def test_results_are_those_after_the_models_last_item(tail, count):
    body = {"input": [{"role": "user", "content": "Paris?"},
                      {"type": "function_call", "call_id": "c1", "name": "w", "arguments": "{}"},
                      {"type": "function_call_output", "call_id": "c1", "output": "Sunny"},
                      *tail]}
    assert len(ResponsesAdapter().request_returned(json.dumps(body).encode())) == count
