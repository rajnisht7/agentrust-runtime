"""OpenAI Chat Completions through the gateway, and routing by provider."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import anthropic
import httpx
import openai
import pytest
from agentrust_trace.edge import Committer

from agentrust_runtime.model_gateway.app import (
    _route,
    create_app,
    parse_upstreams,
)
from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter
from tests import fake_model, fake_openai
from tests.conftest import Run, serve
from tests.fake_openai import ARGS

MESSAGES = [{"role": "user", "content": "hi"}]
WEATHER_TOOL = {"name": "get_weather", "parameters": {"type": "object"}}
TOOLS = [{"type": "function", "function": WEATHER_TOOL}]


@pytest.fixture
def both(upstream: str, openai_upstream: str, tmp_path: Any) -> Iterator[Callable[..., Any]]:
    """A gateway with an upstream per provider (or as given); returns (url, run)."""
    stops = []

    def make(upstreams: Any = None, **run_options: Any) -> tuple[str, Run]:
        run = Run(tmp_path, **run_options)
        upstreams = upstreams or {"anthropic": upstream, "openai": openai_upstream + "/v1"}
        url, stop = serve(create_app(run.edge, upstreams))
        stops.append(stop)
        return url, run

    yield make
    for stop in stops:
        stop()


def _client(base: str, **options: Any) -> openai.OpenAI:
    return openai.OpenAI(base_url=base, api_key="test-key", max_retries=0, **options)


def _commit(run: Run, data: bytes) -> str:
    return Committer(run.commitment_key).bytes(data)


# ── Chat Completions ─────────────────────────────────────────────────────────


def test_a_buffered_call_passes_through_and_is_signed(both, openai_upstream):
    url, run = both()
    response = httpx.post(url + "/openai/chat/completions", json={"model": "gpt-text",
                          "messages": MESSAGES}, headers={"authorization": "Bearer k"}, timeout=30)
    path, headers, sent = fake_openai.RECEIVED[-1]
    assert path == "/v1/chat/completions" and headers["authorization"] == "Bearer k"
    direct = httpx.post(openai_upstream + "/v1/chat/completions",
                        json={"model": "gpt-text", "messages": MESSAGES}, timeout=30)
    assert response.content == direct.content
    [call] = run.calls()
    assert call["body"] == {
        "model": "gpt-text",
        "request": _commit(run, sent),
        "response": _commit(run, response.content),
        "usage": {"input_tokens": 17, "output_tokens": 29},
        "status": 200,
        "error": False,
        "provider": "127.0.0.1",  # the upstream's host
    }
    assert run.verify() == {"classification": "verified", "codes": []}


@pytest.mark.parametrize("stream", [False, True])
def test_tool_calls_commit_equally_streamed_or_not(both, stream):
    url, run = both()
    client = _client(url + "/openai")
    if stream:
        chunks = list(client.chat.completions.create(
            model="gpt-two-tools", messages=MESSAGES, tools=TOOLS, stream=True))
        assert chunks[-1].choices[0].finish_reason == "tool_calls"
    else:
        done = client.chat.completions.create(model="gpt-two-tools", messages=MESSAGES, tools=TOOLS)
        assert json.loads(done.choices[0].message.tool_calls[0].function.arguments) == ARGS
    [call] = run.calls()
    committer = Committer(run.commitment_key)
    assert call["body"]["requested_tools"] == [
        {"tool": "get_weather", "args": committer.json(ARGS)},
        {"tool": "get_time", "args": committer.json({"tz": "CET"})},
    ]


def test_tool_messages_handed_back_are_committed_as_text(both):
    url, run = both()
    messages = [
        {"role": "user", "content": "weather?"},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "a", "type": "function", "function": {"name": "w", "arguments": "{}"}},
            {"id": "b", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "a", "content": "sunny"},
        {"role": "tool", "tool_call_id": "b", "content": [{"type": "text", "text": "noon"}]},
    ]
    _client(url + "/openai").chat.completions.create(model="gpt-text", messages=messages)
    [call] = run.calls()
    committer = Committer(run.commitment_key)
    assert call["body"]["returned"] == [committer.bytes(b"sunny"), committer.bytes(b"noon")]


def test_a_stream_passes_through_byte_for_byte_and_usage_is_read(both):
    url, run = both()
    params = {"model": "gpt-tool", "messages": MESSAGES, "stream": True,
              "stream_options": {"include_usage": True}}
    got = httpx.post(url + "/openai/chat/completions", json=params, timeout=30)
    assert got.content == b"".join(fake_openai.stream_chunks("gpt-tool", params))
    [call] = run.calls()
    assert call["body"]["usage"] == {"input_tokens": 17, "output_tokens": 29}
    assert call["body"]["response"] == _commit(run, got.content)


@pytest.fixture
def slow(both):
    """A gateway whose recorder waits for the test, and _while_recording for it."""
    events: dict[str, threading.Event] = {}

    def sink(_block: dict[str, Any]) -> None:
        events["recording"].set()
        assert events["release"].wait(10)

    url, _ = both(sink=sink)

    def watch(model: str) -> tuple[bytes, bytes]:
        events["recording"], events["release"] = threading.Event(), threading.Event()
        return _while_recording_with(url, model, events)

    return watch


def _while_recording_with(url: str, model: str,
                          events: dict[str, threading.Event]) -> tuple[bytes, bytes]:
    received = bytearray()
    params = {"model": model, "messages": MESSAGES, "stream": True}

    def client() -> None:
        with httpx.stream("POST", url + "/openai/chat/completions", json=params,
                          timeout=30) as got:
            for chunk in got.iter_bytes():
                received.extend(chunk)

    reader = threading.Thread(target=client)
    reader.start()
    assert events["recording"].wait(10)
    time.sleep(0.3)  # let anything already forwarded arrive
    before = bytes(received)
    events["release"].set()
    reader.join(10)
    return before, bytes(received)


def test_text_streams_live_and_a_tool_call_waits_for_its_block(slow):
    before, after = slow("gpt-tool")
    upstream = fake_openai.stream_chunks("gpt-tool")
    first_tool = next(i for i, c in enumerate(upstream) if b'"tool_calls"' in c)
    assert before == b"".join(upstream[:first_tool])  # the text, nothing after
    assert after == b"".join(upstream)


def test_text_only_holds_only_done(slow):
    before, after = slow("gpt-text")
    upstream = fake_openai.stream_chunks("gpt-text")
    assert upstream[-1] == b"data: [DONE]\n\n"
    assert before == b"".join(upstream[:-1]) and after == b"".join(upstream)


def test_invalid_arguments_commit_their_bytes(both):
    url, run = both()
    _client(url + "/openai").chat.completions.create(model="gpt-bad-args", messages=MESSAGES)
    [call] = run.calls()
    assert call["body"]["requested_tools"] == [
        {"tool": "get_weather", "args": _commit(run, b'{"city": "Par')}]


def test_the_legacy_function_call_is_recorded(both):
    url, run = both()
    for stream in (False, True):
        httpx.post(url + "/openai/chat/completions", timeout=30,
                   json={"model": "gpt-legacy", "messages": MESSAGES, "stream": stream})
    committer = Committer(run.commitment_key)
    assert [c["body"]["requested_tools"] for c in run.calls()] == [
        [{"tool": "get_weather", "args": committer.json(ARGS)}]] * 2


def test_an_error_is_passed_on_and_recorded(both):
    url, run = both()
    with pytest.raises(openai.BadRequestError):
        _client(url + "/openai").chat.completions.create(model="gpt-error", messages=MESSAGES)
    [call] = run.calls()
    assert call["body"]["model"] == "gpt-error"  # from the request
    assert "usage" not in call["body"] and "requested_tools" not in call["body"]
    assert (call["body"]["status"], call["body"]["error"]) == (400, True)


def test_an_unrecorded_call_fails_and_is_not_retried(both):
    def broken(_block):
        raise OSError("disk full")

    url, _ = both(sink=broken)
    before = len(fake_openai.RECEIVED)
    client = _client(url + "/openai").with_options(max_retries=2)
    with pytest.raises(openai.APIStatusError):
        client.chat.completions.create(model="gpt-tool", messages=MESSAGES)
    assert len(fake_openai.RECEIVED) - before == 1
    with pytest.raises(openai.APIError):
        list(client.chat.completions.create(model="gpt-tool", messages=MESSAGES, stream=True))


def test_other_openai_paths_pass_through_unrecorded(both):
    url, run = both()
    assert [m.id for m in _client(url + "/openai").models.list()] == ["gpt-text"]
    assert fake_openai.RECEIVED[-1][0] == "/v1/models"
    assert run.calls() == []


# ── Routing ──────────────────────────────────────────────────────────────────


def test_both_providers_share_one_chain(both):
    url, run = both()
    anthropic.Anthropic(base_url=url + "/anthropic", api_key="k", max_retries=0).messages.create(
        model="fake-tool", max_tokens=64, messages=MESSAGES)
    assert fake_model.RECEIVED[-1][0] == "/v1/messages"
    _client(url + "/openai").chat.completions.create(model="gpt-tool", messages=MESSAGES)
    assert [c["body"]["model"] for c in run.calls()] == ["fake-tool", "gpt-tool"]
    assert run.verify()["classification"] == "verified"


def test_a_bare_upstream_records_either_format_by_path(both, openai_upstream):
    """An OpenAI-compatible server under a prefix (OpenRouter's /api/v1)."""
    url, run = both(openai_upstream)
    _client(url + "/api/v1").chat.completions.create(model="gpt-tool", messages=MESSAGES)
    assert fake_openai.RECEIVED[-1][0] == "/api/v1/chat/completions"
    assert run.calls()[0]["body"]["model"] == "gpt-tool"


def test_a_provider_without_an_upstream_is_a_404(both, upstream):
    url, run = both({"anthropic": upstream})
    got = httpx.post(url + "/v1/chat/completions", json={"model": "gpt-text"}, timeout=30)
    assert got.status_code == 404 and run.calls() == []
    assert httpx.post(url + "/openai/chat/completions", timeout=30).status_code == 404


def test_a_named_prefix_wins_over_the_bare_upstream(both, upstream, openai_upstream):
    url, run = both({"*": upstream, "openai": openai_upstream + "/v1"})
    _client(url + "/openai").chat.completions.create(model="gpt-text", messages=MESSAGES)
    assert fake_openai.RECEIVED[-1][0] == "/v1/chat/completions"
    assert [c["body"]["model"] for c in run.calls()] == ["gpt-text"]


def test_a_path_that_only_starts_with_a_name_is_not_under_its_prefix():
    routes = {"*": "http://bare", "openai": "http://o/v1"}
    base, path, adapter = _route(routes, "POST", "/openaiX/v1/messages")
    assert (base, path, adapter.name) == ("http://bare", "/openaiX/v1/messages", "anthropic")
    base, path, adapter = _route(routes, "POST", "/openai")
    assert (base, path, adapter) == ("http://o/v1", "/", None)


def test_the_format_comes_from_the_path_not_the_provider():
    """Anthropic's OpenAI-compatible endpoint is recorded as Chat Completions."""
    routes = {"anthropic": "https://api.anthropic.com"}
    _, path, adapter = _route(routes, "POST", "/anthropic/v1/chat/completions")
    assert (path, adapter.name) == ("/v1/chat/completions", "openai")


def test_only_post_is_recorded(both):
    url, run = both()
    httpx.get(url + "/openai/chat/completions", timeout=30)
    assert run.calls() == []


@pytest.mark.parametrize(
    "values, expected",
    [
        (["https://api.anthropic.com/"], {"*": "https://api.anthropic.com"}),
        (["anthropic=https://a", "openai=http://o/v1"],
         {"anthropic": "https://a", "openai": "http://o/v1"}),
        (["http://h/x?a=b"], {"*": "http://h/x?a=b"}),
    ],
)
def test_parse_upstreams(values, expected):
    assert parse_upstreams(values) == expected


@pytest.mark.parametrize(
    "values, message",
    [
        ([], "no upstream"),
        (["gemini=https://g"], "unknown provider"),
        (["openai=https://a", "openai=https://b"], "two upstreams for openai"),
        (["https://a", "https://b"], "two upstreams for the bare URL"),
        (["openai=ftp://a"], "must be an http"),
        (["api.openai.com"], "must be an http"),
    ],
)
def test_bad_upstreams_are_refused(values, message):
    with pytest.raises(ValueError, match=message):
        parse_upstreams(values)


def test_the_adapter_ignores_what_it_cannot_read():
    adapter = ChatCompletionsAdapter()
    for body in (b"", b"[]", b'{"object": "list"}', b'{"object": "chat.completion", "choices": 3}',
                 b'{"object": "chat.completion", "choices": [{"message": {"tool_calls": [1]}}]}'):
        assert adapter.response(body).tools == []
    stream = adapter.stream()
    assert stream.event(None, b"not json") == "forward"
    assert stream.event(None, b'{"choices": [{"delta": {"tool_calls": [{"index": 0}]}}]}') == "hold"
    assert stream.finish().tools == []  # a call that never got a name
    assert adapter.request_model(b'{"model": 3}') is None


def test_an_error_chunk_in_a_stream_marks_the_call_an_error():
    from agentrust_runtime.model_gateway.openai import ChatCompletionsAdapter

    stream = ChatCompletionsAdapter().stream()
    stream.event(None, b'{"model": "gpt-text", "choices": []}')
    assert stream.finish().error is False
    stream.event(None, b'{"error": {"message": "overloaded"}}')
    assert stream.finish().error is True
