"""The model gateway: bytes pass through unchanged, each call is one signed block,
and a call that cannot be recorded does not reach the agent."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

import anthropic
import httpx
import pytest
from agentrust_trace.edge import Committer, identifier

from agentrust_runtime.model_gateway.anthropic import MessagesAdapter
from agentrust_runtime.model_gateway.app import _fields, _split
from tests import fake_model
from tests.conftest import upstream_url
from tests.fake_model import TOOL_INPUT

HEADERS = {"x-api-key": "test-key", "anthropic-version": "2023-06-01"}


def _request(model: str, *, stream: bool = False) -> dict[str, Any]:
    body: dict[str, Any] = {
        "model": model, "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}],
    }
    if stream:
        body["stream"] = True
    return body


def _post(url: str, model: str, *, stream: bool = False, **headers: str) -> httpx.Response:
    content = json.dumps(_request(model, stream=stream)).encode()
    return httpx.post(
        url + "/v1/messages", content=content, headers={**HEADERS, **headers}, timeout=30
    )


def _commit(run, data: bytes) -> str:
    return Committer(run.commitment_key).bytes(data)


def _as_forwarded(model: str) -> bytes:
    """The upstream stream as the gateway forwards it: unchanged, except that a ping
    arriving while events are held goes ahead of them (it carries nothing)."""
    out: list[bytes] = []
    held: list[bytes] = []
    for raw in fake_model.stream_events(model):
        event = json.loads(_fields(raw)[1])
        holding = held or (event["type"] == "content_block_start"
                           and event["content_block"]["type"] == "tool_use")
        if event["type"] == "ping":
            out.append(raw)
        elif holding or event["type"] == "message_stop":
            held.append(raw)
        else:
            out.append(raw)
    return b"".join(out + held)


def _events(data: bytes) -> list[dict[str, Any]]:
    events, rest = _split(data)
    assert rest == b""
    return [json.loads(_fields(raw)[1]) for raw in events]


# ── Buffered calls ───────────────────────────────────────────────────────────


def test_a_buffered_call_passes_through_and_is_signed(gateway):
    url, run = gateway()
    response = _post(url, "fake-text")
    assert response.status_code == 200
    sent = fake_model.RECEIVED[-1][2]
    direct = httpx.post(upstream_url(url) + "/v1/messages", json=_request("fake-text"), timeout=30)
    assert response.content == direct.content
    assert sent == json.dumps(_request("fake-text")).encode()  # the request, unchanged
    [call] = run.calls()
    assert call["body"] == {
        "model": "fake-text",
        "request": _commit(run, sent),
        "response": _commit(run, response.content),
        "usage": {"input_tokens": 21, "output_tokens": 34},
        "status": 200,
        "error": False,
        "provider": "127.0.0.1",  # the upstream's host
    }
    assert run.verify() == {"classification": "verified", "codes": []}


def test_a_buffered_tool_request_commits_its_input(gateway):
    url, run = gateway()
    _post(url, "fake-two-tools")
    [call] = run.calls()
    committer = Committer(run.commitment_key)
    assert call["body"]["requested_tools"] == [
        {"tool": "get_weather", "args": committer.json(TOOL_INPUT)},
        {"tool": "get_time", "args": committer.json({"tz": "CET"})},
    ]


def test_tool_results_handed_back_are_committed_as_text(gateway):
    """Each tool_result in the last user turn, as the text cMCP commits for it."""
    url, run = gateway()
    body = _request("fake-text")
    body["messages"] = [
        {"role": "user", "content": "weather?"},
        {"role": "assistant",
         "content": [{"type": "tool_use", "id": "a", "name": "w", "input": {}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "a", "content": "sunny"},
            {"type": "tool_result", "tool_use_id": "b",
             "content": [{"type": "text", "text": "line 1"}, {"type": "text", "text": "line 2"}]},
            {"type": "text", "text": "and?"},
        ]},
    ]
    httpx.post(url + "/v1/messages", content=json.dumps(body).encode(), headers=HEADERS, timeout=30)
    [call] = run.calls()
    assert call["body"]["returned"] == [_commit(run, b"sunny"), _commit(run, b"line 1\nline 2")]
    _post(url, "fake-text")  # a turn that hands nothing back records none
    assert "returned" not in run.calls()[1]["body"]


def test_an_error_response_is_passed_on_and_recorded(gateway):
    url, run = gateway()
    response = _post(url, "fake-error")
    assert response.status_code == 400
    assert response.json()["error"]["type"] == "invalid_request_error"
    [call] = run.calls()
    assert call["body"]["model"] == "fake-error"  # from the request: the response names none
    assert "usage" not in call["body"] and "requested_tools" not in call["body"]
    assert call["body"]["response"] == _commit(run, response.content)
    assert (call["body"]["status"], call["body"]["error"]) == (400, True)


def test_a_buffered_call_that_cannot_be_recorded_is_a_502(gateway):
    def broken(_block):
        raise OSError("disk full")

    url, run = gateway(sink=broken)
    response = _post(url, "fake-tool")
    assert response.status_code == 502
    assert b"get_weather" not in response.content
    assert response.json()["error"]["message"] == "the model call could not be recorded"


# ── Streams ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("model", ["fake-text", "fake-tool", "fake-two-tools", "fake-server-tool"])
def test_a_stream_passes_through_byte_for_byte(gateway, model):
    url, run = gateway()
    response = _post(url, model, stream=True)
    upstream = b"".join(fake_model.stream_events(model))
    assert response.content == _as_forwarded(model)
    [call] = run.calls()
    assert call["body"]["response"] == _commit(run, upstream)
    assert call["body"]["usage"] == {"input_tokens": 21, "output_tokens": 34}
    assert (call["body"]["status"], call["body"]["error"]) == (200, False)
    assert run.verify()["classification"] == "verified"


def test_streamed_and_buffered_tool_input_commit_equally(gateway):
    url, run = gateway()
    _post(url, "fake-tool", stream=True)
    _post(url, "fake-tool")
    streamed, buffered = run.calls()
    assert streamed["body"]["requested_tools"] == buffered["body"]["requested_tools"]
    assert streamed["body"]["requested_tools"] == [
        {"tool": "get_weather", "args": Committer(run.commitment_key).json(TOOL_INPUT)}
    ]


def test_a_server_tool_is_recorded_but_not_held(gateway):
    url, run = gateway()
    _post(url, "fake-server-tool", stream=True)
    [call] = run.calls()
    tools = call["body"]["requested_tools"]
    assert [t["tool"] for t in tools] == ["web_search"]


def test_invalid_streamed_tool_input_commits_its_bytes(gateway):
    url, run = gateway()
    _post(url, "fake-eager-bad", stream=True)
    [call] = run.calls()
    raw = b'{"city": "Par'
    assert call["body"]["requested_tools"][0]["args"] == _commit(run, raw)


def test_an_input_without_canonical_form_is_still_committed(gateway):
    url, run = gateway()
    response = _post(url, "fake-big-int", stream=True)
    assert response.status_code == 200
    [call] = run.calls()
    assert call["body"]["requested_tools"][0]["args"].startswith("hmac-sha256:")


def test_tool_use_is_held_until_the_call_is_signed(gateway):
    """Text reaches the client while the model is still running; the tool request
    reaches it only after the block is on disk."""
    recording = threading.Event()
    release = threading.Event()

    def slow(_block):
        recording.set()
        assert release.wait(10)

    url, run = gateway(sink=slow)
    received = bytearray()

    def client():
        content = json.dumps(_request("fake-tool", stream=True)).encode()
        with httpx.stream("POST", url + "/v1/messages", content=content,
                          headers=HEADERS, timeout=30) as response:
            for chunk in response.iter_bytes():
                received.extend(chunk)

    reader = threading.Thread(target=client)
    reader.start()
    assert recording.wait(10)
    time.sleep(0.3)  # let anything already forwarded arrive
    before = bytes(received)
    release.set()
    reader.join(10)
    assert b'"text": "Let "' in before and b'"text": "me look."' in before
    assert b"tool_use" not in before and b"message_stop" not in before
    assert bytes(received) == _as_forwarded("fake-tool")


def test_text_only_stream_holds_only_message_stop(gateway):
    recording = threading.Event()
    release = threading.Event()

    def slow(_block):
        recording.set()
        assert release.wait(10)

    url, _ = gateway(sink=slow)
    received = bytearray()

    def client():
        content = json.dumps(_request("fake-text", stream=True)).encode()
        with httpx.stream("POST", url + "/v1/messages", content=content,
                          headers=HEADERS, timeout=30) as response:
            for chunk in response.iter_bytes():
                received.extend(chunk)

    reader = threading.Thread(target=client)
    reader.start()
    assert recording.wait(10)
    time.sleep(0.3)
    before = bytes(received)
    release.set()
    reader.join(10)
    upstream = fake_model.stream_events("fake-text")
    assert before == b"".join(upstream[:-1])  # everything but message_stop
    assert bytes(received) == b"".join(upstream)


def test_a_stream_that_cannot_be_recorded_ends_in_an_error(gateway):
    def broken(_block):
        raise OSError("disk full")

    url, _ = gateway(sink=broken)
    response = _post(url, "fake-tool", stream=True)
    events = _events(response.content)
    kinds = [e["type"] for e in events]
    assert "message_stop" not in kinds
    assert not any(e.get("content_block", {}).get("type") == "tool_use" for e in events)
    assert kinds[-1] == "error"
    assert events[-1]["error"]["message"] == "the model call could not be recorded"


def test_an_upstream_error_event_is_passed_on_and_recorded(gateway):
    url, run = gateway()
    response = _post(url, "fake-stream-error", stream=True)
    assert response.content == b"".join(fake_model.stream_events("fake-stream-error"))
    [call] = run.calls()
    assert call["body"]["model"] == "fake-stream-error"
    # The status was 200; the error came in the stream.
    assert (call["body"]["status"], call["body"]["error"]) == (200, True)


def test_a_client_that_leaves_mid_stream_still_leaves_a_record(gateway):
    url, run = gateway()
    content = json.dumps(_request("fake-tool", stream=True)).encode()
    headers = {**HEADERS, "x-fake-delay": "0.05"}
    with httpx.stream("POST", url + "/v1/messages", content=content,
                      headers=headers, timeout=30) as response:
        next(response.iter_bytes())
    deadline = time.monotonic() + 10
    while not run.calls() and time.monotonic() < deadline:
        time.sleep(0.05)
    [call] = run.calls()
    assert call["body"]["model"] == "fake-tool"
    full = b"".join(fake_model.stream_events("fake-tool"))
    assert call["body"]["response"] != _commit(run, full)  # only what had arrived
    assert run.verify()["classification"] == "verified"


# ── Everything else ──────────────────────────────────────────────────────────


def test_other_paths_pass_through_unrecorded(gateway):
    url, run = gateway()
    response = httpx.post(url + "/v1/messages/count_tokens", json=_request("fake-text"),
                          headers=HEADERS, timeout=30)
    assert response.json() == {"input_tokens": 21}
    assert run.calls() == []


def test_headers_reach_the_upstream_and_hop_headers_do_not(gateway):
    url, _ = gateway()
    _post(url, "fake-text", **{"anthropic-beta": "x-1", "te": "trailers"})
    _, headers, _ = fake_model.RECEIVED[-1]
    assert headers["x-api-key"] == "test-key"
    assert headers["anthropic-beta"] == "x-1"
    assert "te" not in headers


def test_the_clients_accept_encoding_is_not_forwarded(gateway):
    """The gateway must read what comes back, so it asks only for encodings httpx
    decodes, whatever the client accepts."""
    url, run = gateway()
    _post(url, "fake-text", **{"accept-encoding": "x-unknown-coding"})
    _, headers, _ = fake_model.RECEIVED[-1]
    assert "x-unknown-coding" not in headers.get("accept-encoding", "")
    assert len(run.calls()) == 1


def test_the_query_string_is_kept(gateway):
    url, run = gateway()
    content = json.dumps(_request("fake-text")).encode()
    httpx.post(url + "/v1/messages?beta=true", content=content, headers=HEADERS, timeout=30)
    assert len(run.calls()) == 1


def test_a_model_name_that_is_not_an_identifier_is_hashed(gateway):
    url, run = gateway()
    _post(url, "fake model é")
    [call] = run.calls()
    assert call["body"]["model"] == identifier("fake model é")[0]
    assert call["provenance"] == {"/body/model": "derived"}
    assert run.verify()["classification"] == "verified"


@pytest.mark.parametrize("stream", [False, True])
def test_a_tool_name_that_is_not_an_identifier_is_hashed(gateway, stream):
    url, run = gateway()
    _post(url, "fake-odd-tool", stream=stream)
    [call] = run.calls()
    assert call["body"]["requested_tools"][0]["tool"] == identifier("météo du jour")[0]
    assert call["provenance"] == {"/body/requested_tools/0/tool": "derived"}
    assert run.verify()["classification"] == "verified"


def test_heartbeats_and_many_calls_keep_one_chain(gateway):
    url, run = gateway(every=3)
    for _ in range(7):
        _post(url, "fake-text", stream=True)
    assert len(run.calls()) == 7
    assert [b["kind"] for b in run.blocks].count("heartbeat") == 2
    assert [b["seq"] for b in run.blocks] == list(range(len(run.blocks)))
    assert run.verify()["classification"] == "verified"


def test_concurrent_calls_share_one_chain(gateway):
    url, run = gateway()
    threads = [
        threading.Thread(target=_post, args=(url, m), kwargs={"stream": s})
        for m in ("fake-text", "fake-tool") for s in (True, False) for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(run.calls()) == 16
    assert run.verify()["classification"] == "verified"


def test_upstream_unavailable_is_a_502(tmp_path):
    from agentrust_runtime.model_gateway.app import create_app
    from tests.conftest import Run, serve

    run = Run(tmp_path)
    url, stop = serve(create_app(run.edge, "http://127.0.0.1:9"))
    try:
        response = _post(url, "fake-text")
    finally:
        stop()
    assert response.status_code == 502
    assert run.calls() == []


# ── The official SDK, as an agent would use it ───────────────────────────────


def _sdk(url: str) -> anthropic.Anthropic:
    return anthropic.Anthropic(base_url=url, api_key="test-key", max_retries=0)


def test_the_sdk_works_through_the_gateway(gateway):
    url, run = gateway()
    client = _sdk(url)
    message = client.messages.create(**_request("fake-tool"))
    assert message.content[1].input == TOOL_INPUT
    with client.messages.stream(**_request("fake-tool")) as stream:
        final = stream.get_final_message()
    assert final.content[1].name == "get_weather" and final.content[1].input == TOOL_INPUT
    assert final.stop_reason == "tool_use"
    assert len(run.calls()) == 2
    assert run.verify()["classification"] == "verified"


def test_the_sdk_raises_when_the_call_cannot_be_recorded(gateway):
    def broken(_block):
        raise OSError("disk full")

    url, _ = gateway(sink=broken)
    client = _sdk(url)
    with pytest.raises(anthropic.APIError):
        with client.messages.stream(**_request("fake-tool")) as stream:
            stream.get_final_message()
    with pytest.raises(anthropic.APIStatusError):
        client.messages.create(**_request("fake-tool"))


def test_the_sdk_does_not_retry_an_unrecorded_call(gateway):
    """Each retry would be another billed model call failing the same way."""
    def broken(_block):
        raise OSError("disk full")

    url, _ = gateway(sink=broken)
    before = len(fake_model.RECEIVED)
    client = anthropic.Anthropic(base_url=url, api_key="test-key", max_retries=2)
    with pytest.raises(anthropic.APIStatusError):
        client.messages.create(**_request("fake-tool"))
    assert len(fake_model.RECEIVED) - before == 1


# ── Pieces ───────────────────────────────────────────────────────────────────


def test_split_handles_every_line_ending_and_partial_events():
    data = b"event: a\ndata: 1\n\nevent: b\r\ndata: 2\r\n\r\nevent: c\rdata: 3\r\rdata: 4"
    events, rest = _split(data)
    assert [_fields(e) for e in events] == [("a", b"1"), ("b", b"2"), ("c", b"3")]
    assert rest == b"data: 4"


def test_fields_joins_data_lines_and_ignores_comments():
    assert _fields(b": comment\nevent:x\ndata: a\ndata:b\nid: 7\n\n") == ("x", b"a\nb")


def test_the_adapter_ignores_what_it_cannot_read():
    adapter = MessagesAdapter()
    assert adapter.request_model(b"not json") is None
    assert adapter.request_model(b'{"model": 3}') is None
    seen = adapter.response(b'{"type": "message", "content": "x", "usage": {"input_tokens": true}}')
    assert seen.tools == [] and seen.input_tokens is None
    stream = adapter.stream()
    assert stream.event("x", b"[" * 100_000) == "forward"
    assert stream.event(None, b'{"type": "ping"}') == "now"


def test_shutdown_writes_a_last_heartbeat(tmp_path, upstream):
    from agentrust_runtime.model_gateway.app import create_app
    from tests.conftest import Run, serve

    run = Run(tmp_path)
    url, stop = serve(create_app(run.edge, upstream))
    _post(url, "fake-text")
    stop()
    assert [b["kind"] for b in run.blocks] == ["model_call", "heartbeat"]
    assert run.verify()["classification"] == "verified"
