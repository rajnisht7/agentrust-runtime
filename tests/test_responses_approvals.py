"""Approvals over the OpenAI Responses API: each action held for a person;
a denial handed back so the model goes on; other ways explored. The upstream
is scripted here (a plain function call, or Codex on ChatGPT's backend: a custom
``exec`` call, ``store: false``, encrypted reasoning, extra ``metadata``, and
only streamed requests answered)."""

from __future__ import annotations

import gzip
import json
import pathlib
from collections.abc import Iterator
from typing import Any

import httpx
import openai
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from agentrust_trace.behavior import block_digest
from agentrust_trace.edge import Committer

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.approvals import Gate, Rules
from agentrust_runtime.model_gateway.responses import ResponsesAdapter
from tests.conftest import Run, serve
from tests.test_approvals import answering

DENIED = "Not approved: get_weather (the person approving this run's actions denied it)."
EXEC_DENIED = "Not approved: exec (the person approving this run's actions denied it)."
WAYS = [{"title": "Use the forecast", "plan": "1. Call get_forecast for Paris.",
         "tools": ["get_forecast"]},
        {"title": "Ask the user", "plan": "1. Ask which city.", "tools": []}]
EXTRA = {"metadata": {"turn_id": "t1"}, "internal_chat_message_metadata_passthrough": {}}
TOOLS = [{"type": "function", "name": "get_weather", "description": "Weather for a city",
          "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}]


def _message(text: str, ident: str, **more: Any) -> dict[str, Any]:
    return {"type": "message", "id": ident, "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}], **more}


def _reply(n: int, output: list[dict[str, Any]], model: str) -> dict[str, Any]:
    return {"id": f"resp_{n}", "object": "response", "status": "completed", "model": model,
            "output": output, "usage": {"input_tokens": 10 * n, "output_tokens": n,
                                        "total_tokens": 11 * n}}


def _sse(reply: dict[str, Any]) -> bytes:
    """*reply* as the API streams it (written here, apart from the gateway's code)."""
    events: list[dict[str, Any]] = [{"type": "response.created",
                                     "response": {**reply, "status": "in_progress",
                                                  "output": []}}]
    for i, item in enumerate(reply["output"]):
        start = {**item, "status": "in_progress"}
        if item["type"] == "message":
            start["content"] = []
        if item["type"] == "function_call":
            start["arguments"] = ""
        if item["type"] == "custom_tool_call":
            start["input"] = ""
        events.append({"type": "response.output_item.added", "output_index": i, "item": start})
        on = {"item_id": item.get("id", ""), "output_index": i}
        if item["type"] == "message":
            for k, part in enumerate(item["content"]):
                at = {**on, "content_index": k}
                events += [{"type": "response.content_part.added", **at,
                            "part": {**part, "text": ""}},
                           {"type": "response.output_text.delta", **at, "delta": part["text"]},
                           {"type": "response.output_text.done", **at, "text": part["text"]},
                           {"type": "response.content_part.done", **at, "part": part}]
        if item["type"] == "function_call":
            events += [{"type": "response.function_call_arguments.delta", **on,
                        "delta": item["arguments"]},
                       {"type": "response.function_call_arguments.done", **on,
                        "arguments": item["arguments"]}]
        if item["type"] == "custom_tool_call":
            events += [{"type": "response.custom_tool_call_input.delta", **on,
                        "delta": item["input"]},
                       {"type": "response.custom_tool_call_input.done", **on,
                        "input": item["input"]}]
        events.append({"type": "response.output_item.done", "output_index": i, "item": item})
    events.append({"type": "response.completed", "response": reply})
    return b"".join(
        f"event: {e['type']}\ndata: {json.dumps({**e, 'sequence_number': n})}\n\n".encode()
        for n, e in enumerate(events))


def _answer(body: dict[str, Any], n: int) -> dict[str, Any]:
    """What the scripted model says to *body*, the *n*-th request."""
    model = body["model"]
    codex = model == "codex-model"
    tools = [t.get("name") for t in body.get("tools", [])]
    if "agentrust_propose_paths" in tools:
        return _reply(n, [{"type": "function_call", "id": f"fc_{n}", "call_id": "call_ways",
                           "name": "agentrust_propose_paths", "status": "completed",
                           "arguments": json.dumps({"paths": WAYS})}], model)
    items = body["input"] if isinstance(body["input"], list) else []
    handed = [i["output"] for i in items if isinstance(i, dict)
              and i.get("type") in ("function_call_output", "custom_tool_call_output")]
    if handed:
        note = [i["content"] for i in items[-1:] if i.get("role") == "user"]
        return _reply(n, [_message(" | ".join(["Going on without it.", *handed, *note]),
                                   f"msg_{n}")], model)
    if codex:
        return _reply(n, [
            {"type": "reasoning", "id": f"rs_{n}", "summary": [], "content": [],
             "encrypted_content": "gAAAA-secret", **EXTRA},
            _message("I'll list the files.", f"msg_{n}", phase="commentary", **EXTRA),
            {"type": "custom_tool_call", "id": f"ctc_{n}", "call_id": "call_exec",
             "name": "exec", "input": 'tools.exec_command({cmd:"ls"})', "status": "completed",
             **EXTRA}], model)
    output = [_message("Let me look.", f"msg_{n}"),
              {"type": "function_call", "id": f"fc_{n}", "call_id": "call_1",
               "name": "get_weather", "arguments": '{"city":"Paris"}', "status": "completed"}]
    if model == "two-tools":
        output.append({"type": "function_call", "id": f"fc_{n}b", "call_id": "call_2",
                       "name": "get_time", "arguments": '{"city":"Paris"}',
                       "status": "completed"})
    if model == "shell":
        output = [{"type": "local_shell_call", "id": f"lsc_{n}", "call_id": "call_sh",
                   "action": {"type": "exec", "command": ["ls"]}, "status": "completed"}]
    return _reply(n, output, model)


@pytest.fixture
def served() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """The scripted upstream's URL, and each request it received, in order."""
    received: list[dict[str, Any]] = []

    async def responses(request: Request) -> Response:
        raw = await request.body()
        if request.headers.get("content-encoding") == "gzip":
            raw = gzip.decompress(raw)  # as a server does: what it says it is, or it fails
        body = json.loads(raw)
        received.append(body)
        if body["model"] == "codex-model" and not body.get("stream"):
            # As ChatGPT's Codex backend answers a request not streamed.
            return JSONResponse({"detail": "Stream must be set to true"}, status_code=400)
        if body["model"] == "fails-later" and len(received) > 1:
            return JSONResponse({"error": {"message": "overloaded"}}, status_code=500)
        reply = _answer(body, len(received))
        if body.get("stream"):
            return Response(_sse(reply), media_type="text/event-stream")
        return JSONResponse(reply)

    url, stop = serve(Starlette(routes=[Route("/v1/responses", responses, methods=["POST"])]))
    yield url, received
    stop()


@pytest.fixture
def upstream(served: tuple[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    return served[1]


@pytest.fixture
def gated(served: tuple[str, list[dict[str, Any]]], tmp_path: pathlib.Path) -> Iterator[Any]:
    url = served[0]
    stops = []

    def make(**rules: Any) -> tuple[str, Run, pathlib.Path]:
        run = Run(tmp_path)
        path = tmp_path / f"approvals-{len(stops)}.jsonl"
        asks.create(path)
        gate = Gate(Rules(**{"timeout_seconds": 30, **rules}), path, run.edge)
        gateway, stop = serve(create_app(run.edge, {"openai": url + "/v1"}, gate=gate))
        stops.append(stop)
        return gateway, run, path

    yield make
    for stop in stops:
        stop()


def _client(url: str) -> openai.OpenAI:
    return openai.OpenAI(base_url=url + "/openai", api_key="k", max_retries=0)


def _create(url: str, stream: bool, **params: Any) -> Any:
    params = {"model": "weather", "input": "Weather in Paris?", "tools": TOOLS, **params}
    if stream:
        with _client(url).responses.stream(**params) as events:
            return events.get_final_response()
    return _client(url).responses.create(**params)


def _texts(reply: Any) -> list[str]:
    return [part.text for item in reply.output if item.type == "message"
            for part in item.content]


def _events(raw: bytes) -> list[dict[str, Any]]:
    out = []
    for block in raw.split(b"\n\n"):
        data = [line[5:].strip() for line in block.split(b"\n") if line.startswith(b"data:")]
        if data:
            out.append(json.loads(b"".join(data)))
    return out


def _approvals(run: Run) -> list[dict[str, Any]]:
    return [b for b in run.blocks if b["kind"] == "approval"]


@pytest.mark.parametrize("stream", [False, True])
def test_an_approved_action_reaches_the_agent_as_the_model_asked(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (True, None))
    reply = _create(url, stream)
    [call] = [item for item in reply.output if item.type == "function_call"]
    assert (call.name, call.call_id, call.arguments) == ("get_weather", "call_1",
                                                         '{"city":"Paris"}')
    assert len(upstream) == 1  # no call of the gateway's own
    [approval] = _approvals(run)
    assert approval["body"]["decision"] == "approved"
    assert run.verify()["classification"] == "verified"


@pytest.mark.parametrize("stream", [False, True])
def test_a_denied_action_is_handed_back_and_the_model_goes_on(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (False, None))
    reply = _create(url, stream)
    # The agent gets the model's text, the denial in place of the call, and the
    # model going on: no call left to run.
    assert _texts(reply) == ["Let me look.", DENIED, f"Going on without it. | {DENIED}"]
    assert [item.type for item in reply.output] == ["message"] * 3
    assert reply.id == "resp_1"  # as it began (an SDK refuses a stream whose id changes)
    assert reply.usage.input_tokens == 20
    first, after = run.calls()
    assert after["body"]["continues"] == block_digest(first)
    assert after["parents"] == [block_digest(a) for a in _approvals(run)]
    # What the gateway sent to go on: the request, the reply, the denial as the
    # call's result; streamed as the agent's was.
    asked = upstream[1]
    assert asked.get("stream", False) is stream
    assert asked["input"] == [
        {"role": "user", "content": "Weather in Paris?"},
        _message("Let me look.", "msg_1"),
        {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "get_weather",
         "arguments": '{"city":"Paris"}', "status": "completed"},
        {"type": "function_call_output", "call_id": "call_1", "output": DENIED}]
    assert run.verify()["classification"] == "verified"


def test_codex_on_chatgpts_backend_goes_on_after_a_denial(gated, upstream):
    """Streamed only, store false: the reply's items go back without the
    backend's extras, its encrypted reasoning kept; the agent's stream is one
    stream, numbered in order, that ends once."""
    url, run, path = gated()
    answering(path, (False, None))
    request = {"model": "codex-model", "stream": True, "store": False,
               "include": ["reasoning.encrypted_content"],
               "input": [{"type": "message", "role": "user",
                          "content": [{"type": "input_text", "text": "ls"}]}]}
    raw = httpx.post(url + "/openai/responses", json=request, timeout=60,
                     headers={"accept": "text/event-stream"}).content
    events = _events(raw)
    numbers = [e["sequence_number"] for e in events]
    assert numbers == list(range(numbers[0], numbers[0] + len(numbers)))
    ends = [e for e in events if e["type"] == "response.completed"]
    assert len(ends) == 1 and events[-1] is ends[0]
    output = ends[0]["response"]["output"]
    assert [i["type"] for i in output] == ["reasoning", "message", "message", "message"]
    assert output[2]["content"][0]["text"] == EXEC_DENIED
    done = [e["item"] for e in events if e["type"] == "response.output_item.done"]
    assert [i["type"] for i in done] == ["reasoning", "message", "message", "message"]
    assert not [e for e in events if "custom_tool_call" in e["type"]
                or e.get("item", {}).get("type") == "custom_tool_call"]
    assert ends[0]["response"]["id"] == "resp_1"
    asked = upstream[1]
    assert asked["stream"] is True and asked["store"] is False
    reasoning, message, call, result = asked["input"][1:]
    assert reasoning == {"type": "reasoning", "id": "rs_1", "summary": [],
                         "encrypted_content": "gAAAA-secret"}
    assert "metadata" not in message and message["phase"] == "commentary"
    assert call == {"type": "custom_tool_call", "id": "ctc_1", "call_id": "call_exec",
                    "name": "exec", "input": 'tools.exec_command({cmd:"ls"})',
                    "status": "completed"}
    assert result == {"type": "custom_tool_call_output", "call_id": "call_exec",
                      "output": EXEC_DENIED}
    assert run.verify()["classification"] == "verified"


def test_reasoning_kept_nowhere_is_not_sent_back():
    adapter = ResponsesAdapter()
    reply = _answer({"model": "codex-model", "input": "ls"}, 1)
    del reply["output"][0]["encrypted_content"]
    request = json.dumps({"model": "codex-model", "store": False, "input": "ls"}).encode()
    sent = json.loads(adapter.continuation(request, reply, {0: EXEC_DENIED}) or b"")
    assert [i.get("type") for i in sent["input"][1:]] == [
        "message", "custom_tool_call", "custom_tool_call_output"]
    stored = json.dumps({"model": "codex-model", "input": "ls"}).encode()
    kept = json.loads(adapter.continuation(stored, reply, {0: EXEC_DENIED}) or b"")
    assert kept["input"][1]["type"] == "reasoning"  # stored upstream: found by its id


@pytest.mark.parametrize("stream", [False, True])
def test_a_conversation_kept_upstream_goes_on_from_where_it_stands(gated, upstream, stream):
    """The agent goes on from the id it saw; upstream, that reply still has the
    denied call: the gateway points it at the reply that answered it."""
    url, run, path = gated()
    answering(path, (False, None), (True, None))  # then the next turn's ask
    reply = _create(url, stream, previous_response_id="resp_0")
    assert upstream[1]["previous_response_id"] == "resp_0"  # going on keeps its place
    assert upstream[1]["input"][0] == {"role": "user", "content": "Weather in Paris?"}
    _create(url, stream, previous_response_id=reply.id, input="And Rome?")
    assert upstream[2]["previous_response_id"] == "resp_2"  # where the denial was answered
    assert upstream[2]["input"] == [{"role": "user", "content": "And Rome?"}]
    [*_, sent] = run.calls()
    assert sent["body"]["request"] == Committer(run.commitment_key).bytes(
        json.dumps(upstream[2], ensure_ascii=False, separators=(",", ":")).encode())
    assert run.verify()["classification"] == "verified"


@pytest.mark.parametrize("stream", [False, True])
def test_a_denial_never_sent_upstream_is_added_when_the_agent_goes_on(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (True, None), (False, None))
    reply = _create(url, stream, model="two-tools")
    time_denied = "Not approved: get_time (the person approving this run's actions denied it)."
    ran = {"type": "function_call_output", "call_id": "call_1", "output": "Sunny"}
    _create(url, stream, model="two-tools", previous_response_id=reply.id, input=[ran])
    assert upstream[1]["previous_response_id"] == "resp_1"
    assert upstream[1]["input"] == [
        {"type": "function_call_output", "call_id": "call_2", "output": time_denied}, ran]


def test_a_compressed_request_set_straight_goes_on_as_plain_json(gated, upstream):
    url, run, path = gated()
    answering(path, (False, None), (True, None))  # then the next turn's ask
    reply = _create(url, False)
    going_on = {"model": "weather", "previous_response_id": reply.id, "input": "And Rome?"}
    response = httpx.post(url + "/openai/responses", content=gzip.compress(
        json.dumps(going_on).encode()), timeout=60, headers={
        "content-type": "application/json", "content-encoding": "gzip"})
    assert response.status_code == 200
    assert upstream[2]["previous_response_id"] == "resp_2"


def test_a_conversation_kept_nowhere_is_sent_as_it_is(gated, upstream):
    url, run, path = gated()
    answering(path, (False, None), (True, None))  # then the next turn's ask
    reply = _create(url, False, store=False)
    _create(url, False, store=False, previous_response_id=reply.id, input="And Rome?")
    assert upstream[2]["previous_response_id"] == "resp_1"
    assert upstream[2]["input"] == "And Rome?"


@pytest.mark.parametrize("stream", [False, True])
def test_one_of_two_actions_denied_ends_the_turn_with_the_approved_one(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (True, None), (False, None))
    reply = _create(url, stream, model="two-tools")
    assert [item.type for item in reply.output] == ["message", "function_call", "message"]
    assert reply.output[1].name == "get_weather"
    time_denied = "Not approved: get_time (the person approving this run's actions denied it)."
    assert _texts(reply) == ["Let me look.", time_denied]
    assert len(upstream) == 1  # the approved call is the agent's to run: no going on
    assert run.verify()["classification"] == "verified"


@pytest.mark.parametrize("stream", [False, True])
def test_a_denied_shell_action_ends_the_turn(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (False, None))
    reply = _create(url, stream, model="shell")
    assert [item.type for item in reply.output] == ["message"]
    assert _texts(reply) == [
        "Not approved: local_shell (the person approving this run's actions denied it)."]
    assert len(upstream) == 1


@pytest.mark.parametrize("stream", [False, True])
def test_a_failed_call_to_go_on_leaves_the_agent_the_denial(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (False, None))
    reply = _create(url, stream, model="fails-later")
    assert _texts(reply) == ["Let me look.", DENIED]
    first, after = run.calls()
    assert after["body"]["status"] == 500 and after["body"]["error"] is True
    assert run.verify()["classification"] == "verified"


@pytest.mark.parametrize("stream", [False, True])
def test_a_person_explores_other_ways_and_chooses_one(gated, upstream, stream):
    url, run, path = gated()
    answering(path, (False, "explore"), ("choose", 0))
    reply = _create(url, stream)
    chosen = ("The person approving this run's actions chose this way: Use the forecast\n"
              "Plan: 1. Call get_forecast for Paris.\nGo on with it.")
    assert _texts(reply) == ["Let me look.", DENIED,
                             f"Going on without it. | {DENIED} | {chosen}"]
    first, exploring, going_on = run.calls()
    assert exploring["body"]["explores"] == block_digest(first)
    assert len(going_on["body"]["returned"]) == 1  # the denial, before the way chosen
    assert going_on["body"]["continues"] == block_digest(first)
    [listed] = [b for b in run.blocks if b["kind"] == "alternatives"]
    [choice] = [b for b in run.blocks if b["kind"] == "path_choice"]
    assert going_on["parents"] == [block_digest(choice)]
    assert listed["parents"] == [block_digest(exploring)]
    asked, went = upstream[1], upstream[2]
    assert asked["tools"][-1] == {
        "type": "function", "name": "agentrust_propose_paths",
        "description": asked["tools"][-1]["description"],
        "parameters": asked["tools"][-1]["parameters"], "strict": False}
    assert asked["tool_choice"] == {"type": "function", "name": "agentrust_propose_paths"}
    assert asked["input"][-1]["content"].startswith(
        "The person approving this run's actions did not approve that.")
    assert "tool_choice" not in went and [t["name"] for t in went["tools"]] == ["get_weather"]
    assert went["input"][-1] == {"role": "user", "content": chosen}
    [ways] = [e for e in asks.read(path)[0] if "ways" in e]
    assert ways["paths"] == WAYS
    assert run.verify()["classification"] == "verified"


def test_declining_every_way_ends_the_turn(gated, upstream):
    url, run, path = gated()
    answering(path, (False, "explore"), ("choose", None))
    reply = _create(url, True)
    assert _texts(reply) == ["Let me look.", DENIED]
    assert len(upstream) == 2  # asked for ways; never asked to go on
    assert run.verify()["classification"] == "verified"


def test_a_streamed_reply_that_never_ends_is_an_error():
    adapter = ResponsesAdapter()
    whole = _sse(_answer({"model": "weather", "input": "x"}, 1))
    assert adapter.response(whole).error is False
    assert adapter.response(whole.rsplit(b"event: response.completed", 1)[0]).error is True
    assert adapter.reply(whole)["id"] == "resp_1"
    assert adapter.reply(b'{"error": {"message": "no"}}') is None


def test_no_going_on_past_an_action_a_person_allowed():
    adapter = ResponsesAdapter()
    reply = _answer({"model": "two-tools", "input": "x"}, 1)
    request = json.dumps({"model": "two-tools", "input": "x"}).encode()
    assert adapter.continuation(request, reply, {1: "Not approved"}) is None  # call 0 allowed
    assert adapter.continuation(request, reply, {0: "no", 1: "no"}) is not None
