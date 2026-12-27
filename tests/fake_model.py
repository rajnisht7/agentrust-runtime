"""A fake Anthropic Messages upstream, scripted by the requested model name.

It speaks the real wire shapes (the official SDK parses everything it sends), so
no provider is called. Scripts:

    fake-text           one text block
    fake-tool           text, then a client tool_use streamed in input_json_delta pieces;
                        given tool results, text quoting them
    fake-two-tools      text, then two tool_use blocks (likewise)
    fake-eager-bad      a tool_use whose streamed input is not valid JSON
    fake-server-tool    a server_tool_use (runs at the provider), then text
    fake-error          a 400 error response
    fake-stream-error   a stream that ends in an error event
    fake-big-int        a tool_use whose input holds an integer beyond 2^53
    fake-odd-tool       a tool_use whose name is not a block identifier
    fake-insist         text, then the weather tool_use, whatever it is given
    fake-bad-ways       as fake-tool, but offered the gateway's tool for ways, proposes none
    fake-fails-after    the weather tool_use; given tool results, a 500 error
    fake-500-message    the weather tool_use; given tool results, status 500 with a body
                        shaped like a reply (a broken upstream)
    fake-delegator      a tool-use loop: asks the request's hand-off tool to give the
                        worker a task, then, given its result, answers quoting it
    fake-pay            a tool-use loop: asks to pay PAY until a tool result says
                        it was paid, then answers quoting it
    fake-agent          a tool-use loop: asks for the request's weather tool, then,
                        given its tool_result, answers quoting it
    fake-chain          as fake-agent, but given the first tool_result it asks for the
                        weather tool again, with a value copied from that result
    fake-bash           a Bash tool_use (Claude Code's shell tool) running BASH; given
                        tool results, text quoting them
    anything else       echoed as the model, with one text block
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

TOOL_INPUT = {"city": "Paris", "days": 3}
#: The command fake-bash asks its Bash tool to run.
BASH = "printf '%s\\n' \"it's a b\" | wc -l"
#: The ways any fake proposes when offered the gateway's tool for them.
PROPOSE = "agentrust_propose_paths"
WAYS = [{"title": "Use the forecast", "plan": "1. Call get_forecast for Paris.\n2. Summarise it.",
         "tools": ["get_forecast"]},
        {"title": "Ask the user", "plan": "Ask the user which source to trust.", "tools": []}]
CHOSE = "The person approving this run's actions chose this way: "
#: Requests the fake received, newest last: (path, headers, body).
RECEIVED: list[tuple[str, dict[str, str], bytes]] = []


#: What fake-pay asks the pay tool to pay.
PAY = {"to": "bob", "amount": 5000}


def _pay_turn(params: dict[str, Any]) -> list[dict[str, Any]]:
    said = [str(b.get("content")) for m in params.get("messages") or [] if isinstance(m, dict)
            and isinstance(m.get("content"), list) for b in m["content"]
            if isinstance(b, dict) and b.get("type") == "tool_result"]
    if any('"paid"' in s for s in said):
        return _answered(params) or []
    return [{"type": "tool_use", "id": f"toolu_pay{len(said)}", "name": "pay", "input": PAY}]


def _agent_turn(params: dict[str, Any]) -> list[dict[str, Any]]:
    """One turn of a model working through a task with whatever tools it is offered."""
    messages = params.get("messages") or []
    last = messages[-1].get("content") if messages and isinstance(messages[-1], dict) else None
    results = [b for b in last if isinstance(b, dict) and b.get("type") == "tool_result"] if (
        isinstance(last, list)) else []
    if results:
        content = results[-1].get("content")
        if isinstance(content, list):
            content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
        return [{"type": "text", "text": f"Done. The tool said: {content}"}]
    for tool in params.get("tools") or []:
        name = tool.get("name", "") if isinstance(tool, dict) else ""
        if "weather" in name:
            return [{"type": "text", "text": "Let me look."},
                    {"type": "tool_use", "id": "toolu_agent", "name": name, "input": TOOL_INPUT}]
    return [{"type": "text", "text": "I have no weather tool."}]


def _chain_turn(params: dict[str, Any]) -> list[dict[str, Any]]:
    """fake-chain: ask for the weather; given its result, ask again with a value
    taken from it (so it can be traced there); given that one, answer."""
    messages = params.get("messages") or []
    asked = sum(1 for m in messages if isinstance(m, dict) and m.get("role") == "assistant")
    if asked == 1:
        last = messages[-1].get("content")
        parts = [b for b in last if isinstance(b, dict) and b.get("type") == "tool_result"] \
            if isinstance(last, list) else []
        texts = [c.get("text", "") for part in parts for c in (part.get("content") or [])
                 if isinstance(c, dict)]
        copied = (" ".join(texts))[:40]
        for tool in params.get("tools") or []:
            name = tool.get("name", "") if isinstance(tool, dict) else ""
            if "weather" in name and copied:
                return [{"type": "tool_use", "id": "toolu_chain2", "name": name,
                         "input": {**TOOL_INPUT, "note": copied}}]
    return _agent_turn(params)


def _delegator_turn(params: dict[str, Any]) -> list[dict[str, Any]]:
    """Hand the worker a task with the request's hand-off tool; given its result, quote it."""
    answered = _answered(params)
    if answered is not None:
        return [{"type": "text", "text": "Done. " + answered[0]["text"]}]
    for tool in params.get("tools") or []:
        name = tool.get("name", "") if isinstance(tool, dict) else ""
        if "delegate" in name:
            return [{"type": "tool_use", "id": "toolu_handoff", "name": name,
                     "input": {"agent": "worker", "task": "What is the weather in Paris?"}}]
    return [{"type": "text", "text": "I have no one to hand the task to."}]


def _answered(params: dict[str, Any]) -> list[dict[str, Any]] | None:
    """A reply quoting the tool results the request hands back, if it does."""
    messages = params.get("messages") or []
    last = messages[-1].get("content") if messages and isinstance(messages[-1], dict) else None
    results = [b for b in last if isinstance(b, dict) and b.get("type") == "tool_result"] if (
        isinstance(last, list)) else []
    if not results:
        return None
    said = []
    for result in results:
        content = result.get("content")
        if isinstance(content, list):
            content = " ".join(c.get("text", "") for c in content if isinstance(c, dict))
        said.append(str(content))
    return [{"type": "text", "text": "Going on without it. " + " | ".join(said)}]


def _chosen(params: dict[str, Any]) -> str | None:
    """The title of the way the person chose, if the last turn says so."""
    messages = params.get("messages") or []
    last = messages[-1].get("content") if messages and isinstance(messages[-1], dict) else None
    for block in last if isinstance(last, list) else []:
        text = block.get("text") if isinstance(block, dict) else None
        if isinstance(text, str) and text.startswith(CHOSE):
            return text[len(CHOSE):].splitlines()[0]
    return None


def _content(model: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    params = params or {}
    if any(isinstance(t, dict) and t.get("name") == PROPOSE for t in params.get("tools") or []):
        return [{"type": "tool_use", "id": "toolu_ways", "name": PROPOSE,
                 "input": {"paths": [] if model == "fake-bad-ways" else WAYS}}]
    chosen = _chosen(params)
    if chosen is not None and model != "fake-insist":
        return [{"type": "text", "text": f"Taking the way: {chosen}"}]
    if model == "fake-agent":
        return _agent_turn(params or {})
    if model == "fake-chain":
        return _chain_turn(params or {})
    if model == "fake-pay":
        return _pay_turn(params or {})
    if model == "fake-delegator":
        return _delegator_turn(params)
    if model == "fake-bash":
        return _answered(params) or [{"type": "tool_use", "id": "toolu_bash", "name": "Bash",
                                      "input": {"command": BASH}}]
    if model in ("fake-tool", "fake-two-tools", "fake-bad-ways"):
        answered = _answered(params or {})
        if answered is not None:
            return answered
    text = {"type": "text", "text": "Let me look."}
    tool = {"type": "tool_use", "id": "toolu_01", "name": "get_weather", "input": TOOL_INPUT}
    if model in ("fake-tool", "fake-insist", "fake-fails-after", "fake-500-message",
                 "fake-bad-ways"):
        return [text, tool]
    if model == "fake-two-tools":
        second = {"type": "tool_use", "id": "toolu_02", "name": "get_time", "input": {"tz": "CET"}}
        return [text, tool, second]
    if model == "fake-eager-bad":
        return [text, {**tool, "input": '{"city": "Par'}]  # streamed raw, never parsed here
    if model == "fake-big-int":
        return [{**tool, "input": {"n": 2**60}}]
    if model == "fake-odd-tool":
        return [{**tool, "name": "météo du jour"}]
    if model == "fake-server-tool":
        search = {
            "type": "server_tool_use", "id": "srvtoolu_01", "name": "web_search",
            "input": {"query": "weather paris"},
        }
        return [search, {"type": "text", "text": "It is sunny."}]
    return [{"type": "text", "text": "Hello there."}]


def _message(model: str, content: list[dict[str, Any]]) -> dict[str, Any]:
    tool = any(b["type"] == "tool_use" for b in content)
    return {
        "id": "msg_01", "type": "message", "role": "assistant", "model": model,
        "content": content, "stop_reason": "tool_use" if tool else "end_turn",
        "stop_sequence": None, "usage": {"input_tokens": 21, "output_tokens": 34},
    }


def _sse(kind: str, data: dict[str, Any]) -> bytes:
    return f"event: {kind}\ndata: {json.dumps(data)}\n\n".encode()


def _block_start(index: int, block: dict[str, Any]) -> bytes:
    data = {"type": "content_block_start", "index": index, "content_block": block}
    return _sse("content_block_start", data)


def _block_delta(index: int, delta: dict[str, Any]) -> bytes:
    data = {"type": "content_block_delta", "index": index, "delta": delta}
    return _sse("content_block_delta", data)


def stream_events(model: str, params: dict[str, Any] | None = None) -> list[bytes]:
    content = _content(model, params)
    message = _message(model, [])
    message["stop_reason"] = None
    message["usage"] = {"input_tokens": 21, "output_tokens": 1}
    events = [_sse("message_start", {"type": "message_start", "message": message})]
    events.append(_sse("ping", {"type": "ping"}))
    for i, block in enumerate(content):
        if block["type"] == "text":
            start = {"type": "text", "text": ""}
            events.append(_block_start(i, start))
            for piece in (block["text"][:4], block["text"][4:]):
                events.append(_block_delta(i, {"type": "text_delta", "text": piece}))
        else:
            start = {**block, "input": {}}
            events.append(_block_start(i, start))
            raw = block["input"] if isinstance(block["input"], str) else json.dumps(block["input"])
            for piece in (raw[:7], raw[7:]):
                events.append(_block_delta(i, {"type": "input_json_delta", "partial_json": piece}))
            events.append(_sse("ping", {"type": "ping"}))
        events.append(_sse("content_block_stop", {"type": "content_block_stop", "index": i}))
    if model == "fake-stream-error":
        error = {"type": "overloaded_error", "message": "Overloaded"}
        return events + [_sse("error", {"type": "error", "error": error})]
    stop = "tool_use" if any(b["type"] == "tool_use" for b in content) else "end_turn"
    events.append(_sse("message_delta", {
        "type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
        "usage": {"output_tokens": 34},
    }))
    events.append(_sse("message_stop", {"type": "message_stop"}))
    return events


async def messages(request: Request) -> Response:
    body = await request.body()
    RECEIVED.append((request.url.path, dict(request.headers), body))
    params = json.loads(body)
    model = params["model"]
    if model == "fake-error":
        error = {"type": "invalid_request_error", "message": "bad request"}
        return JSONResponse({"type": "error", "error": error}, status_code=400)
    if model == "fake-500-message" and _answered(params) is not None:
        offered = any(isinstance(t, dict) and t.get("name") == PROPOSE
                      for t in params.get("tools") or [])
        reply = _message(model, _content("fake-tool", params) if offered else [
            {"type": "text", "text": "This is not an answer."}])
        return JSONResponse(reply, status_code=500)
    if model == "fake-fails-after" and _answered(params) is not None:
        error = {"type": "api_error", "message": "overloaded"}
        return JSONResponse({"type": "error", "error": error}, status_code=500)
    if params.get("stream"):
        delay = float(request.headers.get("x-fake-delay", "0"))

        async def gen():
            for event in stream_events(model, params):
                yield event
                if delay:
                    await asyncio.sleep(delay)

        return StreamingResponse(gen(), media_type="text/event-stream")
    return JSONResponse(_message(model, _content(model, params)))


async def count_tokens(request: Request) -> Response:
    RECEIVED.append((request.url.path, dict(request.headers), await request.body()))
    return JSONResponse({"input_tokens": 21})


app = Starlette(routes=[
    Route("/v1/messages", messages, methods=["POST"]),
    Route("/v1/messages/count_tokens", count_tokens, methods=["POST"]),
])
