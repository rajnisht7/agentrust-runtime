"""A fake OpenAI Chat Completions upstream, scripted by the requested model.

Real chunk shapes, so the official OpenAI SDK parses everything it sends.

    gpt-text        a text answer
    gpt-tool        text, then a tool call whose arguments stream in pieces;
                    given tool answers, text quoting them
    gpt-two-tools   two tool calls in one message (likewise)
    gpt-insist      the weather tool call, whatever it is given
    gpt-bad-args    a tool call whose arguments are not valid JSON
    gpt-legacy      the pre-tools function_call form
    gpt-error       a 400 error
    gpt-agent       a tool-use loop: calls the request's weather tool, then,
                    given the tool's answer, replies quoting it
"""

from __future__ import annotations

import json
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

ARGS = {"city": "Paris", "days": 3}
PROPOSE = "agentrust_propose_paths"
CHOSE = "The person approving this run's actions chose this way: "
#: Requests received, newest last: (path, headers, body).
RECEIVED: list[tuple[str, dict[str, str], bytes]] = []


def _calls(model: str, params: dict[str, Any]) -> tuple[str | None, list[dict[str, Any]]]:
    """(text, tool calls) the model answers with."""
    weather = {"id": "call_1", "type": "function",
               "function": {"name": "get_weather", "arguments": json.dumps(ARGS)}}
    messages = params.get("messages") or []
    for tool in params.get("tools") or []:
        if isinstance(tool, dict) and tool.get("function", {}).get("name") == PROPOSE:
            from tests.fake_model import WAYS

            ways = {"id": "call_ways", "type": "function",
                    "function": {"name": PROPOSE, "arguments": json.dumps({"paths": WAYS})}}
            return None, [ways]
    last = messages[-1] if messages else {}
    if last.get("role") == "user" and str(last.get("content", "")).startswith(CHOSE) and (
            model != "gpt-insist"):
        return "Taking the way: " + str(last["content"])[len(CHOSE):].splitlines()[0], []
    if model in ("gpt-tool", "gpt-two-tools") and messages and messages[-1].get("role") == "tool":
        said = [str(m.get("content")) for m in messages if m.get("role") == "tool"]
        return "Going on without it. " + " | ".join(said[-2:]), []
    if model in ("gpt-tool", "gpt-insist"):
        return "Let me look.", [weather]
    if model == "gpt-two-tools":
        second = {"id": "call_2", "type": "function",
                  "function": {"name": "get_time", "arguments": '{"tz": "CET"}'}}
        return None, [weather, second]
    if model == "gpt-bad-args":
        bad = {"name": "get_weather", "arguments": '{"city": "Par'}
        return None, [{**weather, "function": bad}]
    if model == "gpt-agent":
        messages = params.get("messages") or []
        if messages and messages[-1].get("role") == "tool":
            return f"Done. The tool said: {messages[-1].get('content')}", []
        for tool in params.get("tools") or []:
            name = tool.get("function", {}).get("name", "")
            if "weather" in name:
                named = {"name": name, "arguments": json.dumps(ARGS)}
                return None, [{**weather, "function": named}]
        return "I have no weather tool.", []
    return "Hello there.", []


USAGE = {"prompt_tokens": 17, "completion_tokens": 29, "total_tokens": 46}


def completion(model: str, params: dict[str, Any]) -> dict[str, Any]:
    text, calls = _calls(model, params)
    message: dict[str, Any] = {"role": "assistant", "content": text}
    if model == "gpt-legacy":
        message = {"role": "assistant", "content": None,
                   "function_call": {"name": "get_weather", "arguments": json.dumps(ARGS)}}
    elif calls:
        message["tool_calls"] = calls
    finish = "function_call" if model == "gpt-legacy" else ("tool_calls" if calls else "stop")
    return {"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": model,
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
            "usage": USAGE}


def _chunk(model: str, delta: dict[str, Any], finish: str | None = None,
           usage: dict[str, Any] | None = None, choices: bool = True) -> bytes:
    body: dict[str, Any] = {"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1,
                            "model": model,
                            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]
                            if choices else []}
    if usage is not None:
        body["usage"] = usage
    return f"data: {json.dumps(body)}\n\n".encode()


def stream_chunks(model: str, params: dict[str, Any] | None = None) -> list[bytes]:
    params = params or {}
    text, calls = _calls(model, params)
    chunks = [_chunk(model, {"role": "assistant", "content": ""})]
    if text:
        for piece in (text[:4], text[4:]):
            chunks.append(_chunk(model, {"content": piece}))
    for i, call in enumerate(calls):
        raw = call["function"]["arguments"]
        chunks.append(_chunk(model, {"tool_calls": [{
            "index": i, "id": call["id"], "type": "function",
            "function": {"name": call["function"]["name"], "arguments": ""}}]}))
        for piece in (raw[:6], raw[6:]):
            delta = {"tool_calls": [{"index": i, "function": {"arguments": piece}}]}
            chunks.append(_chunk(model, delta))
    if model == "gpt-legacy":
        raw = json.dumps(ARGS)
        chunks.append(_chunk(model, {"function_call": {"name": "get_weather", "arguments": ""}}))
        for piece in (raw[:6], raw[6:]):
            chunks.append(_chunk(model, {"function_call": {"arguments": piece}}))
    finish = "function_call" if model == "gpt-legacy" else ("tool_calls" if calls else "stop")
    chunks.append(_chunk(model, {}, finish=finish))
    if (params.get("stream_options") or {}).get("include_usage"):
        chunks.append(_chunk(model, {}, usage=USAGE, choices=False))
    chunks.append(b"data: [DONE]\n\n")
    return chunks


async def chat(request: Request) -> Response:
    body = await request.body()
    RECEIVED.append((request.url.path, dict(request.headers), body))
    params = json.loads(body)
    model = params["model"]
    if model == "gpt-error":
        return JSONResponse({"error": {"message": "bad request", "type": "invalid_request_error",
                                       "code": None, "param": None}}, status_code=400)
    if params.get("stream"):
        async def gen():
            for chunk in stream_chunks(model, params):
                yield chunk
        return StreamingResponse(gen(), media_type="text/event-stream")
    return JSONResponse(completion(model, params))


async def models(request: Request) -> Response:
    RECEIVED.append((request.url.path, dict(request.headers), b""))
    return JSONResponse({"object": "list", "data": [{"id": "gpt-text", "object": "model",
                                                     "created": 1, "owned_by": "test"}]})


app = Starlette(routes=[
    Route("/v1/chat/completions", chat, methods=["POST"]),
    Route("/api/v1/chat/completions", chat, methods=["POST"]),  # OpenRouter-style prefix
    Route("/v1/models", models, methods=["GET"]),
])
