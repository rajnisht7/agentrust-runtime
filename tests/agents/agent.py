"""A scripted agent, driven by the official Anthropic, OpenAI and MCP clients.

It reaches the model through ANTHROPIC_BASE_URL (or OPENAI_BASE_URL) and tools through
AGENTRUST_CMCP_URL, as a real agent run under `agentrust run` would. Its steps
come from AGENT_PLAN (a JSON list):

    ["model", "<model>"]          a model call (streamed with "stream" as a third item)
    ["tool", "<name>", {...}]     a tool call through cMCP
    ["loop", "<model>"]           an agent loop: offer cMCP's tools to the model and
                                  run what it asks for until it answers
    ["openai", "<model>"]         a Chat Completions call (streamed with "stream")
    ["openai-loop", "<model>"]    the agent loop, over Chat Completions
    ["sleep", <seconds>]
    ["hang"]                      wait for a signal
    ["ignore-term"]               ignore SIGTERM from now on (an agent that will not stop)
    ["hang-trap", <code>]         handle SIGINT and SIGTERM; after the first, wait a
                                  second, log how many SIGINTs came, exit with <code>
    ["shell", "<command>"]        run a shell command (with AGENTRUST_RUN_DIR set)
    ["exit", <code>]

Each step's outcome is appended to AGENT_LOG as one JSON line.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from typing import Any

import anthropic
import openai
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def log(entry: dict[str, Any]) -> None:
    with open(os.environ["AGENT_LOG"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


async def call_tools(calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    async with streamable_http_client(os.environ["AGENTRUST_CMCP_URL"]) as streams:
        read, write = streams[0], streams[1]
        async with ClientSession(read, write) as session:
            await session.initialize()
            out = []
            for name, arguments in calls:
                result = await session.call_tool(name, arguments)
                out.append({"is_error": bool(getattr(result, "is_error", False)),
                            "text": [c.text for c in getattr(result, "content", [])
                                     if getattr(c, "type", "") == "text"]})
            return out


async def agent_loop(client: anthropic.Anthropic, model: str) -> dict[str, Any]:
    """Offer cMCP's tools to the model, run each tool it asks for through cMCP, and
    give it the results, until it answers."""
    async with streamable_http_client(os.environ["AGENTRUST_CMCP_URL"]) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            listed = await session.list_tools()
            tools = [{"name": t.name.replace(".", "_"), "description": t.description or "",
                      "input_schema": t.input_schema} for t in listed.tools]
            names = {t.name.replace(".", "_"): t.name for t in listed.tools}
            messages: list[dict[str, Any]] = [{"role": "user", "content": "Weather in Paris?"}]
            called = []
            for _ in range(5):
                message = client.messages.create(model=model, max_tokens=256, tools=tools,
                                                  messages=messages)
                asks = [b for b in message.content if b.type == "tool_use"]
                if not asks:
                    text = [b.text for b in message.content if b.type == "text"]
                    return {"answer": "\n".join(text), "called": called}
                messages.append({"role": "assistant",
                                 "content": [b.model_dump() for b in message.content]})
                results = []
                for ask in asks:
                    result = await session.call_tool(names[ask.name], ask.input)
                    called.append(names[ask.name])
                    results.append({"type": "tool_result", "tool_use_id": ask.id,
                                    "content": [{"type": "text", "text": c.text}
                                                for c in result.content if c.type == "text"]})
                messages.append({"role": "user", "content": results})
            return {"answer": None, "called": called}


async def openai_loop(client: openai.OpenAI, model: str) -> dict[str, Any]:
    """agent_loop, with the model reached over Chat Completions."""
    async with streamable_http_client(os.environ["AGENTRUST_CMCP_URL"]) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            listed = await session.list_tools()
            tools = [{"type": "function", "function": {
                "name": t.name.replace(".", "_"), "description": t.description or "",
                "parameters": t.input_schema}} for t in listed.tools]
            names = {t.name.replace(".", "_"): t.name for t in listed.tools}
            messages: list[dict[str, Any]] = [{"role": "user", "content": "Weather in Paris?"}]
            called = []
            for _ in range(5):
                done = client.chat.completions.create(model=model, tools=tools, messages=messages)
                message = done.choices[0].message
                if not message.tool_calls:
                    return {"answer": message.content, "called": called}
                messages.append(message.model_dump(exclude_none=True))
                for ask in message.tool_calls:
                    result = await session.call_tool(names[ask.function.name],
                                                     json.loads(ask.function.arguments))
                    called.append(names[ask.function.name])
                    messages.append({"role": "tool", "tool_call_id": ask.id, "content": " ".join(
                        c.text for c in result.content if c.type == "text")})
            return {"answer": None, "called": called}


def trap_signals() -> list[int]:
    """Handle SIGINT and SIGTERM until one arrives, then wait a second for a duplicate."""
    received: list[int] = []

    def note(signum: int, _frame: object) -> None:
        received.append(signum)

    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, note)
    log({"step": "hang"})
    while not received:
        signal.pause()
    time.sleep(1)
    return received


def main() -> int:
    plan = json.loads(os.environ["AGENT_PLAN"])
    log({"step": "env", "run_id": os.environ.get("AGENTRUST_RUN_ID"),
         "base_url": os.environ.get("ANTHROPIC_BASE_URL"),
         "openai_base_url": os.environ.get("OPENAI_BASE_URL"),
         "cmcp_url": os.environ.get("AGENTRUST_CMCP_URL")})
    client = anthropic.Anthropic(api_key="test-key", max_retries=0)
    for step in plan:
        kind = step[0]
        if kind == "model":
            params = {"model": step[1], "max_tokens": 64,
                      "messages": [{"role": "user", "content": "hi"}]}
            try:
                if len(step) > 2 and step[2] == "stream":
                    with client.messages.stream(**params) as stream:
                        message = stream.get_final_message()
                else:
                    message = client.messages.create(**params)
                log({"step": "model", "stop": message.stop_reason,
                     "tools": [b.name for b in message.content if b.type == "tool_use"]})
            except anthropic.APIError as exc:
                log({"step": "model", "error": type(exc).__name__})
        elif kind == "say":  # ["say", model, text]: $VARIABLES in it filled from the environment
            try:
                message = client.messages.create(
                    model=step[1], max_tokens=64,
                    messages=[{"role": "user", "content": os.path.expandvars(step[2])}])
                log({"step": "say", "stop": message.stop_reason})
            except anthropic.APIError as exc:
                log({"step": "say", "error": type(exc).__name__, "status": exc.status_code
                     if isinstance(exc, anthropic.APIStatusError) else None})
        elif kind == "tool":
            try:
                [result] = asyncio.run(call_tools([(step[1], step[2])]))
                log({"step": "tool", **result})
            except Exception as exc:  # noqa: BLE001 - the outcome is what the test reads
                log({"step": "tool", "error": f"{type(exc).__name__}: {exc}"})
        elif kind == "openai":
            chat = openai.OpenAI(api_key="test-key", max_retries=0)
            params = {"model": step[1], "messages": [{"role": "user", "content": "hi"}]}
            try:
                if len(step) > 2 and step[2] == "stream":
                    calls = [c.function.name for chunk in chat.chat.completions.create(
                                 **params, stream=True)
                             for choice in chunk.choices for c in choice.delta.tool_calls or []
                             if c.function and c.function.name]
                else:
                    reply = chat.chat.completions.create(**params).choices[0].message
                    calls = [c.function.name for c in reply.tool_calls or []]
                log({"step": "openai", "tools": calls})
            except openai.APIError as exc:
                log({"step": "openai", "error": type(exc).__name__})
        elif kind == "openai-loop":
            chat = openai.OpenAI(api_key="test-key", max_retries=0)
            log({"step": "loop", **asyncio.run(openai_loop(chat, step[1]))})
        elif kind == "loop":
            log({"step": "loop", **asyncio.run(agent_loop(client, step[1]))})
        elif kind == "sleep":
            time.sleep(step[1])
        elif kind == "ignore-term":
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            log({"step": "ignore-term"})
        elif kind == "hang":
            log({"step": "hang"})
            signal.pause()
        elif kind == "hang-trap":
            received = trap_signals()
            log({"step": "interrupted", "sigint": received.count(signal.SIGINT),
                 "sigterm": received.count(signal.SIGTERM)})
            return int(step[1])
        elif kind == "shell":
            done = subprocess.run(step[1], shell=True, check=False)  # noqa: S602 - test script
            log({"step": "shell", "code": done.returncode})
        elif kind == "exit":
            return int(step[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
