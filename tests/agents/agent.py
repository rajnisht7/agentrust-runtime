"""A scripted agent, driven by the official Anthropic and MCP clients.

It reaches the model through ANTHROPIC_BASE_URL and tools through
AGENTRUST_CMCP_URL, as a real agent run under `agentrust run` would. Its steps
come from AGENT_PLAN (a JSON list):

    ["model", "<model>"]          a model call (streamed with "stream" as a third item)
    ["tool", "<name>", {...}]     a tool call through cMCP
    ["sleep", <seconds>]
    ["hang"]                      wait for a signal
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
        elif kind == "tool":
            try:
                [result] = asyncio.run(call_tools([(step[1], step[2])]))
                log({"step": "tool", **result})
            except Exception as exc:  # noqa: BLE001 - the outcome is what the test reads
                log({"step": "tool", "error": f"{type(exc).__name__}: {exc}"})
        elif kind == "sleep":
            time.sleep(step[1])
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
