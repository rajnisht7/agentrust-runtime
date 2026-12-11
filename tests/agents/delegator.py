"""A parent agent: hands each task after argv[1] to the agent named in argv[1]
through cMCP's agent.delegate tool, in turn (DELEGATOR_PAUSE seconds apart),
prints each answer, and exits 1 if any delegation failed."""

from __future__ import annotations

import asyncio
import os
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main(agent: str, tasks: list[str]) -> int:
    failed = False
    async with streamable_http_client(os.environ["AGENTRUST_CMCP_URL"]) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            for i, task in enumerate(tasks):
                if i:
                    await asyncio.sleep(float(os.environ.get("DELEGATOR_PAUSE", "0")))
                result = await session.call_tool("agent.delegate",
                                                 {"agent": agent, "task": task})
                print("\n".join(c.text for c in result.content if c.type == "text"), flush=True)
                failed = failed or bool(result.is_error)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2:])))
