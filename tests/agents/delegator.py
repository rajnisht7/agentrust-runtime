"""A parent agent: hands one task to the agent named in argv[1] through cMCP's
agent.delegate tool, prints the answer, and exits 1 if the delegation failed."""

from __future__ import annotations

import asyncio
import os
import sys

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main(agent: str, task: str) -> int:
    async with streamable_http_client(os.environ["AGENTRUST_CMCP_URL"]) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            result = await session.call_tool("agent.delegate", {"agent": agent, "task": task})
    print("\n".join(c.text for c in result.content if c.type == "text"))
    return 1 if result.is_error else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2])))
