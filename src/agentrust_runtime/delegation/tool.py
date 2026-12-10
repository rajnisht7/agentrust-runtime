"""The ``agent.delegate`` tool: an MCP stdio server for cMCP's catalog.

It holds no keys and records nothing itself: cMCP records the call, and the
run's ca2a edge, which this forwards to, records the delegation. cMCP starts it
with its own environment, where the wrapper put the edge's address and token
(``AGENTRUST_DELEGATE_URL``, ``AGENTRUST_DELEGATE_TOKEN``). Outside a run that
delegates, it still lists the tool (so a catalog can be generated) and refuses
every call.

    servers:
      - name: Agents
        command: agentrust-delegate-tool
        measure_target: /path/to/agentrust_runtime/delegation/tool.py

The installed script, not ``python -m``: cMCP runs the real file behind a
command, and a virtual environment's ``python`` is a link to an interpreter
outside it, which would not find this package.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

#: The tool's name, as cMCP carries it.
NAME = "agent.delegate"
TOOL = {
    "name": NAME,
    "description": "Hand a task to another agent and wait for its answer. The run's "
                   "instructions say which agents there are.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "agent": {"type": "string", "description": "The agent's name"},
            "task": {"type": "string", "description": "What the agent should do, in full"},
        },
        "required": ["agent", "task"],
        "additionalProperties": False,
    },
}


def _call(arguments: Any) -> tuple[bool, str]:
    url, token = os.environ.get("AGENTRUST_DELEGATE_URL"), os.environ.get(
        "AGENTRUST_DELEGATE_TOKEN")
    if not url or not token:
        return False, "this run cannot delegate: it was started without delegation hosts"
    if not isinstance(arguments, dict):
        return False, 'give "agent" and "task"'
    request = urllib.request.Request(
        f"{url}/delegate", method="POST",
        data=json.dumps({"agent": arguments.get("agent"),
                         "task": arguments.get("task")}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=None) as response:  # noqa: S310 - local
            reply = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        try:
            reply = json.loads(exc.read())
        except ValueError:
            return False, f"the delegation edge refused the call ({exc.code})"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, f"the delegation edge could not be reached: {exc}"
    if not isinstance(reply, dict):
        return False, "the delegation edge gave no answer"
    return bool(reply.get("ok")), str(reply.get("text", ""))


def handle(message: dict[str, Any]) -> dict[str, Any] | None:
    """The reply to one JSON-RPC message, or None for a notification."""
    if "id" not in message:
        return None
    id_, method, params = message["id"], message.get("method"), message.get("params") or {}
    if method == "initialize":
        result: Any = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                       "serverInfo": {"name": "agentrust-delegate", "version": "0.1.0"}}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call" and isinstance(params, dict):
        if params.get("name") != TOOL["name"]:
            return {"jsonrpc": "2.0", "id": id_,
                    "error": {"code": -32602, "message": f"unknown tool {params.get('name')!r}"}}
        ok, text = _call(params.get("arguments"))
        result = {"content": [{"type": "text", "text": text}], "isError": not ok}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": id_,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def main() -> int:
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        reply = handle(message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
