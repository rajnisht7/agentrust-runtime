"""A fake upstream MCP tool server for cMCP, and a cMCP setup in front of it.

Plain JSON-RPC over HTTP, the shape cMCP's proxy posts to (as in the
integrations demo 10 backend). Two tools: ``weather.get``, which the test
policy permits, and ``admin.delete``, which it does not (Cedar denies by default).
"""

from __future__ import annotations

import json
import pathlib
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

TOOLS = [
    {
        "name": "weather.get",
        "description": "The weather for a city",
        "inputSchema": {"type": "object", "required": ["city"],
                        "properties": {"city": {"type": "string"}, "days": {"type": "number"}}},
        "outputSchema": {"type": "object", "properties": {"forecast": {"type": "string"}}},
    },
    {
        "name": "admin.delete",
        "description": "Delete a resource",
        "inputSchema": {"type": "object", "required": ["id"],
                        "properties": {"id": {"type": "string"}}},
        "outputSchema": {"type": "object", "properties": {"deleted": {"type": "boolean"}}},
    },
]
#: Tool calls that reached this server: (name, arguments).
CALLS: list[tuple[str, dict[str, Any]]] = []


def _reply(id_: Any, result: Any) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})


async def handle(request: Request) -> JSONResponse:
    if request.method == "GET":
        return JSONResponse({"status": "ok"})
    body = await request.json()
    id_, method, params = body.get("id"), body.get("method"), body.get("params") or {}
    if method == "initialize":
        return _reply(id_, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                            "serverInfo": {"name": "test-tools", "version": "0.1.0"}})
    if method == "tools/list":
        return _reply(id_, {"tools": TOOLS})
    if method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments") or {}
        CALLS.append((name, arguments))
        if name == "weather.get":
            payload = {"forecast": f"sunny in {arguments.get('city')}"}
        else:
            payload = {"deleted": True}
        return _reply(id_, {"content": [{"type": "text", "text": json.dumps(payload)}]})
    return JSONResponse({"jsonrpc": "2.0", "id": id_,
                         "error": {"code": -32601, "message": f"method not found: {method}"}})


app = Starlette(routes=[Route("/mcp", handle, methods=["GET", "POST"])])

POLICY = """\
@id("weather-permitted")
permit (principal, action == Action::"Weather.get", resource);
"""


def write_cmcp_setup(directory: pathlib.Path, tool_url: str) -> pathlib.Path:
    """A cMCP config, catalog and policy bundle for the tool server at *tool_url*.

    Paths in the config are relative, as an operator would write them, so the
    wrapper must start cMCP from the config's directory.
    """
    demos = pathlib.Path(__file__).resolve().parents[2] / "integrations" / "demos"
    demo = demos / "demo-10-model-gateway"
    policies = directory / "policies"
    policies.mkdir(parents=True)
    (policies / "allow.cedar").write_text(POLICY)
    (policies / "manifest.json").write_text((demo / "policies" / "manifest.json").read_text())
    (policies / "schema.cedarschema").write_text(
        (demo / "policies" / "schema.cedarschema").read_text()
    )
    from cmcp_runtime.catalog.loader import _compute_definition_hash

    catalog = [
        {
            "tool_name": tool["name"],
            "definition_hash": _compute_definition_hash({
                "description": tool["description"],
                "input_schema": tool["inputSchema"],
                "output_schema": tool["outputSchema"],
            }),
            "server": {"display_name": "Test tools", "url": tool_url,
                       "tls_fingerprint": "SHA256:" + "A" * 43 + "=",
                       "rotation_mode": "key-pinned", "transport": "http-sse"},
            "compliance_domain": "internal",
            "requires_baa": False,
            "sensitivity_level": "public",
            "added_at": "2026-11-19T00:00:00Z",
            "approved_by": "test-setup",
            "approved_definition": {"description": tool["description"],
                                    "input_schema": tool["inputSchema"],
                                    "output_schema": tool["outputSchema"]},
        }
        for tool in TOOLS
    ]
    (directory / "catalog.json").write_text(json.dumps(catalog, indent=2))
    config = directory / "cmcp-config.yaml"
    config.write_text(
        "attestation:\n  provider: auto\n  enforcement_mode: enforcing\n"
        "  validity_seconds: 3600\n"
        "policy_bundle_path: ./policies/\ncatalog_path: ./catalog.json\n"
    )
    return config
