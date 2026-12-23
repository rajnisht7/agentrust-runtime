"""A fake upstream MCP tool server for cMCP, and a cMCP setup in front of it.

Plain JSON-RPC over HTTP, the shape cMCP's proxy posts to (as in the
integrations demo 10 backend). Two tools: ``weather.get``, which the test
policy permits, and ``admin.delete``, which it does not (Cedar denies by default).
"""

from __future__ import annotations

import base64
import asyncio
import json
import pathlib
import subprocess
import sys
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
#: The params._meta of each tools/call, beside CALLS (a Commit Guard permit is there).
METAS: list[dict[str, Any]] = []


def _reply(id_: Any, result: Any) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})


#: A city whose weather the server never answers in time.
NEVER = "Atlantis"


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
        METAS.append(params.get("_meta") or {})
        if name == "weather.get" and arguments.get("city") == NEVER:
            await asyncio.sleep(120)  # a tool that never answers in time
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


def write_cmcp_setup(directory: pathlib.Path, tool_url: str, policy: str = POLICY) -> pathlib.Path:
    """A cMCP config, catalog and policy bundle for the tool server at *tool_url*.
    The catalog is generated from the running tool server.

    Paths in the config are relative, as an operator would write them, so the
    wrapper must start cMCP from the config's directory.
    """
    demos = pathlib.Path(__file__).resolve().parents[2] / "integrations" / "demos"
    demo = demos / "demo-10-model-gateway"
    policies = directory / "policies"
    policies.mkdir(parents=True)
    (policies / "allow.cedar").write_text(policy)
    (policies / "manifest.json").write_text((demo / "policies" / "manifest.json").read_text())
    (policies / "schema.cedarschema").write_text(
        (demo / "policies" / "schema.cedarschema").read_text()
    )
    # The catalog comes from the tool server itself, through `cmcp catalog
    # generate`, as an operator would build it.
    (directory / "servers.yaml").write_text(
        f"servers:\n  - name: Test tools\n    url: {tool_url}\n    transport: http-sse\n"
        "    compliance_domain: internal\n    sensitivity_level: public\n"
        "    requires_baa: false\n"
    )
    subprocess.run(
        [sys.executable, "-c", "from cmcp_runtime.cli import main; main()", "catalog",
         "generate", "--servers", "servers.yaml", "--approved-by", "test-setup"],
        cwd=directory, check=True, capture_output=True,
    )
    config = directory / "cmcp-config.yaml"
    config.write_text(
        "attestation:\n  provider: auto\n  enforcement_mode: enforcing\n"
        "  validity_seconds: 3600\n"
        "policy_bundle_path: ./policies/\ncatalog_path: ./catalog.json\n"
    )
    return config


MANIFEST_ISSUER = "spiffe://test.example/signing-authority"
MANIFEST_AGENT = "spiffe://test.example/agent/weather/dev"


def add_agent_manifest(config: pathlib.Path, version: str = "0.2") -> dict[str, Any]:
    """Sign an Agent Manifest binding the policy bundle and catalog of the cMCP
    setup at *config* (hashed by cMCP's own loaders), write it beside the config
    with its trust anchor, and point the config at both. v0.2 is a COSE
    envelope, v0.1 JSON with a detached signature. Returns the manifest."""
    import agent_manifest as sdk

    from cmcp_runtime.catalog.loader import load_catalog
    from cmcp_runtime.policy.bundle import load_policy_bundle

    directory = config.parent
    bundle = load_policy_bundle(str(directory / "policies"))
    catalog = load_catalog(str(directory / "catalog.json"))
    keypair = sdk.generate_ed25519()
    manifest: dict[str, Any] = {
        "@context": ("https://manifest.agentrust-io.com/v0.2/context.json" if version == "0.2"
                     else "https://agentmanifest.agentrust-io.com/v0.1/context.json"),
        "@type": "AgentManifest",
        "manifest_id": "0197739a-8c00-7000-8000-0000000000aa",
        "agent_id": MANIFEST_AGENT,
        "version": version,
        "issued_at": "2026-06-12T00:00:00Z",
        "expires_at": "2099-09-10T00:00:00Z",
        "issuer": MANIFEST_ISSUER,
        "crypto_profile": "standard",
        "artifacts": {
            "system_prompt": {"hash": "sha256:" + "a" * 64},
            "model_identity": {"version": "fake-model", "deployment_type": "api"},
            "policy_bundle": {"hash": bundle.bundle_hash, "policy_language": "cedar",
                              "version": "1.0.0", "enforcement_mode": "enforce"},
            "tool_manifest": {"catalog_hash": catalog.catalog_hash,
                              "allow_dynamic_registration": False,
                              "rug_pull_policy": "deny-and-alert"},
        },
        "delegation_chain": [],
    }
    if version == "0.2":
        (directory / "agent-manifest.cose").write_bytes(sdk.sign_manifest_cose(manifest, keypair))
        name = "agent-manifest.cose"
    else:
        manifest["signature"] = sdk.Ed25519Signer(keypair).sign(manifest)
        (directory / "agent-manifest.json").write_text(json.dumps(manifest, indent=2))
        name = "agent-manifest.json"
    public = base64.urlsafe_b64encode(keypair.public_bytes).rstrip(b"=").decode()
    (directory / "trust-anchor.json").write_text(json.dumps(
        {"keys": [{"public_key_base64url": public, "key_id": keypair.key_id,
                   "issuers": [MANIFEST_ISSUER]}]}))
    with config.open("a") as handle:
        handle.write(f"agent_manifest:\n  path: ./{name}\n"
                     "  trust_anchor_path: ./trust-anchor.json\n")
    return manifest
