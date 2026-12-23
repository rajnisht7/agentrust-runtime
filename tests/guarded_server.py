"""A payment service with a Commit Guard (trace-spec docs/rfcs/commit-guard.md),
for the tests: one tool, ``pay`` ({to, amount} in cents), committed through
agentrust_trace.guard.Guard on PostgreSQL, so a permit pays at most once and
within the run's cap, and nothing pays after a confirmed stop. It answers a stop
notice with the guard's stop receipt, and returns each receipt in its result as
``external_execution_evidence``, where cMCP takes such receipts from."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from agentrust_trace import guard as cg
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route

TOOLS = [{
    "name": "pay",
    "description": "Pay someone, in cents",
    "inputSchema": {"type": "object", "required": ["to", "amount"],
                    "properties": {"to": {"type": "string"}, "amount": {"type": "integer"}}},
}]

POLICY = """\
@id("pay-permitted")
permit (principal, action == Action::"Pay", resource);
"""


def make_app(guard: cg.Guard, lose: set[str] | None = None) -> Starlette:
    """The service, its guard *guard* (whose issuers the test sets once cMCP runs).
    A payment to someone in *lose* is committed and then its reply is lost (the
    connection drops mid-reply), once each."""
    lose = lose if lose is not None else set()

    def lost() -> StreamingResponse:
        async def cut() -> Any:
            yield b'{"jsonrpc": "2.0", '
            raise ConnectionAbortedError("the reply is lost")  # the server drops the connection
        return StreamingResponse(cut(), media_type="application/json",
                                 headers={"content-length": "4096"})

    def reply(id_: Any, result: Any) -> JSONResponse:
        return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})

    def text(id_: Any, body: dict[str, Any], error: bool = False) -> JSONResponse:
        return reply(id_, {"content": [{"type": "text", "text": json.dumps(body)}],
                           "isError": error})

    def pay(arguments: dict[str, Any]) -> Any:
        def action(cur: Any) -> str:
            cur.execute("INSERT INTO payments (to_whom, amount) VALUES (%s, %s)",
                        (arguments["to"], arguments["amount"]))
            return "paid"
        return action

    async def handle(request: Request) -> JSONResponse | StreamingResponse:
        if request.method == "GET":
            return JSONResponse({"status": "ok"})
        body = await request.json()
        id_, method, params = body.get("id"), body.get("method"), body.get("params") or {}
        if method == "initialize":
            return reply(id_, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                               "serverInfo": {"name": "pay", "version": "0.1.0"}})
        if method == "tools/list":
            return reply(id_, {"tools": TOOLS})
        if method == "tools/call":
            arguments = params.get("arguments") or {}
            permit = (params.get("_meta") or {}).get(cg.PERMIT_META)
            if permit is None:
                return text(id_, {"refused": "no_permit"}, error=True)
            try:
                done = await asyncio.to_thread(
                    guard.commit, permit, tool=params.get("name"), arguments=arguments,
                    cost=arguments.get("amount", 0), action=pay(arguments))
            except cg.Refused as refused:
                return text(id_, {"refused": refused.reason,
                                  **({"external_execution_evidence": refused.receipt}
                                     if refused.receipt else {})}, error=True)
            if arguments.get("to") in lose:
                lose.discard(arguments["to"])
                return lost()
            return text(id_, {"paid": arguments.get("amount"), "replayed": done.replayed,
                              "external_execution_evidence": done.receipt})
        if method == cg.STOP_METHOD:
            try:
                receipt, record = await asyncio.to_thread(
                    guard.stop, params.get("notice"), request_id=str(id_))
            except ValueError as exc:
                return JSONResponse({"jsonrpc": "2.0", "id": id_,
                                     "error": {"code": -32602, "message": str(exc)}})
            return reply(id_, {"receipt": receipt, "record": record})
        return JSONResponse({"jsonrpc": "2.0", "id": id_,
                             "error": {"code": -32601, "message": f"method not found: {method}"}})

    return Starlette(routes=[Route("/mcp", handle, methods=["GET", "POST"])])
