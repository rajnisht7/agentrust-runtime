"""Run the ca2a edge for one run (the wrapper starts it).

    python -m agentrust_runtime.delegation --run-file edges/ca2a.json \\
        --delegate-file edges/ca2a-delegate.json --port 8650

``POST /delegate`` with ``{"agent", "task"}`` and the run's token as a bearer
token; the reply is ``{"ok": bool, "text": str}``.
"""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import sys
from collections.abc import AsyncIterator
from typing import Any

import uvicorn
from agentrust_trace.edge import load_run_file
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentrust_runtime.delegation import DelegationEdge

_MAX_BODY = 1 << 20


def create_app(edge: DelegationEdge) -> Starlette:
    async def delegate(request: Request) -> JSONResponse:
        given = request.headers.get("authorization", "")
        if not hmac.compare_digest(given.encode(), f"Bearer {edge.token}".encode()):
            return JSONResponse({"ok": False, "text": "not authorised"}, status_code=401)
        raw = await request.body()
        try:
            body: Any = json.loads(raw) if len(raw) <= _MAX_BODY else None
        except ValueError:
            body = None
        if not (isinstance(body, dict) and isinstance(body.get("agent"), str)
                and isinstance(body.get("task"), str)):
            return JSONResponse({"ok": False, "text": 'give "agent" and "task" as text'},
                                status_code=400)
        ok, text = await run_in_threadpool(edge.delegate, body["agent"], body["task"])
        return JSONResponse({"ok": ok, "text": text})

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        yield
        edge.close()

    return Starlette(routes=[Route("/delegate", delegate, methods=["POST"])], lifespan=lifespan)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentrust-delegation", description=__doc__)
    parser.add_argument("--run-file", required=True)
    parser.add_argument("--delegate-file", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8650)
    args = parser.parse_args(argv)
    try:
        with open(args.delegate_file, encoding="utf-8") as handle:
            settings = json.load(handle)
        edge = DelegationEdge(load_run_file(args.run_file), settings)
    except (OSError, ValueError, KeyError) as exc:
        print(f"agentrust-delegation: {exc}", file=sys.stderr)
        return 2
    uvicorn.run(create_app(edge), host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
