"""Run the model gateway for one run.

    agentrust-model-gateway --run-file run.json --upstream https://api.anthropic.com
    agentrust-model-gateway --run-file run.json \
        --upstream anthropic=https://api.anthropic.com --upstream openai=https://api.openai.com/v1

then point the agent at it, for Claude Code with ANTHROPIC_BASE_URL.
"""

from __future__ import annotations

import argparse
import sys

import uvicorn
from agentrust_trace.edge import load_run_file

from agentrust_runtime.model_gateway.app import create_app, parse_upstreams
from agentrust_runtime.model_gateway.edge import ModelEdge


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentrust-model-gateway", description="Run the model gateway for one run."
    )
    parser.add_argument(
        "--run-file", required=True, help="the run file the wrapper wrote for this edge"
    )
    parser.add_argument(
        "--upstream", required=True, action="append",
        help="[anthropic=|openai=]URL: a provider's base URL, as its SDK would use; repeatable",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8600)
    args = parser.parse_args(argv)
    try:
        edge = ModelEdge(load_run_file(args.run_file))
    except ValueError as exc:
        print(f"agentrust-model-gateway: {exc}", file=sys.stderr)
        return 2
    try:
        upstreams = parse_upstreams(args.upstream)
    except ValueError as exc:
        print(f"agentrust-model-gateway: {exc}", file=sys.stderr)
        return 2
    uvicorn.run(create_app(edge, upstreams), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
