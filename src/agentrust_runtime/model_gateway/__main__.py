"""Run the model gateway for one run.

    agentrust-model-gateway --run-file run.json --upstream https://api.anthropic.com
    agentrust-model-gateway --run-file run.json \
        --upstream anthropic=https://api.anthropic.com --upstream openai=https://api.openai.com/v1

then point the agent at it, for Claude Code with ANTHROPIC_BASE_URL.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

import uvicorn
from agentrust_trace.edge import load_run_file

from agentrust_runtime.model_gateway.app import create_app, parse_upstreams
from agentrust_runtime.model_gateway.approvals import Gate, Rules
from agentrust_runtime.model_gateway.leaks import Leaks
from agentrust_runtime.model_gateway.authority import Authority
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
    parser.add_argument(
        "--approvals", type=pathlib.Path,
        help="the run's approvals rules (the wrapper writes them): hold each action for a person",
    )
    parser.add_argument("--asks", type=pathlib.Path,
                        help="the run's approvals.jsonl, where actions are asked and answered")
    for limit in ("max-input-tokens", "max-output-tokens"):
        parser.add_argument(f"--{limit}", type=int, metavar="N",
                            help=f"the contract's {limit.replace('-', '_')}: once the model "
                                 "calls used that many, no more go ahead and the run is stopped")
    parser.add_argument("--honeytokens", type=pathlib.Path,
                        help="the run's honeytokens, JSON {name: value} (the wrapper hands "
                             "them over a pipe): a request carrying one stops the run")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8600)
    args = parser.parse_args(argv)
    try:
        edge = ModelEdge(load_run_file(args.run_file))
        for limit in ("max_input_tokens", "max_output_tokens"):
            given = getattr(args, limit)
            if given is not None:
                if given < 1:
                    raise ValueError(f"--{limit.replace('_', '-')} must be 1 or more")
                edge.limits[limit] = given
    except ValueError as exc:
        print(f"agentrust-model-gateway: {exc}", file=sys.stderr)
        return 2
    try:
        upstreams = parse_upstreams(args.upstream)
    except ValueError as exc:
        print(f"agentrust-model-gateway: {exc}", file=sys.stderr)
        return 2
    gate = None
    authority = None
    if args.approvals is not None and args.asks is None:
        print("agentrust-model-gateway: --approvals needs --asks", file=sys.stderr)
        return 2
    if args.asks is not None:
        try:
            rules = Rules.load(args.approvals) if args.approvals is not None else None
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"agentrust-model-gateway: cannot read the approvals rules: {exc}",
                  file=sys.stderr)
            return 2
        authority = Authority(args.asks, edge, wait_seconds=(
            rules.timeout_seconds if rules is not None and rules.ask
            else Authority.HOLD_SECONDS), approvers=rules.approvers if rules is not None else ())
        if rules is not None:
            gate = Gate(rules, args.asks, edge, authority=authority)
            if rules.instructions:
                edge.instruct(rules.instructions)
    leaks = None
    if authority is not None:
        try:
            planted = (json.loads(args.honeytokens.read_text(encoding="utf-8"))
                       if args.honeytokens is not None else {})
            if not isinstance(planted, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in planted.items()):
                raise ValueError("honeytokens must be a JSON object of names to values")
        except (OSError, ValueError) as exc:
            print(f"agentrust-model-gateway: cannot read the honeytokens: {exc}", file=sys.stderr)
            return 2
        leaks = Leaks(args.asks, edge, planted, authority.ask_stop,
                      approvers=rules.approvers if rules is not None else ())
    uvicorn.run(create_app(edge, upstreams, gate=gate, authority=authority, leaks=leaks),
                host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
