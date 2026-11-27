"""``agentrust``: run an agent as a recorded run, and verify a run's bundle."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from agentrust_trace.sign import load_key
from agentrust_trace.signals import run_report

from agentrust_runtime.run import BUNDLE, EXIT_SETUP, RunError, run_agent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentrust", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    start = sub.add_parser("run", help="run an agent as one recorded run")
    start.add_argument("--contract", required=True, type=pathlib.Path,
                       help="the task contract, unsigned and without edge_keys")
    start.add_argument("--requester-key", required=True, type=pathlib.Path,
                       help="the requester's Ed25519 private key (PEM)")
    start.add_argument(
        "--model-upstream", action="append",
        help="record model calls, forwarding to [anthropic=|openai=]URL, a provider's base URL "
             "as its SDK would use it; repeatable",
    )
    start.add_argument("--cmcp-config", type=pathlib.Path, help="record tool calls through cMCP")
    start.add_argument("--runs-dir", type=pathlib.Path, default=pathlib.Path("agentrust-runs"))
    start.add_argument("--task", help="what the run is for; its salted commitment is signed into "
                       "the contract and the text is kept in the run directory only")
    start.add_argument("--name", help="a name for the run, signed into the contract as it is")
    start.add_argument("agent", nargs=argparse.REMAINDER, help="-- then the agent's command")

    check = sub.add_parser("verify", help="verify a run bundle")
    check.add_argument("bundle", type=pathlib.Path)
    check.add_argument("--trusted-requester", type=pathlib.Path, action="append",
                       help="a requester public key (JWK file) to require; repeatable")

    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _run(args)
        return _verify(args)
    except KeyboardInterrupt:  # Ctrl-C before or after the agent ran
        return 130


def _run(args: argparse.Namespace) -> int:
    agent = args.agent[1:] if args.agent[:1] == ["--"] else args.agent
    try:
        template = json.loads(args.contract.read_text(encoding="utf-8"))
        requester = load_key(args.requester_key.read_text(encoding="utf-8"))
        result = run_agent(template, requester, agent, runs_dir=args.runs_dir,
                           model_upstream=args.model_upstream, cmcp_config=args.cmcp_config,
                           task=args.task, name=args.name)
    except (OSError, ValueError, RunError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP
    for note in result.notes:
        print(f"agentrust: {note}", file=sys.stderr)
    if result.report is not None:
        _summary(result.report, result.bundle)
    return result.exit_code


def _verify(args: argparse.Namespace) -> int:
    try:
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        trusted = None
        if args.trusted_requester:
            trusted = [json.loads(p.read_text(encoding="utf-8")) for p in args.trusted_requester]
        if not isinstance(bundle, dict) or bundle.get("bundle") != BUNDLE:
            raise ValueError(f"not a {BUNDLE} bundle")
        report = run_report(bundle.get("blocks"), bundle.get("contract"),
                            trusted_requesters=trusted)
    except (OSError, ValueError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return 2
    _summary(report, None)
    if report != bundle.get("report"):
        print("agentrust: the recorded report does not match what the blocks and contract give",
              file=sys.stderr)
        return 1
    return 0 if report["verification"]["classification"] == "verified" else 1


def _summary(report: dict[str, Any], bundle: pathlib.Path | None) -> None:
    verification = report["verification"]
    line = verification["classification"]
    if verification["codes"]:
        line += f" ({', '.join(verification['codes'])})"
    print(f"run: {line}", file=sys.stderr)
    for fact in report["signals"] or []:
        detail = {k: v for k, v in fact.items() if k not in ("signal", "severity", "block")}
        print(f"  {fact['severity']:4}  {fact['signal']}  {json.dumps(detail, sort_keys=True)}",
              file=sys.stderr)
    if bundle is not None:
        print(f"bundle: {bundle}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
