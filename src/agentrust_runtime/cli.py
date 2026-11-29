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
    start.add_argument(
        "--no-content", action="store_true",
        help="keep only commitments: the run directory then holds no prompts, tool "
             "arguments or results (they are never in the bundle either way)",
    )
    start.add_argument("--task", help="what the run is for; its salted commitment is signed into "
                       "the contract and the text is kept in the run directory only")
    start.add_argument("--name", help="a name for the run, signed into the contract as it is")
    start.add_argument(
        "--delegate", action="append", metavar="NAME=URL",
        help="let the agent hand tasks to the agent NAME hosted at URL (`agentrust host`), "
             "through cMCP's agent.delegate tool; repeatable",
    )
    start.add_argument("agent", nargs=argparse.REMAINDER, help="-- then the agent's command")

    host = sub.add_parser("host", help="run an agent for other runs: each task handed over "
                          "cA2A is a recorded child run")
    host.add_argument("--agent", required=True, help="the name callers delegate to")
    host.add_argument("--contract", required=True, type=pathlib.Path,
                      help="the child runs' task contract, unsigned, without edge_keys or task")
    host.add_argument("--requester-key", required=True, type=pathlib.Path,
                      help="the Ed25519 key (PEM) that signs the child runs' contracts")
    host.add_argument("--trust-requester", required=True, action="append",
                      help="a requester whose runs may delegate here: its Ed25519 public key "
                           "as hex, or a PEM file of it; repeatable")
    host.add_argument("--model-upstream", action="append")
    host.add_argument("--cmcp-config", type=pathlib.Path)
    host.add_argument("--runs-dir", type=pathlib.Path, default=pathlib.Path("agentrust-runs"))
    host.add_argument("--no-content", action="store_true")
    host.add_argument("--port", type=int, default=8800)
    host.add_argument("--delegate", action="append", metavar="NAME=URL",
                      help="let each child run hand tasks on to the agent NAME at URL; repeatable")
    host.add_argument("agent_command", nargs=argparse.REMAINDER,
                      help="-- then the agent's command; the task is added as its last argument")

    view = sub.add_parser("dashboard", help="view the runs in a runs directory, on 127.0.0.1")
    view.add_argument("--runs-dir", type=pathlib.Path, default=pathlib.Path("agentrust-runs"))
    view.add_argument("--port", type=int, default=8700)

    check = sub.add_parser("verify", help="verify a run bundle")
    check.add_argument("bundle", type=pathlib.Path)
    check.add_argument("--trusted-requester", type=pathlib.Path, action="append",
                       help="a requester public key (JWK file) to require; repeatable")

    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _run(args)
        if args.command == "dashboard":
            return _dashboard(args)
        if args.command == "host":
            return _host(args)
        return _verify(args)
    except KeyboardInterrupt:  # Ctrl-C before or after the agent ran
        return 130


def _dashboard(args: argparse.Namespace) -> int:
    import uvicorn

    from agentrust_runtime.dashboard import create_app

    print(f"agentrust: dashboard for {args.runs_dir} at http://127.0.0.1:{args.port}",
          file=sys.stderr)
    uvicorn.run(create_app(args.runs_dir), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def _run(args: argparse.Namespace) -> int:
    agent = args.agent[1:] if args.agent[:1] == ["--"] else args.agent
    try:
        template = json.loads(args.contract.read_text(encoding="utf-8"))
        requester = load_key(args.requester_key.read_text(encoding="utf-8"))
        result = run_agent(template, requester, agent, runs_dir=args.runs_dir,
                           model_upstream=args.model_upstream, cmcp_config=args.cmcp_config,
                           keep_content=not args.no_content,
                           task=args.task, name=args.name,
                           delegate=_peers(args.delegate))
    except (OSError, ValueError, RunError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP
    for note in result.notes:
        print(f"agentrust: {note}", file=sys.stderr)
    if result.report is not None:
        _summary(result.report, result.bundle)
    return result.exit_code


def _peers(given: list[str] | None) -> dict[str, str]:
    peers = {}
    for item in given or []:
        name, sep, url = item.partition("=")
        if not sep or not name or not url:
            raise ValueError(f"--delegate {item!r}: give NAME=URL")
        peers[name] = url
    return peers


def _public_hex(value: str) -> str:
    """A requester's Ed25519 public key as raw hex: given so, or read from a PEM file."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    path = pathlib.Path(value)
    if not path.is_file():
        bytes.fromhex(value)  # ValueError if it is neither
        return value.lower()
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{value}: not an Ed25519 public key")
    return key.public_bytes_raw().hex()


def _host(args: argparse.Namespace) -> int:
    import uvicorn

    from agentrust_runtime.host import AgentHost, create_app

    command = args.agent_command[1:] if args.agent_command[:1] == ["--"] else args.agent_command
    try:
        host = AgentHost(
            args.agent, command, json.loads(args.contract.read_text(encoding="utf-8")),
            load_key(args.requester_key.read_text(encoding="utf-8")),
            [_public_hex(v) for v in args.trust_requester],
            runs_dir=args.runs_dir, model_upstream=args.model_upstream,
            cmcp_config=args.cmcp_config, keep_content=not args.no_content,
            delegate=_peers(args.delegate))
    except (OSError, ValueError, RunError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP
    print(f"agentrust: hosting {args.agent} at http://127.0.0.1:{args.port}", file=sys.stderr)
    uvicorn.run(create_app(host), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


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
