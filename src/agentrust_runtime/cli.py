"""``agentrust``: run an agent as a recorded run, and verify a run's bundle.

``agentrust <agent> [its arguments]`` records an agent with no setup
(agentrust_runtime.launch); the commands below give full control."""

from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import sys
import time
from typing import Any

from agentrust_trace.sign import load_key
from agentrust_trace.signals import run_report

from agentrust_runtime import asks
from agentrust_runtime.watch import Watch
from agentrust_runtime.run import BUNDLE, EXIT_SETUP, Approvals, RunError, rerun_request, run_agent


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
    start.add_argument(
        "--no-honeytokens", action="store_true",
        help="plant no fake credentials (by default the agent gets some no honest agent "
             "uses: one sent to the model stops the run)",
    )
    start.add_argument("--task", help="what the run is for; its salted commitment is signed into "
                       "the contract and the text is kept in the run directory only")
    start.add_argument("--name", help="a name for the run, signed into the contract as it is")
    start.add_argument(
        "--delegate", action="append", metavar="NAME=URL",
        help="let the agent hand tasks to the agent NAME hosted at URL (`agentrust host`), "
             "through cMCP's agent.delegate tool; repeatable",
    )
    start.add_argument("--approvals", action="store_true",
                       help="hold each action the model asks for until a person answers it "
                            "(the dashboard, or `agentrust approve`); needs --model-upstream")
    start.add_argument("--approval-timeout", type=int, default=300, metavar="SECONDS",
                       help="an action not answered in time is denied (default 300)")
    start.add_argument("--approval-except", action="append", metavar="TOOL",
                       help="a tool, by the model's name for it, that runs without asking; "
                            "repeatable. Never one that can write files")
    start.add_argument("--deny-limit", type=int, metavar="N",
                       help="stop the run after N actions are not approved")
    start.add_argument("--deny-guidance", action="append", metavar="TOOL=TEXT",
                       help="the text the agent gets when TOOL is denied, so it can take "
                            "another way (* for any tool without its own); repeatable")
    start.add_argument("--approval-alias", action="append", metavar="ASKED=CARRIED",
                       help="the name cMCP carries a tool under, for a model name that differs "
                            "beyond the usual rule; repeatable")
    start.add_argument("--explore-all", action="store_true",
                       help="explore every action a person denies: the model proposes other "
                            "ways and the person chooses one")
    start.add_argument("--watch", action="store_true",
                       help="record what the agent does on this machine: the programs it "
                            "runs, the files it uses and where it connects (Linux)")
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
    view.add_argument("--controls", type=pathlib.Path, metavar="FILE",
                      help="the rules file to show and edit (default: controls.md in the config "
                           "directory)")

    show = sub.add_parser("open", help="open the dashboard in the browser, signed in to "
                          "answer (the agent cannot sign in)")
    show.add_argument("run", nargs="?", help="the run to show")
    show.add_argument("--port", type=int, help="the dashboard's port (default: the one runs use)")

    rule = sub.add_parser("controls", help="where the rules file (controls.md) is, and whether "
                          "its rules are valid")
    rule.add_argument("--agent", help="also list the rules a run of this agent gets")

    answer = sub.add_parser("approve", help="list the actions a run holds for a person, or "
                            "answer one")
    answer.add_argument("run_dir", type=pathlib.Path, help="the run's directory")
    answer.add_argument("ask", nargs="?",
                        help="the ask (or list of ways) to answer; omitted, list what waits")
    answer.add_argument("--deny", action="store_true", help="deny it (the default is to allow)")
    answer.add_argument("--remember", choices=asks.REMEMBER,
                        help="allow this same action, or this tool, again for the rest of the run")
    answer.add_argument("--again", action="store_true",
                        help="allowing an action that may have happened already: do it again as "
                             "a new operation (the default retries the same operation, which a "
                             "service with a Commit Guard does at most once)")
    answer.add_argument("--explore", action="store_true",
                        help="deny it and have the model propose other ways to choose from")
    answer.add_argument("--choose", metavar="N",
                        help="for a list of ways: the path to take, by its number, or none")
    answer.add_argument("--handover", choices=asks.HANDOVER,
                        help="allowing a hand-off: what of this run's approvals the other agent's "
                             "run gets (default all)")
    answer.add_argument("--keep", action="append", metavar="ITEM",
                        help="with --handover selected: an item to hand over (deny_limit, "
                             "explore_all, aliases, except:TOOL); repeatable")

    follow = sub.add_parser("track", help="record plain `<agent>` from now on, through a shim "
                            "(agentrust track [options] <agent>)")
    follow.add_argument("words", nargs=argparse.REMAINDER)
    unfollow = sub.add_parser("untrack", help="remove an agent's shim")
    unfollow.add_argument("words", nargs=argparse.REMAINDER)
    sub.add_parser("tracked", help="the agents with a shim, and whether each is in effect")

    reach = sub.add_parser("connect", help="show a server's runs in this machine's dashboard, "
                           "and answer for them, over SSH")
    reach.add_argument("destination", help="the server, as user@host or an SSH config alias")
    reach.add_argument("--name", help="what the dashboard calls it (default: the host's name)")
    reach.add_argument("--agentrust", metavar="COMMAND",
                       help="how agentrust is run on the server, if it is not on its PATH")
    reach.add_argument("-o", "--option", action="append", metavar="KEY=VALUE",
                       help="an ssh option (Port, User, IdentityFile, ...); repeatable")
    reach.add_argument("--no-open", action="store_true", help="do not open the browser")
    servers = sub.add_parser("hosts", help="the servers the dashboard shows; "
                             "`hosts remove NAME` removes one")
    servers.add_argument("words", nargs="*")
    sub.add_parser("dashboard-link", help="(run by `agentrust connect` on a server) start its "
                   "dashboard if needed; print its port and a one-time sign-in code")
    keys = sub.add_parser("approvers", help="your passkeys, which each answer must be signed by "
                          "(set up in the dashboard); `approvers import` reads JSON on stdin")
    keys.add_argument("words", nargs="*")

    chip = sub.add_parser("tpm", help="this machine's TPM: enroll it so each run is quoted by "
                          "it (hardware attestation), say how it stands, or forget it")
    chip.add_argument("action", choices=["enroll", "status", "forget", "challenge"], nargs="?",
                      default="status")
    chip.add_argument("step", nargs="?", choices=["start", "answer", "finish"],
                      help=argparse.SUPPRESS)  # challenge: run by another machine over SSH
    chip.add_argument("--unsigned", action="store_true",
                      help="enroll without your passkey's signature (said so in each run)")
    chip.add_argument("--server", metavar="NAME",
                      help="enroll a connected server's TPM (agentrust connect), this machine "
                           "running the challenge and signing it")

    stamps = sub.add_parser("timestamps", help="timestamps of the run ledger from an outside "
                            "authority (RFC 3161; only a digest is sent): on, off, status, stamp")
    stamps.add_argument("action", choices=["on", "off", "status", "stamp"], nargs="?",
                        default="status")
    stamps.add_argument("--url", default=None,
                        help="the authority's address (default: FreeTSA, "
                             "https://freetsa.org/tsr)")
    stamps.add_argument("--roots", type=pathlib.Path,
                        help="its root certificate(s), PEM (default for FreeTSA: fetched from "
                             "freetsa.org, its fingerprint shown to compare)")
    stamps.add_argument("--runs-dir", type=pathlib.Path,
                        help="whose ledger (default: where `agentrust <agent>` keeps its runs)")

    again = sub.add_parser("rerun", help="start an ended run's agent again, as the run's next "
                           "attempt (the dashboard re-runs a live one)")
    again.add_argument("run", help="the run: its folder, or its name in --runs-dir")
    again.add_argument("--rule", action="append", default=[], metavar="LINE",
                       help="a rule (as in controls.md, restrict or prefer) the new attempt gets "
                            "as its own; repeatable. None: the first attempt's rules")
    again.add_argument("--runs-dir", type=pathlib.Path,
                       help="where to look for the run by name (default: where `agentrust "
                            "<agent>` keeps its runs)")

    check = sub.add_parser("verify", help="verify a run bundle")
    check.add_argument("bundle", type=pathlib.Path)
    check.add_argument("--trusted-requester", type=pathlib.Path, action="append",
                       help="a requester public key (JWK file) to require; repeatable")

    given = sys.argv[1:] if argv is None else list(argv)
    if given[:1] in (["track"], ["untrack"]) and given[1:2] not in (["-h"], ["--help"]):
        # Their words are the launcher's options and an agent: argparse would take
        # the options for its own.
        from agentrust_runtime import launch as launcher

        return (launcher.track if given[0] == "track" else launcher.untrack)(given[1:])
    if given and given[0] not in sub.choices and given[0] not in ("-h", "--help"):
        from agentrust_runtime.launch import launch

        try:
            return launch(given)
        except KeyboardInterrupt:  # Ctrl-C before or after the agent ran
            return 130
    args = parser.parse_args(given)
    try:
        if args.command == "run":
            return _run(args, given)
        if args.command == "rerun":
            return _rerun(args)
        if args.command == "dashboard":
            return _dashboard(args)
        if args.command == "open":
            from agentrust_runtime import launch as launcher

            return launcher.open_dashboard(args.run, args.port)
        if args.command == "host":
            return _host(args)
        if args.command == "approve":
            return _approve(args)
        if args.command == "controls":
            return _controls(args)
        if args.command == "connect":
            return _connect(args)
        if args.command == "hosts":
            return _hosts(args)
        if args.command == "approvers":
            return _approvers(args)
        if args.command == "timestamps":
            return _timestamps(args)
        if args.command == "tpm":
            return _tpm(args)
        if args.command == "dashboard-link":
            from agentrust_runtime import launch as launcher

            return launcher.dashboard_link()
        if args.command == "tracked":
            from agentrust_runtime import launch as launcher

            return launcher.tracked()
        return _verify(args)
    except KeyboardInterrupt:  # Ctrl-C before or after the agent ran
        return 130


def _dashboard(args: argparse.Namespace) -> int:
    import uvicorn

    from agentrust_runtime.dashboard import CODE_SECONDS, SignIn, create_app, serve_codes

    sign_in = SignIn()
    try:
        serve_codes(sign_in, args.port)
    except OSError as exc:
        print(f"agentrust: the dashboard could not hand out sign-in codes: {exc}",
              file=sys.stderr)
        return EXIT_SETUP
    url = f"http://localhost:{args.port}"  # as the browser opens it: passkeys need a name
    print(f"agentrust: dashboard for {args.runs_dir} at {url}\n"
          f"agentrust: sign in to answer (good once, for {CODE_SECONDS} s): "
          f"{url}/login?code={sign_in.code()}; later, `agentrust open --port {args.port}`",
          file=sys.stderr)
    from agentrust_runtime import controls, launch

    from agentrust_runtime import hosts as servers

    path = args.controls or launch.config_dir(os.environ) / controls.FILE
    from agentrust_runtime import approvers as passkeys
    from agentrust_runtime import requesters

    app = create_app(args.runs_dir, controls=path, sign_in=sign_in,
                     hosts=launch.config_dir(os.environ) / servers.HOSTS_FILE,
                     ssh_folder=launch.ssh_folder(os.environ),
                     approvers=launch.config_dir(os.environ) / passkeys.FILE,
                     requesters=launch.config_dir(os.environ) / requesters.FILE,
                     witnessed=launch.state_dir(os.environ) / "witnessed.json",
                     timestamps=launch.config_dir(os.environ),
                     config=launch.config_dir(os.environ))
    # Stopping, the page's open event streams end after 2 seconds: else a stopped
    # dashboard would wait on them, not listening and never gone.
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning",
                timeout_graceful_shutdown=2)
    return 0


def _connect(args: argparse.Namespace) -> int:
    import shlex
    import time
    import urllib.request

    from agentrust_runtime import controls, launch
    from agentrust_runtime import hosts as servers

    def say(text: str) -> None:
        print(f"agentrust: {text}", file=sys.stderr)

    environ = os.environ
    try:
        host = servers.Host(args.name or servers.name_for(args.destination), args.destination,
                            tuple(shlex.split(args.agentrust)) if args.agentrust
                            else ("agentrust",),
                            tuple(args.option or ()))
    except (servers.HostsError, ValueError) as exc:
        say(str(exc))
        return EXIT_SETUP
    hosts_file = launch.config_dir(environ) / servers.HOSTS_FILE
    folder = launch.ssh_folder(environ)
    from agentrust_runtime import approvers as passkeys

    try:
        mine = passkeys.load(launch.config_dir(environ) / passkeys.FILE)
    except passkeys.ApproversError as exc:
        say(f"{exc}; set your passkeys up again in the dashboard")
        return EXIT_SETUP
    if (code := servers.connect(host, hosts_file, folder, say, mine)) != 0:
        return code
    try:
        url = launch.dashboard(launch._private_dir(launch.data_dir(environ) / "runs"),
                               launch.state_dir(environ) / "dashboard.json",
                               controls=launch.config_dir(environ) / controls.FILE)
    except (OSError, ValueError) as exc:
        say(str(exc))
        return EXIT_SETUP
    state, problem, deadline = "connecting", None, time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/hosts", timeout=5) as response:  # noqa: S310
                found = next((h for h in json.load(response)["hosts"] if h["name"] == host.name),
                             None)
        except (OSError, ValueError, KeyError, TypeError):
            found = None
        if found:
            state, problem = found["state"], found.get("problem")
            if state == "connected":
                break
        time.sleep(0.5)
    if state != "connected":
        say(f"{host.name} is added, but the dashboard could not reach it yet"
            f"{': ' + problem if problem else ''}")
        return 1
    say(f"connected: {host.name} ({host.destination}); its runs are in the dashboard at "
        f"{launch.page_url(url)}")
    if not args.no_open and not launch.open_browser(launch.signed_in_link(url)):
        say("no browser could be opened; `agentrust open` opens it signed in")
    return 0


def _tpm(args: argparse.Namespace) -> int:
    """`agentrust tpm`: enroll this machine's TPM (its attestation key signed
    by your passkey in the dashboard, or --unsigned), say how it stands, or forget it."""
    from agentrust_runtime import approvers as passkeys
    from agentrust_runtime import launch
    from agentrust_runtime import tpm

    config = launch.config_dir(os.environ)
    try:
        if args.action == "challenge":
            # Run on a server, by the machine enrolling it (hosts.enroll_tpm).
            if args.step == "start":
                print(json.dumps(tpm.prepare(config)))
            elif args.step == "answer":
                blob = base64.b64decode(sys.stdin.read().strip(), validate=True)
                print(tpm.activate(config, blob).hex())
            elif args.step == "finish":
                tpm.finish_by_machine(config, json.loads(sys.stdin.read()))
            else:
                raise tpm.TpmError("challenge: start, answer or finish")
            return 0
        if args.action == "enroll" and args.server:
            from agentrust_runtime import hosts as servers

            host = next((h for h in servers.load(config / servers.HOSTS_FILE)
                         if h.name == args.server), None)
            if host is None:
                raise tpm.TpmError(f"no server {args.server!r}: `agentrust connect` it first")
            key, _ = launch.requester_key(config / "requester.pem")
            return servers.enroll_tpm(host, launch.ssh_folder(os.environ), key,
                                      lambda m: print(f"agentrust: {m}", file=sys.stderr))
        if args.action == "forget":
            print("agentrust: the TPM enrollment is forgotten; runs are not attested" if
                  tpm.forget(config) else "agentrust: the TPM was not enrolled")
            return 0
        if args.action == "status":
            found = tpm.enrolled(config)
            why = tpm.unavailable()
            if found is None:
                print("TPM: not enrolled" + (f" ({why})" if why else
                                             "; `agentrust tpm enroll` to attest each run"))
                if tpm.pending(config):
                    print("  an enrollment waits for your passkey: open the dashboard")
                return 0
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(found["at"] / 1000))
            by = found["by"]["kind"]
            print(f"TPM: enrolled {when}, " + {"passkey": "signed with your passkey",
                                                "machine": "signed by another machine",
                                                "none": "not signed"}.get(by, by))
            print("  each run is quoted by it" if why is None else f"  but now: {why}")
            return 0
        if passkeys.load(config / passkeys.FILE) == [] and not args.unsigned:
            raise tpm.TpmError("no passkey is set up to sign the enrollment: set one up in the "
                               "dashboard, or enroll with --unsigned")
        tpm.prepare(config)
        if args.unsigned:
            tpm.finish(config, {"kind": "none"})
            print("agentrust: the TPM is enrolled, unsigned: each run is quoted by it, and says "
                  "no one signed the enrollment")
            return 0
        print("agentrust: confirm the TPM's enrollment with your passkey in the dashboard")
        return launch.open_dashboard(None, None, os.environ)
    except (tpm.TpmError, passkeys.ApproversError, OSError, ValueError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP


def _timestamps(args: argparse.Namespace) -> int:
    """`agentrust timestamps`: turn timestamps of the run ledger on or off, say
    how they stand, or have the ledger's head stamped now."""
    from agentrust_runtime import launch
    from agentrust_runtime import ledger as runs_ledger

    try:
        from agentrust_runtime import timestamps as stamps
    except ImportError:
        print("agentrust: timestamps need the extra: pip install 'agentrust-runtime[timestamps]'",
              file=sys.stderr)
        return EXIT_SETUP
    config = launch.config_dir(os.environ)
    runs = (args.runs_dir or launch.data_dir(os.environ) / "runs").resolve()
    directory = runs_ledger.location(runs)
    try:
        if args.action == "on":
            url = args.url or stamps.FREETSA
            if args.roots is not None:
                pem = args.roots.read_text(encoding="utf-8")
            elif url == stamps.FREETSA:
                import httpx

                pem = httpx.get(stamps.FREETSA_ROOT, timeout=stamps.TIMEOUT).raise_for_status().text
            else:
                raise stamps.TimestampError("give the authority's root certificate (--roots)")
            for fingerprint in stamps.turn_on(config, url, pem):
                print(f"agentrust: root kept, SHA-256 {fingerprint}: compare it with the "
                      "authority's own")
            print(f"agentrust: timestamps on, from {url}; the ledger's head is sent (a digest "
                  "only) after a run ends, at most once an hour")
            return 0
        if args.action == "off":
            print("agentrust: timestamps off" if stamps.turn_off(config)
                  else "agentrust: timestamps were off")
            return 0
        chosen = stamps.settings(config)
        if args.action == "stamp":
            if chosen is None:
                raise stamps.TimestampError("timestamps are off: `agentrust timestamps on`")
            kept = stamps.stamp(directory, config, force=True)
            print("agentrust: the head was stamped already" if kept is None else
                  f"agentrust: head {kept['head']['seq']} stamped by {kept['url']}")
            return 0
        print(f"timestamps: {'on, from ' + chosen['url'] if chosen else 'off'}")
        entries, _ = runs_ledger.read_at(directory)
        for found in stamps.check(entries, stamps.read(directory),
                                  chosen["roots"] if chosen else None):
            seq = found["head"]["seq"] if isinstance(found["head"], dict) else "?"
            print(f"  head {seq}\t{found['state']}\t{found.get('url') or ''}"
                  f"{chr(9) + found['problem'] if found.get('problem') else ''}")
        return 0
    except (stamps.TimestampError, OSError, ValueError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP


def _approvers(args: argparse.Namespace) -> int:
    """`agentrust approvers`: your passkeys; `import`: add (and remove) passkeys
    from ``{"approvers": [...], "remove": [credential, ...]}`` on stdin, as
    `agentrust connect` and the dashboard send them to a server."""
    from agentrust_runtime import approvers as passkeys
    from agentrust_runtime import launch

    path = launch.config_dir(os.environ) / passkeys.FILE
    try:
        known = passkeys.load(path)
        if not args.words:
            for e in known:
                print(f"{e.get('name', 'passkey')}\t{e['key']['kty']}\t{e['credential']}")
            if not known:
                print("no passkeys: answers are not signed; set one up in the dashboard")
            return 0
        if args.words != ["import"]:
            print("agentrust: `agentrust approvers` lists them; `agentrust approvers import` "
                  "reads them on stdin", file=sys.stderr)
            return EXIT_SETUP
        given = json.loads(sys.stdin.read())
        if not (isinstance(given, dict) and set(given) <= {"approvers", "remove"}
                and isinstance(given.get("approvers", []), list)
                and isinstance(given.get("remove", []), list)
                and all(isinstance(c, str) for c in given.get("remove", []))):
            raise passkeys.ApproversError('send {"approvers": [...], "remove": [credential, ...]}')
        gone = set(given.get("remove", []))
        changed = passkeys.merged([e for e in known if e["credential"] not in gone],
                                  given.get("approvers", []))
        passkeys.save(path, changed)
    except (passkeys.ApproversError, ValueError, OSError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP
    print(f"agentrust: {len(changed)} passkey{'' if len(changed) == 1 else 's'} kept",
          file=sys.stderr)
    return 0


def _hosts(args: argparse.Namespace) -> int:
    from agentrust_runtime import launch
    from agentrust_runtime import hosts as servers

    hosts_file = launch.config_dir(os.environ) / servers.HOSTS_FILE
    folder = launch.ssh_folder(os.environ)
    if not args.words:
        return servers.listing(hosts_file, folder, sys.stdout)
    if len(args.words) == 2 and args.words[0] == "remove":
        return servers.remove(args.words[1], hosts_file, folder,
                              lambda text: print(f"agentrust: {text}", file=sys.stderr))
    print("agentrust: `agentrust hosts` lists the servers; `agentrust hosts remove NAME` "
          "removes one", file=sys.stderr)
    return EXIT_SETUP


def _controls(args: argparse.Namespace) -> int:
    from agentrust_runtime import controls, launch

    path = launch.config_dir(os.environ) / controls.FILE
    try:
        text = controls.read(path)
    except FileNotFoundError:
        print(f"{path}: none yet (the dashboard's Controls makes it)")
        return 0
    except (OSError, UnicodeDecodeError, controls.ControlsError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return 1
    sections, problems = controls.parse(text)
    for p in problems:
        print(f"{path}:{p.line}: {p.message}", file=sys.stderr)
    if problems:
        return 1
    print(f"{path}: {sum(len(s.restrict) + len(s.prefer) for s in sections.values())} rules in "
          f"{len(sections)} sections")
    if args.agent:
        got = controls.for_agent(text, args.agent, path)
        for r in got.restrict:
            print(f"  restrict {r.kind} {r.pattern}" + (f": {r.reason}" if r.reason else "")
                  + f"  ({r.section}, line {r.line})")
        for text_ in got.prefer:
            print(f"  prefer: {text_}")
        print(f"  limit {got.limit}")
    return 0


def _run(args: argparse.Namespace, given: list[str] | None = None) -> int:
    from agentrust_runtime import controls

    agent = args.agent[1:] if args.agent[:1] == ["--"] else args.agent
    try:  # the rules a person re-ran the agent with (this attempt's own), and the run before
        added, continues = rerun_request()
    except RunError as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return EXIT_SETUP
    book = _runs_ledger(args.runs_dir)
    while True:  # once, and again each time a person re-runs it from the dashboard
        try:
            template = json.loads(args.contract.read_text(encoding="utf-8"))
            requester = load_key(args.requester_key.read_text(encoding="utf-8"))
            result = run_agent(template, requester, agent, runs_dir=args.runs_dir,
                               model_upstream=args.model_upstream, cmcp_config=args.cmcp_config,
                               keep_content=not args.no_content,
                               task=args.task, name=args.name,
                               delegate=_peers(args.delegate), approvals=_approvals(args),
                               watch=_watch(args),
                               controls=controls.with_run(controls.Controls(), added) if added
                               else None,
                               continues=continues, restartable=True, relaunch=given,
                               own_rules=added, ledger=book,
                               attest=_tpm_attester(), honeytokens=not args.no_honeytokens)
        except (OSError, ValueError, RunError) as exc:
            print(f"agentrust: {exc}", file=sys.stderr)
            return EXIT_SETUP
        for note in result.notes:
            print(f"agentrust: {note}", file=sys.stderr)
        if result.restart is None or result.run_id is None:
            break
        added = list(result.restart)
        continues = {"run": result.run_id, "by": "local-user", **(result.rerun_link or {})}
        print("agentrust: re-running the agent" + (f" with your new rules: {'; '.join(added)}"
                                                    if added else ""), file=sys.stderr)
    if result.report is not None:
        _summary(result.report, result.bundle)
    return result.exit_code


def _tpm_attester() -> Any:
    """What quotes each run's contract when this machine's TPM is enrolled
    (`agentrust tpm enroll`), else None."""
    from agentrust_runtime import launch
    from agentrust_runtime import tpm

    return tpm.attester(launch.config_dir(os.environ))


def _runs_ledger(runs_dir: pathlib.Path) -> Any:
    """The ledger of *runs_dir* (trace-spec docs/rfcs/run-ledger.md), or None, said."""
    from agentrust_runtime import launch
    from agentrust_runtime import ledger as runs_ledger

    book, why = runs_ledger.for_runs(runs_dir, launch.config_dir(os.environ))
    if why:
        print(f"agentrust: {why}", file=sys.stderr)
    return book


def _rerun(args: argparse.Namespace) -> int:
    """`agentrust rerun`: start an ended run's agent again, in its folder, with the
    agentrust command line it was started with, as the run's next attempt; only
    once its signed run_start shows the agent's command is the one kept."""
    from agentrust_trace.behavior import block_digest
    from agentrust_trace.edge import Committer

    from agentrust_runtime import controls
    from agentrust_runtime.launch import data_dir
    from agentrust_runtime.run import LAUNCH, RERUN_ENV

    given = pathlib.Path(args.run)
    directory = given if given.is_dir() else (
        args.runs_dir or data_dir(os.environ) / "runs") / args.run
    if (directory / asks.RESTARTABLE).exists():
        print(f"agentrust: {directory.name} is still running: re-run it from the dashboard, "
              "or stop it first", file=sys.stderr)
        return 1
    try:
        kept = json.loads((directory / LAUNCH).read_text(encoding="utf-8"))
        argv, cwd, command = kept["argv"], kept["cwd"], kept["command"]
        if not (isinstance(argv, list) and all(isinstance(a, str) for a in argv) and argv
                and isinstance(cwd, str) and isinstance(command, list)):
            raise ValueError("not a launch record")
        blocks = json.loads((directory / "bundle.json").read_text(encoding="utf-8"))["blocks"]
        [start] = [b for b in blocks if b.get("kind") == "run_start" and b.get("edge") == "wrapper"]
        text = (directory / "commitment.key").read_text(encoding="utf-8").strip()
        key = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except FileNotFoundError as exc:
        missing = pathlib.Path(exc.filename or "").name
        print(f"agentrust: {directory} cannot be re-run: it has no {missing} (only an ended run "
              "`agentrust <agent>` or `agentrust run` started is)", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"agentrust: {directory} cannot be re-run: {exc}", file=sys.stderr)
        return 1
    if Committer(key).json(command) != start.get("body", {}).get("command"):
        print(f"agentrust: {directory.name} cannot be re-run: its kept command is not the one its "
              "record signed", file=sys.stderr)
        return 1
    try:
        controls.with_run(controls.Controls(), args.rule)  # each a rule the run takes
    except ValueError as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return 1
    if args.rule and not asks.takes_rules(directory):
        print(f"agentrust: {directory.name} had no model gateway, which enforces a run's rules: "
              "re-run it without --rule", file=sys.stderr)
        return 1
    print(f"agentrust: re-running {directory.name} in {cwd}: agentrust {' '.join(argv)}"
          + (f", with your rules: {'; '.join(args.rule)}" if args.rule else ""), file=sys.stderr)
    os.chdir(cwd)
    # A run's id is its run_start's digest.
    env = {**os.environ, RERUN_ENV: json.dumps({"run": block_digest(start), "rules": args.rule})}
    os.execve(sys.executable, [sys.executable, "-m", "agentrust_runtime.cli", *argv], env)
    return 0  # not reached


def _watch(args: argparse.Namespace) -> Watch | None:
    """The watch for `agentrust run --watch`, refusing the agent the dashboard
    runs use (if one was started), its sign-in codes and its SSH connections,
    changes to your passkeys and servers files, and the requester's key."""
    if not args.watch:
        if args.approvals:
            raise ValueError("--approvals needs --watch: without it the agent could answer its "
                             "own approvals")
        return None
    from agentrust_runtime import launch

    try:
        known = json.loads((launch.state_dir(os.environ) / "dashboard.json").read_text(
            encoding="utf-8"))
        ports = [int(known["port"])]
    except (OSError, ValueError, KeyError, TypeError):
        ports = []
    from agentrust_runtime import approvers as passkeys
    from agentrust_runtime import hosts as servers

    config = launch.config_dir(os.environ)
    # The requester's key too: with it, anyone could sign a run's contract as you.
    from agentrust_runtime import ledger as runs_ledger
    from agentrust_runtime import tpm

    return Watch(pathlib.Path.cwd(), guard=[config / passkeys.FILE, config / servers.HOSTS_FILE,
                                            config / "trusted-requesters.json",
                                            launch.state_dir(os.environ) / "witnessed.json",
                                            config / "timestamps.json",
                                            *runs_ledger.guarded(args.runs_dir.resolve())],
                 # Keys it may not even read: with them it could sign runs as you.
                 secrets=[args.requester_key.resolve(), config / runs_ledger.KEY,
                          *tpm.guarded(config)],
                 closed_ports=ports, closed_paths=[launch.ssh_folder(os.environ)])


def _approvals(args: argparse.Namespace) -> Approvals | None:
    given = [args.approval_except, args.deny_limit, args.deny_guidance, args.approval_alias]
    if not args.approvals:
        if any(v is not None for v in given) or args.approval_timeout != 300 or (
                args.explore_all):
            raise ValueError("the approval options go with --approvals")
        return None
    guidance = _pairs("--deny-guidance", args.deny_guidance, "TOOL=TEXT")
    from agentrust_runtime import approvers as passkeys
    from agentrust_runtime import launch

    # Your passkeys (set up in the dashboard): each answer must be signed by one.
    pinned = passkeys.load(launch.config_dir(os.environ) / passkeys.FILE)
    return Approvals(
        approvers=tuple(pinned),
        timeout_seconds=args.approval_timeout,
        except_tools=tuple(args.approval_except or ()),
        deny_limit=args.deny_limit,
        guidance={tool: text for tool, text in guidance.items() if tool != "*"},
        default_guidance=guidance.get("*"),
        aliases=_pairs("--approval-alias", args.approval_alias, "ASKED=CARRIED"),
        explore_all=args.explore_all,
    )


def _pairs(flag: str, given: list[str] | None, shape: str) -> dict[str, str]:
    pairs = {}
    for item in given or []:
        name, sep, value = item.partition("=")
        if not sep or not name or not value:
            raise ValueError(f"{flag} {item!r}: give {shape}")
        pairs[name] = value
    return pairs


def _approve(args: argparse.Namespace) -> int:
    path = args.run_dir / asks.ASKS
    if not path.is_file():
        print(f"agentrust: {args.run_dir} holds no actions for approval", file=sys.stderr)
        return 2
    try:
        contract = json.loads((args.run_dir / "contract.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        contract = {}
    signed = isinstance(contract, dict) and isinstance(contract.get("approvals"), dict) and bool(
        contract["approvals"].get("approvers"))
    if signed and (args.ask is not None or args.choose is not None):
        # A passkey signs in the browser only: nothing weaker may answer.
        print(f"agentrust: this run takes answers signed with your passkey only; answer in the "
              f"dashboard: agentrust open {args.run_dir.name}", file=sys.stderr)
        return 2
    if args.ask is None:
        if args.deny or args.remember or args.explore or args.choose is not None:
            print("agentrust: name the ask to answer", file=sys.stderr)
            return 2
        import time

        now = time.time()
        for entry in asks.waiting(path, now):
            shown = json.dumps(entry.get("input"), ensure_ascii=False)
            who = f"[{entry['agent']}] " if entry.get("agent") else ""
            print(f"{entry['ask']}  {who}{entry.get('tool')}  {shown}  "
                  f"({round(entry['until'] - now)} s left)")
            if entry.get("maybe_done"):
                print("  may have happened already: the same action ran before and its reply "
                      "was lost, so it may have taken effect. Allowing retries the same "
                      "operation; --again does it again")
            handing = entry.get("handover")
            if isinstance(handing, dict):
                print("  a hand-off: --handover all|none|selected; handing over all gives "
                      + json.dumps(handing.get("all"), ensure_ascii=False))
        for entry in asks.ways(path, now):
            print(f"{entry['ways']}  other ways ({round(entry['until'] - now)} s left); "
                  "choose with --choose N, or --choose none")
            for n, way in enumerate(entry["paths"]):
                print(f"  {n}. {way['title']}  [{', '.join(way['tools'])}]")
                for line in str(way["plan"]).splitlines():
                    print(f"       {line}")
        return 0
    if args.choose is not None:
        if args.deny or args.remember or args.explore or args.again:
            print("agentrust: --choose answers a list of ways on its own", file=sys.stderr)
            return 2
        try:
            index = None if args.choose == "none" else int(args.choose)
            done = asks.choose(path, args.ask, index)
        except (OSError, ValueError) as exc:
            print(f"agentrust: {exc}", file=sys.stderr)
            return 2
        if not done:
            print(f"agentrust: no list of ways {args.ask} waits for a choice", file=sys.stderr)
            return 1
        print(f"agentrust: {'declined' if index is None else f'chose path {index} of'} "
              f"{args.ask}", file=sys.stderr)
        return 0
    allow = not (args.deny or args.explore)
    try:
        done = asks.answer(path, args.ask, allow, args.remember, explore=args.explore,
                           handover=args.handover, keep=args.keep, again=args.again)
    except (OSError, ValueError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return 2
    if not done:
        print(f"agentrust: nothing waits for an answer to {args.ask}", file=sys.stderr)
        return 1
    said = "allowed" if allow else "denied, exploring other ways for" if args.explore else "denied"
    print(f"agentrust: {said} {args.ask}", file=sys.stderr)
    return 0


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
            delegate=_peers(args.delegate),
            ledger=_runs_ledger(args.runs_dir), attest=_tpm_attester())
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
