"""`agentrust <agent>`: record an agent with one command.

    agentrust claude "fix the failing tests"
    agentrust [--approvals] [--no-open] <agent> [the agent's own arguments]

Everything ``agentrust run`` needs is set up on the way:

- a requester key for this machine, made on first use (``agentrust`` in the
  config directory, 0600), which signs each run's contract;
- a contract that records everything and limits nothing;
- the model upstream: what the agent would have used (its provider's address,
  or the ``ANTHROPIC_BASE_URL`` / ``OPENAI_BASE_URL`` already set);
- one dashboard for all runs, started if it is not running, opened in the
  browser on this run.

A profile says how a known agent reaches its model. Yours go in ``agents.toml``
in the config directory, one table per program name (they replace a built-in
profile of the same name)::

    [agents.myagent]
    title = "My agent"                # how runs are named; the program name by default
    providers = ["openai"]            # whose SDK it uses: "anthropic", "openai"
    upstream.openai = "https://api.groq.com/openai/v1"   # where its calls go

Any other program runs with both providers' base URLs pointed at the gateway; if
it never uses them, the run records no model calls, and the end of the run says so.
"""

from __future__ import annotations

import contextlib
import dataclasses
import getpass
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
import tomllib
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime import controls as controls_file
from agentrust_runtime import approvers as passkeys
from agentrust_runtime import hosts as servers
from agentrust_runtime import tpm
from agentrust_runtime.identity import identity

#: Where each provider's SDK sends requests unless told otherwise.
PROVIDER_URLS = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com/v1"}
#: The variable each provider's SDK reads its base URL from.
PROVIDER_VARIABLES = {"anthropic": "ANTHROPIC_BASE_URL", "openai": "OPENAI_BASE_URL"}
DASHBOARD_PORT = 8700


@dataclasses.dataclass(frozen=True)
class Profile:
    """What AgenTrust knows about an agent: how it reaches its model."""

    name: str
    title: str
    providers: tuple[str, ...]
    #: What this kind of run does not record, said at its start.
    unseen: tuple[str, ...] = ()
    #: Its own files, under the home (settings, login, cache): what the watch
    #: classes as the agent's own.
    own: tuple[str, ...] = ()
    #: Where a provider's calls go, when the profile says (else as the agent would).
    upstream: tuple[tuple[str, str], ...] = ()
    #: Where its calls go, worked out from its own settings (wins over upstream).
    routes: Callable[[Mapping[str, str]], dict[str, str]] | None = None
    #: Arguments after its name, from the run's environment: what points it at
    #: the gateway when no base URL variable does.
    arguments: Callable[[Mapping[str, str]], list[str]] | None = None
    #: It answers --version (the run signs what it says).
    versioned: bool = False
    #: More arguments when a person may hold its calls (--approvals): what keeps
    #: it waiting as long as that takes.
    waiting: tuple[str, ...] = ()


CHATGPT_CODEX = "https://chatgpt.com/backend-api/codex"


def _codex_routes(environ: Mapping[str, str]) -> dict[str, str]:
    """Codex's upstream by how it is logged in (only ``auth_mode`` is read): a
    ChatGPT login talks to ChatGPT's Codex backend, an API key to OpenAI's API."""
    home = pathlib.Path(environ.get("CODEX_HOME") or pathlib.Path.home() / ".codex")
    try:
        mode = json.loads((home / "auth.json").read_text(encoding="utf-8")).get("auth_mode")
    except (OSError, ValueError, AttributeError):
        mode = None
    if mode == "chatgpt":
        return {"openai": CHATGPT_CODEX}
    return {"openai": environ.get("OPENAI_BASE_URL", "").strip() or PROVIDER_URLS["openai"]}


def _codex_arguments(env: Mapping[str, str]) -> list[str]:
    """A model provider for this run: the gateway, Responses over HTTPS (the
    gateway records no WebSocket), with Codex's own OpenAI login."""
    settings = ["model_provider=agentrust", 'model_providers.agentrust.name="AgenTrust"',
                f"model_providers.agentrust.base_url={json.dumps(env['OPENAI_BASE_URL'])}",
                'model_providers.agentrust.wire_api="responses"',
                "model_providers.agentrust.requires_openai_auth=true",
                "model_providers.agentrust.supports_websockets=false"]
    return [word for setting in settings for word in ("-c", setting)]


#: Said of an agent whose tools run here, when the run does not watch it.
TOOLS_UNWATCHED = ("its tools run on this machine: the run records what the model asks to run "
                   "and the results it is given, not the running itself")

#: Agents AgenTrust knows by the command that starts them.
PROFILES = {
    "claude": Profile(
        "claude", "Claude Code", ("anthropic",),
        (TOOLS_UNWATCHED,),
        own=(".claude", ".claude.json", ".claude.json.backup", ".cache/claude",
             ".cache/claude-cli-nodejs", ".local/share/claude", ".local/state/claude"),
        versioned=True),
    "codex": Profile(
        "codex", "Codex CLI", ("openai",),
        (TOOLS_UNWATCHED,
         "a model provider set in its own config is replaced for this run"),
        routes=_codex_routes, arguments=_codex_arguments,
        # Codex gives up on a stream with no event for 5 minutes (a keepalive
        # comment is not one), and re-sends the request. While a person decides,
        # nothing comes; a model that stalls is cut off by the gateway (600 s).
        waiting=("-c", "model_providers.agentrust.stream_idle_timeout_ms=86400000"),
        own=(".codex",), versioned=True),
}


def generic(command: str) -> Profile:
    """Any other program: both providers' SDKs are pointed at the gateway."""
    return Profile(command, command, ("anthropic", "openai"),
                   ("a program that reaches its model another way leaves no model calls",))


def profiles(path: pathlib.Path) -> dict[str, Profile]:
    """The built-in profiles, with the user's from *path* (``agents.toml``) over
    them. A file that is not exactly right is refused, never half used."""
    known = dict(PROFILES)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return known
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"{path}: {exc}") from exc
    if set(data) - {"agents"} or not isinstance(data.get("agents", {}), dict):
        raise ValueError(f"{path}: only [agents.<program>] tables belong here")
    for name, table in data.get("agents", {}).items():
        where = f"{path}: [agents.{name}]"
        if not isinstance(table, dict) or set(table) - {"title", "providers", "upstream"}:
            raise ValueError(f"{where}: give only title, providers and upstream")
        title = table.get("title", name)
        providers = table.get("providers")
        upstream = table.get("upstream", {})
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"{where}: title must be text")
        if (not isinstance(providers, list) or not providers
                or not all(p in PROVIDER_URLS for p in providers)
                or len(set(providers)) != len(providers)):
            raise ValueError(f"{where}: providers must list some of "
                             f"{', '.join(sorted(PROVIDER_URLS))}")
        if not isinstance(upstream, dict) or not all(
                p in providers and isinstance(u, str) and u.startswith(("https://", "http://"))
                for p, u in upstream.items()):
            raise ValueError(f"{where}: upstream maps a listed provider to an http(s) URL")
        known[name] = Profile(name, title, tuple(providers),
                              ("its own settings decide how it reaches its model: if they "
                               "bypass these base URLs, its model calls are not recorded",),
                              upstream=tuple(sorted(upstream.items())))
    return known


def config_dir(environ: Mapping[str, str]) -> pathlib.Path:
    base = environ.get("XDG_CONFIG_HOME") or str(pathlib.Path.home() / ".config")
    return pathlib.Path(base) / "agentrust"


def data_dir(environ: Mapping[str, str]) -> pathlib.Path:
    base = environ.get("XDG_DATA_HOME") or str(pathlib.Path.home() / ".local" / "share")
    return pathlib.Path(base) / "agentrust"


def state_dir(environ: Mapping[str, str]) -> pathlib.Path:
    base = environ.get("XDG_STATE_HOME") or str(pathlib.Path.home() / ".local" / "state")
    return pathlib.Path(base) / "agentrust"


def ssh_folder(environ: Mapping[str, str]) -> pathlib.Path:
    """Where the dashboard's SSH connections to servers keep their sockets: the
    user's runtime folder (short, private, emptied at logout) when there is
    one, else the state folder. A socket's path is limited to about 104 bytes."""
    runtime = environ.get("XDG_RUNTIME_DIR")
    if runtime and os.path.isdir(runtime):
        return pathlib.Path(runtime) / "agentrust-ssh"
    return state_dir(environ) / "ssh"


def _private_dir(path: pathlib.Path) -> pathlib.Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def requester_key(path: pathlib.Path) -> tuple[Ed25519PrivateKey, bool]:
    """This machine's requester key, made on first use. Returns it and whether it
    was made now. A key others can read is refused, not used."""
    from agentrust_trace.sign import load_key

    _private_dir(path.parent)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        mode = os.stat(path, follow_symlinks=False).st_mode
        if mode & 0o077:
            raise ValueError(f"{path} can be read by others: run `chmod 600 {path}`") from None
        return load_key(path.read_text(encoding="utf-8")), False
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    return key, True


def contract(user: str) -> dict[str, Any]:
    """A contract that records everything and limits nothing, from this machine's user."""
    who = re.sub(r"[^A-Za-z0-9._@+~-]", "-", user)[:50] or "user"
    return {"requester": {"id": f"local:{who}"}}


def arguments(profile: Profile, approvals: bool
              ) -> Callable[[Mapping[str, str]], list[str]] | None:
    """The arguments a run puts after the program's name (see Profile)."""
    given = profile.arguments
    if given is None or not approvals or not profile.waiting:
        return given
    return lambda env: [*given(env), *profile.waiting]


def upstreams(profile: Profile, environ: Mapping[str, str]) -> dict[str, str]:
    """Where the gateway forwards each provider's calls: the profile's address,
    else the base URL the agent would have used (already set in the
    environment), else the provider's own."""
    if profile.routes is not None:
        return profile.routes(environ)
    named = dict(profile.upstream)
    out = {}
    for provider in profile.providers:
        given = environ.get(PROVIDER_VARIABLES[provider], "").strip()
        out[provider] = named.get(provider) or given or PROVIDER_URLS[provider]
    return out


# ── The dashboard ────────────────────────────────────────────────────────────


def _answers(url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/api/runs", timeout=2) as response:  # noqa: S310
            return bool(response.status == 200)
    except (OSError, ValueError):
        return False


def _port_free(port: int) -> bool:
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def dashboard(runs_dir: pathlib.Path, state: pathlib.Path, *,
              start: Callable[[list[str], pathlib.Path], int] | None = None,
              wait_seconds: float = 20.0, controls: pathlib.Path | None = None) -> str:
    """The URL of the dashboard for *runs_dir* (and the rules file *controls*):
    the one already running (as *state* records it, and only if it still
    answers), or a new one started in the background, which outlives this run."""
    _private_dir(state.parent)
    try:
        known = json.loads(state.read_text(encoding="utf-8"))
        url = f"http://127.0.0.1:{int(known['port'])}"
        # A dashboard whose process is there may be slow to answer on a busy
        # machine: asked three times before it is replaced (which signs out
        # every browser on it).
        if _alive(int(known["pid"])) and any(_answers(url) for _ in range(3)):
            if known.get("sign_in") is not True or known.get("hosts") is not True:
                # Started before sign-in: it takes answers from any program, so it
                # may not stay up beside the runs. Started before servers: it would
                # not show theirs.
                _stop_dashboard(int(known["pid"]))
            elif (known.get("runs_dir") == str(runs_dir)
                    and known.get("controls") == (str(controls) if controls else None)):
                return url
    except (OSError, ValueError, KeyError, TypeError):
        pass
    port = DASHBOARD_PORT if _port_free(DASHBOARD_PORT) else _free_port()
    argv = [sys.executable, "-m", "agentrust_runtime.cli", "dashboard",
            "--runs-dir", str(runs_dir), "--port", str(port),
            *(["--controls", str(controls)] if controls else [])]
    pid = (start or _start_background)(argv, state.with_name("dashboard.log"))
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + wait_seconds
    while not _answers(url):
        if time.monotonic() > deadline:
            raise ValueError(f"the dashboard did not start; see {state.with_name('dashboard.log')}")
        time.sleep(0.1)
    temp = state.with_suffix(".tmp")
    temp.write_text(json.dumps({"pid": pid, "port": port, "runs_dir": str(runs_dir),
                                "controls": str(controls) if controls else None,
                                "sign_in": True, "hosts": True}),
                    encoding="utf-8")
    os.chmod(temp, 0o600)
    temp.replace(state)
    return url


def _stop_dashboard(pid: int) -> None:
    """Stop the dashboard process *pid* recorded in the state file, if it is one."""
    try:
        command = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return  # not here, or not a system with /proc: nothing is known to be ours
    if b"agentrust_runtime.cli" in command and b"dashboard" in command:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGTERM)


def _start_background(argv: list[str], log: pathlib.Path) -> int:
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "ab") as handle:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=handle,
                                   stderr=handle, start_new_session=True)
    return process.pid


def open_browser(url: str) -> bool:
    """Open *url* in the browser, out of the agent's terminal. Whether a browser opener ran."""
    opener = {"darwin": "open", "win32": None}.get(sys.platform, "xdg-open")
    if opener is None or shutil.which(opener) is None:
        import webbrowser

        return webbrowser.open(url)
    subprocess.Popen([opener, url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return True


def page_url(url: str) -> str:
    """The dashboard at *url* as the browser opens it: on localhost, where
    passkeys work (they refuse an IP address); the service is the same."""
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://localhost:{parts.port}" if parts.hostname == "127.0.0.1" else url


def signed_in_link(url: str, fragment: str = "") -> str:
    """*url* (the dashboard's) as a link that signs the browser in, once, then
    shows the page at *fragment*; the plain page if no code could be had."""
    from agentrust_runtime.dashboard import fetch_code

    code = fetch_code(int(urllib.parse.urlsplit(url).port or 0))
    page = page_url(url)
    return f"{page}/login?code={code}{fragment}" if code else f"{page}/{fragment}"


def dashboard_link(environ: Mapping[str, str] | None = None, out: Any = None) -> int:
    """`agentrust dashboard-link`, which `agentrust connect` runs on a server: start
    its dashboard as runs do (or find it), and print its port and a one-time
    sign-in code as JSON."""
    from agentrust_runtime.dashboard import fetch_code

    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    try:
        url = dashboard(_private_dir(data_dir(environ) / "runs"),
                        state_dir(environ) / "dashboard.json",
                        controls=config_dir(environ) / controls_file.FILE)
    except (OSError, ValueError) as exc:
        print(f"agentrust: {exc}", file=sys.stderr)
        return 1
    port = int(urllib.parse.urlsplit(url).port or 0)
    code = fetch_code(port)
    if code is None:
        print(f"agentrust: the dashboard at {url} gave no sign-in code", file=sys.stderr)
        return 1
    print(json.dumps({"port": port, "code": code}), file=out)
    return 0


def open_dashboard(run: str | None, port: int | None,
                   environ: Mapping[str, str] | None = None, out: Any = None) -> int:
    """`agentrust open`: open the dashboard (on *port*, else the one runs use),
    signed in, on *run* if given."""
    environ = os.environ if environ is None else environ
    out = sys.stderr if out is None else out
    if port is None:
        try:
            port = int(json.loads((state_dir(environ) / "dashboard.json").read_text(
                encoding="utf-8"))["port"])
        except (OSError, ValueError, KeyError, TypeError):
            print("agentrust: no dashboard has been started; a run starts one "
                  "(agentrust <agent>), or `agentrust dashboard`", file=out)
            return 1
    url = f"http://127.0.0.1:{port}"
    link = signed_in_link(url, f"#run={run}" if run else "")
    if "/login?" not in link:
        print(f"agentrust: no dashboard answers at {url}", file=out)
        return 1
    if not open_browser(link):
        print("agentrust: no browser could be opened", file=out)
        return 1
    return 0


# ── Running an agent ─────────────────────────────────────────────────────────


@dataclasses.dataclass
class Options:
    approvals: bool = False
    #: Watch what the agent does on this machine (where the watch can run).
    watch: bool = True
    open_browser: bool = True
    keep_content: bool = True
    #: Plant fake credentials the gateway and the watch look for (--no-honeytokens).
    honeytokens: bool = True
    name: str | None = None
    task: str | None = None
    #: Started by a shim (`agentrust track`): inside a recorded run, the real
    #: program runs as it is, unrecorded twice.
    from_shim: bool = False
    #: This run's own rules (--rule), on top of controls.md's.
    rules: list[str] = dataclasses.field(default_factory=list)
    #: No rule may be added while the run goes on (--lock-rules).
    lock_rules: bool = False

    def words(self) -> list[str]:
        """These options as they are typed."""
        out = [flag for flag, on in (("--approvals", self.approvals),
                                     ("--no-watch", not self.watch),
                                     ("--no-open", not self.open_browser),
                                     ("--no-content", not self.keep_content),
                                     ("--no-honeytokens", not self.honeytokens),
                                     ("--lock-rules", self.lock_rules)) if on]
        for flag, value in (("--name", self.name), ("--task", self.task)):
            if value is not None:
                out += [flag, value]
        for rule in self.rules:
            out += ["--rule", rule]
        return out


USAGE = """usage: agentrust [--approvals] [--no-watch] [--no-open] [--no-content] [--no-honeytokens]
                 [--name NAME] [--task TEXT] [--rule RULE]... [--lock-rules]
                 <agent> [the agent's own arguments]

Record an agent as one run, with the dashboard open on it, watching what it does
on this machine (Linux; --no-watch to leave that out). Known agents: {known}.
Any other program runs with its model SDKs pointed at AgenTrust's gateway.
--rule adds a rule for this run alone, as a controls.md line: for example
--rule "restrict tool admin.*: not in this run" or --rule "prefer: be brief".
Rules may also be added from the dashboard while the run goes on; --lock-rules
keeps the run to the rules it starts with.
`agentrust -- <program> ...` runs a program whose name is also an agentrust command."""


def parse(argv: Sequence[str]) -> tuple[Options, list[str]]:
    """The launcher's own options, then the agent's command and its arguments."""
    options = Options()
    rest = list(argv)
    while rest:
        word = rest[0]
        if word == "--":
            rest.pop(0)
            break
        if not word.startswith("-"):
            break
        rest.pop(0)
        if word == "--approvals":
            options.approvals = True
        elif word == "--no-watch":
            options.watch = False
        elif word == "--no-open":
            options.open_browser = False
        elif word == "--no-content":
            options.keep_content = False
        elif word == "--no-honeytokens":
            options.honeytokens = False
        elif word == "--lock-rules":
            options.lock_rules = True
        elif word == "--from-shim":
            options.from_shim = True
        elif word in ("--name", "--task"):
            if not rest:
                raise ValueError(f"{word} needs a value")
            setattr(options, word[2:], rest.pop(0))
        elif word == "--rule":
            if not rest:
                raise ValueError("--rule needs a rule")
            options.rules.append(rest.pop(0))
        else:
            raise ValueError(f"unknown option {word}")
    if not rest:
        raise ValueError("name the agent to run")
    return options, rest


def coverage(profile: Profile, routes: Mapping[str, str], unwatched: str | None = None
             ) -> list[str]:
    """What this run records and what it does not, in words; *unwatched*, why
    the run does not watch the agent (None: it does)."""
    lines = [f"model calls: through AgenTrust's gateway, to {url} ({provider})"
             for provider, url in routes.items()]
    if unwatched is None:
        lines += [u for u in profile.unseen if u != TOOLS_UNWATCHED]
        lines.append("programs it and its tools run, the files they use and where they "
                     "connect: watched on this machine (sudo cannot raise its privileges)")
    else:
        lines += list(profile.unseen)
        lines.append(f"programs it runs, files and the network: not recorded ({unwatched})")
    return lines


def model_calls(bundle: pathlib.Path | None) -> int | None:
    if bundle is None:
        return None
    try:
        blocks = json.loads(bundle.read_text(encoding="utf-8"))["blocks"]
    except (OSError, ValueError, KeyError):
        return None
    return sum(1 for b in blocks if isinstance(b, dict) and b.get("kind") == "model_call")


def launch(argv: Sequence[str], environ: Mapping[str, str] | None = None,
           out: Any = None) -> int:
    """Run `agentrust <agent> ...`. Returns the agent's exit code, or EXIT_SETUP
    when the run could not be set up."""
    from agentrust_runtime.run import EXIT_SETUP, Approvals, RunError, rerun_request, run_agent
    from agentrust_runtime.watch import Watch, unavailable

    environ = os.environ if environ is None else environ
    out = sys.stderr if out is None else out

    def say(text: str) -> None:
        print(f"agentrust: {text}", file=out, flush=True)

    try:
        options, command = parse(argv)
    except ValueError as exc:
        say(str(exc))
        print(USAGE.format(known=", ".join(sorted(PROFILES))), file=out)
        return EXIT_SETUP
    real = find(command[0], environ)
    if real is None:
        say(f"no program named {command[0]}")
        return EXIT_SETUP
    if environ.get("AGENTRUST_RUN_ID"):
        if options.from_shim:  # the agent started this program: it is recorded already
            os.execve(real, [real, *command[1:]], dict(environ))
        say("this shell is already inside a recorded run; hand the task to another agent "
            "instead (agentrust run --delegate)")
        return EXIT_SETUP
    program = pathlib.PurePath(command[0]).name
    command = [real, *command[1:]]
    try:
        profile = profiles(config_dir(environ) / "agents.toml").get(program) or generic(program)
    except ValueError as exc:
        say(str(exc))
        return EXIT_SETUP
    try:  # rules that may be wrong are not half applied: the run does not start
        rules = controls_file.with_run(
            controls_file.load(config_dir(environ) / controls_file.FILE, program), options.rules)
        if options.lock_rules:
            rules = dataclasses.replace(rules, locked=True)
    except (controls_file.ControlsError, OSError, UnicodeDecodeError) as exc:
        say(f"{exc}; fix it (the dashboard's Controls shows each problem)")
        return EXIT_SETUP
    try:
        # Your passkeys: with them, each answer you give must be signed by one.
        pinned = passkeys.load(config_dir(environ) / passkeys.FILE)
    except (passkeys.ApproversError, OSError, UnicodeDecodeError) as exc:
        say(f"{exc}; set your passkeys up again in the dashboard")
        return EXIT_SETUP
    routes = upstreams(profile, environ)
    unwatched = "--no-watch" if not options.watch else unavailable()
    if options.approvals and unwatched is not None:
        say(f"--approvals needs the watch ({unwatched}): without it the agent could answer "
            "its own approvals")
        return EXIT_SETUP
    try:
        key, made = requester_key(config_dir(environ) / "requester.pem")
        runs = _private_dir(data_dir(environ) / "runs")
        url = dashboard(runs, state_dir(environ) / "dashboard.json",
                        controls=config_dir(environ) / controls_file.FILE)
    except (OSError, ValueError) as exc:
        say(str(exc))
        return EXIT_SETUP
    home = pathlib.Path(environ.get("HOME") or pathlib.Path.home())
    from agentrust_runtime import ledger as runs_ledger

    guard = [config_dir(environ) / controls_file.FILE,
             config_dir(environ) / servers.HOSTS_FILE, config_dir(environ) / passkeys.FILE,
             config_dir(environ) / "trusted-requesters.json",
             state_dir(environ) / "witnessed.json",
             config_dir(environ) / "timestamps.json",
             *runs_ledger.guarded(runs, environ)]
    # Keys the agent may not even read: with them it could sign runs as you.
    secrets = [config_dir(environ) / "requester.pem", config_dir(environ) / runs_ledger.KEY,
               *tpm.guarded(config_dir(environ))]
    book, why = runs_ledger.for_runs(runs, config_dir(environ), environ)
    if why:
        say(why)
    # The agent may not reach the dashboard, nor ask it for a sign-in code, nor
    # use its SSH connections to servers.

    def new_watch() -> Watch | None:  # one per run: a restarted run gets its own
        return Watch(pathlib.Path.cwd(), [home / own for own in profile.own], guard,
                     closed_ports=[int(urllib.parse.urlsplit(url).port or 0)],
                     closed_paths=[ssh_folder(environ)],
                     secrets=secrets) if unwatched is None else None
    if made:
        say(f"made this machine's requester key, {config_dir(environ) / 'requester.pem'}: it "
            "signs each run's contract; keep it private")

    restarts = 0  # the browser opens on the first run; a restart shows in the open page

    def started(directory: pathlib.Path) -> None:
        link = f"{page_url(url)}/#run={directory.name}"
        say(f"recording {profile.title} as run {directory.name}")
        for line in coverage(profile, routes, unwatched):
            say(f"  {line}")
        say(f"dashboard: {link}")
        if options.open_browser and restarts == 0:
            with contextlib.suppress(OSError):
                open_browser(signed_in_link(url, f"#run={directory.name}"))

    try:  # the rules a person re-ran the agent with (this attempt's own), and the run before
        added, continues = rerun_request(environ if isinstance(environ, MutableMapping) else None)
    except RunError as exc:
        say(str(exc))
        return EXIT_SETUP
    while True:
        try:
            result = run_agent(
                contract(getpass.getuser()), key, command, runs_dir=runs, model_upstream=routes,
                keep_content=options.keep_content,
                task=options.task or f"{profile.title} session", name=options.name or profile.title,
                approvals=Approvals(approvers=tuple(pinned)) if options.approvals else None,
                on_start=started,
                # Exploring a refusal waits for a person, as approvals do.
                arguments=arguments(profile, options.approvals or rules.explore),
                watch=new_watch(),
                controls=controls_file.with_run(rules, added) or None, continues=continues,
                restartable=True, relaunch=list(argv), own_rules=added, ledger=book,
                attest=tpm.attester(config_dir(environ)), honeytokens=options.honeytokens,
                agent=identity(command, profile.name, ask_version=profile.versioned))
        except (OSError, ValueError, RunError) as exc:
            say(str(exc))
            return EXIT_SETUP
        for note in result.notes:
            say(note)
        if result.restart is None or result.run_id is None:
            break
        added = list(result.restart)  # exactly the new attempt's own (none: the first's)
        continues = {"run": result.run_id, "by": "local-user", **(result.rerun_link or {})}
        restarts += 1
        say(f"re-running {profile.title}" + (f" with your new rules: {'; '.join(added)}"
                                              if added else ", with the first attempt's rules"))
    if result.report is not None:
        verification = result.report["verification"]
        say(f"run {verification['classification']}; dashboard: {url}/#run={result.directory.name}")
    if model_calls(result.bundle) == 0:
        say("no model calls came through AgenTrust: this agent made none, or reached its "
            "model another way, which the record cannot show")
    return result.exit_code


# ── Shims: `agentrust track <agent>` ─────────────────────────────────────────

#: The line that marks a shim as AgenTrust's, so untrack removes only those.
SHIM_MARK = "# agentrust shim:"


def shim_dir(environ: Mapping[str, str]) -> pathlib.Path:
    return data_dir(environ) / "shims"


def find(program: str, environ: Mapping[str, str]) -> str | None:
    """The real *program*: on PATH with the shims left out, so a shim never runs itself."""
    if "/" in program:
        return shutil.which(program)
    shims = shim_dir(environ).resolve()
    path = os.pathsep.join(
        d for d in environ.get("PATH", "").split(os.pathsep)
        if d and pathlib.Path(d).resolve() != shims)
    return shutil.which(program, path=path)


def track(argv: Sequence[str], environ: Mapping[str, str] | None = None,
          out: Any = None) -> int:
    """`agentrust track [options] <agent>`: plain `<agent>` is recorded from now on,
    with these options, once the shims directory comes first on PATH."""
    environ = os.environ if environ is None else environ
    out = sys.stderr if out is None else out
    try:
        options, rest = parse(argv)
        if len(rest) != 1 or "/" in rest[0] or not re.fullmatch(r"[A-Za-z0-9._+-]+", rest[0]):
            raise ValueError("name one program to track, as you type it")
    except ValueError as exc:
        print(f"agentrust: {exc}", file=out)
        return 2
    program = rest[0]
    if find(program, environ) is None:
        print(f"agentrust: no program named {program}", file=out)
        return 2
    shims = _private_dir(shim_dir(environ))
    path = shims / program
    if path.exists() and SHIM_MARK not in path.read_text(encoding="utf-8", errors="replace"):
        print(f"agentrust: {path} is not an agentrust shim; leaving it", file=out)
        return 2
    run = " ".join(shlex.quote(w) for w in [sys.executable, "-m", "agentrust_runtime.cli",
                                             "--from-shim", *options.words(), "--", program])
    temp = path.with_name(f".{program}.tmp")
    temp.write_text(f'#!/bin/sh\n{SHIM_MARK} {program}; `agentrust untrack {program}` '
                    f'removes it\nexec {run} "$@"\n', encoding="utf-8")
    os.chmod(temp, 0o755)
    temp.replace(path)
    print(f"agentrust: `{program}` is now recorded, with the dashboard open on each run", file=out)
    _say_path(shims, program, environ, out)
    return 0


def untrack(argv: Sequence[str], environ: Mapping[str, str] | None = None,
            out: Any = None) -> int:
    """`agentrust untrack <agent>`: remove its shim (only one agentrust made)."""
    environ = os.environ if environ is None else environ
    out = sys.stderr if out is None else out
    if len(argv) != 1:
        print("agentrust: name one tracked program", file=out)
        return 2
    path = shim_dir(environ) / argv[0]
    if "/" in argv[0] or not path.is_file() or SHIM_MARK not in path.read_text(
            encoding="utf-8", errors="replace"):
        print(f"agentrust: {argv[0]} is not tracked", file=out)
        return 2
    path.unlink()
    print(f"agentrust: `{argv[0]}` runs unrecorded again", file=out)
    return 0


def tracked(environ: Mapping[str, str] | None = None, out: Any = None) -> int:
    """`agentrust tracked`: the programs with a shim, and whether each is in effect."""
    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    shims = shim_dir(environ)
    names = sorted(p.name for p in shims.iterdir() if p.is_file() and not p.name.startswith(".")
                   and SHIM_MARK in p.read_text(encoding="utf-8", errors="replace")) \
        if shims.is_dir() else []
    if not names:
        print("no programs are tracked", file=out)
    for name in names:
        state = ("in effect" if _first(name, shims, environ)
                 else "not in effect: the shims directory is not first on PATH")
        print(f"{name}  {state}", file=out)
    return 0


def _first(program: str, shims: pathlib.Path, environ: Mapping[str, str]) -> bool:
    found = shutil.which(program, path=environ.get("PATH", ""))
    return found is not None and pathlib.Path(found).resolve().parent == shims.resolve()


def _say_path(shims: pathlib.Path, program: str, environ: Mapping[str, str], out: Any) -> None:
    if _first(program, shims, environ):
        return
    shell = pathlib.PurePath(environ.get("SHELL", "")).name
    line = {"fish": f"fish_add_path --move {shlex.quote(str(shims))}"}.get(
        shell, f'export PATH={shlex.quote(str(shims))}:"$PATH"')
    where = {"fish": "~/.config/fish/config.fish", "zsh": "~/.zshrc"}.get(shell, "~/.bashrc")
    print(f"agentrust: not in effect yet: the shims directory must come first on PATH. "
          f"Add this line to {where} and open a new terminal:\n    {line}", file=out)
