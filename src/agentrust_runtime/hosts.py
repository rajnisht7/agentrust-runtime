"""Servers whose runs this machine's dashboard shows, reached over SSH.

``agentrust connect user@server`` signs in to SSH once (a password, if any, is
asked then) and leaves an SSH connection open in the background (OpenSSH's
ControlMaster), whose socket is kept in a folder only you can open (the
runtime folder, launch.ssh_folder). The
dashboard reaches the server through it: it starts the server's dashboard if
needed (``agentrust dashboard-link`` there), forwards a socket of its own to it,
signs in with the one-time code that command printed, and from then on keeps
the server's run list and carries the page's requests to it. The browser only
ever talks to this machine's dashboard, so a server's session never reaches
it, and the page verifies a server's runs from their signed files as it does
this machine's.

The hosts file and the SSH folder are among what a watched agent may not touch:
the file is guarded against writes, and the folder's sockets are closed to it,
so it can neither add a command to an SSH option nor use the connection.
Only options that run no command are accepted.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import os
import pathlib
import re
import secrets
import shlex
import socket
import time
from collections.abc import AsyncIterator, Iterable, Mapping
from typing import Any

import httpx

HOSTS_FILE = "hosts.json"
#: A host's name, as the page shows it and a run's name carries it (``name~run``).
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
#: ``user@host`` or ``host`` (an alias from ~/.ssh/config is a host): never an option.
DESTINATION = re.compile(r"^(?:[A-Za-z0-9._][A-Za-z0-9._-]*@)?[A-Za-z0-9._][A-Za-z0-9._-]*$")
#: The ssh options (``-o Key=Value``) a host may carry: none of them runs a command
#: (ProxyCommand, LocalCommand, KnownHostsCommand and the like are left out).
OPTIONS = frozenset({
    "Port", "User", "IdentityFile", "IdentitiesOnly", "CertificateFile", "UserKnownHostsFile",
    "StrictHostKeyChecking", "HostKeyAlias", "ProxyJump", "ConnectTimeout",
    "ServerAliveInterval", "ServerAliveCountMax", "AddressFamily", "Compression",
})
#: The command that runs agentrust on the server, as words (no shell there sees
#: them unquoted).
_WORD = re.compile(r"^[^\x00-\x1f\x7f]{1,512}$")
_RUN = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
#: A server's run, as this machine names it.
REMOTE_RUN = re.compile(r"^([a-z0-9][a-z0-9-]{0,31})~(\d{8}T\d{6}Z-[0-9a-f]{8})$")
#: How long a server's dashboard answers through its socket before it counts as gone.
TIMEOUT = httpx.Timeout(30.0, read=60.0)
#: The longest path a Unix socket may have here (sun_path, less its end; macOS has 104).
MAX_SOCKET_PATH = 103
#: The session cookie of a dashboard (as dashboard.COOKIE).
COOKIE = "agentrust_session"


#: How often the dashboard witnesses each connected server's ledger, and leaves
#: this machine's head with it (s).
WITNESS_EVERY = 30.0


class HostsError(ValueError):
    pass


@dataclasses.dataclass(frozen=True)
class Host:
    name: str
    destination: str
    #: How agentrust is run on the server.
    command: tuple[str, ...] = ("agentrust",)
    #: ``Key=Value`` ssh options.
    options: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not NAME.match(self.name):
            raise HostsError(f"{self.name!r}: a host's name is lower-case letters, digits and -, "
                             "at most 32, starting with a letter or digit")
        if not DESTINATION.match(self.destination):
            raise HostsError(f"{self.destination!r}: give the server as user@host or host")
        if not self.command or not all(_WORD.match(w) for w in self.command):
            raise HostsError("the command that runs agentrust on the server is empty or has a "
                             "control character")
        for option in self.options:
            key, eq, value = option.partition("=")
            if not eq or key not in OPTIONS or not _WORD.match(value) or value.startswith("-"):
                raise HostsError(f"{option!r}: an ssh option is Key=Value, Key one of "
                                 f"{', '.join(sorted(OPTIONS))}")

    def as_json(self) -> dict[str, Any]:
        return {"name": self.name, "destination": self.destination,
                "command": list(self.command), "options": list(self.options)}


def load(path: pathlib.Path) -> list[Host]:
    """The hosts in *path* (none if it is not there). Raises HostsError."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    try:
        found = json.loads(text)
        listed = found["hosts"]
        if not isinstance(listed, list):
            raise TypeError
        hosts = [Host(h["name"], h["destination"], tuple(h.get("command", ["agentrust"])),
                      tuple(h.get("options", []))) for h in listed]
    except (ValueError, KeyError, TypeError) as exc:
        if isinstance(exc, HostsError):
            raise HostsError(f"{path}: {exc}") from None
        raise HostsError(f"{path}: not a hosts file ({{\"hosts\": [...]}})") from None
    if len({h.name for h in hosts}) != len(hosts):
        raise HostsError(f"{path}: two hosts have the same name")
    return hosts


def save(path: pathlib.Path, hosts: Iterable[Host]) -> None:
    """Write *hosts* to *path*, readable by you only, replacing it whole."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"hosts": [h.as_json() for h in hosts]}, handle, indent=1)
            handle.write("\n")
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def name_for(destination: str) -> str:
    """A host name from ``user@host.example.com``: ``host``."""
    host = destination.rpartition("@")[2].split(".")[0].lower()
    name = re.sub(r"[^a-z0-9-]+", "-", host).strip("-")[:32] or "server"
    return name if NAME.match(name) else "server"


def ssh_argv(host: Host, control: pathlib.Path, *, batch: bool = True) -> list[str]:
    """``ssh`` through *control* (the connection's socket), with the host's options."""
    argv = ["ssh", "-S", str(control)]
    if batch:
        argv += ["-o", "BatchMode=yes"]  # nothing may wait on a prompt no one sees
    for option in host.options:
        argv += ["-o", option]
    return argv


def master_argv(host: Host, control: pathlib.Path, *, batch: bool) -> list[str]:
    """``ssh`` that signs in and stays in the background as the connection the
    others share (*batch*: without asking anything, as the dashboard does)."""
    return [*ssh_argv(host, control, batch=batch), "-M", "-o", "ControlPersist=yes",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
            "-f", "-N", "--", host.destination]


def remote_command(host: Host, *words: str) -> str:
    """The command line run on the server: each word quoted for its shell."""
    return " ".join(shlex.quote(w) for w in (*host.command, *words))


def parse_link(output: str) -> tuple[int, str]:
    """The port and sign-in code ``agentrust dashboard-link`` printed. Raises HostsError."""
    try:
        found = json.loads(output.strip().splitlines()[-1])
        port, code = found["port"], found["code"]
    except (ValueError, KeyError, TypeError, IndexError):
        raise HostsError("the server's agentrust did not say where its dashboard is") from None
    if not (isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536
            and isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_-]{16,128}", code)):
        raise HostsError("the server's agentrust gave no usable dashboard port and code")
    return port, code


def local_summary(summary: Mapping[str, Any], host: str, offset: float) -> dict[str, Any]:
    """A server's run summary as this machine lists it: named ``host~run``, its
    times on this machine's clock (*offset*: the server's clock minus this one's)."""
    found = {**summary, "name": f"{host}~{summary['name']}", "host": host}
    written = found.get("written_at")
    if isinstance(written, (int, float)) and not isinstance(written, bool):
        found["written_at"] = written - offset
    return found


def usable(listed: list[Any]) -> list[dict[str, Any]]:
    """The run summaries of a server's list that name a run as a run is named:
    their names go into this page's links and requests."""
    return [s for s in listed
            if isinstance(s, dict) and isinstance(s.get("name"), str) and _RUN.match(s["name"])]


async def _events(response: httpx.Response) -> AsyncIterator[tuple[str, Any]]:
    """The server-sent events of *response*, as (event, data)."""
    event, data = "message", list[str]()
    async for line in response.aiter_lines():
        if line == "":
            if data:
                with contextlib.suppress(ValueError):
                    yield event, json.loads("\n".join(data))
            event, data = "message", []
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data.append(line[5:].lstrip())


class Remote:
    """One server, as the dashboard keeps it: its connection, its run list, and
    a way to carry a request to its dashboard."""

    def __init__(self, host: Host, folder: pathlib.Path) -> None:
        self.host = host
        self.folder = folder
        self.control = folder / f"{host.name}.ctl"
        #: The socket forwarded to the server's dashboard: a new one at each
        #: sign-in (OpenSSH takes a forward it already has as done, and makes no
        #: socket), the last one's forward cancelled first.
        self.socket = folder / f"{host.name}.sock"
        self._forward: str | None = None
        self.state = "connecting"
        self.problem: str | None = None
        self.summaries: list[dict[str, Any]] = []
        #: The server's clock minus this machine's, from its dashboard's "now".
        self.offset = 0.0
        self.cookie: str | None = None
        self._task: asyncio.Task[None] | None = None
        self._signing = asyncio.Lock()
        #: Witnessing (witness.py): how the server's ledger stands against the head
        #: this machine kept of it, and how this machine's stands against the heads
        #: the server kept of it; None until checked.
        self.ledger_state: str | None = None
        self.yours_state: str | None = None

    def status(self) -> dict[str, Any]:
        return {"name": self.host.name, "destination": self.host.destination,
                "state": self.state, "problem": self.problem, "runs": len(self.summaries),
                "witness": {"ledger": self.ledger_state, "yours": self.yours_state}}

    async def ledger(self) -> tuple[list[Any], list[Any]]:
        """The server's run ledger and its public key, as its dashboard serves them."""
        async with self.client() as client:
            response = await client.get("/api/ledger", cookies={COOKIE: self.cookie or ""})
        if response.status_code != 200:
            raise HostsError(f"the server's ledger: HTTP {response.status_code}")
        got = response.json()
        return list(got.get("entries") or []), list(got.get("keys") or [])

    async def leave(self, kid: str, head: dict[str, Any], sender: str) -> list[dict[str, Any]]:
        """Leave this machine's ledger head with the server; every head it keeps of it."""
        async with self.client() as client:
            sent = await client.post("/api/witness", cookies={COOKIE: self.cookie or ""},
                                     headers={"content-type": "application/json",
                                              "origin": "http://localhost"},
                                     content=json.dumps({"kid": kid, "head": head,
                                                         "from": sender}))
            if sent.status_code != 200:
                raise HostsError(f"the server did not keep this machine's head: "
                                 f"HTTP {sent.status_code}")
            kept = await client.get("/api/witness", params={"kid": kid},
                                    cookies={COOKIE: self.cookie or ""})
        if kept.status_code != 200:
            raise HostsError(f"the server's heads of this machine: HTTP {kept.status_code}")
        return list(kept.json().get("deposits") or [])

    async def _ssh(self, *words: str, timeout: float = 30.0,
                   given: bytes | None = None) -> tuple[int, str, str]:
        process = await asyncio.create_subprocess_exec(
            *words, stdin=asyncio.subprocess.DEVNULL if given is None else asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(process.communicate(given), timeout)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            return 124, "", "timed out"
        return process.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")

    async def _connection(self) -> None:
        """The shared SSH connection, started (without asking) if it is not there."""
        base = ssh_argv(self.host, self.control)
        code, _, _ = await self._ssh(*base, "-O", "check", "--", self.host.destination)
        if code == 0:
            return
        code, _, err = await self._ssh(*master_argv(self.host, self.control, batch=True))
        if code != 0:
            raise HostsError(f"cannot connect: {_last(err)}; run `agentrust connect "
                             f"{self.host.destination} --name {self.host.name}` to sign in")

    async def sign_in(self) -> None:
        """Start the server's dashboard if needed, forward to it, and sign in."""
        async with self._signing:
            await self._connection()
            base = ssh_argv(self.host, self.control)
            code, out, err = await self._ssh(*base, "--", self.host.destination,
                                             remote_command(self.host, "dashboard-link"),
                                             timeout=60.0)
            if code != 0:
                raise HostsError(
                    "agentrust is not on the server's PATH; give its command when connecting "
                    "(--agentrust)" if code == 127
                    else f"the server's agentrust failed: {_last(err)}")
            port, sign_in_code = parse_link(out)
            if self._forward:
                await self._ssh(*base, "-O", "cancel", "-L", self._forward, "--",
                                self.host.destination)
            for old in self.folder.glob(f"{self.host.name}.*.sock"):
                old.unlink(missing_ok=True)
            self.socket = self.folder / f"{self.host.name}.{secrets.token_hex(4)}.sock"
            forward = f"{self.socket}:127.0.0.1:{port}"
            code, _, err = await self._ssh(*base, "-O", "forward", "-L", forward,
                                           "--", self.host.destination)
            if code != 0 or not self.socket.exists():
                raise HostsError(f"cannot reach the server's dashboard: {_last(err)}")
            self._forward = forward
            async with self.client() as client:
                response = await client.get(f"/login?code={sign_in_code}")
            cookie = response.cookies.get(COOKIE)
            if not cookie:
                raise HostsError("the server's dashboard did not take the sign-in code")
            self.cookie = cookie

    async def share_passkeys(self, approvers: list[dict[str, Any]], removed: list[str]) -> None:
        """Send your passkeys' public halves to the server (``agentrust approvers
        import`` there): its runs then pin them. *removed*: credentials taken away."""
        base = ssh_argv(self.host, self.control)
        given = json.dumps({"approvers": approvers, "remove": removed}).encode()
        code, _, err = await self._ssh(*base, "--", self.host.destination,
                                       remote_command(self.host, "approvers", "import"),
                                       given=given)
        if code != 0:
            raise HostsError(f"your passkeys could not be sent: {_last(err)}")

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(self.socket)),
                                 base_url="http://localhost", timeout=TIMEOUT,
                                 follow_redirects=False)

    async def follow(self) -> None:
        """Keep the server's run list, connecting again after a fall (waiting
        longer each time, up to 30 seconds)."""
        wait = 1.0
        while True:
            try:
                await self.sign_in()
                async with self.client() as client, client.stream(
                        "GET", "/api/events", cookies={COOKIE: self.cookie or ""},
                        timeout=httpx.Timeout(30.0, read=None)) as response:
                    if response.status_code != 200:
                        raise HostsError(f"the server's dashboard answered {response.status_code}")
                    async for event, data in _events(response):
                        if event == "now" and isinstance(data, (int, float)):
                            self.offset = float(data) - time.time()
                        elif event == "runs" and isinstance(data, list):
                            self.summaries = usable(data)
                            self.state, self.problem, wait = "connected", None, 1.0
                raise HostsError("the server's dashboard stopped sending")
            except asyncio.CancelledError:
                raise
            except (HostsError, httpx.HTTPError, OSError) as exc:
                self.state = "disconnected"
                self.problem = str(exc) or type(exc).__name__
            await asyncio.sleep(wait)
            wait = min(wait * 2, 30.0)

    def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self.follow())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task


def _last(err: str) -> str:
    lines = [line for line in err.strip().splitlines() if line.strip()]
    return lines[-1][:300] if lines else "no reason given"


class Hub:
    """The servers of a hosts file, followed while the dashboard runs; the file
    is read again when it changes."""

    def __init__(self, path: pathlib.Path, folder: pathlib.Path,
                 approvers: pathlib.Path | None = None, witnessed: Any = None,
                 runs_dir: pathlib.Path | None = None) -> None:
        """*witnessed* (a witness.Witness) and *runs_dir*: each connected server's
        ledger is held to the head kept of it, and this machine's (of *runs_dir*)
        left with each server and held to every head the server kept of it."""
        self.path = path
        self.folder = folder
        self.witnessed = witnessed
        self.runs_dir = runs_dir
        self._witnessed_at = 0.0
        #: Your passkeys file: when it changes, each server gets the change.
        self.approvers = approvers
        self.remotes: dict[str, Remote] = {}
        self.problem: str | None = None
        self._seen: tuple[float, int] | None = None
        self._task: asyncio.Task[None] | None = None
        # What each server was sent last, by host: your passkeys' credentials.
        self._shared: dict[str, set[str]] = {}

    async def refresh(self) -> None:
        """Follow the hosts the file names now: start new ones, stop gone or changed ones."""
        try:
            stat = self.path.stat()
            seen: tuple[float, int] | None = (stat.st_mtime, stat.st_size)
        except FileNotFoundError:
            seen = None
        if seen == self._seen and self._task is not None:
            return
        self._seen = seen
        try:
            hosts = {h.name: h for h in load(self.path)}
            self.problem = None
        except HostsError as exc:
            self.problem = str(exc)
            return  # keep following what was followed
        for name, remote in list(self.remotes.items()):
            if hosts.get(name) != remote.host:
                await remote.stop()
                del self.remotes[name]
                self._shared.pop(name, None)
        if hosts:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.folder, 0o700)
        for name, host in hosts.items():
            if name not in self.remotes:
                self.remotes[name] = Remote(host, self.folder)
                self.remotes[name].start()

    async def share(self) -> None:
        """Send each connected server your passkeys when the set differs from
        what it was last sent (or it never was sent any): added ones, and the
        ones taken away since."""
        if self.approvers is None:
            return
        from agentrust_runtime import approvers as passkeys

        try:
            mine = passkeys.load(self.approvers)
        except (passkeys.ApproversError, OSError):
            return
        now = {e["credential"] for e in mine}
        for name, remote in self.remotes.items():
            last = self._shared.get(name)
            if remote.state != "connected" or last == now or (last is None and not now):
                continue
            try:
                await remote.share_passkeys(mine, sorted((last or set()) - now))
                self._shared[name] = now
            except HostsError as exc:
                remote.problem = str(exc)

    async def witness(self) -> None:
        """Every WITNESS_EVERY seconds, for each connected server: its ledger held
        to the head kept of it; this machine's left with it, and held to every
        head it kept."""
        if self.witnessed is None or time.monotonic() - self._witnessed_at < WITNESS_EVERY:
            return
        self._witnessed_at = time.monotonic()
        from agentrust_trace.ledger import verify_ledger
        from agentrust_trace.sign import jwk_thumbprint

        from agentrust_runtime import ledger as runs_ledger
        from agentrust_runtime import witness as witnesses

        mine: tuple[list[Any], list[Any], dict[str, Any] | None, str] | None = None
        if self.runs_dir is not None:
            entries, keys = await asyncio.to_thread(runs_ledger.read, self.runs_dir)
            if keys:
                try:
                    verdict = verify_ledger(entries, keys)
                    mine = (entries, keys, verdict["head"], jwk_thumbprint(keys[0]))
                except (ValueError, TypeError):
                    mine = None
        for name, remote in self.remotes.items():
            if remote.state != "connected":
                continue
            try:
                theirs = await remote.ledger()
                remote.ledger_state = await asyncio.to_thread(self.witnessed.see, name, *theirs)
                if mine is not None and mine[2] is not None:
                    kept = await remote.leave(mine[3], mine[2], socket.gethostname()[:128])
                    remote.yours_state = witnesses.holds_all(mine[0], kept)
            except (HostsError, httpx.HTTPError, OSError, ValueError) as exc:
                remote.problem = f"witnessing: {exc}"

    async def run(self) -> None:
        while True:
            with contextlib.suppress(OSError):
                await self.refresh()
                await self.share()
                await self.witness()
            await asyncio.sleep(2.0)

    def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self.run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        for remote in self.remotes.values():
            await remote.stop()

    def summaries(self) -> list[dict[str, Any]]:
        return [local_summary(s, name, remote.offset)
                for name, remote in self.remotes.items() for s in remote.summaries]

    def statuses(self) -> list[dict[str, Any]]:
        return [r.status() for r in self.remotes.values()]


# ── The commands: agentrust connect, agentrust hosts ─────────────────────────


def _run(argv: list[str], *, interactive: bool = False, timeout: float = 60.0,
         given: str | None = None) -> tuple[int, str, str]:
    import subprocess

    try:
        done = subprocess.run(argv, stdin=None if interactive or given is not None
                              else subprocess.DEVNULL, input=given,
                              stdout=subprocess.PIPE,
                              stderr=None if interactive else subprocess.PIPE,
                              text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    return done.returncode, done.stdout or "", done.stderr or ""


def connect(host: Host, hosts_file: pathlib.Path, folder: pathlib.Path, say: Any,
            approvers: list[dict[str, Any]] | None = None) -> int:
    """Sign in to SSH (asking, if needed), check the server's agentrust, and add
    the host to *hosts_file*. 0 when done."""
    control = folder / f"{host.name}.ctl"
    # OpenSSH makes the socket under a name 17 characters longer, then renames it.
    if len(os.fsencode(control)) + 17 > MAX_SOCKET_PATH:
        say(f"the folder for SSH connections, {folder}, is too deep for a socket's path "
            "(about 100 bytes); set XDG_RUNTIME_DIR to a short private folder")
        return 1
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(folder, 0o700)
    base = ssh_argv(host, control)
    if _run([*base, "-O", "check", "--", host.destination])[0] != 0:
        say(f"connecting to {host.destination} (SSH may ask you to sign in)…")
        code, _, err = _run(master_argv(host, control, batch=False), interactive=True,
                            timeout=300.0)
        if code != 0:
            say(f"cannot connect to {host.destination}{': ' + _last(err) if err else ''}")
            return 1
    code, out, err = _run([*base, "--", host.destination, remote_command(host, "dashboard-link")])
    if code != 0:
        say("agentrust is not on the server's PATH: give the command that runs it with "
            "--agentrust (for example --agentrust ~/.local/bin/agentrust)" if code == 127
            else f"the server's agentrust failed: {_last(err)}")
        return 1
    try:
        parse_link(out)
    except HostsError as exc:
        say(str(exc))
        return 1
    if approvers:
        # Your passkeys' public halves: the server's runs then pin them too.
        code, _, err = _run([*base, "--", host.destination,
                             remote_command(host, "approvers", "import")],
                            given=json.dumps({"approvers": approvers, "remove": []}))
        if code != 0:
            say(f"your passkeys could not be sent to {host.destination}: {_last(err)}")
            return 1
    try:
        known = [h for h in load(hosts_file) if h.name != host.name]
    except HostsError as exc:
        say(f"{exc}; fix or remove it")
        return 1
    save(hosts_file, [*known, host])
    return 0


def remove(name: str, hosts_file: pathlib.Path, folder: pathlib.Path, say: Any) -> int:
    """Remove host *name* from *hosts_file* and close its SSH connection."""
    try:
        known = load(hosts_file)
    except HostsError as exc:
        say(str(exc))
        return 1
    found = next((h for h in known if h.name == name), None)
    if found is None:
        say(f"no host named {name!r}")
        return 1
    save(hosts_file, [h for h in known if h.name != name])
    _run([*ssh_argv(found, folder / f"{name}.ctl"), "-O", "exit", "--", found.destination])
    for old in folder.glob(f"{name}.*.sock"):
        old.unlink(missing_ok=True)
    return 0


def listing(hosts_file: pathlib.Path, folder: pathlib.Path, out: Any) -> int:
    """The hosts, each with whether its SSH connection is open."""
    try:
        known = load(hosts_file)
    except HostsError as exc:
        print(f"agentrust: {exc}", file=out)
        return 1
    if not known:
        print("no servers: add one with `agentrust connect user@server`", file=out)
        return 0
    for h in known:
        alive = _run([*ssh_argv(h, folder / f"{h.name}.ctl"), "-O", "check", "--",
                      h.destination], timeout=10.0)[0] == 0
        print(f"{h.name}\t{h.destination}\t{'connected' if alive else 'not connected'}", file=out)
    return 0


def enroll_tpm(host: Host, folder: pathlib.Path, key: Any, say: Any) -> int:
    """Enroll a connected server's TPM, this machine running the challenge
    (trace-spec docs/rfcs/tpm-attestation.md section 2): the server makes its
    attestation key; this machine checks its EK's chain, wraps a secret to the
    EK for the AK's name, and signs the enrollment with *key* only if the
    server's TPM gives the secret back. 0 when done."""
    import base64
    import secrets as random

    from agentrust_runtime import tpm

    base = [*ssh_argv(host, folder / f"{host.name}.ctl"), "--", host.destination]

    def step(word: str, given: str | None = None) -> str:
        code, out, err = _run([*base, remote_command(host, "tpm", "challenge", word)],
                              given=given, timeout=120.0)
        if code != 0:
            raise tpm.TpmError(f"the server's `agentrust tpm challenge {word}` failed: "
                               f"{_last(err) or code}")
        return out

    try:
        statement = json.loads(step("start"))
        tpm.check_statement(statement)
        secret = random.token_bytes(32)
        blob = tpm.make_credential(statement, secret)
        back = bytes.fromhex(step("answer", base64.b64encode(blob).decode()).strip())
        if back != secret:
            raise tpm.TpmError("the server's TPM did not give the secret back: its attestation "
                               "key is not in the TPM its EK certificate names")
        step("finish", json.dumps(tpm.sign_as_machine(statement, key)))
    except (tpm.TpmError, ValueError, KeyError) as exc:
        say(str(exc))
        return 1
    say(f"{host.name}'s TPM is enrolled, signed by this machine: each run there is quoted by it")
    return 0
