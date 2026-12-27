"""Watching what an agent does on this machine (Linux).

The agent starts under the watch launcher (``watch_launcher.py``): every open,
exec, connect, send, delete, rename and mkdir of the agent and of every process
it starts pauses for the launcher, which reports it and lets it go on. Nothing
is refused or confined. ``Watch`` signs what it reports as ``activity`` blocks
of the ``watch`` edge, in batches, and run_start names the watch, so a reader
knows the record holds what the agent did (docs/rfcs/behavior-trace.md).

The watch needs no privileges, and costs the agent two things: it runs with
``no_new_privs``, so ``sudo`` and other setuid programs cannot raise its
privileges; and io_uring is refused. An agent that installs a seccomp listener
of its own cannot (the kernel allows one per process).
"""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import select
import shlex
import signal
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from agentrust_trace.edge import Committer, LiveEdge

from agentrust_runtime import asks as asks_file
from agentrust_runtime import watch_launcher

#: What run_start names as the mechanism.
MECHANISM = "linux-seccomp"
#: The abstract socket names on which dashboards hand out sign-in codes start
#: with this; the agent may connect to none of them.
DASHBOARD_CODES = "agentrust-dashboard-codes"
#: The most entries in one activity block.
BATCH = 512
#: How long a call that breaks a restriction waits for a person before it is refused.
HOLD_SECONDS = 10.0
#: Who answers a held call, as the launcher and the record name a person.
PERSON = "local-user"
#: A batch is signed this many seconds after its first entry, at the latest.
BATCH_SECONDS = 2.0
#: Programs whose ``-c`` argument is a command line.
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh"})
#: Claude Code runs its Bash tool's command as ``eval <command, quoted>`` at the
#: end of its own wrapper.
_CLAUDE_TOOL = re.compile(
    r"(?:\A|\A.*? && )eval (.+) < /dev/null && pwd -P >\| \S*claude-\w+-cwd\Z", re.S)
#: Codex runs a tool's command in a shell its sandbox starts, which runs as this.
_CODEX_SANDBOX = "codex-linux-sandbox"


def shell_command(target: str, argv: list[Any]) -> str | None:
    """The command line *argv*, run as *target*, gives a shell with ``-c``."""
    if os.path.basename(target) not in SHELLS or not all(isinstance(a, str) for a in argv):
        return None
    given, i = False, 1
    while i < len(argv):
        arg = argv[i]
        if arg in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            i += 2
        elif arg == "--":
            i += 1
            break
        elif len(arg) > 1 and arg[0] in "-+":
            given = given or (arg[0] == "-" and arg[1] != "-" and "c" in arg[1:])
            i += 1
        else:
            break
    return argv[i] if given and i < len(argv) else None


def claude_tool(command: str) -> str | None:
    """The command of Claude Code's Bash tool that *command* runs, if it is
    Claude Code's wrapper around one."""
    m = _CLAUDE_TOOL.match(command)
    if m is None:
        return None
    try:
        return " ".join(shlex.split(m.group(1)))
    except ValueError:
        return None


def unavailable() -> str | None:
    """Why the watch cannot run here, or None."""
    if not sys.platform.startswith("linux"):
        return "the watch runs on Linux only"
    if watch_launcher.machine() is None:
        return "the watch does not know this machine's architecture"
    try:
        actions = pathlib.Path("/proc/sys/kernel/seccomp/actions_avail").read_text()
    except OSError:
        return "this kernel has no seccomp"
    if "user_notif" not in actions.split():
        return "this kernel cannot pause a call for the watch (seccomp user notification)"
    return None


class Watch:
    """One run's watch: starts the agent under the launcher, and signs what the
    launcher reports on *edge* as activity batches. In a batch each op, target,
    arguments and process is one entry, with the time of its first call and how
    many calls there were; processes are numbered in the order first seen."""

    def __init__(self, area: pathlib.Path, own: Iterable[pathlib.Path] = (),
                 guard: Iterable[pathlib.Path] = (), hold_seconds: float = HOLD_SECONDS,
                 closed_ports: Iterable[int] = (),
                 closed_paths: Iterable[pathlib.Path] = (),
                 secrets: Iterable[pathlib.Path] = (),
                 decoys: Mapping[str, str] | None = None) -> None:
        """*area*, the work folder; *own*, the agent's own files; *guard*, the
        run's controls (its rules file, the requester's key), which the agent may
        not change; *hold_seconds*, how long a call that breaks a restriction
        waits for a person (govern); *closed_ports*, ports on this machine the
        agent may not connect to (the dashboard's); *closed_paths*, places whose
        Unix sockets it may not connect to (the dashboard's SSH connections to
        servers). It may never ask a dashboard for a sign-in code (DASHBOARD_CODES).
        *secrets*, AgenTrust's keys (the requester's, the run ledger's), it may
        not read or change at all; nor any browser profile, unless the run's
        controls allow it one (``allow``). *decoys*, the run's honeytoken files
        (path -> name): a read of one is marked with its name."""
        self.area = area.resolve()
        self.own = [p.expanduser().resolve() for p in own]
        self.guard = [p.expanduser().resolve() for p in guard]
        self.hold_seconds = hold_seconds
        self.closed_ports = sorted({int(port) for port in closed_ports if port})
        self.closed_paths = [str(p.expanduser().resolve()) for p in closed_paths]
        self.secrets = [p.expanduser().resolve() for p in secrets]
        self.decoys = dict(decoys or {})
        self.allowed: list[str] = []
        self._rules: list[dict[str, Any]] = []
        self._asks: pathlib.Path | None = None
        # With approvers: a person's answers to held calls are checked here and only
        # then passed to the launcher (_answering), with their signature by ask.
        self._approvers: list[dict[str, Any]] = []
        self._run_id = ""
        self._answers_write: int | None = None
        self._signatures: dict[str, dict[str, Any]] = {}
        self._answering: threading.Thread | None = None
        self._edge: LiveEdge | None = None
        self._committer: Committer | None = None
        self._commitments: dict[str, str] = {}
        self._processes: dict[int, int] = {}  # pid: its number
        self._ran_as: dict[int, str] = {}  # number: the name its last program ran as
        self._parents: dict[int, int] = {}  # number: its parent's
        self._batch: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._since = 0.0
        self._lock = threading.Lock()
        self._reader: threading.Thread | None = None
        self._ticker: threading.Thread | None = None
        self._done = threading.Event()
        self._draining = threading.Event()  # the agent has ended: read what is left
        self._events_read: int | None = None
        self._status_read: int | None = None
        self._ends: list[int] = []  # the launcher's ends of the pipes, closed once it runs
        #: The agent's own process id, once the launcher has said; and set once it ended.
        self.agent_pid: int | None = None
        self.ended = threading.Event()

    def allow(self, patterns: Iterable[str]) -> None:
        """Let the agent use the protected places (browser profiles) these path
        patterns name (``*``, any text; ``~``, the home), as the controls allow."""
        home = str(pathlib.Path.home().resolve())
        self.allowed = [home + p[1:] if p.startswith("~") else p for p in patterns]

    def govern(self, restrict: Iterable[tuple[int, str, str, str]], asks: pathlib.Path,
               approvers: Iterable[Mapping[str, Any]] = ()) -> None:
        """Hold each call that breaks a restriction, (rule, kind, pattern, words)
        of the contract's controls, of kind path, host or program, and ask in
        the run's answers file *asks*, which the agent may not change either.
        With the contract's *approvers*, a person's answer lets a held call go
        on only signed by one of them (trace-spec docs/rfcs/signed-answers.md)."""
        self._approvers = [dict(a) for a in approvers]
        for rule, kind, pattern, words in restrict:
            if kind not in ("path", "host", "program"):
                continue
            if kind == "path":
                if pattern.startswith("~"):
                    pattern = os.path.expanduser(pattern)
                elif not pattern.startswith(("/", "*")):
                    pattern = str(self.area / pattern)
            self._rules.append({"rule": rule, "kind": kind, "pattern": pattern, "words": words})
        self._asks = asks.resolve()

    def open(self, edge: LiveEdge, committer: Committer, run_id: str = "") -> None:
        """Sign on *edge*, committing with *committer*, from now on, for run
        *run_id* (which a person's signed answers name)."""
        self._edge, self._committer = edge, committer
        self._run_id = run_id

    def area_commitment(self, committer: Committer) -> str:
        return committer.bytes(str(self.area).encode("utf-8", "surrogateescape"))

    def command(self, command: list[str], env: Mapping[str, str]
                ) -> tuple[list[str], tuple[int, ...]]:
        """The launcher's command for *command*, and the descriptors it is given."""
        events_read, events_write = os.pipe()
        status_read, status_write = os.pipe()
        self._events_read, self._status_read = events_read, status_read
        self._ends = [events_write, status_write]
        edges = []
        for name in ("AGENTRUST_CMCP_URL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"):
            parts = urlsplit(env.get(name, ""))
            if parts.hostname in ("127.0.0.1", "localhost") and parts.port:
                edges.append(f"127.0.0.1:{parts.port}")
        answers: dict[str, int] = {}
        if self._approvers and self._asks:
            answers_read, self._answers_write = os.pipe()
            self._ends.append(answers_read)
            answers["answers_fd"] = answers_read
        config = {"status_fd": status_write, "events_fd": events_write, **answers,
                  "home": str(pathlib.Path.home().resolve()), "area": str(self.area),
                  "own": [str(p) for p in self.own],
                  "temp": [env["XDG_RUNTIME_DIR"]] if env.get("XDG_RUNTIME_DIR") else [],
                  "edges": edges,
                  "guard": [str(p) for p in (*self.guard, *([self._asks] if self._asks else []))],
                  "secrets": [str(p) for p in self.secrets], "allowed": self.allowed,
                  "closed": {"ports": self.closed_ports, "names": ["@" + DASHBOARD_CODES],
                             "paths": self.closed_paths},
                  "rules": self._rules, "hold_seconds": self.hold_seconds,
                  "asks": str(self._asks) if self._asks else None}
        launcher = pathlib.Path(watch_launcher.__file__).resolve()
        argv = [sys.executable, "-I", str(launcher), json.dumps(config), "--", *command]
        return argv, (events_write, status_write, *answers.values())

    def started(self) -> None:
        """The launcher is running: read what it reports."""
        for fd in self._ends:
            os.close(fd)
        self._ends = []
        self._reader = threading.Thread(target=self._read, name="watch-reader", daemon=True)
        self._reader.start()
        self._ticker = threading.Thread(target=self._tick, name="watch-ticker", daemon=True)
        self._ticker.start()
        if self._answers_write is not None:
            self._answering = threading.Thread(target=self._answer, name="watch-answers",
                                               daemon=True)
            self._answering.start()

    def _answer(self) -> None:
        """Read the run's answers file: beside each call the launcher held, the
        commitment the record will make to its target (which the person signs);
        each answer to one, checked, and passed to the launcher only if it is
        signed by an approver over exactly it, with a nonce not used before;
        else said in the file, and the call waits on (to its time limit)."""
        from agentrust_trace.answers import check_signed

        assert self._asks is not None and self._answers_write is not None
        offset = 0
        held: dict[str, dict[str, Any]] = {}
        nonces: set[str] = set()
        while not self._done.wait(0.05):
            try:
                entries, offset = asks_file.read(self._asks, offset)
            except OSError:
                continue
            for entry in entries:
                ask = entry.get("ask")
                if (entry.get("edge") == "watch" and isinstance(ask, str)
                        and isinstance(entry.get("held"), dict) and ask not in held
                        and self._committer is not None):
                    target = self._commit(str(entry["held"].get("target", "")))
                    held[ask] = {**entry["held"], "commitment": target}
                    asks_file.append(self._asks, {"held_target": ask, "commitment": target})
                answered = entry.get("answer")
                if not (isinstance(answered, str) and answered in held
                        and isinstance(entry.get("allow"), bool)):
                    continue
                found = held[answered]
                nonce = entry.get("nonce")
                body = {"op": found.get("op"), "target": found["commitment"],
                        "decision": "allowed" if entry["allow"] else "refused",
                        **({"rule": found["rule"]} if type(found.get("rule")) is int else {}),
                        **({"nonce": nonce} if isinstance(nonce, str) else {}),
                        **({"signed": entry["passkey"]}
                           if isinstance(entry.get("passkey"), dict) else {})}
                if "signed" not in body:
                    why: str | None = "missing"
                elif nonce in nonces:
                    why = "invalid"
                else:
                    why = check_signed({"run_id": self._run_id, "kind": "held", "body": body},
                                       self._approvers)
                if why is not None:
                    asks_file.append(self._asks, {"unsigned": answered, "why": why,
                                                  "edge": "watch"})
                    continue
                nonces.add(str(nonce))
                self._signatures[answered] = {"nonce": nonce, "signed": body["signed"]}
                with contextlib.suppress(OSError):
                    os.write(self._answers_write,
                             f"{answered} {1 if entry['allow'] else 0}\n".encode())

    def wait(self) -> int:
        """The agent's return code (negative for a signal), once it has ended:
        the launcher goes on for any process it left running."""
        assert self._status_read is not None
        said = b""
        while chunk := os.read(self._status_read, 64):
            said += chunk
            if self.agent_pid is None and b"\n" in said:
                with contextlib.suppress(ValueError):
                    self.agent_pid = int(said.split(b"\n", 1)[0])
        os.close(self._status_read)
        self._status_read = None
        self.ended.set()
        lines = said.split()
        try:
            return int(lines[1])
        except (IndexError, ValueError):
            return 127  # the launcher ended without saying: it could not start the agent

    def kill(self) -> None:
        """Kill the agent itself (not the launcher, which its processes need)."""
        if self.agent_pid is not None and not self.ended.is_set():
            with contextlib.suppress(ProcessLookupError):
                os.kill(self.agent_pid, signal.SIGKILL)

    def close(self, wait_seconds: float = 2.0) -> None:
        """Sign what is left. What the agent's leftover processes do from now on
        is not recorded (the launcher still answers their calls)."""
        for fd in self._ends:
            os.close(fd)
        self._ends = []
        self._draining.set()
        if self._reader is not None:
            self._reader.join(wait_seconds)  # what was written before the agent ended
        self._done.set()
        if self._reader is not None:
            self._reader.join()  # it stops within a moment: never closed under it
        with self._lock:
            self._sign()
        if self._events_read is not None:
            os.close(self._events_read)
            self._events_read = None
        if self._answering is not None:
            self._answering.join()
        if self._answers_write is not None:
            os.close(self._answers_write)
            self._answers_write = None

    def _read(self) -> None:
        assert self._events_read is not None
        pending = b""
        fd = self._events_read
        while not self._done.is_set():
            ready, _, _ = select.select([fd], [], [], 0.2)
            if not ready:
                if self._draining.is_set():
                    return  # nothing more came after the agent ended
                continue
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                return
            if not chunk:
                return
            *lines, pending = (pending + chunk).split(b"\n")
            for line in lines:
                try:
                    event = json.loads(line.decode("utf-8", "surrogateescape"))
                except ValueError:
                    continue
                if isinstance(event, dict):
                    self.event(event)
            if not self._done.is_set() and len(pending) > 1 << 20:
                pending = b""  # no line is that long: not from the launcher

    def _tick(self) -> None:
        while not self._done.wait(0.5):
            with self._lock:
                if self._batch and time.monotonic() - self._since >= BATCH_SECONDS:
                    self._sign()

    def event(self, event: dict[str, Any]) -> None:
        """One call the launcher reported."""
        op, target, place, pid = (event.get("op"), event.get("target"), event.get("place"),
                                  event.get("pid"))
        if not (isinstance(op, str) and isinstance(target, str) and isinstance(place, str)
                and type(pid) is int):
            return
        with self._lock:
            if self._committer is None or self._done.is_set():
                return
            process = self._processes.setdefault(pid, len(self._processes) + 1)
            entry: dict[str, Any] = {"op": op, "target": self._commit(target), "place": place,
                                     "process": process}
            if op == "exec":
                argv = event.get("argv", [])
                entry["argv"] = self._commit(json.dumps(argv, ensure_ascii=False))
                parent = self._processes.get(event.get("ppid", -1))
                if parent is not None:
                    entry["parent"] = parent
                    self._parents.setdefault(process, parent)
                entry.update(self._tool_run(process, target, argv))
            if op == "read" and target in self.decoys:
                entry["honeytoken"] = self.decoys[target]
            if op == "rename":
                entry["to"] = self._commit(str(event.get("to", "")))
                entry["to_place"] = event.get("to_place")
            held = event.get("held")
            if (isinstance(held, dict) and held.get("decision") in ("refused", "allowed")
                    and isinstance(held.get("by"), str)):
                signature = (self._signatures.get(held["ask"], {})
                             if held["by"] == PERSON and isinstance(held.get("ask"), str) else {})
                entry["held"] = {"decision": held["decision"], "by": held["by"],
                                 **({"rule": held["rule"]} if type(held.get("rule")) is int
                                    else {}), **signature}
            key = tuple(sorted((k, json.dumps(v, sort_keys=True) if isinstance(v, dict) else v)
                               for k, v in entry.items()))
            known = self._batch.get(key)
            if known is not None:
                known["count"] += 1
                return
            if not self._batch:
                self._since = time.monotonic()
            at = event.get("at")
            if type(at) is not int or at < 0:
                at = time.time_ns() // 1_000_000
            self._batch[key] = {**entry, "count": 1, "at": at}
            if len(self._batch) >= BATCH:
                self._sign()

    def _tool_run(self, process: int, target: str, argv: Any) -> dict[str, Any]:
        """``command`` and ``tool_run`` of an exec, and what the process runs as."""
        if isinstance(argv, list) and argv and isinstance(argv[0], str):
            self._ran_as[process] = os.path.basename(argv[0])
        command = shell_command(target, argv) if isinstance(argv, list) else None
        if command is None:
            return {}
        tool = claude_tool(command)
        if tool is not None:
            return {"command": self._commit(tool), "tool_run": True}
        parent = self._parents.get(process)
        if parent is not None and self._ran_as.get(parent) == _CODEX_SANDBOX:
            # The shell Codex's sandbox starts for a tool; shells it starts in turn are
            # the command's own.
            return {"command": self._commit(command), "tool_run": True}
        return {"command": self._commit(command)}

    def _commit(self, text: str) -> str:
        assert self._committer is not None
        known = self._commitments.get(text)
        if known is None:
            known = self._committer.bytes(text.encode("utf-8", "surrogateescape"))
            self._commitments[text] = known
        return known

    def _sign(self) -> None:
        if self._batch and self._edge is not None:
            self._edge.append("activity", {"entries": list(self._batch.values())})
        self._batch.clear()
