"""``agentrust dashboard``: a local view of the runs in a runs directory.

    agentrust dashboard --runs-dir agentrust-runs      # http://127.0.0.1:8700

The service hands over what a run's bundle would hold: each run's
``contract.json``, its block files and, once it has ended, ``bundle.json``; and,
for the Details view, what the edges kept in ``content/`` with the run's
commitment key, so the page can check each value against its signed
commitment itself, and the task text the wrapper kept with its salt, which the
page checks against the contract's commitment. A run directory also holds the
edge keys while the run is live and the cMCP config; those are never read.

The things written beside a run are the owner's own notes, never part of the
record: its label (``label.json``), a name given on the page, and its reviews
(``reviews.json``), a mark and a note on a step. The bundle and the signed name
are untouched. Files are
opened without following symlinks, since the agent knows its run directory and
could plant one.

The page verifies every run itself, in the browser, so it does not have to
trust this service. Live runs are pushed as server-sent events.

It listens on 127.0.0.1 only, and answers only requests addressed to a loopback
name, so a web page elsewhere cannot reach it by DNS rebinding. Anything that
changes something (an answer, a label, the rules) is taken only from a JSON
request whose Origin is the page's own, which a page elsewhere can send neither
of (a cross-site JSON request is preflighted, and refused), and only from a
browser signed in: a program on this machine can send those headers, the agent
included. A browser signs in with a one-time code (``/login?code=``), spent on
use, which buys an HttpOnly, SameSite=Strict cookie. Codes are made in this
process only and handed out on an abstract socket (``serve_codes``) to programs
of this user; the watch refuses the agent that socket and this port.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import hashlib
import json
import logging
import shlex
import os
import pathlib
import re
import secrets
import socket
import sqlite3
import stat
import struct
import threading
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
from agentrust_trace.behavior import block_digest
from agentrust_trace.signals import HEARTBEAT_DEFAULTS
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Route

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.approvals import RULES_KEPT
from agentrust_runtime import controls as rules
from agentrust_runtime import approvers as passkeys
from agentrust_runtime import hosts as servers
from agentrust_runtime.watch import DASHBOARD_CODES

#: Where ``npm run build`` in ``dashboard/`` puts the page.
STATIC = pathlib.Path(__file__).parent / "dashboard_static"
#: How often live runs are checked for new blocks, in seconds.
POLL_SECONDS = 0.5
#: The largest file read, as a bound before parsing (a bundle of 100,000 blocks
#: is well under this).
MAX_BYTES = 512 * 1024 * 1024

#: How long a sign-in code is good for, in seconds; it is good once.
CODE_SECONDS = 120
#: The most codes not yet spent or expired.
MAX_CODES = 64
#: The cookie a signed-in browser holds.
COOKIE = "agentrust_session"
_SIGN_IN_FIRST = ("sign in first: open the dashboard from agentrust "
                  "(`agentrust open`, or the link a run opens)")

_RUN_NAME = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
_BLOCK_FILE = re.compile(r"^[a-z][a-z0-9-]{0,63}\.jsonl$")
#: A kept policy file, by its path in the bundle: no "..", no hidden parts.
_PART = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
_POLICY_FILE = re.compile(rf"^(?:{_PART}/){{0,8}}{_PART}$")
LABEL_FILE = "label.json"
#: An edge whose log may be read: the edges' names.
_EDGE_NAME = re.compile(r"^(model-gateway|cmcp|ca2a|egress-proxy|sandbox)$")
#: How much of the end of an edge's log is shown.
LOG_TAIL_BYTES = 4096
#: The longest label, as for the contract's signed name.
MAX_LABEL = 200
REVIEWS_FILE = "reviews.json"
#: Searching kept content: how many runs (newest first), how much of each file,
#: and how many matches, per run and in all.
MAX_SEARCH_RUNS = 500
MAX_SEARCH_BYTES = 32 * 1024 * 1024
MAX_SEARCH_HITS_PER_RUN = 20
MAX_SEARCH_HITS = 300
#: A review's marks: the step was looked at and is fine, or needs following up.
REVIEW_MARKS = ("fine", "follow_up")
#: The longest note on a review, and the most reviews one run keeps.
MAX_NOTE = 2000
MAX_REVIEWS = 10_000
#: What a review is on: a block's digest, or "run" for the record as a whole.
_REVIEWED = re.compile(r"^(?:sha256:[0-9a-f]{64}|run)$")
_NOT_BUILT = """<!doctype html><meta charset="utf-8"><title>AgenTrust dashboard</title>
<p>The dashboard page is not built. Run <code>npm ci && npm run build</code> in
<code>agentrust-runtime/dashboard</code>, then restart <code>agentrust dashboard</code>.</p>"""


def _read(path: pathlib.Path) -> bytes | None:
    """A regular file's bytes, or None: missing, a symlink, not a file, too big.
    O_NONBLOCK, because opening a FIFO planted in its place would otherwise wait
    for a writer; it changes nothing for a regular file."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        os.close(fd)
        return None
    with os.fdopen(fd, "rb") as handle:
        return handle.read(MAX_BYTES + 1)


#: How much of the end of a block file is read to find its last block.
TAIL_BYTES = 64 * 1024


def _last_line(path: pathlib.Path) -> Any:
    """The last complete line of a file, parsed, reading only its end: the run
    list asks for every run's last wrapper block twice a second, and a long
    run's file is megabytes. None when there is none, or it is not JSON."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            return None
        start = max(0, info.st_size - TAIL_BYTES)
        handle.seek(start)
        data = handle.read(TAIL_BYTES)
    lines = data[:data.rfind(b"\n") + 1].splitlines()
    if start and lines:
        lines = lines[1:]  # the first may be the end of a line cut by the seek
    try:
        return json.loads(lines[-1]) if lines else None
    except ValueError:
        return None


def _first_line(path: pathlib.Path) -> Any:
    """The first line of a file, parsed, reading only its start. None when it
    has no complete first line, or it is not JSON."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        data = handle.read(TAIL_BYTES)
    end = data.find(b"\n")
    try:
        return json.loads(data[:end]) if end > 0 else None
    except ValueError:
        return None


#: Filesystems whose locks only this machine's kernel keeps: a lock there is
#: held by a process on this machine or by none. Network and FUSE filesystems
#: (nfs, cifs, smb3, fuse.*, 9p, virtiofs, ceph, ...) are left out: their locks
#: can be local to one client, or freed by a server while the process lives.
LOCAL_FILESYSTEMS = frozenset({
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "tmpfs", "overlay"})
_MOUNTINFO = pathlib.Path("/proc/self/mountinfo")
_CHANGED_AFTER_WRITE = 2.0  # seconds: an append sets mtime and ctime together


def filesystem(path: pathlib.Path) -> str | None:
    """The type of the filesystem *path* is on, from the kernel's mount table
    (Linux); None where that cannot be read."""
    try:
        target = os.path.realpath(path)
        table = _MOUNTINFO.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    best, kind = "", None
    for line in table.splitlines():
        head, sep, tail = line.partition(" - ")
        fields = head.split()
        if not sep or len(fields) < 5 or not tail.split():
            continue
        point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[4])
        inside = target == point or target.startswith(point.rstrip("/") + "/")
        if inside and len(point) >= len(best):  # the last of equal mounts is on top
            best, kind = point, tail.split()[0]
    return kind


def recording_process(directory: pathlib.Path) -> str:
    """Whether the process recording a run is still there, from the lock it
    holds on blocks/wrapper.jsonl until the run's bundle is written:

    "gone": the lock is free, on a local filesystem, in a folder only its owner
    can change, on the file the run wrote (not one put in its place since).
    "held": the record is locked, as by the process recording it.
    "unknown": none of that can be told for certain here.
    """
    if filesystem(directory / "blocks") not in LOCAL_FILESYSTEMS:
        return "unknown"
    try:
        run = os.lstat(directory)
        blocks = os.lstat(directory / "blocks")
        fd = os.open(directory / "blocks" / "wrapper.jsonl",
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return "unknown"
    try:
        file = os.fstat(fd)
        trusted = (
            all(stat.S_ISDIR(d.st_mode) and d.st_uid == file.st_uid and not d.st_mode & 0o022
                for d in (run, blocks))
            and stat.S_ISREG(file.st_mode) and not file.st_mode & 0o022
            # Changed after its last write (its times set back, its mode
            # changed): not plainly the file the run wrote.
            and file.st_ctime - file.st_mtime < _CHANGED_AFTER_WRITE)
        if not trusted:
            return "unknown"
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return "held"
        except OSError:
            return "unknown"
        return "gone"  # closing the file below lets the lock go at once
    finally:
        os.close(fd)


def _json(path: pathlib.Path) -> Any:
    data = _read(path)
    if data is None:
        return None
    try:
        return json.loads(data)
    except ValueError:
        return None


def _lines(data: bytes) -> tuple[list[Any], int]:
    """The complete lines of a block file, parsed (a line that is not JSON is
    kept as null, so the verifier reports it), and how many bytes they span."""
    end = data.rfind(b"\n") + 1
    blocks = []
    for line in data[:end].splitlines():
        if line.strip():
            try:
                blocks.append(json.loads(line))
            except ValueError:
                blocks.append(None)
    return blocks, end


def _replace(directory: pathlib.Path, name: str, value: Any) -> None:
    """Write *value* as JSON to *name* in *directory* (None removes it): to a new
    file renamed into place, so a symlink planted there is replaced, never followed."""
    target = directory / name
    if value is None:
        target.unlink(missing_ok=True)
        return
    temp = directory / f".{name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(value) + "\n")
        os.replace(temp, target)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def _review_ok(value: Any) -> bool:
    """A review as kept: a mark, a note, and when it was made (ms)."""
    return (isinstance(value, dict) and set(value) == {"mark", "note", "at"}
            and value["mark"] in REVIEW_MARKS
            and isinstance(value["note"], str) and len(value["note"]) <= MAX_NOTE
            and isinstance(value["at"], int) and not isinstance(value["at"], bool)
            and value["at"] >= 0)


#: How often the service looks for runs that changed, to scan them again (s).
_LOG = logging.getLogger(__name__)
SCAN_EVERY = 2.0
#: How often the dashboard looks whether the run ledger is due a timestamp (s).
STAMP_EVERY = 60.0


class Runs:
    """The runs in one runs directory, read from disk on every request."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        # Each run's id and parent, from its run_start, which never changes.
        self._starts: dict[str, tuple[str, Any]] = {}
        self._continues: dict[str, str] = {}  # run -> the run id it takes over from
        self._gone: set[str] = set()
        # Reviews are read, changed and written whole: one change at a time.
        self._reviewing = threading.Lock()
        # Each run's scan by the Python verifier, with what it was of (its files'
        # sizes and times): scanned again only when the run changes.
        self._scans: dict[str, tuple[tuple[Any, ...], dict[str, Any]]] = {}

    def directory(self, name: str) -> pathlib.Path | None:
        if not _RUN_NAME.match(name):
            return None
        path = self.root / name
        try:
            if not stat.S_ISDIR(path.lstat().st_mode):  # lstat: not a symlink
                return None
        except OSError:
            return None
        return path

    def names(self) -> list[str]:
        try:
            found = [p.name for p in self.root.iterdir() if self.directory(p.name)]
        except OSError:
            return []
        return sorted(found, reverse=True)  # newest first: names start with the time

    def block_files(self, directory: pathlib.Path) -> list[pathlib.Path]:
        try:
            return sorted(p for p in (directory / "blocks").iterdir() if _BLOCK_FILE.match(p.name))
        except OSError:
            return []

    def summary(self, name: str) -> dict[str, Any] | None:
        directory = self.directory(name)
        if directory is None:
            return None
        finished = (directory / "bundle.json").exists()
        outcome = None
        last = _last_line(directory / "blocks" / "wrapper.jsonl")
        if isinstance(last, dict) and last.get("kind") == "run_end":
            outcome = (last.get("body") or {}).get("outcome")
        run_id, parent = self.start(name, directory)
        continues = self._continues.get(name)
        files = self.block_files(directory)
        found = {"name": name, "finished": finished, "outcome": outcome,
                 "edges": [p.stem for p in files],
                 "label": self.label(directory), "run_id": run_id, "parent": parent,
                 **({"continues": continues} if continues else {})}
        scanned = self.scanned(name, directory)
        if scanned is not None:
            found["scan"] = scanned
        if not finished:
            found.update(self.quiet(directory, files))
            if (directory / asks.ASKS).exists():
                waiting = asks.waiting(directory / asks.ASKS)
                ways = asks.ways(directory / asks.ASKS)
                found["waiting"] = len(waiting)
                # Of them, questions (the agent's or a tool's), not actions.
                found["questions"] = sum(1 for e in waiting if "question" in e)
                found["choosing"] = len(ways)
                # Relayed from runs this one handed tasks to: the page counts
                # each only once when that run is listed too.
                found["relayed"] = [e["child_run"] for e in waiting
                                    if isinstance(e.get("child_run"), str)]
                found["relayed_ways"] = [e["child_run"] for e in ways
                                         if isinstance(e.get("child_run"), str)]
        return found

    def search(self, query: str) -> list[dict[str, Any]]:
        """Runs whose kept content holds *query* (case aside), newest first: each
        with its commitment key and the matching items as kept, unchecked. The
        page checks each against the run's signed blocks before it shows one."""
        wanted = query.casefold()
        found: list[dict[str, Any]] = []
        hits_left = MAX_SEARCH_HITS
        for name in self.names()[:MAX_SEARCH_RUNS]:
            directory = self.directory(name)
            if directory is None:
                continue
            try:
                files = sorted(p for p in (directory / "content").iterdir()
                               if _BLOCK_FILE.match(p.name))
            except OSError:
                continue
            hits: list[dict[str, str]] = []
            for path in files:
                data = _read(path) or b""
                for item in _lines(data[:MAX_SEARCH_BYTES])[0]:
                    if not (isinstance(item, dict) and set(item) == {"commitment", "data"}
                            and isinstance(item["data"], str)):
                        continue
                    try:
                        given = item["data"]
                        text = base64.urlsafe_b64decode(given + "=" * (-len(given) % 4))
                    except (ValueError, TypeError):
                        continue
                    if wanted in text.decode("utf-8", "replace").casefold():
                        hits.append(item)
                        if len(hits) >= MAX_SEARCH_HITS_PER_RUN:
                            break
                if len(hits) >= MAX_SEARCH_HITS_PER_RUN:
                    break
            key = _read(directory / "commitment.key") if hits else None
            if hits and key:
                found.append({"run": name, "key": key.decode("ascii", "replace").strip(),
                              "hits": hits})
                hits_left -= len(hits)
                if hits_left <= 0:
                    break
        return found

    def signing(self, name: str) -> dict[str, Any] | None:
        """For a run whose contract pins passkeys: its id and those passkeys,
        which the page signs each answer for (a wrong one makes a signature the
        gateway does not take, nothing more). None otherwise."""
        directory = self.directory(name)
        if directory is None:
            return None
        contract = _json(directory / "contract.json")
        approvals = contract.get("approvals") if isinstance(contract, dict) else None
        listed = approvals.get("approvers") if isinstance(approvals, dict) else None
        if not isinstance(listed, list) or not listed:
            return None
        run_id, _ = self.start(name, directory)
        return {"run_id": run_id, "approvers": listed} if run_id else None

    def waiting(self, name: str) -> list[dict[str, Any]] | None:
        """The actions the run holds for a person now, each with ``seconds_left``.
        None for no such run; empty when nothing waits or the run takes no answers."""
        directory = self.directory(name)
        if directory is None:
            return None
        if (directory / "bundle.json").exists() or not (directory / asks.ASKS).exists():
            return []
        now = time.time()
        return [{"id": e["ask"], "call": e.get("call"), "index": e.get("index"),
                 "tool": e.get("tool"), "input": e.get("input"),
                 "seconds_left": max(0, round(float(e["until"]) - now)),
                 **{k: e[k] for k in ("handover", "agent", "child_run", "authority", "edge", "held",
                                      "maybe_done", "unsigned", "record_tool", "commitment",
                                      "question", "fields", "schema", "secret")
                    if k in e}}
                for e in asks.waiting(directory / asks.ASKS, now)]

    def authority(self, name: str) -> dict[str, Any] | None:
        """What a person has revoked in the run now, as each edge signed it
        (``{edge: [{"kind", "name" or "approval"}]}``), and the agents it may hand
        tasks to (by name only). None for no such run."""
        directory = self.directory(name)
        if directory is None:
            return None
        revoked = asks.revoked(directory / asks.ASKS) if (directory / asks.ASKS).exists() else {}
        from agentrust_runtime.run import DELEGATE_FILE, PEERS_FILE

        agents: list[str] = []
        try:
            # The agents' names, kept apart from the edge's settings (a key, a token).
            peers = json.loads((directory / "edges" / PEERS_FILE).read_text())
            agents = sorted(n for n in peers if isinstance(n, str)) if isinstance(peers, list) \
                else []
        except (OSError, ValueError):
            try:  # a run from before: the names in the settings it wrote
                held = json.loads((directory / "edges" / DELEGATE_FILE).read_text()).get("peers")
                agents = sorted(n for n in held if isinstance(n, str)) if isinstance(held, dict) \
                    else []
            except (OSError, ValueError, AttributeError):
                pass
        return {"revoked": revoked, "agents": agents,
                "live": not (directory / "bundle.json").exists()}

    def ways(self, name: str) -> list[dict[str, Any]] | None:
        """The lists of other ways waiting for a person's choice, each with
        ``seconds_left``. None for no such run."""
        directory = self.directory(name)
        if directory is None:
            return None
        if (directory / "bundle.json").exists() or not (directory / asks.ASKS).exists():
            return []
        now = time.time()
        return [{"id": e["ways"], "call": e.get("call"), "paths": e.get("paths"),
                 "seconds_left": max(0, round(float(e["until"]) - now)),
                 **{k: e[k] for k in ("agent", "child_run", "alternatives", "unsigned")
                    if k in e}}
                for e in asks.ways(directory / asks.ASKS, now)]

    def quiet(self, directory: pathlib.Path, files: list[pathlib.Path]) -> dict[str, Any]:
        """For a run with no end yet: when a block was last written (this
        machine's clock, from the files), and after how many seconds of no
        blocks a heartbeat is missed (the contract's heartbeat, or the defaults,
        as the deviation signals reckon it)."""
        written = []
        for path in files:
            try:
                written.append(path.stat().st_mtime)
            except OSError:
                pass
        contract = _json(directory / "contract.json")
        beat = contract.get("heartbeat") if isinstance(contract, dict) else None
        beat = {**HEARTBEAT_DEFAULTS, **(beat if isinstance(beat, dict) else {})}
        every, after = beat["every_seconds"], beat["missed_after"]
        valid = all(isinstance(v, int) and not isinstance(v, bool) and v > 0
                    for v in (every, after))
        found: dict[str, Any] = {"written_at": max(written) if written else None,
                                 "silent_after": every * after if valid else None}
        if written and valid and time.time() - max(written) > every * after:
            # Quiet past a missed heartbeat: only now is the lock worth asking.
            if directory.name not in self._gone:
                if (process := recording_process(directory)) == "gone":
                    self._gone.add(directory.name)  # a process that ended stays ended
                found["process"] = process
            else:
                found["process"] = "gone"
        return found

    def start(self, name: str, directory: pathlib.Path) -> tuple[str | None, Any]:
        """The run's id and the parent its run_start names, as written: for
        placing runs in the list. Unverified; the page verifies runs and groups."""
        if name in self._starts:
            return self._starts[name]
        first = _first_line(directory / "blocks" / "wrapper.jsonl")
        if not (isinstance(first, dict) and first.get("kind") == "run_start"):
            return None, None
        try:
            run_id = block_digest(first)
        except ValueError:
            return None, None
        body = first.get("body")
        parent = body.get("parent") if isinstance(body, dict) else None
        found = (run_id, parent if isinstance(parent, dict) else None)
        self._starts[name] = found
        # The run this one takes over from (a person restarted it): its id.
        continues = body.get("continues") if isinstance(body, dict) else None
        if isinstance(continues, dict) and isinstance(continues.get("run"), str):
            self._continues[name] = continues["run"]
        return found

    def label(self, directory: pathlib.Path) -> str | None:
        found = _json(directory / LABEL_FILE)
        label = found.get("label") if isinstance(found, dict) else None
        return label if isinstance(label, str) and 0 < len(label) <= MAX_LABEL else None

    def set_label(self, name: str, label: str | None) -> bool:
        """Write (or, for None, remove) a run's label: to a new file renamed into
        place, so a symlink planted as ``label.json`` is replaced, never followed."""
        directory = self.directory(name)
        if directory is None:
            return False
        _replace(directory, LABEL_FILE, None if label is None else {"label": label})
        return True

    def reviews(self, directory: pathlib.Path) -> dict[str, dict[str, Any]]:
        """The run's reviews, by what each is on; anything malformed left out."""
        found = _json(directory / REVIEWS_FILE)
        listed = found.get("reviews") if isinstance(found, dict) else None
        if not isinstance(listed, dict):
            return {}
        return {key: value for key, value in listed.items()
                if isinstance(key, str) and _REVIEWED.match(key) and _review_ok(value)}

    def set_review(self, name: str, key: str, review: dict[str, Any] | None) -> bool | None:
        """Set (or, for None, remove) the review on *key*. False: no such run;
        None: the run already holds as many reviews as it may."""
        directory = self.directory(name)
        if directory is None:
            return False
        with self._reviewing:
            reviews = self.reviews(directory)
            if review is None:
                reviews.pop(key, None)
            elif key not in reviews and len(reviews) >= MAX_REVIEWS:
                return None
            else:
                reviews[key] = review
            _replace(directory, REVIEWS_FILE, {"reviews": reviews} if reviews else None)
        return True

    def fingerprint(self, directory: pathlib.Path) -> tuple[Any, ...]:
        """What a run's scan is of: its bundle once it has one, else its block
        files and contract, each as (name, size, time changed)."""
        def stamp(path: pathlib.Path) -> tuple[str, int, int] | None:
            try:
                st = path.stat()
            except OSError:
                return None
            return path.name, st.st_size, st.st_mtime_ns
        bundle = stamp(directory / "bundle.json")
        if bundle is not None:
            return ("bundle", bundle)
        return ("live", stamp(directory / "contract.json"), stamp(directory / "attestation.json"),
                tuple(stamp(p) for p in self.block_files(directory)))

    def scan(self, name: str, fresh: bool = False) -> dict[str, Any] | None:
        """The run scanned by the Python verifier (trace-spec scan_contracted_run):
        ``{"verifier": "python", "result": {classification, codes, findings}}``,
        or ``"error"`` for a run it cannot read; None for no such run. Read again
        from disk when the run changed since, or *fresh*."""
        directory = self.directory(name)
        if directory is None:
            return None
        key = self.fingerprint(directory)
        cached = self._scans.get(name)
        if cached is not None and cached[0] == key and not fresh:
            return cached[1]
        from agentrust_trace.contract import scan_contracted_run

        run = self.snapshot(directory)[0]
        try:
            out: dict[str, Any] = {"verifier": "python",
                                   "result": scan_contracted_run(run["blocks"], run["contract"])}
        except (ValueError, TypeError, KeyError, RecursionError) as exc:
            out = {"verifier": "python", "error": str(exc)[:500]}
        if run.get("attestation") is not None:
            # The TPM's quote, checked here too (trace-spec docs/rfcs/tpm-attestation.md).
            from agentrust_trace.tpm import known_roots, verify_attestation

            try:
                out["attestation"] = verify_attestation(run["attestation"], run["contract"],
                                                        known_roots())
            except (ValueError, TypeError) as exc:
                out["attestation"] = {"error": str(exc)[:500]}
        self._scans[name] = (key, out)
        return out

    def scan_all(self) -> None:
        """Scan every run not yet scanned as it now is (a run that changed, again)."""
        for name in self.names():
            try:
                self.scan(name)
            except OSError:
                continue

    def scanned(self, name: str, directory: pathlib.Path) -> dict[str, Any] | None:
        """The verdict of the run's scan, if it is of the run as it now is."""
        cached = self._scans.get(name)
        if cached is None or cached[0] != self.fingerprint(directory):
            return None
        result = cached[1].get("result")
        if result is None:
            return {"error": True}
        return {"classification": result["classification"], "codes": result["codes"]}

    def summaries(self) -> list[dict[str, Any]]:
        return [s for n in self.names() if (s := self.summary(n))]

    def since(self, directory: pathlib.Path, sent: dict[str, int]) -> list[Any]:
        """The blocks written after *sent* (bytes read per file), which it advances."""
        new: list[Any] = []
        for path in self.block_files(directory):
            data = _read(path) or b""
            start = sent.get(path.name, 0)
            blocks, end = _lines(data[start:])
            if end:
                new.extend(blocks)
                sent[path.name] = start + end
        return new

    def content(self, name: str, edge: str | None = None,
                after: dict[str, int] | None = None) -> dict[str, Any] | None:
        """What the edges kept, or with *edge*, what that one edge kept; with
        *after* (bytes already read, by edge), only what was kept since. "read"
        gives the bytes now read, by edge, for the next call."""
        directory = self.directory(name)
        if directory is None:
            return None
        items: list[Any] = []
        try:
            files = sorted(
                p for p in (directory / "content").iterdir() if _BLOCK_FILE.match(p.name)
                and (edge is None or p.name == f"{edge}.jsonl")
            )
        except OSError:
            files = []
        read: dict[str, int] = {}
        for path in files:
            data = _read(path) or b""
            start = (after or {}).get(path.stem, 0)
            if not 0 <= start <= len(data):
                start = 0  # not this file's offset: read it whole (repeats are harmless)
            found, end = _lines(data[start:])
            read[path.stem] = start + end
            items.extend(i for i in found
                         if isinstance(i, dict) and set(i) == {"commitment", "data"})
        key = _read(directory / "commitment.key") if items else None
        task = _json(directory / "task.json")
        if not (isinstance(task, dict) and set(task) == {"statement", "salt"}
                and all(isinstance(v, str) for v in task.values())):
            task = None
        return {"key": key.decode("ascii", "replace").strip() if key else None, "items": items,
                "task": task, "read": read}

    def inputs(self, name: str) -> dict[str, Any] | None:
        directory = self.directory(name)
        if directory is None:
            return None
        policies: dict[str, str] = {}
        root = directory / "policies"
        try:
            if stat.S_ISDIR(root.lstat().st_mode):
                for path in sorted(root.rglob("*"))[:1000]:
                    relative = path.relative_to(root).as_posix()
                    data = _read(path)  # no symlinks, regular files only
                    if data is not None and _POLICY_FILE.match(relative):
                        policies[relative] = data.decode("utf-8", "replace")
        except OSError:
            pass
        manifest = _read(directory / "agent-manifest")
        return {"policies": policies, "catalog": _json(directory / "catalog.json"),
                # base64url: a v0.2 manifest is a COSE envelope, not text
                "manifest": (base64.urlsafe_b64encode(manifest).rstrip(b"=").decode()
                             if manifest is not None else None),
                "trust_anchor": _json(directory / "agent-manifest-trust-anchor.json"),
                # Only for a run that holds actions for a person.
                **({"approvals": _guidance(_json(directory / "approvals-rules.json"))}
                   if (directory / "approvals-rules.json").exists() else {}),
                # The controls' patterns, reasons and text, for the page to check
                # against the contract's commitments.
                **({"controls": _controls(_json(directory / "controls.json"))}
                   if (directory / "controls.json").exists() else {}),
                # Rules a person added during the run: each block, its line and salt,
                # for the page to check against the block's commitments.
                **({"rules_added": _rules_added(directory / RULES_KEPT)}
                   if (directory / RULES_KEPT).exists() else {})}

    def audit(self, name: str) -> dict[str, Any] | None:
        directory = self.directory(name)
        if directory is None:
            return None
        entries: list[str] = []
        db = directory / "cmcp-audit.db"
        try:
            if stat.S_ISREG(db.lstat().st_mode):  # a regular file, never a symlink
                conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
                try:
                    rows = conn.execute("SELECT payload FROM audit_entries ORDER BY rowid "
                                        "LIMIT 200000").fetchall()
                finally:
                    conn.close()
                entries = [row[0] for row in rows if isinstance(row[0], str)]
        except (OSError, sqlite3.Error):  # missing or unreadable: shown as no chain
            entries = []
        return {"entries": entries, "claim": _json(directory / "cmcp-trace-claim.json"),
                "stops": _stops(directory)}

    def log(self, name: str, edge: str) -> dict[str, Any] | None:
        """The end of an edge's log (logs/<edge>.log), as text: what the process
        said before it stopped. Kept locally by the wrapper; never signed."""
        directory = self.directory(name)
        if directory is None or not _EDGE_NAME.match(edge):
            return None
        path = directory / "logs" / f"{edge}.log"
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return {"edge": edge, "tail": None}
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return {"edge": edge, "tail": None}
            start = max(0, info.st_size - LOG_TAIL_BYTES)
            handle.seek(start)
            data = handle.read(LOG_TAIL_BYTES)
        text = data.decode("utf-8", errors="replace")
        if start:
            text = text[text.find("\n") + 1:]  # from the first whole line
        return {"edge": edge, "tail": text}

    def run(self, name: str) -> dict[str, Any] | None:
        directory = self.directory(name)
        return self.snapshot(directory)[0] if directory is not None else None

    def snapshot(self, directory: pathlib.Path) -> tuple[dict[str, Any], dict[str, int]]:
        """({name, finished, contract, blocks, report}, bytes read per block file):
        the bundle once it exists, else what has been written so far (report is
        then null)."""
        name = directory.name
        bundle = _json(directory / "bundle.json")
        if isinstance(bundle, dict):
            snap = {"name": name, "finished": True, "contract": bundle.get("contract"),
                    "blocks": bundle.get("blocks"), "report": bundle.get("report")}
            if bundle.get("attestation") is not None:  # the TPM quoted it
                snap["attestation"] = bundle["attestation"]
            return snap, {}
        blocks: list[Any] = []
        offsets: dict[str, int] = {}
        for path in self.block_files(directory):
            found, offsets[path.name] = _lines(_read(path) or b"")
            blocks.extend(found)
        snap = {"name": name, "finished": False, "contract": _json(directory / "contract.json"),
                "blocks": blocks, "report": None}
        if (quote := _json(directory / "attestation.json")) is not None:
            snap["attestation"] = quote
        return snap, offsets


def _guidance(rules: Any) -> dict[str, Any] | None:
    """The guidance texts a run's approvals send back with a denial, each with
    its salt, for the page to check against the contract's commitments."""
    if not isinstance(rules, dict):
        return None

    def kept(value: Any) -> dict[str, str] | None:
        if isinstance(value, dict) and isinstance(value.get("text"), str) and isinstance(
                value.get("salt"), str):
            return {"text": value["text"], "salt": value["salt"]}
        return None

    given = rules.get("guidance")
    return {"guidance": {tool: g for tool, v in given.items() if (g := kept(v))}
            if isinstance(given, dict) else {},
            "default_guidance": kept(rules.get("default_guidance"))}


def _stops(directory: pathlib.Path) -> list[dict[str, Any]]:
    """What cMCP noted of each Commit Guard service's answer to the run's stop
    notice (in approvals.jsonl): its stop receipt and record, or that the stop
    was not confirmed there."""
    try:
        entries, _ = asks.read(directory / asks.ASKS)
    except OSError:
        return []
    stops: list[dict[str, Any]] = []
    for e in entries:
        if (isinstance(e.get("stop_receipt"), dict) and isinstance(e.get("record"), dict)
                and isinstance(e.get("service"), str)):
            stops.append({"service": e["service"], "receipt": e["stop_receipt"],
                          "record": e["record"]})
        elif isinstance(e.get("stop_unconfirmed"), str):
            stops.append({"service": e["stop_unconfirmed"], "why": str(e.get("why") or "")[:100]})
    return stops[:100]


def _rules_added(path: pathlib.Path) -> list[dict[str, str]]:
    """The rules a person added during a run, as kept (model_gateway approvals.py
    RULES_KEPT): each block's digest, line and salt, in their shape only."""
    data = _read(path)
    out: list[dict[str, str]] = []
    for line in (data or b"").decode("utf-8", "replace").splitlines()[:1000]:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and all(isinstance(entry.get(k), str)
                                           for k in ("block", "salt", "rule")):
            out.append({k: entry[k][:2048] for k in ("block", "salt", "rule")})
    return out


def _controls(kept: Any) -> dict[str, Any] | None:
    """A run's kept controls (run.py's controls.json) in their shape only."""
    if not isinstance(kept, dict) or not isinstance(kept.get("salt"), str):
        return None
    rules = kept.get("restrict")
    return {
        "salt": kept["salt"],
        "restrict": [{k: r.get(k) for k in ("kind", "pattern", "reason", "layer")
                      if isinstance(r.get(k), str)} for r in rules if isinstance(r, dict)]
        if isinstance(rules, list) else [],
        "instructions": kept.get("instructions") if isinstance(
            kept.get("instructions"), str) else None,
        # This run's own preferences (part of the instructions; the page checks that).
        "run_prefer": [p for p in kept.get("run_prefer", []) if isinstance(p, str)][:256]
        if isinstance(kept.get("run_prefer"), list) else [],
    }


def _rerun_facts(directory: pathlib.Path) -> dict[str, Any] | None:
    """How a run is re-run, for the page: the rules its attempt was started with
    (to edit for the next), whether it takes rules, and, once ended, the command
    that re-runs it. None for a run that cannot be re-run (no launch record)."""
    try:
        kept = json.loads((directory / "launch.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    own = kept.get("rules") if isinstance(kept, dict) else None
    return {"rules": [r for r in own if isinstance(r, str)] if isinstance(own, list) else [],
            "takes_rules": asks.takes_rules(directory),
            **({"command": f"agentrust rerun {shlex.quote(str(directory))}"}
               if (directory / "bundle.json").exists() else {})}


class SignIn:
    """The sign-in codes not yet spent, and the sessions they bought (as
    digests), for one dashboard process: a restart signs every browser out."""

    def __init__(self) -> None:
        self._codes: dict[str, float] = {}  # code: when it expires
        self._sessions: set[str] = set()
        self._lock = threading.Lock()

    def code(self) -> str:
        """A new code, good once within CODE_SECONDS."""
        now = time.time()
        with self._lock:
            self._codes = {c: e for c, e in self._codes.items() if e > now}
            while len(self._codes) >= MAX_CODES:
                del self._codes[min(self._codes, key=self._codes.__getitem__)]
            code = secrets.token_urlsafe(32)
            self._codes[code] = now + CODE_SECONDS
        return code

    def redeem(self, code: str) -> str | None:
        """A new session's token for a good, unspent *code*, or None."""
        with self._lock:
            expires = self._codes.pop(code, None)
            if expires is None or expires <= time.time():
                return None
            token = secrets.token_urlsafe(32)
            self._sessions.add(hashlib.sha256(token.encode()).hexdigest())
        return token

    def signed_in(self, request: Request) -> bool:
        token = request.cookies.get(COOKIE)
        return token is not None and hashlib.sha256(token.encode()).hexdigest() in self._sessions


def code_socket(port: int) -> str:
    """The abstract socket name the dashboard on *port* hands out codes on."""
    return f"{DASHBOARD_CODES}-{os.getuid()}-{port}"


def serve_codes(sign_in: SignIn, port: int) -> socket.socket:
    """Hand a sign-in code to each program of this user that connects to
    ``code_socket(port)``, from a daemon thread. Returns the listening socket."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind("\0" + code_socket(port))
    listener.listen(8)

    def answer() -> None:
        while True:
            try:
                peer, _ = listener.accept()
            except OSError:
                return  # closed
            with peer:
                # An abstract socket is open to every user on the machine.
                creds = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                        struct.calcsize("3i"))
                if struct.unpack("3i", creds)[1] != os.getuid():
                    continue
                with contextlib.suppress(OSError):
                    peer.sendall(sign_in.code().encode() + b"\n")

    threading.Thread(target=answer, name="dashboard-codes", daemon=True).start()
    return listener


def fetch_code(port: int, timeout: float = 2.0) -> str | None:
    """A sign-in code from the dashboard on *port*, or None if none answers."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect("\0" + code_socket(port))
            data = b""
            while not data.endswith(b"\n") and len(data) < 256:
                chunk = client.recv(256)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    code = data.decode("ascii", "replace").strip()
    return code if re.fullmatch(r"[A-Za-z0-9_-]{16,128}", code) else None


def _sse(event: str, data: Any) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode()


def create_app(runs_dir: pathlib.Path, *, static: pathlib.Path = STATIC,
               poll: float = POLL_SECONDS, controls: pathlib.Path | None = None,
               sign_in: SignIn | None = None, hosts: pathlib.Path | None = None,
               ssh_folder: pathlib.Path | None = None,
               approvers: pathlib.Path | None = None,
               requesters: pathlib.Path | None = None,
               witnessed: pathlib.Path | None = None,
               timestamps: pathlib.Path | None = None,
               config: pathlib.Path | None = None) -> Starlette:
    """The dashboard for the runs in *runs_dir*; with *controls*, the rules file
    it shows and edits. A browser signs in with a code from *sign_in*
    (``app.state.sign_in``). With *hosts* (and *ssh_folder*, its connections'
    sockets), it also shows the runs of the servers that file names, named
    ``host~run``, and carries the page's requests for them (hosts.py)."""
    runs = Runs(runs_dir)
    from agentrust_runtime import witness as witnesses

    kept_heads = witnesses.Witness(witnessed) if witnessed is not None else None
    hub = servers.Hub(hosts, ssh_folder or hosts.parent / "ssh", approvers, kept_heads,
                      runs_dir) if hosts is not None else None
    saving = threading.Lock()
    sign_in = sign_in if sign_in is not None else SignIn()

    def refused(request: Request, what: str) -> Response | None:
        """Why a change is not taken from *request*, or None: it must come from
        the page (JSON, its own Origin) and from a browser signed in."""
        origin = request.headers.get("origin")
        if (request.headers.get("content-type", "").split(";")[0].strip() != "application/json"
                or origin != f"{request.url.scheme}://{request.url.netloc}"):
            return JSONResponse({"error": f"only the dashboard page may {what}"}, 403)
        if not sign_in.signed_in(request):
            return JSONResponse({"error": _SIGN_IN_FIRST}, 401)
        return None

    async def login(request: Request) -> Response:
        """Spend a sign-in code for a session cookie, then show the page."""
        token = sign_in.redeem(request.query_params.get("code", ""))
        response = RedirectResponse("/", status_code=303, headers={"cache-control": "no-store"})
        if token is not None:
            response.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/")
        return response

    async def session(request: Request) -> Response:
        return JSONResponse({"signed_in": sign_in.signed_in(request)},
                            headers={"cache-control": "no-store"})

    # File reads run in a thread, so a large bundle never stalls the live streams.
    async def all_summaries() -> list[dict[str, Any]]:
        here = await asyncio.to_thread(runs.summaries)
        return here + (hub.summaries() if hub else [])

    async def list_runs(_request: Request) -> Response:
        return JSONResponse(await all_summaries())

    approving = threading.Lock()

    async def requesters_file(request: Request) -> Response:
        """GET: who may be said to have started a run here: this machine's
        requester key (``own``, public) and the requesters this user trusts.
        POST ``{"add": {"key", "name"}}`` or ``{"remove": kid}``: from the page,
        signed in, only (a requester trusted by mistake makes runs look yours)."""
        from agentrust_runtime import requesters as trust

        if requesters is None:
            return JSONResponse({"own": None, "trusted": [], "available": False},
                                headers={"cache-control": "no-store"})
        if request.method == "GET":
            try:
                found = await asyncio.to_thread(trust.load, requesters)
            except trust.RequestersError as exc:
                return JSONResponse({"error": str(exc)}, 500)
            mine = await asyncio.to_thread(trust.own, requesters.parent)
            return JSONResponse({"own": mine, "trusted": found, "available": True},
                                headers={"cache-control": "no-store"})
        if (no := refused(request, "change who you trust")) is not None:
            return no
        try:
            body = json.loads(await request.body())
        except ValueError:
            body = None
        if not isinstance(body, dict) or len(body) != 1 or not (
                isinstance(body.get("add"), dict) or isinstance(body.get("remove"), str)):
            return JSONResponse({"error": 'send {"add": {key, name}} or {"remove": kid}'}, 400)
        try:
            if "add" in body:
                found = await asyncio.to_thread(trust.add, requesters, body["add"].get("key"),
                                                body["add"].get("name"))
            else:
                found = await asyncio.to_thread(trust.remove, requesters, body["remove"])
        except trust.RequestersError as exc:
            return JSONResponse({"error": str(exc)}, 400)
        return JSONResponse({"trusted": found})

    async def tpm_enrollment(request: Request) -> Response:
        """This machine's TPM enrollment (trace-spec docs/rfcs/tpm-attestation.md).
        GET: ``{"pending": the statement waiting for your passkey or null,
        "enrolled": {at, by} or null}``. POST: your passkey's assertion over the
        pending statement (``credential``, ``authenticator_data``, ``client_data``,
        ``signature``), from the page, signed in; checked before it is kept."""
        from agentrust_runtime import tpm

        if config is None:
            if request.method == "GET":  # a dashboard started without a config: none
                return JSONResponse({"pending": None, "enrolled": None},
                                    headers={"cache-control": "no-store"})
            return JSONResponse({"error": "this dashboard keeps no TPM enrollment"}, 404)
        if request.method == "GET":
            statement = await asyncio.to_thread(tpm.pending, config)
            found = await asyncio.to_thread(tpm.enrolled, config)
            return JSONResponse({"pending": statement,
                                 "enrolled": {"at": found.get("at"), "by": found.get("by")}
                                 if found else None}, headers={"cache-control": "no-store"})
        if (no := refused(request, "confirm the TPM's enrollment")) is not None:
            return no
        from agentrust_trace.answers import _assertion_holds, challenge

        try:
            body = json.loads(await request.body())
            if not isinstance(body, dict):
                raise ValueError("send your passkey's assertion")
            statement = await asyncio.to_thread(tpm.pending, config)
            if statement is None:
                return JSONResponse({"error": "no enrollment is waiting"}, 409)
            known = await asyncio.to_thread(passkeys.load, approvers) if approvers else []
            approver = next((a for a in known if a.get("credential") == body.get("credential")),
                            None)
            if approver is None:
                return JSONResponse({"error": "not one of your passkeys"}, 403)
            by = {"kind": "passkey", "credential": approver["credential"],
                  "rp_id": approver.get("rp_id", passkeys.RP_ID), "key": approver["key"],
                  **{k: body.get(k) for k in ("authenticator_data", "client_data", "signature")}}
            if not _assertion_holds(by, by, challenge(statement)):
                return JSONResponse({"error": "the passkey's signature does not hold"}, 403)
            await asyncio.to_thread(tpm.finish, config, by)
        except (ValueError, passkeys.ApproversError, tpm.TpmError, OSError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        return JSONResponse({"enrolled": True})

    async def passkeys_file(request: Request) -> Response:
        """GET: your passkeys (their names and credential ids). POST ``{"add":
        {credential, key, name}}`` (a passkey set up in the browser) or
        ``{"remove": credential}``. From the page, signed in, only."""
        if request.method == "GET":
            if approvers is None:  # a dashboard started without them: none, and none to set up
                return JSONResponse({"approvers": [], "rp_id": passkeys.RP_ID,
                                     "available": False}, headers={"cache-control": "no-store"})
            try:
                found = await asyncio.to_thread(passkeys.load, approvers)
            except (passkeys.ApproversError, OSError) as exc:
                return JSONResponse({"error": str(exc)}, 500)
            return JSONResponse({"approvers": found, "rp_id": passkeys.RP_ID, "available": True},
                                headers={"cache-control": "no-store"})
        if approvers is None:
            return JSONResponse({"error": "this dashboard keeps no passkeys"}, 404)
        if (no := refused(request, "change your passkeys")) is not None:
            return no
        try:
            body = json.loads(await request.body())
        except ValueError:
            body = None
        if not isinstance(body, dict) or len(body) != 1 or not (
                isinstance(body.get("add"), dict) or isinstance(body.get("remove"), str)):
            return JSONResponse({"error": 'send {"add": {credential, key, name}} or '
                                          '{"remove": credential}'}, 400)

        def change() -> list[dict[str, Any]]:
            with approving:
                known = passkeys.load(approvers)
                if "add" in body:
                    changed = passkeys.merged(known, [{**body["add"], "rp_id": passkeys.RP_ID}])
                else:
                    changed = [e for e in known if e["credential"] != body["remove"]]
                passkeys.save(approvers, changed)
                return changed

        try:
            found = await asyncio.to_thread(change)
        except passkeys.ApproversError as exc:
            return JSONResponse({"error": str(exc)}, 400)
        except OSError:
            return JSONResponse({"error": "your passkeys could not be written"}, 500)
        return JSONResponse({"approvers": found})

    async def search_runs(request: Request) -> Response:
        """``?q=``: the runs whose kept content (commands, paths, hosts, inputs,
        as the edges kept them) holds the text, with the matching items. This
        machine's runs only. Unchecked: the page checks each against the run's
        signed blocks."""
        query = request.query_params.get("q", "")
        if not 2 <= len(query) <= 200:
            return JSONResponse({"error": "search for 2 to 200 characters"}, 400)
        found = await asyncio.to_thread(runs.search, query)
        return JSONResponse({"results": found}, headers={"cache-control": "no-store"})

    async def list_hosts(_request: Request) -> Response:
        return JSONResponse({"hosts": hub.statuses() if hub else [],
                             "problem": hub.problem if hub else None},
                            headers={"cache-control": "no-store"})

    async def proxied(request: Request, host: str, run: str, rest: str) -> Response:
        """A request for a server's run (``host~run``), carried to that server's
        dashboard with this dashboard's session there. A change is taken only
        from this page, signed in here, as any change; the server checks it again."""
        remote = hub.remotes.get(host) if hub else None
        if remote is None:
            return JSONResponse({"error": f"no server {host!r}"}, 404)
        if request.method not in ("GET", "POST"):
            return JSONResponse({"error": "not allowed"}, 405)
        body = b""
        headers: dict[str, str] = {}
        if request.method == "POST":
            if (no := refused(request, "answer for a server's run")) is not None:
                return no
            body = await request.body()
            if len(body) > MAX_PROXIED_BODY:
                return JSONResponse({"error": "too large"}, 413)
            # As the server's own page would send it: JSON, from its own origin.
            headers = {"content-type": "application/json", "origin": "http://localhost"}
        path = f"/api/runs/{run}{rest}"
        if request.url.query:
            path += f"?{request.url.query}"
        streaming = rest == "/events"
        timeout = httpx.Timeout(30.0, read=None) if streaming else servers.TIMEOUT
        for attempt in range(2):
            client = None
            try:
                if remote.cookie is None or attempt:
                    # Never signed in, or its dashboard restarted (a session it does not
                    # know) or stopped (signing in starts it again).
                    await remote.sign_in()
                client = remote.client()
                response = await client.send(
                    client.build_request(request.method, path, content=body or None,
                                         headers=headers, cookies={COOKIE: remote.cookie or ""},
                                         timeout=timeout), stream=True)
            except (servers.HostsError, httpx.HTTPError, OSError) as exc:
                if client is not None:
                    await client.aclose()
                if attempt == 0 and not isinstance(exc, servers.HostsError):
                    continue
                return JSONResponse({"error": f"server {host}: {exc or type(exc).__name__}"}, 502)
            if response.status_code == 401 and attempt == 0:
                await response.aclose()
                await client.aclose()
                continue
            break
        assert client is not None  # the request that answered had one
        kept = {k: v for k, v in response.headers.items() if k in ("content-type", "cache-control")}
        named = f"{host}~{run}"
        if rest == "" and response.status_code == 200:
            try:
                found = json.loads(await response.aread())
            finally:
                await response.aclose()
                await client.aclose()
            if isinstance(found, dict):
                found["name"] = named  # the page asks for the rest by this name
            return JSONResponse(found, headers={"cache-control": "no-store"})

        async def relay() -> AsyncIterator[bytes]:
            try:
                if streaming:
                    async for chunk in _renamed_events(response, named):
                        yield chunk
                else:
                    async for chunk in response.aiter_raw():
                        yield chunk
            finally:
                await response.aclose()
                await client.aclose()

        return StreamingResponse(relay(), status_code=response.status_code, headers=kept)

    async def witness_heads(request: Request) -> Response:
        """Heads other machines left here of their run ledgers (witness.py).
        GET ``?kid=`` (the ledger key's thumbprint): every head left of that
        ledger, for its machine to check it still holds them. POST ``{"kid",
        "head", "from"}``: leave one, signed in (a connected machine's dashboard
        does, over its SSH connection); none is ever taken back. POST
        ``{"forget": host}``: take that server's ledger as it is now."""
        if kept_heads is None:
            return JSONResponse({"error": "this dashboard keeps no heads"}, 404)
        if request.method == "GET":
            kid = request.query_params.get("kid", "")
            try:
                heads = await asyncio.to_thread(kept_heads.deposits, kid)
            except witnesses.WitnessError as exc:
                return JSONResponse({"error": str(exc)}, 500)
            return JSONResponse({"deposits": heads}, headers={"cache-control": "no-store"})
        if (no := refused(request, "leave a ledger's head")) is not None:
            return no
        try:
            body = json.loads(await request.body())
            if isinstance(body, dict) and set(body) == {"forget"} \
                    and isinstance(body["forget"], str):
                # A person takes a server's ledger as it is now (after a rewrite they know of).
                await asyncio.to_thread(kept_heads.forget, body["forget"])
                return JSONResponse({"forgotten": body["forget"]})
            count = await asyncio.to_thread(kept_heads.deposit, body.get("kid"), body.get("head"),
                                            body.get("from"))
        except (ValueError, AttributeError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        return JSONResponse({"kept": count})

    async def run_ledger(_request: Request) -> Response:
        """{"entries", "keys"}: this machine's run ledger for these runs, and its
        public key, unchecked: the page verifies it, and holds it to the head it
        kept from before (trace-spec docs/rfcs/run-ledger.md)."""
        from agentrust_runtime import ledger as runs_ledger

        entries, keys = await asyncio.to_thread(runs_ledger.read, runs.root)
        return JSONResponse({"entries": entries, "keys": keys,
                             "timestamps": await asyncio.to_thread(stamped, entries)})

    def stamped(entries: list[Any]) -> list[dict[str, Any]]:
        """The ledger's timestamps, each checked here (timestamps.check): the
        page shows them; the browser cannot check an authority's token itself."""
        from agentrust_runtime import ledger as runs_ledger

        try:
            from agentrust_runtime import timestamps as stamps
        except ImportError:
            return []
        tokens = stamps.read(runs_ledger.location(runs.root))
        if not tokens:
            return []
        try:
            chosen = stamps.settings(timestamps) if timestamps is not None else None
        except stamps.TimestampError:
            chosen = None
        return stamps.check(entries, tokens, chosen["roots"] if chosen else None)

    def stamp_now() -> None:
        """Have the ledger's head timestamped, if they are on and it is due."""
        if timestamps is None:
            return
        from agentrust_runtime import ledger as runs_ledger

        try:
            from agentrust_runtime import timestamps as stamps
        except ImportError:
            return
        try:
            stamps.stamp(runs_ledger.location(runs.root), timestamps)
        except (stamps.TimestampError, OSError, ValueError) as exc:
            _LOG.warning("the run ledger was not timestamped: %s", exc)

    async def run_scan(request: Request) -> Response:
        """The run scanned by the Python verifier, here: the page scans it too,
        with the TypeScript one, and says whether the two agree. ``?fresh=1``
        reads it from disk again."""
        fresh = request.query_params.get("fresh") == "1"
        found = await asyncio.to_thread(runs.scan, request.path_params["name"], fresh)
        return JSONResponse(found) if found else JSONResponse({"error": "no such run"}, 404)

    async def one_run(request: Request) -> Response:
        found = await asyncio.to_thread(runs.run, request.path_params["name"])
        return JSONResponse(found) if found else JSONResponse({"error": "no such run"}, 404)

    def whatif_rules(text: str, blocks: list[Any]) -> Any:
        """*text* as the rules a run of the run's agent gets: a file as
        controls.md is, or bare rule lines (read as for all agents)."""
        from agentrust_runtime import controls as controls_file
        from agentrust_runtime import whatif

        if any(line.lstrip().startswith("## ") for line in text.splitlines()):
            return controls_file.for_agent(text, whatif.agent_of(blocks))
        try:
            return controls_file.for_agent(f"## {controls_file.SHARED}\n{text}",
                                           whatif.agent_of(blocks))
        except controls_file.ControlsError as exc:
            # Lines as the person wrote them: not counting the heading put before them.
            moved = [controls_file.Problem(max(1, p.line - 1), p.message) for p in exc.problems]
            raise controls_file.ControlsError(None, moved) from None

    def replay_run(name: str, text: str) -> dict[str, Any] | None:
        from agentrust_runtime import whatif

        directory = runs.directory(name)
        if directory is None:
            return None
        snap = runs.snapshot(directory)[0]
        blocks = [b for b in snap.get("blocks") or [] if isinstance(b, dict)]
        rules = whatif_rules(text, blocks)
        return whatif.replay(blocks, snap.get("contract") if isinstance(snap.get("contract"), dict)
                             else None, whatif.kept_values(directory), rules)

    async def run_whatif(request: Request) -> Response:
        """POST ``{"rules": text}``: the steps of this run those rules would have
        refused (whatif.py): rule lines, or a file as controls.md is. Nothing is
        changed or signed: a simulation."""
        from agentrust_runtime import controls as controls_file

        try:
            body = json.loads(await request.body())
            text = body["rules"] if isinstance(body, dict) else None
            if not isinstance(text, str) or len(text) > 64 * 1024:
                raise ValueError('send {"rules": text}')
            found = await asyncio.to_thread(replay_run, request.path_params["name"], text)
        except controls_file.ControlsError as exc:
            return JSONResponse({"error": str(exc),
                                 "problems": [{"line": p.line, "message": p.message}
                                              for p in exc.problems]}, 400)
        except (ValueError, KeyError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        return JSONResponse(found) if found is not None else JSONResponse(
            {"error": "no such run"}, 404)

    async def whatif_recent(request: Request) -> Response:
        """POST ``{"controls": text, "runs": n}``: the latest *n* ended runs (at
        most 50, default 20), each with how many of its steps those rules would
        have refused, and the first few."""
        from agentrust_runtime import controls as controls_file

        try:
            body = json.loads(await request.body())
            text = body["controls"] if isinstance(body, dict) else None
            n = body.get("runs", 20) if isinstance(body, dict) else 20
            if not isinstance(text, str) or len(text) > 64 * 1024 or isinstance(n, bool) \
                    or not isinstance(n, int) or not 1 <= n <= 50:
                raise ValueError('send {"controls": text, "runs": 1 to 50}')

            def each() -> list[dict[str, Any]]:
                out = []
                for name in sorted(runs.names(), reverse=True):
                    directory = runs.directory(name)
                    if directory is None or not (directory / "bundle.json").exists():
                        continue
                    found = replay_run(name, text)
                    if found is not None:
                        out.append({"run": name, "count": len(found["hits"]),
                                    "hits": found["hits"][:5], "unchecked": found["unchecked"]})
                    if len(out) >= n:
                        break
                return out

            found = await asyncio.to_thread(each)
        except controls_file.ControlsError as exc:
            return JSONResponse({"error": str(exc),
                                 "problems": [{"line": p.line, "message": p.message}
                                              for p in exc.problems]}, 400)
        except (ValueError, KeyError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        return JSONResponse({"runs": found})

    async def run_content(request: Request) -> Response:
        """{"key": the run's commitment key or null, "items": [{"commitment",
        "data"}], "task": {"statement", "salt"} or null}: what the edges and the
        wrapper kept, unchecked; ``?edge=wrapper`` limits the items to one
        edge's, and ``?after=cmcp:120,model-gateway:4096`` to what was kept
        after the bytes already read (``"read"`` in the reply). The page checks
        each item against the signed blocks, and the task against the
        contract's commitment; the key is sent only when there is content."""
        edge = request.query_params.get("edge") or None
        after: dict[str, int] = {}
        for part in (request.query_params.get("after") or "").split(","):
            stem, _, offset = part.rpartition(":")
            if stem and offset.isdigit():
                after[stem] = int(offset)
        found = await asyncio.to_thread(runs.content, request.path_params["name"], edge,
                                        after)
        return JSONResponse(found) if found else JSONResponse({"error": "no such run"}, 404)

    async def run_inputs(request: Request) -> Response:
        """{"policies": {path: text}, "catalog": <JSON> or null}: the copies of
        what cMCP loaded, kept by the wrapper. Unchecked here: the page checks
        the policies against the bundle hash cMCP signed."""
        found = await asyncio.to_thread(runs.inputs, request.path_params["name"])
        return JSONResponse(found) if found else JSONResponse({"error": "no such run"}, 404)

    async def run_audit(request: Request) -> Response:
        """{"entries": [stored entry JSON, as text], "claim": <JSON> or null,
        "stops": [...]}: cMCP's audit chain for the run, as written so far, its
        signed TRACE claim once the session closed, and what each Commit Guard
        service said to the run's stop. Entries are passed as the exact text
        cMCP stored, since the page hashes those bytes."""
        found = await asyncio.to_thread(runs.audit, request.path_params["name"])
        return JSONResponse(found) if found else JSONResponse({"error": "no such run"}, 404)

    async def run_log(request: Request) -> Response:
        """{"edge", "tail"}: the end of an edge's log, for a stopped edge's details."""
        found = await asyncio.to_thread(runs.log, request.path_params["name"],
                                        request.path_params["edge"])
        return JSONResponse(found) if found else JSONResponse({"error": "no such run"}, 404)

    async def run_events(request: Request) -> Response:
        """"run" with everything so far, then "blocks" with each new batch, and
        "finished" with the bundle once the run has ended. A reconnect starts
        again with "run", so nothing is missed."""
        directory = runs.directory(request.path_params["name"])
        if directory is None:
            return JSONResponse({"error": "no such run"}, 404)

        async def stream() -> AsyncIterator[bytes]:
            yield b"retry: 1000\n\n"
            first, sent = await asyncio.to_thread(runs.snapshot, directory)
            yield _sse("finished" if first["finished"] else "run", first)
            held: Any = None
            listed: Any = None
            asking = (directory / asks.ASKS).exists()  # a run that holds actions for a person
            while not first["finished"] and not await request.is_disconnected():
                # What waits for a person, each time it changes (seconds left
                # aside: the page counts those down itself).
                if asking:
                    # Each by its id and whether an answer to it was not taken
                    # (it is open again, the same id, saying why).
                    waiting = await asyncio.to_thread(runs.waiting, directory.name) or []
                    ids = [(a["id"], a.get("unsigned")) for a in waiting]
                    if ids != held:
                        yield _sse("asks", waiting)
                        held = ids
                    ways = await asyncio.to_thread(runs.ways, directory.name) or []
                    shown = [(w["id"], w.get("unsigned")) for w in ways]
                    if shown != listed:
                        yield _sse("ways", ways)
                        listed = shown
                await asyncio.sleep(poll)
                if (directory / "bundle.json").exists():
                    yield _sse("finished", (await asyncio.to_thread(runs.snapshot, directory))[0])
                    return
                new = await asyncio.to_thread(runs.since, directory, sent)
                if new:
                    yield _sse("blocks", new)

        return _event_stream(stream())

    async def list_events(request: Request) -> Response:
        """"runs" with the whole list whenever it changes."""
        async def stream() -> AsyncIterator[bytes]:
            last = None
            last_hosts = None
            yield b"retry: 1000\n\n"
            while not await request.is_disconnected():
                now = await all_summaries()
                if now != last:
                    # This machine's clock as the list is sent: the page tells how
                    # long a run has written nothing from it, not from its own clock
                    # (a server's runs are on it already).
                    yield _sse("now", time.time())
                    yield _sse("runs", now)
                    last = now
                if hub is not None:  # a dashboard that follows servers: their states
                    states = hub.statuses()
                    if states != last_hosts:
                        yield _sse("hosts", states)
                        last_hosts = states
                await asyncio.sleep(poll)

        return _event_stream(stream())

    async def run_reviews(request: Request) -> Response:
        """GET: the run's reviews. POST ``{"on", "mark", "note"}``: set the review
        on a step (``on`` its digest, or "run"); a null mark removes it."""
        name = request.path_params["name"]
        if request.method == "GET":
            directory = runs.directory(name)
            if directory is None:
                return JSONResponse({"error": "no such run"}, 404)
            found = await asyncio.to_thread(runs.reviews, directory)
            return JSONResponse({"reviews": found}, headers={"cache-control": "no-store"})
        if (no := refused(request, "review a step")) is not None:
            return no
        try:
            body = json.loads(await request.body())
        except ValueError:
            body = None
        if (not isinstance(body, dict) or set(body) != {"on", "mark", "note"}
                or not isinstance(body["on"], str) or not _REVIEWED.match(body["on"])
                or (body["mark"] is not None and body["mark"] not in REVIEW_MARKS)
                or not isinstance(body["note"], str) or len(body["note"]) > MAX_NOTE):
            return JSONResponse(
                {"error": 'send {"on": a digest or "run", "mark": "fine", "follow_up" or null, '
                          f'"note": text of at most {MAX_NOTE}}}'}, 400)
        review = None if body["mark"] is None else {
            "mark": body["mark"], "note": body["note"], "at": int(time.time() * 1000)}
        try:
            done = await asyncio.to_thread(runs.set_review, name, body["on"], review)
        except OSError:
            return JSONResponse({"error": "the review could not be written"}, 500)
        if done is False:
            return JSONResponse({"error": "no such run"}, 404)
        if done is None:
            return JSONResponse({"error": f"a run keeps at most {MAX_REVIEWS} reviews"}, 409)
        return JSONResponse({"on": body["on"], "review": review})

    async def run_label(request: Request) -> Response:
        """Set a run's label from ``{"label": text}``; null or "" removes it."""
        if (no := refused(request, "set a label")) is not None:
            return no
        try:
            body = json.loads(await request.body())
        except ValueError:
            body = None
        if not isinstance(body, dict) or set(body) != {"label"}:
            return JSONResponse({"error": 'send {"label": text or null}'}, 400)
        label = None if body["label"] == "" else body["label"]
        if label is not None and (not isinstance(label, str) or len(label) > MAX_LABEL):
            return JSONResponse({"error": f"a label is text of at most {MAX_LABEL} characters"},
                                400)
        try:
            done = await asyncio.to_thread(runs.set_label, request.path_params["name"], label)
        except OSError:
            return JSONResponse({"error": "the label could not be written"}, 500)
        return JSONResponse({"label": label}) if done else JSONResponse({"error": "no such run"},
                                                                        404)

    async def run_asks(request: Request) -> Response:
        """GET: the actions the run holds for a person, and the lists of ways
        waiting for a choice. POST ``{"id", "allow"}``, optionally ``"remember":
        "action"`` or ``"tool"`` (allowing) or ``"explore": true`` (denying), or
        ``"restore": true`` (allowing a held use of what was revoked): answer
        one; ``{"ways", "path"}`` (a path's number, or null for none): choose;
        ``{"authority": "revoke" | "restore", "kind", "name" | "approval"}``:
        revoke or restore. From the dashboard page only."""
        name = request.path_params["name"]
        if request.method == "GET":
            waiting = await asyncio.to_thread(runs.waiting, name)
            ways = await asyncio.to_thread(runs.ways, name)
            if waiting is None:
                return JSONResponse({"error": "no such run"}, 404)
            signing = await asyncio.to_thread(runs.signing, name)
            directory = runs.directory(name)
            rules = (await asyncio.to_thread(asks.rule_results, directory / asks.ASKS)
                     if directory is not None and (directory / asks.ASKS).exists() else [])
            restartable = directory is not None and (directory / asks.RESTARTABLE).exists()
            again = await asyncio.to_thread(_rerun_facts, directory) if directory else None
            return JSONResponse({"asks": waiting, "ways": ways, "rules": rules,
                                 "restartable": restartable,
                                 **({"rerun": again} if again else {}),
                                 **({"signing": signing} if signing else {})})
        if (no := refused(request, "answer")) is not None:
            return no
        try:
            body = json.loads(await request.body())
        except ValueError:
            body = None
        directory = runs.directory(name)
        if directory is None or (directory / "bundle.json").exists():
            return JSONResponse({"error": "nothing is waiting for that answer"}, 409)
        status, payload = await asyncio.to_thread(asks.reply, directory / asks.ASKS, body)
        return JSONResponse(payload, status)

    async def run_authority(request: Request) -> Response:
        """What a person has revoked in the run now, and the agents it may hand
        tasks to. Revoking and restoring go through POST .../asks."""
        found = await asyncio.to_thread(runs.authority, request.path_params["name"])
        return (JSONResponse(found) if found is not None
                else JSONResponse({"error": "no such run"}, 404))

    def controls_state() -> tuple[int, dict[str, Any]]:
        """The rules file as the page shows it: its text (the starting template
        when there is none yet), a version to save against, and its problems."""
        assert controls is not None
        try:
            text, exists = rules.read(controls), True
        except FileNotFoundError:
            text, exists = rules.TEMPLATE, False
        except rules.ControlsError as exc:
            return 500, {"error": str(exc)}
        except (OSError, UnicodeDecodeError) as exc:
            return 500, {"error": f"{controls} could not be read: {exc}"}
        sections, problems = rules.parse(text)
        return 200, {
            "path": str(controls), "exists": exists, "text": text,
            "version": hashlib.sha256(text.encode()).hexdigest() if exists else None,
            "problems": [{"line": p.line, "message": p.message} for p in problems],
            "sections": [{"name": s.name, "restrict": len(s.restrict), "prefer": len(s.prefer),
                          "limit": s.limit} for s in sections.values()],
            "kinds": rules.KINDS, "shared": rules.SHARED, "default_limit": rules.DEFAULT_LIMIT,
        }

    def controls_save(body: Any) -> tuple[int, dict[str, Any]]:
        assert controls is not None
        with saving:
            status, now = controls_state()
            if status != 200:
                return status, now
            if isinstance(body, dict) and set(body) == {"text", "version"}:
                text = body["text"]
                if not isinstance(text, str) or (body["version"] is not None
                                                 and not isinstance(body["version"], str)):
                    return 400, {"error": 'send {"text": the file, "version": as read}'}
                if body["version"] != now["version"]:
                    return 409, {"error": "the file changed since it was read; reload it",
                                 "controls": now}
                if len(text.encode()) > rules.MAX_BYTES:
                    return 400, {"error": f"the file is at most {rules.MAX_BYTES} bytes"}
                _, problems = rules.parse(text)
                if problems:
                    return 400, {"error": "not saved: the rules have problems",
                                 "problems": [{"line": p.line, "message": p.message}
                                              for p in problems]}
                added = None
            elif isinstance(body, dict) and set(body) == {"section", "rule"}:
                if not isinstance(body["section"], str) or not isinstance(body["rule"], str):
                    return 400, {"error": 'send {"section": a name, "rule": one rule line}'}
                try:
                    text, added = rules.add(now["text"], body["section"], body["rule"])
                except ValueError as exc:
                    return 400, {"error": str(exc)}
            else:
                return 400, {"error": 'send {"text", "version"} to save the file, or '
                                      '{"section", "rule"} to add a rule'}
            try:
                rules.write(controls, text)
            except OSError as exc:
                return 500, {"error": f"{controls} could not be written: {exc}"}
            status, saved = controls_state()
            if added is not None:
                saved["added"] = added
            return status, saved

    async def controls_file(request: Request) -> Response:
        """GET: the rules file (controls.md). POST ``{"text", "version"}``: save
        it whole, if it has no problems and did not change since it was read;
        ``{"section", "rule"}``: add one rule to a section. From the page only."""
        if controls is None:
            # Asked for, not an error: the page says how to get a rules file.
            if request.method == "GET":
                return JSONResponse({"available": False})
            return JSONResponse({"error": "this dashboard has no rules file"}, 404)
        if request.method == "GET":
            status, state = await asyncio.to_thread(controls_state)
            return JSONResponse(state, status)
        if (no := refused(request, "change the rules")) is not None:
            return no
        try:
            body = json.loads(await request.body())
        except ValueError:
            body = None
        status, state = await asyncio.to_thread(controls_save, body)
        return JSONResponse(state, status)

    async def page(_request: Request) -> Response:
        data = _read(static / "index.html")
        if data is None:
            return HTMLResponse(_NOT_BUILT, status_code=503)
        return Response(data, media_type="text/html; charset=utf-8", headers=_page_headers(data))

    routes = [
        Route("/", page),
        Route("/login", login),
        Route("/api/session", session),
        Route("/api/runs", list_runs),
        Route("/api/runs/{name}", one_run),
        Route("/api/runs/{name}/events", run_events),
        Route("/api/runs/{name}/scan", run_scan),
        Route("/api/ledger", run_ledger),
        Route("/api/witness", witness_heads, methods=["GET", "POST"]),
        Route("/api/runs/{name}/content", run_content),
        Route("/api/runs/{name}/whatif", run_whatif, methods=["POST"]),
        Route("/api/whatif", whatif_recent, methods=["POST"]),
        Route("/api/runs/{name}/inputs", run_inputs),
        Route("/api/runs/{name}/audit", run_audit),
        Route("/api/runs/{name}/log/{edge}", run_log),
        Route("/api/runs/{name}/label", run_label, methods=["POST"]),
        Route("/api/runs/{name}/reviews", run_reviews, methods=["GET", "POST"]),
        Route("/api/runs/{name}/asks", run_asks, methods=["GET", "POST"]),
        Route("/api/runs/{name}/authority", run_authority),
        Route("/api/events", list_events),
        Route("/api/controls", controls_file, methods=["GET", "POST"]),
        Route("/api/hosts", list_hosts),
        Route("/api/search", search_runs),
        Route("/api/approvers", passkeys_file, methods=["GET", "POST"]),
        Route("/api/tpm", tpm_enrollment, methods=["GET", "POST"]),
        Route("/api/requesters", requesters_file, methods=["GET", "POST"]),
    ]

    class Proxy:
        """Requests for a server's run (``/api/runs/host~run...``) go to it."""

        def __init__(self, app: Any) -> None:
            self.app = app

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            found = _PROXIED.match(scope["path"]) if scope["type"] == "http" else None
            if found is None:
                await self.app(scope, receive, send)
                return
            response = await proxied(Request(scope, receive), found[1], found[2], found[3] or "")
            await response(scope, receive, send)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        if hub:
            hub.start()
        # Every run scanned when the dashboard starts, and each again as it changes.
        stopping = threading.Event()

        def keep_scanning() -> None:
            while not stopping.is_set():
                runs.scan_all()
                stopping.wait(SCAN_EVERY)

        def keep_stamping() -> None:
            while not stopping.wait(STAMP_EVERY):
                stamp_now()

        scanner = threading.Thread(target=keep_scanning, name="scan", daemon=True)
        scanner.start()
        threading.Thread(target=keep_stamping, name="stamp", daemon=True).start()
        try:
            yield
        finally:
            stopping.set()
            if hub:
                await hub.stop()

    loopback = ["127.0.0.1", "localhost"]
    middleware = [Middleware(TrustedHostMiddleware, allowed_hosts=loopback), Middleware(Proxy)]
    app = Starlette(routes=routes, middleware=middleware, lifespan=lifespan)
    app.state.sign_in = sign_in
    app.state.hub = hub
    return app


#: A request for a server's run: its host, the run, and what of it.
_PROXIED = re.compile(r"^/api/runs/([a-z0-9][a-z0-9-]{0,31})~(\d{8}T\d{6}Z-[0-9a-f]{8})"
                      r"(/[A-Za-z0-9_/-]{1,64})?$")
#: The largest change carried to a server (an answer, a label, a review).
MAX_PROXIED_BODY = 256 * 1024


async def _renamed_events(response: httpx.Response, name: str) -> AsyncIterator[bytes]:
    """A server's run's events as its dashboard sent them, the run renamed
    *name* in the events that carry it ("run", "finished")."""
    lines: list[str] = []
    async for line in response.aiter_lines():
        if line != "":
            lines.append(line)
            continue
        event = next((x[6:].strip() for x in lines if x.startswith("event:")), "")
        data = [x for x in lines if x.startswith("data:")]
        if event in ("run", "finished") and len(data) == 1:
            with contextlib.suppress(ValueError):
                value = json.loads(data[0][5:])
                if isinstance(value, dict):
                    value["name"] = name
                    lines = [x for x in lines if not x.startswith("data:")]
                    lines.append("data: " + json.dumps(value, separators=(",", ":")))
        yield ("\n".join(lines) + "\n\n").encode()
        lines = []


_SCRIPT = re.compile(rb"<script\b[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)


def _page_headers(page: bytes) -> dict[str, str]:
    """The page is one self-contained file: nothing loads from anywhere else, and
    only its own scripts run (allowed by hash), plus the verifier's worker, which
    the page starts from its own code as a blob. Inline styles are allowed, since
    the graph positions its nodes with them."""
    hashes = " ".join(
        f"'sha256-{base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode()}'"
        for m in _SCRIPT.finditer(page)
    )
    scripts = hashes or "'none'"
    return {
        "content-security-policy": f"default-src 'none'; script-src {scripts}; "
        "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; worker-src blob:; "
        "base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "cache-control": "no-store",
    }


def _event_stream(body: AsyncIterator[bytes]) -> StreamingResponse:
    return StreamingResponse(body, media_type="text/event-stream",
                             headers={"cache-control": "no-store", "x-accel-buffering": "no"})
