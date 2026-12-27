"""This machine's run ledger (trace-spec docs/rfcs/run-ledger.md): each run is
entered as it starts, at checkpoints while it goes on, and as it ends.

Each runs directory has its ledger, kept apart from it (so a runs directory
holds only runs): one file of JSON lines in AgenTrust's data directory, under a
name made from the runs directory's path (``ledgers/<name>/ledger.jsonl``),
with the ledger's public key beside it (``ledger-key.json``); the private key
is this user's (``ledger.pem`` in the config directory, 0600). A watched agent
may change none of them. Runs share the ledger: an entry is added under the
file's lock, naming the last one.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pathlib
import time
from collections.abc import Mapping
from typing import Any, BinaryIO

from agentrust_trace.ledger import VERSION, entry_digest, sign_entry
from agentrust_trace.sign import key_to_jwk, load_key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FILE = "ledger.jsonl"
PUBLIC = "ledger-key.json"
KEY = "ledger.pem"


def location(runs_dir: pathlib.Path, environ: Mapping[str, str] | None = None) -> pathlib.Path:
    """Where the ledger of *runs_dir* is kept: AgenTrust's data directory,
    ``ledgers/`` and a name made from the runs directory's full path."""
    environ = os.environ if environ is None else environ
    base = environ.get("XDG_DATA_HOME") or str(pathlib.Path.home() / ".local" / "share")
    name = hashlib.sha256(str(runs_dir.resolve()).encode("utf-8", "surrogateescape")).hexdigest()
    return pathlib.Path(base) / "agentrust" / "ledgers" / name[:24]


def ledger_key(path: pathlib.Path) -> Ed25519PrivateKey:
    """The ledger's key at *path*, made (0600) the first time."""
    try:
        return load_key(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        pass
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # another run made it first
        return load_key(path.read_text(encoding="utf-8"))
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    return key


class Ledger:
    """The ledger in *directory* (a runs directory), written with *key*."""

    def __init__(self, directory: pathlib.Path, key: Ed25519PrivateKey) -> None:
        """*directory*: where this ledger is kept (``location`` of its runs directory)."""
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = directory / FILE
        self.key = key
        public = directory / PUBLIC
        jwk = key_to_jwk(key)
        if not public.exists() or json.loads(public.read_text(encoding="utf-8")) != jwk:
            public.write_text(json.dumps(jwk) + "\n", encoding="utf-8")

    def add(self, event: str, run: str, name: str, **members: Any) -> dict[str, Any]:
        """Enter one event of a run: the next entry, naming the last, signed."""
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "r+b") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                last = _last_line(handle)
                previous = json.loads(last) if last else None
                entry = sign_entry({
                    "v": VERSION,
                    "seq": previous["seq"] + 1 if previous else 0,
                    "prev": entry_digest(previous) if previous else None,
                    "at": int(time.time() * 1000), "event": event, "run": run, "name": name,
                    **members}, self.key)
                handle.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
                return entry
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)


def _last_line(handle: BinaryIO) -> bytes | None:
    """The file's last line (without its newline), read from its end."""
    end = handle.seek(0, os.SEEK_END)
    if end == 0:
        return None
    chunk, at = b"", end
    while at > 0:
        step = min(65536, at)
        at -= step
        handle.seek(at)
        chunk = handle.read(step) + chunk
        body = chunk.rstrip(b"\n")
        cut = body.rfind(b"\n")
        if cut != -1:
            return body[cut + 1:]
    return chunk.rstrip(b"\n") or None


def read(runs_dir: pathlib.Path) -> tuple[list[Any], list[Any]]:
    """The entries of *runs_dir*'s ledger (each line, as JSON; a line that is
    not, as None) and its public keys, for a page to verify; ([], []) when there
    is none."""
    return read_at(location(runs_dir))


def read_at(directory: pathlib.Path) -> tuple[list[Any], list[Any]]:
    """As read, for the ledger kept in *directory*."""
    entries: list[Any] = []
    try:
        text = (directory / FILE).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return [], []
    for line in text.splitlines():
        if line.strip():
            try:
                entries.append(json.loads(line))
            except ValueError:
                entries.append(None)
    try:
        keys = [json.loads((directory / PUBLIC).read_text(encoding="utf-8"))]
    except (OSError, ValueError):
        keys = []
    return entries, keys


def for_runs(runs_dir: pathlib.Path, config: pathlib.Path,
             environ: Mapping[str, str] | None = None) -> tuple[Ledger | None, str | None]:
    """The ledger of *runs_dir*, with this user's ledger key (in *config*), or
    None and why it cannot be written (the runs still go on)."""
    try:
        book = Ledger(location(runs_dir, environ), ledger_key(config / KEY))
        (book.path.parent / "runs").write_text(str(runs_dir.resolve()) + "\n", encoding="utf-8")
        return book, None
    except (OSError, ValueError) as exc:
        return None, f"the run ledger cannot be written: {exc}"


def guarded(runs_dir: pathlib.Path, environ: Mapping[str, str] | None = None
            ) -> list[pathlib.Path]:
    """What a watched agent may not change: the ledger, its public key and its
    timestamps. (Its key, ``config / KEY``, it may not even read.)"""
    from agentrust_runtime import timestamps

    at = location(runs_dir, environ)
    return [at / FILE, at / PUBLIC, at / timestamps.FILE]
