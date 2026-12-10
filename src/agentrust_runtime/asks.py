"""Questions to a person about a run's actions, and their answers.

One file in the run directory, ``approvals.jsonl`` (0600), one JSON object per
line, only ever appended to:

- ``{"ask": id, "edge", "call", "index", "tool", "input", "until"}``: the model
  gateway holds action ``index`` of the model call whose block is ``call`` (a
  digest) until it is answered or ``until`` (Unix seconds) passes. ``tool`` and
  ``input`` are what the model asked for, as it asked: kept here, for the person
  deciding, and never in the record, which holds commitments only.
- ``{"answer": id, "allow": bool}``, optionally ``"remember": "action"`` (allow
  this same action again in this run) or ``"tool"`` (allow this tool again):
  written by the dashboard or ``agentrust approve``.
- ``{"closed": id, "allow": bool, "by": who, "approval": digest}``: the gateway
  signed its answer. ``by`` is ``local-user``, ``timeout``, ``remembered`` or
  ``shutdown``.
- ``{"granted": approval digest, "tool", "args"}``: the gateway approved an action
  (a person, or a remembered answer): the tool as the model named it and the
  commitment to its arguments, before the agent gets it. cMCP refuses a call no
  grant covers.
- ``{"stop": reason, "by": edge}``: an edge asks the wrapper to stop the run.

In the quick tier the agent runs as the same user and could write here too; the
confined tier keeps the run directory from it.
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import time
from typing import Any

ASKS = "approvals.jsonl"
#: What a person's answer may ask to remember for the rest of the run.
REMEMBER = ("action", "tool")


def create(path: pathlib.Path) -> None:
    """Make the empty file, 0600; it must not exist yet."""
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))


def append(path: pathlib.Path, entry: dict[str, Any]) -> None:
    """Add one line. Never through a symlink, and only to a regular file."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
                 | getattr(os, "O_CLOEXEC", 0))
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        if not _regular(fd):
            raise OSError(f"{path} is not a regular file")
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read(path: pathlib.Path, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """The objects on complete lines from *offset* on, and the offset after them.
    A line still being written waits; a line that is not an object is skipped."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return [], offset
    with os.fdopen(fd, "rb") as handle:
        if not _regular(fd):
            return [], offset
        handle.seek(offset)
        data = handle.read()
    complete = data[: data.rfind(b"\n") + 1]
    entries = []
    for line in complete.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries, offset + len(complete)


def waiting(path: pathlib.Path, now: float | None = None) -> list[dict[str, Any]]:
    """The asks still open: neither answered nor closed, and not past ``until``."""
    entries, _ = read(path)
    now = time.time() if now is None else now
    asked: dict[str, dict[str, Any]] = {}
    settled: set[str] = set()
    for entry in entries:
        if isinstance(entry.get("ask"), str):
            asked[entry["ask"]] = entry
        for key in ("answer", "closed"):
            if isinstance(entry.get(key), str):
                settled.add(entry[key])
    return [e for ask, e in asked.items()
            if ask not in settled and isinstance(e.get("until"), (int, float)) and e["until"] > now]


def answer(path: pathlib.Path, ask: str, allow: bool, remember: str | None = None) -> bool:
    """Answer *ask* if it is still open. False when nothing waits for that answer."""
    if remember is not None and remember not in REMEMBER:
        raise ValueError(f"remember is one of {', '.join(REMEMBER)}")
    if remember is not None and not allow:
        raise ValueError("only an allowed action can be remembered")
    if ask not in {e["ask"] for e in waiting(path)}:
        return False
    entry: dict[str, Any] = {"answer": ask, "allow": allow}
    if remember is not None:
        entry["remember"] = remember
    append(path, entry)
    return True


def _regular(fd: int) -> bool:
    return stat.S_ISREG(os.fstat(fd).st_mode)
