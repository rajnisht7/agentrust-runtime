"""Questions to a person about a run's actions, and their answers.

One file in the run directory, ``approvals.jsonl`` (0600), one JSON object per
line, only ever appended to:

- ``{"ask": id, "edge", "call", "index", "tool", "input", "until"}``: the model
  gateway holds action ``index`` of the model call whose block is ``call`` (a
  digest) until it is answered or ``until`` (Unix seconds) passes. ``tool`` and
  ``input`` are what the model asked for, as it asked: kept here, for the person
  deciding, and never in the record, which holds commitments only.
- ``{"answer": id, "allow": bool}``, optionally ``"remember": "action"`` (allow
  this same action again in this run) or ``"tool"`` (allow this tool again), or,
  on a denial, ``"explore": true`` (ask the model for other ways); allowing a
  hand-off to another agent, ``"handover"``: ``"all"``, ``"none"`` or
  ``"selected"`` with ``"keep"``, the items of the ask's ``handover.all`` kept
  (``"deny_limit"``, ``"explore_all"``, ``"aliases"``, ``"except:<tool>"``):
  written by the dashboard or ``agentrust approve``. A hand-off's ask carries
  ``"handover": {"all": approvals}``, what handing over all would give.
- ``{"closed": id, "allow": bool, "by": who, "approval": digest}``: the gateway
  signed its answer. ``by`` is ``local-user``, ``timeout``, ``remembered`` or
  ``shutdown``.
- ``{"granted": approval digest, "tool", "args"}``: the gateway approved an action
  (a person, or a remembered answer): the tool as the model named it and the
  commitment to its arguments, before the agent gets it. cMCP refuses a call no
  grant covers.
- ``{"ways": id, "edge", "call", "paths", "until"}``: after a person denied every
  action of model call ``call``, the model proposed other ways; each path is
  ``{"title", "plan", "tools"}`` as the model wrote it. The gateway waits for a
  choice until ``until``.
- ``{"choose": id, "path": index or null}``: a person chose a path, or none.
- ``{"chosen": id, "path": index or null, "by": who, "choice": digest}``: the
  gateway signed the choice (``by`` as for ``closed``; null when declined).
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


#: What a person allowing a hand-off may hand the child run of this run's approvals.
HANDOVER = ("all", "none", "selected")


def answer(path: pathlib.Path, ask: str, allow: bool, remember: str | None = None,
           explore: bool = False, handover: str | None = None,
           keep: list[str] | None = None) -> bool:
    """Answer *ask* if it is still open. False when nothing waits for that answer.
    *explore*, on a denial: ask the model for other ways. *handover*, allowing a
    hand-off: what of the approvals the child run gets; *keep* with "selected"."""
    if remember is not None and remember not in REMEMBER:
        raise ValueError(f"remember is one of {', '.join(REMEMBER)}")
    if remember is not None and not allow:
        raise ValueError("only an allowed action can be remembered")
    if explore and allow:
        raise ValueError("only a denied action can be explored")
    if handover is not None and (handover not in HANDOVER or not allow):
        raise ValueError(f"handover is one of {', '.join(HANDOVER)}, allowing a hand-off")
    if (keep is not None) != (handover == "selected") or (keep is not None and not (
            isinstance(keep, list) and all(isinstance(k, str) for k in keep))):
        raise ValueError("keep lists what a selected handover keeps, and goes with it only")
    if ask not in {e["ask"] for e in waiting(path)}:
        return False
    entry: dict[str, Any] = {"answer": ask, "allow": allow}
    if remember is not None:
        entry["remember"] = remember
    if explore:
        entry["explore"] = True
    if handover is not None:
        entry["handover"] = handover
    if keep is not None:
        entry["keep"] = keep
    append(path, entry)
    return True


def ways(path: pathlib.Path, now: float | None = None) -> list[dict[str, Any]]:
    """The lists of ways still waiting for a choice."""
    entries, _ = read(path)
    now = time.time() if now is None else now
    listed: dict[str, dict[str, Any]] = {}
    settled: set[str] = set()
    for entry in entries:
        if isinstance(entry.get("ways"), str):
            listed[entry["ways"]] = entry
        for key in ("choose", "chosen"):
            if isinstance(entry.get(key), str):
                settled.add(entry[key])
    return [e for w, e in listed.items()
            if w not in settled and isinstance(e.get("until"), (int, float)) and e["until"] > now]


def choose(path: pathlib.Path, ways_id: str, index: int | None) -> bool:
    """Choose path *index* of the ways *ways_id*, or none. False when nothing
    waits for that choice; ValueError for a path the list does not hold."""
    open_ = {e["ways"]: e for e in ways(path)}
    if ways_id not in open_:
        return False
    if index is not None and (isinstance(index, bool) or not isinstance(index, int)
                              or not 0 <= index < len(open_[ways_id]["paths"])):
        raise ValueError("no such path")
    append(path, {"choose": ways_id, "path": index})
    return True


def _regular(fd: int) -> bool:
    return stat.S_ISREG(os.fstat(fd).st_mode)


def reply(path: pathlib.Path, body: Any) -> tuple[int, dict[str, Any]]:
    """Take a person's reply from a page or a relay, as (HTTP status, JSON body):
    ``{"id", "allow"}``, optionally ``"remember": "action"`` or ``"tool"``
    (allowing) or ``"explore": true`` (denying), answers a held action;
    ``{"ways", "path"}`` (a path's number, or null for none) chooses a way."""
    if isinstance(body, dict) and set(body) == {"ways", "path"}:
        index = body["path"]
        if not isinstance(body["ways"], str) or not (index is None or (
                isinstance(index, int) and not isinstance(index, bool))):
            return 400, {"error": 'send {"ways": text, "path": a number or null}'}
        try:
            done = choose(path, body["ways"], index)
        except ValueError:
            return 400, {"error": "no such way"}
        except OSError:
            return 500, {"error": "the choice could not be written"}
        return (200, {"chosen": body["ways"]}) if done else (
            409, {"error": "nothing is waiting for that choice"})
    if (not isinstance(body, dict)
            or not {"id", "allow"} <= set(body) <= {"id", "allow", "remember", "explore",
                                                    "handover", "keep"}
            or not isinstance(body["id"], str) or not isinstance(body["allow"], bool)
            or body.get("remember") not in (None, *REMEMBER)
            or (body.get("remember") is not None and not body["allow"])
            or body.get("explore") not in (None, True)
            or (body.get("explore") is True and body["allow"])):
        return 400, {"error": 'send {"id": text, "allow": true or false} and, to allow again, '
                              '"remember": "action" or "tool", or, denying, "explore": true'}
    try:
        done = answer(path, body["id"], body["allow"], body.get("remember"),
                      explore=body.get("explore") is True, handover=body.get("handover"),
                      keep=body.get("keep"))
    except ValueError as exc:
        return 400, {"error": str(exc)}
    except OSError:
        return 500, {"error": "the answer could not be written"}
    return (200, {"answered": body["id"]}) if done else (
        409, {"error": "nothing is waiting for that answer"})
