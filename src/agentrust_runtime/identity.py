"""Who the agent was (trace-spec docs/rfcs/behavior-trace.md, run_start's
``agent``): its name, the SHA-256 of its program file, and its version where
known, so a person's runs of one agent can be grouped and an update seen.

The program is the file the command runs: for a program an interpreter runs
(``python agent.py``, ``node cli.js``), the script, not the interpreter. A
version is asked only of an agent known to answer ``--version`` (a launcher
profile says so); an unknown program is never started just to ask.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from collections.abc import Sequence
from typing import Any

#: Programs that run a script named after them: the script is the agent.
INTERPRETERS = re.compile(r"^(python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php|bash|sh|zsh|dash)$")
_NOT_A_NAME = re.compile(r"[^A-Za-z0-9._:/@+-]")
_PRINTABLE = re.compile(r"[^ -~]")


def program_of(command: Sequence[str]) -> str | None:
    """The file *command* runs as the agent (resolved), or None when it cannot be found."""
    if not command:
        return None
    found = shutil.which(command[0]) or command[0]
    if not os.path.isfile(found):
        return None
    path = os.path.realpath(found)
    if INTERPRETERS.match(os.path.basename(path)) and len(command) > 1:
        script = next((a for a in command[1:] if not a.startswith("-")), None)
        if script is not None and os.path.isfile(script):
            return os.path.realpath(script)
    return path


def digest_of(path: str) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            sha.update(chunk)
    return "sha256:" + sha.hexdigest()


def version_of(command: Sequence[str], timeout: float = 5.0) -> str | None:
    """What the agent says its version is (``<program> --version``, first line)."""
    try:
        done = subprocess.run([command[0], "--version"], capture_output=True, text=True,
                              timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    line = (done.stdout.strip().splitlines() or [""])[0].strip()
    said = _PRINTABLE.sub("", line)[:128].strip()
    return said if done.returncode == 0 and said else None


def identity(command: Sequence[str], name: str | None = None, *,
             ask_version: bool = False) -> dict[str, Any] | None:
    """run_start's ``agent`` for *command*: *name* (a launcher profile's) or the
    program's own, its digest, and its version when *ask_version*. None when
    the program's file cannot be read."""
    path = program_of(command)
    if path is None:
        return None
    try:
        program = digest_of(path)
    except OSError:
        return None
    base = name or os.path.splitext(os.path.basename(path))[0]
    found: dict[str, Any] = {"name": _NOT_A_NAME.sub("_", base)[:256] or "agent",
                             "program": program}
    if ask_version:
        version = version_of(command)
        if version is not None:
            found["version"] = version
    return found
