"""The shell commands an action asks for, read from its arguments.

The model gateway commits each one under the run's key, as the watch commits
the command a program runs, so the two relate by equal commitments
(docs/rfcs/behavior-trace.md). Known actions:

- Claude Code's ``Bash``: ``{"command": "..."}``.
- Codex's ``exec_command``: ``{"cmd": "..."}``; and in code mode its ``exec``,
  code that calls ``tools.exec_command({cmd: "..."})``, whose ``cmd`` is read
  when it is a string literal.

``opaque`` is True when the action can run a command this could not read.
"""

from __future__ import annotations

import re
from typing import Any

#: The most commands one action carries (the schema's limit).
MAX = 64
_CALL = re.compile(r"\bexec_command\s*\(\s*\{")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def commands(name: str, args: Any) -> tuple[list[str], bool]:
    """The command lines action *name* with *args* asks a shell to run, and
    whether it can run others."""
    found: list[str] = []
    opaque = False
    if name in ("Bash", "exec_command"):
        command = args.get("command" if name == "Bash" else "cmd") if isinstance(
            args, dict) else None
        if isinstance(command, str):
            found.append(command)
        else:
            opaque = True
    elif name == "exec" and isinstance(args, str):
        for call in _CALL.finditer(args):
            cmd = _cmd(args, call.end() - 1)
            if cmd is None:
                opaque = True
            else:
                found.append(cmd)
    if len(found) > MAX:
        found, opaque = found[:MAX], True
    return found, opaque


def _cmd(code: str, at: int) -> str | None:
    """The ``cmd`` of the object literal opening at ``code[at]``, when it is a
    string literal."""
    i = at + 1
    while True:
        i = _space(code, i)
        if i >= len(code) or code[i] == "}":
            return None
        if code[i] in "\"'":
            key, i = _literal(code, i)
        else:
            m = re.compile(r"[A-Za-z_$][\w$]*").match(code, i)
            key, i = (m.group(), m.end()) if m else (None, i)
        if key is None:
            return None
        i = _space(code, i)
        if i >= len(code) or code[i] != ":":
            return None
        i = _space(code, i + 1)
        if key == "cmd":
            value, _ = _literal(code, i)
            return value
        after = _skip(code, i)
        if after is None:
            return None
        i = _space(code, after)
        if i < len(code) and code[i] == ",":
            i += 1


def _space(code: str, i: int) -> int:
    while i < len(code) and code[i].isspace():
        i += 1
    return i


def _literal(code: str, i: int) -> tuple[str | None, int]:
    """The JavaScript string literal at ``code[i]`` and the index after it; None
    when it is not one, or a template literal with a substitution."""
    if i >= len(code) or code[i] not in "\"'`":
        return None, i
    quote, out, i = code[i], list[str](), i + 1
    while i < len(code):
        ch = code[i]
        if ch == quote:
            return "".join(out), i + 1
        if quote == "`" and code.startswith("${", i):
            return None, i
        if ch in "\r\n" and quote != "`":
            return None, i
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(code):
            return None, i
        esc = code[i]
        if esc in _ESCAPES and not (esc == "0" and i + 1 < len(code) and code[i + 1].isdigit()):
            out.append(_ESCAPES[esc])
            i += 1
        elif esc == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", code[i + 1:i + 3]):
            out.append(chr(int(code[i + 1:i + 3], 16)))
            i += 3
        elif esc == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", code[i + 1:i + 5]):
            out.append(chr(int(code[i + 1:i + 5], 16)))
            i += 5
        elif esc == "u" and (m := re.compile(r"\{([0-9A-Fa-f]{1,6})\}").match(code, i + 1)):
            point = int(m.group(1), 16)
            if point > 0x10FFFF:
                return None, i
            out.append(chr(point))
            i = m.end()
        elif esc == "\r":
            i += 2 if code.startswith("\r\n", i) else 1
        elif esc in "\n  ":
            i += 1
        elif esc.isdigit() or esc in "xu":
            return None, i
        else:
            out.append(esc)
            i += 1
    return None, i


def _skip(code: str, i: int) -> int | None:
    """The index after the value at ``code[i]``: up to a ``,`` or ``}`` outside
    brackets and strings."""
    depth = 0
    while i < len(code):
        ch = code[i]
        if ch in "\"'`":
            value, i = _literal(code, i)
            if value is None:
                return None
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == "," and depth == 0:
            return i
        i += 1
    return None
