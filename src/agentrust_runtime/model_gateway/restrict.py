"""Restrictions at the model gateway: which action, model or agent a rule of
the run's controls names (controls.py, the contract's ``controls``).

A tool, model or agent rule matches the name as trace-spec's verifier does
(agentrust_trace.signals.restricts), so the gateway refuses exactly what the
record's rules expect refused. A command rule matches each shell command the
action asks for (commands.py); a path rule each file path in its arguments
(``file_path``, ``path``, ``notebook_path``); a host rule the host of each
``url``. A pattern's ``*`` stands for any text; hosts are compared without
case. What an action could do that its arguments do not show (a command built
at run time, a path inside a script) is not matched here.
"""

from __future__ import annotations

import os
import urllib.parse
from dataclasses import dataclass
from typing import Any

from agentrust_trace.signals import glob, restricts

from agentrust_runtime.model_gateway.commands import commands

PATH_KEYS = ("file_path", "path", "notebook_path")
URL_KEYS = ("url",)

#: How each kind of restriction reads in the model's instructions.
_SAID = {
    "tool": "the tool {}", "command": "shell commands matching `{}`",
    "path": "files matching `{}`", "host": "the host `{}`", "agent": "handing tasks to {}",
    "program": "the program `{}`",
}


@dataclass(frozen=True)
class Restriction:
    kind: str
    pattern: str
    reason: str | None = None

    def words(self) -> str:
        """The restriction as the agent is told it."""
        said = _SAID.get(self.kind, self.kind + " {}").format(self.pattern)
        return f"{said} ({self.reason})" if self.reason else said


def action_rule(restrict: tuple[Restriction, ...], name: str, args: Any,
                aliases: dict[str, str], cwd: str) -> int | None:
    """The position of the first restriction that names the action *name* with
    *args*, or None."""
    for n, rule in enumerate(restrict):
        if rule.kind == "tool" and restricts({"kind": "tool", "pattern": rule.pattern}, "tool",
                                             name, aliases):
            return n
        if rule.kind == "command" and any(
                glob(rule.pattern, line) for line in commands(name, args)[0]):
            return n
        if rule.kind == "path":
            pattern = _pattern_path(rule.pattern, cwd)
            if any(glob(pattern, path) for path in _paths(args, cwd)):
                return n
        if rule.kind == "host" and any(
                glob(rule.pattern.casefold(), host) for host in _hosts(args)):
            return n
    return None


def named(restrict: tuple[Restriction, ...], kind: str, name: str) -> int | None:
    """The position of the first *kind* restriction (model, agent) naming *name*."""
    return next((n for n, r in enumerate(restrict)
                 if r.kind == kind and glob(r.pattern, name)), None)


def instructions(restrict: tuple[Restriction, ...], prefer: tuple[str, ...]) -> str | None:
    """The text added to each model call's instructions: what the person
    running the agent restricted and prefers. None when there is nothing to say."""
    banned = [r for r in restrict if r.kind != "model"]  # the model cannot choose its model
    if not banned and not prefer:
        return None
    lines = ["The person running you keeps these rules for you (AgenTrust controls)."]
    if banned:
        lines += ["Do not use:", *(f"- {r.words()}" for r in banned),
                  "An action that breaks one of these is refused before it runs: do the task "
                  "another way, or stop if there is none."]
    if prefer:
        lines += ["They prefer:", *(f"- {p}" for p in prefer)]
    return "\n".join(lines)


def _pattern_path(pattern: str, cwd: str) -> str:
    if pattern.startswith("~"):
        return os.path.expanduser(pattern)
    if pattern.startswith(("/", "*")):
        return pattern
    return os.path.join(cwd, pattern)


def _paths(args: Any, cwd: str) -> list[str]:
    if not isinstance(args, dict):
        return []
    found = []
    for key in PATH_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value:
            path = os.path.expanduser(value)
            found.append(os.path.normpath(os.path.join(cwd, path)))
    return found


def _hosts(args: Any) -> list[str]:
    if not isinstance(args, dict):
        return []
    found = []
    for key in URL_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value:
            try:
                host = urllib.parse.urlsplit(value if "//" in value else "//" + value).hostname
            except ValueError:  # not a URL: nothing to match
                host = None
            if host:
                found.append(host.casefold())
    return found
