"""Rules a person keeps for the agents they run (``controls.md``).

The file is markdown, in the config directory. A section ``## All agents``
holds the rules every agent's run gets; a section named for an agent (its
profile name, as ``agentrust <agent>`` names it) adds that agent's own. Each
rule is one list line::

    - restrict command `git push --force*`: never force-push
    - restrict tool WebSearch
    - prefer: Use pytest for tests, not unittest.
    - limit 3
    - explore

A restricted action is refused before it runs and the model goes on another way;
after ``limit`` of them (3 unless a section says) the run stops. With
``explore``, the model proposes other ways after a refusal and the person
chooses one. A preference is sent to the model with every call: advice it may
or may not follow.

Text that is not a list line is a note and is kept as it is. Everything before
the first ``##`` section is notes too. In a section, every list line must be a
rule: a line that is not one is a problem, never a silent note, so a misspelt
rule cannot go unnoticed. A run whose rules have a problem does not start.
"""

from __future__ import annotations

import dataclasses
import os
import pathlib
import re

FILE = "controls.md"
SHARED = "All agents"
#: The section a run's own rules are read as (given when it starts, or added while it runs).
RUN = "This run"
DEFAULT_LIMIT = 3
MAX_LIMIT = 100
MAX_RULES = 256
MAX_TEXT = 1024
MAX_BYTES = 256 * 1024

#: What a restriction can name, and what each is matched against.
KINDS = {
    "tool": "a tool the model asks for, by name",
    "command": "a shell command a tool action runs",
    "model": "a model the agent calls",
    "agent": "an agent the run hands tasks to",
    "path": "a file or folder",
    "host": "a network host",
    "program": "a program, by name or path",
}

TEMPLATE = """\
# AgenTrust controls

Rules for the agents you run with AgenTrust. Each rule is one list line in a
section: `## All agents` for every agent, or `## <agent>` (for example
`## claude`) for one agent only.

    - restrict tool WebSearch: the reason is optional
    - restrict command `git push --force*`
    - prefer: Use pytest for tests, not unittest.
    - limit 3
    - explore

Restrict rules are enforced: the action is refused before it runs and the agent
goes on another way; after `limit` refusals (3 unless set) the run stops. With
`explore`, the agent proposes other ways after a refusal and you choose one. A
watched agent is kept out of your browser profiles; `- allow path` with one's
folder (for example `~/.config/google-chrome/*`) lets an agent use it.
Prefer rules are advice sent to the model, which may or may not follow them. A
pattern may use `*` for any text. Rules apply from the next run.

## All agents

"""

_SECTION = re.compile(r"##(?!#)\s*(.*?)\s*#*\s*$")
_LIST = re.compile(r" {0,3}[-*+](?:\s|$)")
_FENCE = re.compile(r" {0,3}(```|~~~)")
_RESTRICT = re.compile(r"-\s+restrict(?:\s+(\S+))?(?:\s+(.*))?$")
_ALLOW = re.compile(r"-\s+allow(?:\s+(\S+))?(?:\s+(.*))?$")
_PREFER = re.compile(r"-\s+prefer\s*:\s*(.*?)\s*$")
_LIMIT = re.compile(r"-\s+limit\s+(\S+)\s*$")
_EXPLORE = re.compile(r"-\s+explore\s*$")
#: A tool, model or agent is named in the clear in the contract: as a name is.
_NAME_PATTERN = re.compile(r"[A-Za-z0-9._:/@+*-]{1,256}")
_NAMED = ("tool", "model", "agent")


@dataclasses.dataclass(frozen=True)
class Restriction:
    kind: str
    pattern: str
    reason: str | None
    section: str
    line: int


@dataclasses.dataclass(frozen=True)
class Problem:
    line: int
    message: str


@dataclasses.dataclass
class Section:
    name: str
    line: int
    restrict: list[Restriction] = dataclasses.field(default_factory=list)
    prefer: list[str] = dataclasses.field(default_factory=list)
    #: Protected places the watch lets the agent use all the same (a browser profile).
    allow: list[Restriction] = dataclasses.field(default_factory=list)
    limit: int | None = None
    explore: bool = False
    #: The line of the section's last rule (or its heading), where a new one goes.
    last: int = 0


@dataclasses.dataclass(frozen=True)
class Controls:
    """The rules one run gets: the shared ones, then its agent's."""

    restrict: tuple[Restriction, ...] = ()
    prefer: tuple[str, ...] = ()
    limit: int = DEFAULT_LIMIT
    #: A refused action is explored: the model proposes other ways, the person chooses.
    explore: bool = False
    #: This run's own preferences (with_run); its own restrictions are in restrict,
    #: their section RUN.
    run_prefer: tuple[str, ...] = ()
    #: No rule may be added while the run goes on (agentrust --lock-rules).
    locked: bool = False
    #: Protected places the agent may use all the same: browser profiles, by path.
    allow: tuple[Restriction, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.restrict or self.prefer or self.run_prefer or self.locked or self.allow)


class ControlsError(ValueError):
    def __init__(self, path: pathlib.Path | None, problems: list[Problem],
                 what: str | None = None) -> None:
        where = what or (f"{path}" if path is not None else FILE)
        word = "rule" if what else "line"
        lines = "; ".join(f"{word} {p.line}: {p.message}" for p in problems[:5])
        more = f" (and {len(problems) - 5} more)" if len(problems) > 5 else ""
        super().__init__(f"{where} has problems: {lines}{more}")
        self.problems = problems


def _pattern(rest: str) -> tuple[str, str | None] | str:
    """A restriction's pattern and reason from what follows its kind, or what is wrong."""
    if rest.startswith("`"):
        end = rest.find("`", 1)
        if end < 0:
            return "the pattern's closing ` is missing"
        pattern, after = rest[1:end], rest[end + 1:].strip()
        if not pattern.strip():
            return "the pattern is empty"
    else:
        word, _, after = rest.partition(" ")
        after = after.strip()
        if word.endswith(":"):
            word, after = word[:-1], ":" + (" " + after if after else "")
        if not word:
            return "a pattern is missing"
        pattern = word
    if not after:
        return pattern, None
    if not after.startswith(":"):
        return "after the pattern only ': reason' may follow (quote a pattern with spaces in `)"
    reason = after[1:].strip()
    return pattern, reason or None


def parse(text: str) -> tuple[dict[str, Section], list[Problem]]:
    """The file's sections (by name as written, the shared one as ``SHARED``) and
    its problems."""
    sections: dict[str, Section] = {}
    problems: list[Problem] = []
    current: Section | None = None
    fenced: str | None = None
    rules = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        fence = _FENCE.match(line)
        if fenced is not None:
            if fence and fence.group(1) == fenced:
                fenced = None
            continue
        if fence:
            fenced = fence.group(1)
            continue
        heading = _SECTION.fullmatch(line)
        if heading:
            name = heading.group(1)
            key = SHARED if name.casefold() == SHARED.casefold() else name
            if not name:
                problems.append(Problem(number, "a section needs a name"))
                current = None
            elif key.casefold() in (k.casefold() for k in sections):
                problems.append(Problem(number, f"the section {name!r} appears twice"))
                current = None
            else:
                current = sections[key] = Section(key, number, last=number)
            continue
        if current is None or not _LIST.match(line):
            continue
        item = line.strip()
        if len(item) > MAX_TEXT:
            problems.append(Problem(number, f"a rule is at most {MAX_TEXT} characters"))
            continue
        restrict, prefer, limit = _RESTRICT.match(item), _PREFER.match(item), _LIMIT.match(item)
        explore, allow = _EXPLORE.match(item), _ALLOW.match(item)
        if allow:
            if allow.group(1) != "path":
                problems.append(Problem(number, "only a path can be allowed: a protected place, "
                                                "such as a browser profile"))
                continue
            found = _pattern((allow.group(2) or "").strip())
            if isinstance(found, str):
                problems.append(Problem(number, found))
                continue
            current.allow.append(Restriction("path", found[0], found[1], current.name, number))
        elif restrict:
            kind = restrict.group(1)
            if kind is None:
                problems.append(Problem(number, "say what to restrict: one of "
                                                f"{', '.join(KINDS)}"))
                continue
            if kind not in KINDS:
                problems.append(Problem(number, f"{kind!r} cannot be restricted; one of: "
                                                f"{', '.join(KINDS)}"))
                continue
            found = _pattern((restrict.group(2) or "").strip())
            if isinstance(found, str):
                problems.append(Problem(number, found))
                continue
            if kind in _NAMED and not _NAME_PATTERN.fullmatch(found[0]):
                problems.append(Problem(number, f"a {kind} pattern is letters, digits and "
                                                "._:/@+-*, at most 256"))
                continue
            current.restrict.append(Restriction(kind, found[0], found[1], current.name, number))
        elif prefer:
            if not prefer.group(1):
                problems.append(Problem(number, "a preference needs its text after 'prefer:'"))
                continue
            current.prefer.append(prefer.group(1))
        elif limit:
            value = limit.group(1)
            if not value.isdigit() or not 1 <= int(value) <= MAX_LIMIT:
                problems.append(Problem(number, f"a limit is a whole number from 1 to {MAX_LIMIT}"))
                continue
            if current.limit is not None:
                problems.append(Problem(number, "this section already sets a limit"))
                continue
            current.limit = int(value)
        elif explore:
            if current.explore:
                problems.append(Problem(number, "this section already says explore"))
                continue
            current.explore = True
        else:
            problems.append(Problem(number, "not a rule: a list line in a section must start "
                                            "'- restrict', '- prefer:', '- limit', "
                                            "'- explore' or '- allow'"))
            continue
        current.last = number
        rules += 1
        if rules == MAX_RULES + 1:
            problems.append(Problem(number, f"at most {MAX_RULES} rules"))
    if fenced is not None:
        problems.append(Problem(len(text.splitlines()), f"a {fenced} block is not closed"))
    return sections, problems


def section_for(sections: dict[str, Section], agent: str) -> Section | None:
    """The section named for *agent*, compared without case."""
    return next((s for n, s in sections.items()
                 if n != SHARED and n.casefold() == agent.casefold()), None)


def for_agent(text: str, agent: str, path: pathlib.Path | None = None) -> Controls:
    """The rules a run of *agent* gets. Raises ControlsError when the file has
    problems: rules that may be wrong are not half applied."""
    sections, problems = parse(text)
    if problems:
        raise ControlsError(path, problems)
    shared, own = sections.get(SHARED), section_for(sections, agent)
    parts = [s for s in (shared, own) if s is not None]
    limit = next((s.limit for s in reversed(parts) if s.limit is not None), DEFAULT_LIMIT)
    return Controls(tuple(r for s in parts for r in s.restrict),
                    tuple(p for s in parts for p in s.prefer), limit,
                    any(s.explore for s in parts),
                    allow=tuple(r for s in parts for r in s.allow))


def with_run(controls: Controls, rules: list[str]) -> Controls:
    """*controls* and this run's own *rules*, each a rule line as in the file
    (with or without its leading "- "): they only add to the others, so a run's
    rules may restrict or prefer, never set the limit or explore. Raises
    ControlsError (line numbers count the rules given) on any problem."""
    if not rules:
        return controls
    lines = [r.strip() if r.strip().startswith("- ") else f"- {r.strip()}" for r in rules]
    sections, problems = parse(f"## {RUN}\n" + "\n".join(lines))
    problems = [Problem(p.line - 1, p.message) for p in problems]
    own = sections.get(RUN)
    if own is not None and (own.limit is not None or own.explore or own.allow):
        problems.append(Problem(own.last - 1, "a run's own rule may restrict or prefer; the limit, "
                                              "explore and allow are set in the file"))
    if problems or own is None:
        raise ControlsError(None, problems or [Problem(1, "no rule given")],
                            what="this run's rules (--rule)")
    restrict = tuple(dataclasses.replace(r, line=r.line - 1) for r in own.restrict)
    return dataclasses.replace(controls, restrict=controls.restrict + restrict,
                               run_prefer=controls.run_prefer + tuple(own.prefer))


def one_rule(line: str) -> Restriction | str:
    """One rule line a person adds while a run goes on (as in the file, with or
    without its leading "- "): a Restriction, or a preference's text. Raises
    ControlsError for anything else (the limit and explore are set in the file)."""
    found = with_run(Controls(), [line])
    if len(found.restrict) + len(found.run_prefer) != 1:
        raise ControlsError(None, [Problem(1, "give one rule")], what="the rule")
    return found.restrict[0] if found.restrict else found.run_prefer[0]


def load(path: pathlib.Path, agent: str) -> Controls:
    """The rules for *agent* in the file at *path*; none when there is no file."""
    try:
        text = read(path)
    except FileNotFoundError:
        return Controls()
    return for_agent(text, agent, path)


def read(path: pathlib.Path) -> str:
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise ControlsError(path, [Problem(1, f"the file is over {MAX_BYTES} bytes")])
    return data.decode("utf-8")


def write(path: pathlib.Path, text: str) -> None:
    """Replace the file whole (0600), so a reader never sees half of it."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        temp.replace(path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def add(text: str, section: str, rule: str) -> tuple[str, bool]:
    """*text* with *rule* (one rule line) added at the end of *section*'s rules,
    the section made when there is none. Returns the text and whether it changed
    (the same rule already there is not added twice). Raises ValueError when
    *rule* is not exactly one valid rule or the file has problems."""
    rule = rule.strip()
    if not rule.startswith("- "):
        rule = "- " + rule
    if "\n" in rule or "\r" in rule:
        raise ValueError("a rule is one line")
    found, problems = parse(f"## x\n{rule}\n")
    if problems:
        raise ValueError(problems[0].message)
    sections, problems = parse(text)
    if problems:
        raise ControlsError(None, problems)
    name = SHARED if section.strip().casefold() == SHARED.casefold() else section.strip()
    if not name or name.startswith("#") or "\n" in name:
        raise ValueError("a section name is one line of text")
    target = sections.get(name) if name == SHARED else section_for(sections, name)
    lines = text.splitlines()
    if target is None:
        while lines and not lines[-1].strip():
            lines.pop()
        lines += ["", f"## {name}", "", rule]
    else:
        start = target.last  # the heading or the last rule, 1-based
        existing = [ln.strip() for ln in lines[target.line:_end(lines, target.line)]]
        if rule in existing:
            return text, False
        if start == target.line:  # no rule yet: after the heading, apart from notes
            at = start + 1 if start < len(lines) and not lines[start].strip() else start
            new = [rule] if at > start else ["", rule]
            if at < len(lines) and lines[at].strip():
                new.append("")
            lines[at:at] = new
        else:
            lines.insert(start, rule)
    changed = "\n".join(lines) + "\n"
    return changed, True


def _end(lines: list[str], heading: int) -> int:
    """The index just past the section whose heading is line *heading* (1-based)."""
    for i in range(heading, len(lines)):
        if _SECTION.fullmatch(lines[i].rstrip()):
            return i
    return len(lines)


def glob(pattern: str, value: str, *, fold: bool = False) -> bool:
    """Whether *value* is *pattern* whole, where ``*`` stands for any text."""
    if fold:
        pattern, value = pattern.casefold(), value.casefold()
    parts = pattern.split("*")
    if len(parts) == 1:
        return value == pattern
    if not value.startswith(parts[0]) or not value.endswith(parts[-1]):
        return False
    at, end = len(parts[0]), len(value) - len(parts[-1])
    if at > end:
        return False
    for part in parts[1:-1]:
        found = value.find(part, at, end)
        if found < 0:
            return False
        at = found + len(part)
    return True
