"""Approvals at the model gateway: each action a model call asks for is held
until a person answers it, and the answer is signed.

The run's contract has ``approvals`` (docs/rfcs/task-contract.md). For each
action the client would run, outside ``except``, the gateway writes an ask to
``approvals.jsonl`` (agentrust_runtime.asks) and waits: for an answer, or for
``timeout_seconds``, which is a denial. Each answer becomes an ``approval``
block naming the action exactly. Approved actions reach the agent as the model
asked; a denied one is replaced by the text of its guidance. When a person
denied every action of a call, the gateway asks the model to go on (app.py), so
it takes another way in the same turn; otherwise, with no action left, the turn
ends. After ``deny_limit``
denials the gateway asks the wrapper to stop the run and refuses every later
model call.
"""

from __future__ import annotations

import asyncio
import json
import logging
import pathlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.edge import ModelEdge, Recorded
from agentrust_runtime.model_gateway.observe import RequestedTool

logger = logging.getLogger(__name__)

#: Who answered, as an approval's ``approver`` names it.
PERSON = "local-user"
TIMEOUT = "timeout"
REMEMBERED = "remembered"
SHUTDOWN = "shutdown"


@dataclass(frozen=True)
class Guidance:
    """Text sent back with a denial, and its commitment in the contract."""

    text: str
    commitment: str


@dataclass
class Denials:
    """The answers to one call's held actions that were not approvals."""

    #: By position: the text the agent gets in the action's place.
    texts: dict[int, str] = field(default_factory=dict)
    #: By position: the approval, when a person denied it (not a timeout or shutdown).
    by_person: dict[int, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Rules:
    """The contract's approvals, with the guidance texts the contract commits to."""

    timeout_seconds: int
    except_tools: frozenset[str] = frozenset()
    deny_limit: int | None = None
    guidance: dict[str, Guidance] = field(default_factory=dict)
    default_guidance: Guidance | None = None

    @classmethod
    def load(cls, path: pathlib.Path) -> Rules:
        """Read the rules file the wrapper writes (``approvals-rules.json``)."""
        data = json.loads(path.read_text(encoding="utf-8"))

        def guide(value: Any) -> Guidance | None:
            return Guidance(value["text"], value["commitment"]) if value else None

        return cls(
            timeout_seconds=int(data["timeout_seconds"]),
            except_tools=frozenset(data.get("except", [])),
            deny_limit=data.get("deny_limit"),
            guidance={tool: Guidance(g["text"], g["commitment"])
                      for tool, g in data.get("guidance", {}).items()},
            default_guidance=guide(data.get("default_guidance")),
        )

    def guide(self, tool: str) -> Guidance | None:
        return self.guidance.get(tool, self.default_guidance)


class Gate:
    """Holds actions for a person to answer, for one run's model gateway."""

    #: How often answers are looked for, in seconds.
    POLL_SECONDS = 0.2

    def __init__(
        self,
        rules: Rules,
        asks_path: pathlib.Path,
        edge: ModelEdge,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.rules = rules
        self.asks_path = asks_path
        self.edge = edge
        self._clock = clock
        self._offset = 0
        self._answers: dict[str, dict[str, Any]] = {}
        # What a person said to allow again: (tool, args commitment) or tool,
        # mapped to the approval that said so.
        self._actions: dict[tuple[str, str], str] = {}
        self._tools: dict[str, str] = {}
        self._denied = 0
        self.stopped: str | None = None
        # Answers are settled on worker threads, concurrent calls at once.
        self._lock = threading.Lock()

    def needs(self, tools: list[RequestedTool]) -> bool:
        """Whether any of these actions is held for an answer."""
        return any(t.client and t.name not in self.rules.except_tools for t in tools)

    def goes_on(self, tools: list[RequestedTool], denials: Denials) -> bool:
        """Whether to ask the model to go on: a person denied every action the
        call asked for, and the run was not stopped."""
        return bool(tools) and self.stopped is None and len(denials.by_person) == len(tools)

    async def answer(self, call: Recorded, tools: list[RequestedTool]) -> Denials:
        """Answer each held action of *call*, signing each answer. Returns the
        ones not approved."""
        pending: dict[str, tuple[int, RequestedTool, float]] = {}
        denied = Denials()
        try:
            for i, tool in enumerate(tools):
                if not tool.client or tool.name in self.rules.except_tools:
                    continue
                source = self._remembered(tool.name, call.requested[i]["args"])
                if source is not None:
                    digest = await asyncio.to_thread(self.edge.approve, call, i, allow=True,
                                                     approver=REMEMBERED, source=source)
                    self._granted(call, i, digest)
                    continue
                ask = secrets.token_hex(8)
                until = self._clock() + self.rules.timeout_seconds
                pending[ask] = (i, tool, until)
                asks.append(self.asks_path, {
                    "ask": ask, "edge": "model-gateway", "call": call.digest, "index": i,
                    "tool": tool.name, "input": _shown(tool.args), "until": round(until, 3),
                })
            while pending:
                self._read()
                now = self._clock()
                for ask, (i, tool, until) in list(pending.items()):
                    given = self._answers.get(ask)
                    if given is not None:
                        allow, by, remember = given["allow"] is True, PERSON, given["remember"]
                    elif now >= until:
                        allow, by, remember = False, TIMEOUT, None
                    else:
                        continue
                    # Out of pending first: once its answer is being signed, a
                    # cancellation must not sign a second one.
                    del pending[ask]
                    await asyncio.to_thread(
                        self._settle, call, ask, i, tool, allow, by, remember, denied)
                if pending:
                    await asyncio.sleep(self.POLL_SECONDS)
        except BaseException:
            # The request ended first (the agent left, or the run is stopping):
            # each action still held is denied, so none is left unanswered.
            for ask, (i, tool, _) in pending.items():
                try:
                    self._settle(call, ask, i, tool, False, SHUTDOWN, None, denied)
                except Exception:
                    logger.exception("approvals: could not sign a shutdown denial")
            raise
        return denied

    def _remembered(self, tool: str, args: str) -> str | None:
        with self._lock:
            return self._actions.get((tool, args)) or self._tools.get(tool)

    def _settle(
        self, call: Recorded, ask: str, index: int, tool: RequestedTool, allow: bool, by: str,
        remember: Any, denied: Denials,
    ) -> None:
        guide = None if allow else self.rules.guide(tool.name)
        digest = self.edge.approve(call, index, allow=allow, approver=by,
                                   guidance=guide.commitment if guide else None)
        asks.append(self.asks_path, {"closed": ask, "allow": allow, "by": by, "approval": digest})
        if allow:
            self._granted(call, index, digest)
        if not allow:
            denied.texts[index] = _denial(tool.name, by, self.rules.timeout_seconds, guide)
            if by == PERSON:
                denied.by_person[index] = digest
        with self._lock:
            if allow:
                if remember == "action":
                    self._actions[(tool.name, call.requested[index]["args"])] = digest
                elif remember == "tool":
                    self._tools[tool.name] = digest
                return
            if by == SHUTDOWN:
                return
            self._denied += 1
            limit = self.rules.deny_limit
            if limit is not None and self._denied >= limit and self.stopped is None:
                self.stopped = f"{self._denied} actions were not approved (the run allows {limit})"
                asks.append(self.asks_path, {"stop": "deny_limit", "by": "model-gateway",
                                             "denied": self._denied})

    def _granted(self, call: Recorded, index: int, digest: str) -> None:
        """Tell the run's other gates (cMCP) the action is approved, before the
        agent gets it: the tool and arguments commitment, as the approval names them."""
        action = call.requested[index]
        asks.append(self.asks_path, {"granted": digest, "tool": action["tool"],
                                     "args": action["args"]})

    def _read(self) -> None:
        entries, self._offset = asks.read(self.asks_path, self._offset)
        for entry in entries:
            ask = entry.get("answer")
            if isinstance(ask, str) and isinstance(entry.get("allow"), bool) and (
                    ask not in self._answers):
                remember = entry.get("remember")
                self._answers[ask] = {
                    "allow": entry["allow"],
                    "remember": remember if remember in asks.REMEMBER and entry["allow"] else None,
                }


def _denial(tool: str, by: str, timeout: int, guide: Guidance | None) -> str:
    why = {PERSON: "the person approving this run's actions denied it",
           TIMEOUT: f"no one answered within {timeout} seconds",
           SHUTDOWN: "the run ended before it was answered"}[by]
    text = f"Not approved: {tool} ({why})."
    return f"{text} {guide.text}" if guide else text


def _shown(args: Any) -> Any:
    """The action's input as the person deciding sees it: JSON as it is, bytes
    that are not JSON as text."""
    if isinstance(args, (bytes, bytearray)):
        return bytes(args).decode("utf-8", "replace")
    return args
