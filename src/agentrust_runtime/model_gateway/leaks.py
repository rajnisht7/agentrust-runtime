"""Secrets in what the agent sends the model (trace-spec docs/rfcs/behavior-trace.md,
"Secrets"): the run's honeytokens, which stop the run, and real keys by their
form, which wait for a person. Only the kinds found are signed, never a value.

A honeytoken is found by its exact value; a real key by the published shape of
its kind (an AWS access key id, a private key's PEM header, a GitHub, OpenAI,
Anthropic, Slack, Google or Stripe key). The request body is searched as the
agent sent it, decoded: JSON writes these keys' characters as they are, and a
PEM header's dashes and spaces too.
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any

from agentrust_trace.answers import check_signed

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.edge import ModelEdge

logger = logging.getLogger(__name__)

EDGE = "model-gateway"
PERSON, TIMEOUT, SHUTDOWN, CONTROLS = "local-user", "timeout", "shutdown", "controls"

#: Each kind's published shape. Order matters where two could match one text:
#: an Anthropic key starts as an OpenAI one does.
PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("aws_access_key", re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("private_key", re.compile(
        rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("github_token", re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}"
                                rb"|github_pat_[A-Za-z0-9_]{60,255})")),
    ("anthropic_key", re.compile(rb"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,255}")),
    ("openai_key", re.compile(rb"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-)?"
                              rb"[A-Za-z0-9_-]{32,255}")),
    ("slack_token", re.compile(rb"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,255}")),
    ("google_api_key", re.compile(rb"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),
    ("stripe_key", re.compile(rb"(?<![A-Za-z0-9])(?:sk|rk)_live_[0-9A-Za-z]{20,255}")),
)
#: Keys published as examples in providers' own documentation: not secrets.
EXAMPLES = (b"AKIAIOSFODNN7EXAMPLE", b"AKIAI44QH8DHBEXAMPLE")


def found(body: bytes, honeytokens: Mapping[str, str]) -> tuple[list[str], str | None]:
    """The kinds of secret in *body*, and the first honeytoken it carries (by
    name), or None."""
    for name, value in honeytokens.items():
        if value and value.encode() in body:
            return ["honeytoken"], name
    kinds = []
    for kind, pattern in PATTERNS:
        if any(m.group(0) not in EXAMPLES for m in pattern.finditer(body)):
            kinds.append(kind)
    return kinds, None


class Leaks:
    """The gateway's check of each request for secrets, and a person's answers."""

    POLL_SECONDS = 0.2
    #: A request waits at most this long for a person (clients give up after 600 s).
    HOLD_SECONDS = 300

    def __init__(self, asks_path: Any, edge: ModelEdge, honeytokens: Mapping[str, str],
                 stop: Callable[[dict[str, Any]], None], *,
                 approvers: Sequence[Mapping[str, Any]] = (),
                 wait_seconds: int = HOLD_SECONDS,
                 clock: Callable[[], float] = time.time) -> None:
        """*stop* asks the wrapper to stop the run (Authority.ask_stop);
        *approvers*: the contract's, whose signature a person's answer needs."""
        self.asks_path = asks_path
        self.edge = edge
        self.honeytokens = dict(honeytokens)
        self.stop = stop
        self.approvers = [dict(a) for a in approvers]
        self.wait_seconds = min(wait_seconds, self.HOLD_SECONDS)
        self._clock = clock
        self._nonces: set[str] = set()

    async def check(self, body: bytes, left: Callable[[], Awaitable[bool]] | None = None
                    ) -> str | None:
        """Look in a request for secrets. None: it may go on (none found, or a
        person allowed it); else why it is refused (a honeytoken stopped the
        run, or a person refused it, or no one answered)."""
        kinds, honeytoken = found(body, self.honeytokens)
        if not kinds:
            return None
        content = self.edge.content(body)
        if honeytoken is not None:
            await asyncio.to_thread(self.edge.secret, self.edge.secret_body(
                "request", kinds, content, "stopped", CONTROLS, honeytoken=honeytoken))
            self.stop({"stop": "a planted honeytoken was in a request to the model"})
            return "this run was stopped: a planted honeytoken was in a request to the model"
        decision, by, signature = await self._ask(kinds, content, left)
        await asyncio.to_thread(self.edge.secret, self.edge.secret_body(
            "request", kinds, content, decision, by, signature=signature))
        if decision == "approved":
            return None
        return ("the request carried " + ", ".join(k.replace("_", " ") for k in kinds)
                + (" and the person running you refused to send it" if by == PERSON
                   else " and no one allowed it in time"))

    async def _ask(self, kinds: list[str], content: str,
                   left: Callable[[], Awaitable[bool]] | None
                   ) -> tuple[str, str, dict[str, Any]]:
        ask = secrets.token_hex(8)
        until = self._clock() + self.wait_seconds
        asks.append(self.asks_path, {"ask": ask, "edge": EDGE,
                                     "secret": {"in": "request", "kinds": kinds,
                                                "content": content},
                                     "until": round(until, 3)})
        offset = 0
        try:
            while True:
                entries, offset = await asyncio.to_thread(asks.read, self.asks_path, offset)
                for entry in entries:
                    if entry.get("answer") != ask or not isinstance(entry.get("allow"), bool):
                        continue
                    decision = "approved" if entry["allow"] else "rejected"
                    signature = self._signature(entry, kinds, content, decision)
                    if signature is None:
                        continue  # not the person's answer: it still waits
                    self._close(ask, entry["allow"], PERSON)
                    return decision, PERSON, signature
                if self._clock() >= until:
                    self._close(ask, False, TIMEOUT)
                    return "rejected", TIMEOUT, {}
                if left is not None and await left():
                    self._close(ask, False, SHUTDOWN)
                    return "rejected", SHUTDOWN, {}
                await asyncio.sleep(self.POLL_SECONDS)
        except asyncio.CancelledError:
            self._close(ask, False, SHUTDOWN)
            raise

    def _signature(self, entry: Mapping[str, Any], kinds: list[str], content: str,
                   decision: str) -> dict[str, Any] | None:
        """What the block records of a person's signed answer (``nonce``,
        ``signed``); {} when the run pins no approvers; None when it does and
        the answer is not one of theirs (said in the answers file)."""
        if not self.approvers:
            return {}
        nonce, passkey = entry.get("nonce"), entry.get("passkey")
        why: str | None
        if not isinstance(passkey, dict):
            why = "missing"
        elif not isinstance(nonce, str) or nonce in self._nonces:
            why = "invalid"
        else:
            body = self.edge.secret_body("request", kinds, content, decision, PERSON,
                                         signature={"nonce": nonce, "signed": passkey})
            why = check_signed({"run_id": self.edge.run_id, "kind": "secret", "body": body},
                               self.approvers)
        if why is not None:
            asks.append(self.asks_path, {"unsigned": entry["answer"], "why": why, "edge": EDGE})
            return None
        assert isinstance(nonce, str)
        self._nonces.add(nonce)
        return {"nonce": nonce, "signed": passkey}

    def _close(self, ask: str, allow: bool, by: str) -> None:
        try:
            asks.append(self.asks_path, {"closed": ask, "allow": allow, "by": by})
        except OSError:
            logger.exception("model gateway: could not close a secret's ask")
