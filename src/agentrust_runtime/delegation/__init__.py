"""The ca2a edge of a run: hands tasks to other agents over cA2A and records it.

An agent asks for a delegation through cMCP's ``agent.delegate`` tool (the
keyless stdio shim in ``agentrust_runtime.delegation.tool``, which cMCP starts
and records). The shim forwards to this edge, a process the wrapper starts for
the run, which:

1. presents the run's cA2A credential (issued by the requester's key to a
   holder key of this run, scope ``agent:<name>`` for each host) to the host
   that runs the agent, with the task sealed to the host;
2. once the host has started the child run, records a ``delegation`` block
   naming it (``child_run``, the credential, the scope given);
3. waits for the child to end, records a ``delegation_result`` naming the
   child's ``run_end``, and returns the child's answer.

In a run that holds actions for a person (approvals), the person allowing the
hand-off chose what of the run's approvals the child gets (``handover``): the
model gateway wrote it with its grant of the call (approvals.jsonl), this edge
records it and hands the approvals to the host, and while it waits it relays
what the child run waits for to this run's approvals.jsonl, where the person
answers it, and their replies back (_Relay).

See docs/rfcs/run-groups.md in trace-spec for what the blocks mean.
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import re
import secrets
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Mapping
from typing import Any

from agentrust_trace.behavior import block_digest
from agentrust_trace.edge import ATTESTATION, RunContext, Sink, committer_for, open_edge
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

#: An agent name, as `agent:<name>` in a credential's scope and on the command line.
AGENT_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
#: Where a host answers whether a child run has ended (agentrust_runtime.host).
STATUS_PATH = "/agentrust/runs/"
#: How long a credential issued for a run is valid.
CREDENTIAL_SECONDS = 24 * 3600
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_OUTCOMES = ("completed", "blocked", "failed", "killed", "abandoned")
_ANSWER_MAX = 64 * 1024


def _failed(agent: str, ended: Mapping[str, Any]) -> str:
    """What the delegating agent is told when the child run did not complete."""
    how = (f" (exit {ended['exit_code']})" if "exit_code" in ended
           else f" (killed by {ended['exit_signal']})" if "exit_signal" in ended else "")
    said = ended.get("answer", "").strip()
    return (f"{agent}'s run ended: {ended['outcome']}{how}"
            + (f". It printed: {said}" if said else ". It printed nothing."))


def capability(agent: str) -> str:
    """The cA2A capability a host grants for running *agent*."""
    return f"agent:{agent}"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def write_delegate_file(
    path: pathlib.Path,
    requester: Ed25519PrivateKey,
    peers: Mapping[str, str],
    scope: Mapping[str, Any],
    asks_path: pathlib.Path | None = None,
) -> str:
    """Issue the run's credential and write the edge's settings (0600). Returns
    the token the agent.delegate tool must present to the edge. *asks_path*:
    the run's approvals.jsonl, when it holds actions for a person."""
    from ca2a_runtime.delegation.credential import DelegationCredential

    for name, url in peers.items():
        if not AGENT_NAME.fullmatch(name):
            raise ValueError(f"agent name {name!r}: lower-case letters, digits, '.', '_', '-'")
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"the host for {name} must be an http(s) URL")
    holder = Ed25519PrivateKey.generate()
    now = int(time.time())
    credential = DelegationCredential(
        credential_id=uuid.uuid4().hex,
        issuer=requester.public_key().public_bytes_raw().hex(),
        subject=holder.public_key().public_bytes_raw().hex(),
        scope=frozenset(capability(name) for name in peers),
        depth=0,
        parent_id=None,
        not_before=now - 60,
        not_after=now + CREDENTIAL_SECONDS,
    ).sign(requester)
    token = secrets.token_hex(32)
    settings = {
        "peers": dict(peers),
        "chain": [{**credential.body(), "signature": credential.signature}],
        "holder_key": _b64(holder.private_bytes_raw()),
        "scope": {k: v for k, v in scope.items() if k in ("tools", "models")},
        "token": token,
        **({"asks": str(asks_path)} if asks_path is not None else {}),
    }
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(settings, handle)
    return token


class DelegationEdge:
    """The ca2a chain of one run, and the delegations it makes.

    Thread-safe: concurrent delegations share one chain.
    """

    def __init__(
        self,
        run: RunContext,
        settings: Mapping[str, Any],
        *,
        sink: Sink | None = None,
        timer: bool = True,
        poll_seconds: float = 1.0,
        wait_seconds: float = 6 * 3600,
        unreachable_seconds: float = 60.0,
    ) -> None:
        """*wait_seconds*: the longest a child run may take. *unreachable_seconds*:
        how long its host may go unanswered before the wait gives up, so a host
        that died does not hold the delegating agent; it gets an error instead."""
        from ca2a_runtime.delegation.credential import DelegationCredential

        self.run_id = run.run_id
        self.peers: dict[str, str] = dict(settings["peers"])
        self.chain = [DelegationCredential.from_dict(c) for c in settings["chain"]]
        self.holder = Ed25519PrivateKey.from_private_bytes(_unb64(settings["holder_key"]))
        self.scope: dict[str, Any] = dict(settings["scope"])
        self.token: str = settings["token"]
        self.asks_path = pathlib.Path(settings["asks"]) if settings.get("asks") else None
        self._used: set[str] = set()  # grants a hand-off has taken
        self.poll_seconds = poll_seconds
        self.wait_seconds = wait_seconds
        self.unreachable_seconds = unreachable_seconds
        # Commitments under the run's key, so they equal cMCP's for the same
        # arguments and answer (and kept, when the run keeps content).
        self._commit = committer_for(run)
        # The quick tier attests nothing: this edge's key was made for the run.
        self._live = open_edge(run, "ca2a", sink=sink, timer=timer, ext={ATTESTATION: "none"})

    def close(self) -> None:
        """Stop heartbeats and write the last one."""
        self._live.close()

    def delegate(self, agent: str, task: str) -> tuple[bool, str]:
        """Hand *task* to *agent* and wait for its answer: (completed, text)."""
        from ca2a_runtime.errors import CA2AError
        from ca2a_runtime.transport.client import send_task

        url = self.peers.get(agent)
        if url is None:
            return False, f"no agent named {agent!r}; this run may delegate to: " + (
                ", ".join(sorted(self.peers)) or "none")
        if not isinstance(task, str) or not task.strip():
            return False, "the task is empty"
        credential = self.chain[-1].credential_id
        # The agent.delegate call's arguments, as cMCP commits them.
        given: dict[str, Any] = {"args": self._commit.json({"agent": agent, "task": task})}
        if self.scope:
            given["scope"] = self.scope
        handed: dict[str, Any] | None = None
        if self.asks_path is not None:
            decided = self._handover(given["args"])
            if decided is None:
                return False, (f"the hand-off to {agent} was not allowed with a choice of what "
                               "of this run's approvals it gets, so it was not made")
            given["handover"], handed = decided
            if handed is not None:
                given["approvals"] = handed
        parent = {"run": self.run_id, "credential": credential}
        payload = json.dumps({"task": task, "parent": parent,
                              **({"scope": self.scope} if self.scope else {}),
                              **({"approvals": handed} if handed is not None else {})})
        try:
            reply = send_task(url, self.chain, capability(agent), uuid.uuid4().hex,
                              holder_key=self.holder, payload=payload.encode("utf-8"))
        except (CA2AError, OSError) as exc:
            # A hand-off that started no run: recorded, linking nothing.
            self._live.append("delegation", {"credential": credential, **given})
            code = getattr(exc, "code", type(exc).__name__)
            return False, f"{agent} did not take the task ({code}): {exc}"
        child = reply.get("agentrust") if isinstance(reply, dict) else None
        child_run = child.get("child_run") if isinstance(child, dict) else None
        token = child.get("status_token") if isinstance(child, dict) else None
        if not (isinstance(child_run, str) and _DIGEST.fullmatch(child_run)
                and isinstance(token, str) and token):
            self._live.append("delegation", {"credential": credential, **given})
            return False, f"{agent} accepted the task but named no run for it"
        handed = self._live.append(
            "delegation", {"credential": credential, "child_run": child_run, **given})
        relay = (_Relay(self.asks_path, url, child_run, token, agent)
                 if self.asks_path is not None else None)
        ended, why = self._wait(url, child_run, token, relay)
        if ended is None:
            # No end to record: the delegation stays without a result (the group
            # check reports it unfinished). The agent gets an error, not a hang.
            return False, f"{agent}'s run {child_run} has no recorded end: {why}"
        ok = ended["outcome"] == "completed"
        text = ended["answer"] if ok else _failed(agent, ended)
        self._live.append("delegation_result", {
            "child_run": child_run, "child_end": ended["child_end"], "outcome": ended["outcome"],
            # The text the tool returns, which cMCP commits as its result.
            "result": self._commit.bytes(text.encode("utf-8", "surrogatepass")),
        }, parents=[block_digest(handed)])
        return ok, text

    def _handover(self, args: str) -> tuple[str, dict[str, Any] | None] | None:
        """What the person allowing this hand-off chose (the model gateway's
        grant of the call with these arguments, each grant taken once): the
        handover and the approvals handed, or None if no grant says."""
        from agentrust_runtime import asks

        assert self.asks_path is not None
        entries, _ = asks.read(self.asks_path)
        for entry in entries:
            grant = entry.get("granted")
            if (isinstance(grant, str) and grant not in self._used and entry.get("args") == args
                    and entry.get("handover") in ("all", "none", "selected")):
                handed = entry.get("handed")
                if entry["handover"] != "none" and not isinstance(handed, dict):
                    continue
                self._used.add(grant)
                return entry["handover"], handed if entry["handover"] != "none" else None
        return None

    def _wait(self, url: str, child_run: str, token: str,
              relay: _Relay | None = None) -> tuple[dict[str, Any] | None, str]:
        """Poll the host until the child run ends: its end, outcome, how its
        process ended and its answer; or None and why not. Meanwhile *relay*
        carries what the child waits for, and the replies to it."""
        deadline = time.monotonic() + self.wait_seconds
        heard = time.monotonic()
        request = urllib.request.Request(
            f"{url.rstrip('/')}{STATUS_PATH}{child_run}",
            headers={"Authorization": f"Bearer {token}"})
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                    status = json.loads(response.read(_ANSWER_MAX * 2))
                heard = time.monotonic()
            except (urllib.error.URLError, OSError, ValueError):
                status = None
                if time.monotonic() - heard > self.unreachable_seconds:
                    return None, (f"its host stopped answering (nothing for "
                                  f"{self.unreachable_seconds:.0f} s)")
            if (isinstance(status, dict) and status.get("state") == "ended"
                    and isinstance(status.get("child_end"), str)
                    and _DIGEST.fullmatch(status["child_end"])
                    and status.get("outcome") in _OUTCOMES):
                answer = status.get("answer")
                how = {k: status[k] for k in ("exit_code", "exit_signal") if k in status}
                if relay is not None:
                    relay.close()
                return {"child_end": status["child_end"], "outcome": status["outcome"],
                        "answer": answer[:_ANSWER_MAX] if isinstance(answer, str) else "",
                        **how}, ""
            if relay is not None:
                relay.step()
            time.sleep(self.poll_seconds)
        if relay is not None:
            relay.close()
        return None, f"it did not end within {self.wait_seconds:.0f} s"


class _Relay:
    """What a child run waits for a person to answer, carried to this run's
    approvals.jsonl, where the person answers it (dashboard, agentrust approve),
    and their replies carried back to the child's host, which signs nothing:
    the child's own edges sign the answers in its record.

    Each held action or list of ways is listed here under an id of its own
    (the child run's and its), naming the agent and the child run; once the
    child no longer waits for it, it is closed here too."""

    def __init__(self, asks_path: pathlib.Path, url: str, child_run: str, token: str,
                 agent: str) -> None:
        self.asks_path, self.agent, self.child_run = asks_path, agent, child_run
        self.base = f"{url.rstrip('/')}{STATUS_PATH}{child_run}/asks"
        self.token = token
        self.prefix = f"{child_run[len('sha256:'):][:12]}-"
        self.listed: dict[str, tuple[str, str]] = {}  # our id -> (kind, the child's id)
        self.sent: set[str] = set()
        self.offset = 0

    def step(self) -> None:
        """Mirror what the child waits for, then pass on replies given since."""
        from agentrust_runtime import asks

        waiting = self._get()
        if waiting is not None:
            now: set[str] = set()
            for kind, key in (("asks", "ask"), ("ways", "ways")):
                for entry in waiting.get(kind) or []:
                    if not isinstance(entry, dict) or not isinstance(entry.get(key), str):
                        continue
                    ours = self.prefix + entry[key]
                    now.add(ours)
                    if ours not in self.listed:
                        self.listed[ours] = (key, entry[key])
                        shown = {k: entry[k] for k in (
                            "index", "tool", "input", "paths", "until") if k in entry}
                        asks.append(self.asks_path, {
                            key: ours, "edge": "ca2a", "agent": self.agent,
                            "child_run": self.child_run, "call": None, **shown})
            for ours in [o for o in self.listed if o not in now]:
                self._closed(ours)
        entries, self.offset = asks.read(self.asks_path, self.offset)
        for entry in entries:
            for key, kind in (("answer", "ask"), ("choose", "ways")):
                ours = entry.get(key)
                if (not isinstance(ours, str) or ours not in self.listed or ours in self.sent
                        or self.listed[ours][0] != kind):
                    continue
                self.sent.add(ours)
                child_id = self.listed[ours][1]
                body: dict[str, Any]
                if key == "answer":
                    body = {"id": child_id, **{k: entry[k] for k in ("allow", "remember", "explore")
                                               if k in entry}}
                else:
                    body = {"ways": child_id, "path": entry.get("path")}
                self._post(body)

    def close(self) -> None:
        """The child run ended: nothing of it waits any more."""
        for ours in list(self.listed):
            self._closed(ours)

    def _closed(self, ours: str) -> None:
        from agentrust_runtime import asks

        key, _ = self.listed.pop(ours)
        asks.append(self.asks_path, {"closed" if key == "ask" else "chosen": ours, "by": "ca2a"})

    def _get(self) -> dict[str, Any] | None:
        request = urllib.request.Request(self.base,
                                         headers={"Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
                value = json.loads(response.read(_ANSWER_MAX * 4))
        except (urllib.error.URLError, OSError, ValueError):
            return None
        return value if isinstance(value, dict) else None

    def _post(self, body: dict[str, Any]) -> None:
        request = urllib.request.Request(
            self.base, data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=10):  # noqa: S310
                pass
        except (urllib.error.URLError, OSError):
            pass  # answered elsewhere, timed out, or the host is gone: the child decides
