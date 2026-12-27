"""Host an agent for other runs: each task handed over cA2A is a recorded child run.

    agentrust host --agent search --contract worker.json --requester-key host.pem \\
        --trust-requester <hex Ed25519 public key> --model-upstream ... -- python worker.py

The host admits a task only through cA2A: the caller presents a credential
chain whose root a trusted requester issued and whose scope holds
``agent:<name>``, and proves it holds the leaf key. For each admitted task it
starts a run of the agent's command with the task as its last argument, under
the host's own contract (its scope narrowed to the scope the delegation gave)
signed by the host's requester key, its run_start naming the parent run. It
replies at once with the child's run id; the caller then asks
``GET /agentrust/runs/<run_id>`` (with the token it was given) until the run
has ended, and gets its end, outcome and answer (what the agent printed).

A task may hand over approvals (the delegating run's, as the person allowing
the hand-off chose): the child run's contract then holds them, or stricter
(with_handed), so the child's actions wait for a person too. The caller relays
them: ``GET /agentrust/runs/<run_id>/asks`` lists what the child run waits for
(its held actions and its ways to choose from), ``POST`` the same path takes a
person's reply (agentrust_runtime.asks.reply), with the same token.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import pathlib
import secrets
import subprocess
import threading
from collections.abc import Mapping
from typing import Any

from agentrust_trace.behavior import block_digest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentrust_runtime import asks
from agentrust_runtime.delegation import AGENT_NAME, STATUS_PATH, capability
from agentrust_runtime.run import RecordedRun, RunError

_MAX_BODY = 1 << 20
_MAX_NONCE = 256
_ANSWER_MAX = 64 * 1024
ANSWER_FILE = "answer.txt"


def narrowed(template: dict[str, Any], given: Any) -> dict[str, Any]:
    """*template* with its scope narrowed to what the delegation *given*: for each
    list the delegation names, only what both allow (all of it, if the template
    names no such list)."""
    if not isinstance(given, dict):
        return template
    scope = dict(template.get("scope", {}))
    for key in ("tools", "models"):
        allowed = given.get(key)
        if isinstance(allowed, list) and all(isinstance(n, str) for n in allowed):
            mine = scope.get(key, allowed)
            scope[key] = sorted(set(mine) & set(allowed))
    return {**template, "scope": scope} if scope else template


def with_handed(template: dict[str, Any], handed: Any) -> dict[str, Any]:
    """*template* with the approvals a delegation *handed* (a task contract's
    approvals): where the template has its own, the stricter of the two for each
    (the shorter wait, the lower deny limit, only the exceptions and aliases
    both allow, exploring if either does). The child then asks at least what
    was handed (trace-spec run-groups.md, child_oversight_lower)."""
    if handed is None:
        return template
    if not isinstance(handed, dict) or not isinstance(handed.get("timeout_seconds"), int):
        raise ValueError("the approvals handed over are not a task contract's approvals")
    own = template.get("approvals")
    if not isinstance(own, dict):
        return {**template, "approvals": dict(handed)}
    merged: dict[str, Any] = {"timeout_seconds": min(
        own.get("timeout_seconds", handed["timeout_seconds"]), handed["timeout_seconds"])}
    limits = [r["deny_limit"] for r in (own, handed) if "deny_limit" in r]
    if limits:
        merged["deny_limit"] = min(limits)
    free = sorted(set(own.get("except", [])) & set(handed.get("except", [])))
    if free:
        merged["except"] = free
    aliases = dict(own.get("aliases", {}).items() & handed.get("aliases", {}).items())
    if aliases:
        merged["aliases"] = aliases
    if own.get("explore_all") is True or handed.get("explore_all") is True:
        merged["explore_all"] = True
    return {**template, "approvals": merged}


class AgentHost:
    """Runs one agent's command as a child run for each admitted task."""

    def __init__(
        self,
        agent: str,
        command: list[str],
        template: dict[str, Any],
        requester: Ed25519PrivateKey,
        trusted_requesters: list[str],
        *,
        runs_dir: pathlib.Path,
        model_upstream: Any = None,
        cmcp_config: pathlib.Path | None = None,
        keep_content: bool = True,
        delegate: Mapping[str, str] | None = None,
        ledger: Any = None,
        attest: Any = None,
    ) -> None:
        """*delegate*, as for RecordedRun: the agents each child run may hand
        tasks on to (three levels and more). *attest*: quotes each run's contract
        with this machine's TPM, when it is enrolled. *ledger*: this machine's run ledger,
        each child run entered in it."""
        from ca2a_runtime.node import PeerNode
        from ca2a_runtime.policy import LocalPolicy

        if not AGENT_NAME.fullmatch(agent):
            raise RunError(f"agent name {agent!r}: lower-case letters, digits, '.', '_', '-'")
        if not command:
            raise RunError("no agent command given")
        if not trusted_requesters:
            raise RunError("trust at least one requester: no one could delegate otherwise")
        self.agent, self.command, self.template = agent, command, template
        self.requester = requester
        self.runs_dir, self.model_upstream = runs_dir, model_upstream
        self.cmcp_config, self.keep_content = cmcp_config, keep_content
        self.ledger = ledger
        self.attest = attest
        self.delegate = dict(delegate or {})
        self.node = PeerNode(LocalPolicy.of({capability(agent)}),
                             trusted_root_issuers=trusted_requesters)
        self._runs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []

    # ── cA2A ────────────────────────────────────────────────────────────────

    def channel(self, nonce: str) -> tuple[int, dict[str, Any]]:
        from ca2a_runtime.errors import CA2AError
        from ca2a_runtime.transport import wire

        try:
            offer = self.node.offer(nonce)
        except CA2AError as exc:
            return exc.http_status, wire.serialize_error(exc)
        return 200, wire.serialize_channel_offer(offer, challenge=self.node.issue_challenge())

    def task(self, message: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Admit a task through cA2A, start its child run, reply with the run's id."""
        from ca2a_runtime.errors import CA2AError
        from ca2a_runtime.transport import wire

        try:
            result = self.node.handle(message)
        except CA2AError as exc:
            return exc.http_status, wire.serialize_error(exc)
        try:
            request = json.loads(result.payload or b"")
            task, parent = request["task"], request["parent"]
            if not (isinstance(task, str) and task.strip() and isinstance(parent, dict)):
                raise ValueError("a task and its parent run are required")
        except (ValueError, KeyError, TypeError) as exc:
            return 400, {"error": {"code": "BAD_TASK", "message": str(exc)}}
        name = None if "name" in self.template else f"{self.agent}: {task}"[:200]
        try:
            recorded = RecordedRun(
                self.child_template(request), self.requester,
                runs_dir=self.runs_dir, model_upstream=self.model_upstream,
                cmcp_config=self.cmcp_config, keep_content=self.keep_content,
                task=task, name=name, command=[*self.command, task], parent=parent,
                delegate=self.delegate, ledger=self.ledger, attest=self.attest)
        except (RunError, ValueError) as exc:
            return 500, {"error": {"code": "RUN_NOT_STARTED", "message": str(exc)}}
        state = {"token": secrets.token_hex(32), "state": "running",
                 "asks": recorded.directory / asks.ASKS}
        with self._lock:
            self._runs[recorded.run_id] = state
        thread = threading.Thread(target=self._run, args=(recorded, task, state), daemon=True)
        thread.start()
        self._threads.append(thread)
        body = wire.serialize_peer_result(result)
        body["agentrust"] = {"child_run": recorded.run_id, "status_token": state["token"]}
        return 200, body

    def child_template(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """The child run's contract template for a task *request*: the host's,
        its scope narrowed to the delegation's, holding the approvals handed."""
        return with_handed(narrowed(self.template, request.get("scope")),
                           request.get("approvals"))

    def status(self, run_id: str, authorization: str) -> tuple[int, dict[str, Any]]:
        state = self._state(run_id, authorization)
        if state is None:
            return 404, {"error": {"code": "NOT_FOUND", "message": "no such run"}}
        return 200, {k: v for k, v in state.items() if k not in ("token", "asks")}

    def asks(self, run_id: str, authorization: str) -> tuple[int, dict[str, Any]]:
        """What the child run waits for a person to answer: held actions, ways."""
        state = self._state(run_id, authorization)
        if state is None:
            return 404, {"error": {"code": "NOT_FOUND", "message": "no such run"}}
        path = state["asks"]
        if state["state"] != "running" or not path.exists():
            return 200, {"asks": [], "ways": []}
        return 200, {"asks": asks.waiting(path), "ways": asks.ways(path)}

    def reply(self, run_id: str, authorization: str, body: Any) -> tuple[int, dict[str, Any]]:
        """A person's reply to what the child run waits for (asks.reply)."""
        state = self._state(run_id, authorization)
        if state is None:
            return 404, {"error": {"code": "NOT_FOUND", "message": "no such run"}}
        if state["state"] != "running" or not state["asks"].exists():
            return 409, {"error": "nothing is waiting for that answer"}
        return asks.reply(state["asks"], body)

    def _state(self, run_id: str, authorization: str) -> dict[str, Any] | None:
        """The child run's state, for a caller holding its token."""
        with self._lock:
            state = self._runs.get(run_id)
        if state is None or not hmac.compare_digest(
                authorization.encode(), f"Bearer {state['token']}".encode()):
            return None
        return state

    # ── The child run ───────────────────────────────────────────────────────

    def _run(self, recorded: RecordedRun, task: str, state: dict[str, Any]) -> None:
        answer = recorded.directory / ANSWER_FILE
        outcome, returned = "failed", None
        try:
            recorded.start()
        except RunError:
            pass  # finished already, outcome failed, the reason in its notes
        else:
            try:
                outcome, returned = _run_child([*self.command, task],
                                               {**os.environ, **recorded.env}, answer)
            finally:
                recorded.finish(outcome, returned)
        end = recorded.end
        text = answer.read_text(encoding="utf-8", errors="replace")[:_ANSWER_MAX] \
            if answer.exists() else ""
        how = {k: end["body"][k] for k in ("exit_code", "exit_signal") if end and k in end["body"]}
        with self._lock:
            state.update(state="ended", answer=text,
                         child_end=block_digest(end) if end else None,
                         outcome=end["body"]["outcome"] if end else "failed", **how)

    def wait(self) -> None:
        """Wait for every child run started so far to end (tests, shutdown)."""
        for thread in list(self._threads):
            thread.join()


def _run_child(command: list[str], env: Mapping[str, str],
               answer: pathlib.Path) -> tuple[str, int | None]:
    """Run the agent, what it prints kept as its answer (0600). Its outcome and
    its return code (negative for a signal; None if it never started)."""
    fd = os.open(answer, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        try:
            code = subprocess.run(command, env=dict(env), stdout=out,
                                  stdin=subprocess.DEVNULL, check=False).returncode
        except OSError:
            return "failed", None
    if code < 0:
        return "killed", code
    return ("completed" if code == 0 else "failed"), code


def create_app(host: AgentHost) -> Starlette:
    from ca2a_runtime.transport.server import CHANNEL_PATH, TASK_PATH

    async def channel(request: Request) -> JSONResponse:
        nonces = request.query_params.getlist("nonce")
        if len(nonces) != 1 or not nonces[0] or len(nonces[0]) > _MAX_NONCE:
            return JSONResponse({"error": {"code": "BAD_REQUEST",
                                           "message": "exactly one bounded nonce is required"}},
                                status_code=400)
        status, body = host.channel(nonces[0])
        return JSONResponse(body, status_code=status)

    async def task(request: Request) -> JSONResponse:
        raw = await request.body()
        try:
            message: Any = json.loads(raw) if 0 < len(raw) <= _MAX_BODY else None
        except (ValueError, RecursionError):
            message = None
        if not isinstance(message, dict):
            return JSONResponse({"error": {"code": "BAD_REQUEST", "message": "invalid JSON"}},
                                status_code=400)
        status, body = await run_in_threadpool(host.task, message)
        return JSONResponse(body, status_code=status)

    async def run_status(request: Request) -> JSONResponse:
        status, body = host.status(request.path_params["run_id"],
                                   request.headers.get("authorization", ""))
        return JSONResponse(body, status_code=status)

    async def run_asks(request: Request) -> JSONResponse:
        run_id = request.path_params["run_id"]
        authorization = request.headers.get("authorization", "")
        if request.method == "GET":
            status, body = await run_in_threadpool(host.asks, run_id, authorization)
            return JSONResponse(body, status_code=status)
        raw = await request.body()
        try:
            reply: Any = json.loads(raw) if 0 < len(raw) <= _MAX_BODY else None
        except (ValueError, RecursionError):
            reply = None
        status, body = await run_in_threadpool(host.reply, run_id, authorization, reply)
        return JSONResponse(body, status_code=status)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> Any:
        yield
        host.wait()

    return Starlette(routes=[
        Route(CHANNEL_PATH, channel, methods=["GET"]),
        Route(TASK_PATH, task, methods=["POST"]),
        Route(STATUS_PATH + "{run_id}", run_status, methods=["GET"]),
        Route(STATUS_PATH + "{run_id}/asks", run_asks, methods=["GET", "POST"]),
    ], lifespan=lifespan)
