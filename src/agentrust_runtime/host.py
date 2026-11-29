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
    ) -> None:
        """*delegate*, as for RecordedRun: the agents each child run may hand
        tasks on to (three levels and more)."""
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
                narrowed(self.template, request.get("scope")), self.requester,
                runs_dir=self.runs_dir, model_upstream=self.model_upstream,
                cmcp_config=self.cmcp_config, keep_content=self.keep_content,
                task=task, name=name, command=[*self.command, task], parent=parent,
                delegate=self.delegate)
        except (RunError, ValueError) as exc:
            return 500, {"error": {"code": "RUN_NOT_STARTED", "message": str(exc)}}
        state = {"token": secrets.token_hex(32), "state": "running"}
        with self._lock:
            self._runs[recorded.run_id] = state
        thread = threading.Thread(target=self._run, args=(recorded, task, state), daemon=True)
        thread.start()
        self._threads.append(thread)
        body = wire.serialize_peer_result(result)
        body["agentrust"] = {"child_run": recorded.run_id, "status_token": state["token"]}
        return 200, body

    def status(self, run_id: str, authorization: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            state = self._runs.get(run_id)
        if state is None or not hmac.compare_digest(
                authorization.encode(), f"Bearer {state['token']}".encode()):
            return 404, {"error": {"code": "NOT_FOUND", "message": "no such run"}}
        return 200, {k: v for k, v in state.items() if k != "token"}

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

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> Any:
        yield
        host.wait()

    return Starlette(routes=[
        Route(CHANNEL_PATH, channel, methods=["GET"]),
        Route(TASK_PATH, task, methods=["POST"]),
        Route(STATUS_PATH + "{run_id}", run_status, methods=["GET"]),
    ], lifespan=lifespan)
