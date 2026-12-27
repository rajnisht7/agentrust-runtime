"""The quick-tier wrapper: run an agent as one recorded run.

    agentrust run --contract task.json --requester-key requester.pem \\
        --model-upstream https://api.anthropic.com --cmcp-config cmcp-config.yaml -- claude

From Python, ``run_agent`` does the same for a command, and ``recorded_run``
records the calling process itself (a ``with`` block).

For one run it:

1. draws a fresh key for each edge and a commitment key for the run, fills the
   contract's ``edge_keys`` and signs it with the requester's key;
2. writes ``run_start`` naming the contract, then starts each edge as its own
   process with a run file (the model gateway for ``--model-upstream``, cMCP for
   ``--cmcp-config``);
3. runs the agent with its base URLs pointed at the edges (``ANTHROPIC_BASE_URL``,
   ``OPENAI_BASE_URL``, ``AGENTRUST_CMCP_URL``);
4. when the agent exits, stops the edges (each writes a last heartbeat), writes
   ``run_end`` after their last blocks, and assembles ``bundle.json``: the
   contract, every block, and the run report (verification and signals);
5. deletes the edge keys, so nobody can add blocks to the run afterwards. The
   commitment key stays in the run directory (0600), to show later what a
   commitment stands for; so does ``content/`` (0700), where each edge keeps
   what it committed to, unless ``keep_content`` is off (``--no-content``).
   Neither enters the bundle.

The run directory holds secrets until the end and is created 0700.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import logging
import os
import pathlib
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from collections.abc import Callable, Iterable, Iterator, Mapping, MutableMapping, Sequence
from types import FrameType
from typing import Any

from agentrust_trace.behavior import block_digest
from agentrust_trace.contract import contract_digest, sign_contract, verify_contract
from agentrust_trace.edge import (
    ATTESTATION,
    HEARTBEAT_EVERY_BLOCKS,
    HEARTBEAT_EVERY_SECONDS,
    Committer,
    ContentLog,
    JsonlSink,
    LiveEdge,
    RunContext,
    TipBoard,
    committer_for,
    new_commitment_key,
    open_edge,
    read_jsonl,
    start_run,
)
from agentrust_trace.sign import key_to_jwk, load_key
from agentrust_trace.signals import run_report
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime import asks, signed_changes
from agentrust_runtime.identity import identity
from agentrust_runtime.honeytokens import Honeytokens, contract_member, plant
from agentrust_runtime.ledger import Ledger
from agentrust_runtime.controls import Controls
from agentrust_runtime.model_gateway.app import DEFAULT, parse_upstreams
from agentrust_runtime.watch import MECHANISM, Watch, unavailable

logger = logging.getLogger(__name__)

BUNDLE = "agentrust-run-bundle/experimental-v1"
CONTRACT = "agentrust-task-contract/experimental-v1"
#: Exit code when the run could not be set up (BSD EX_SOFTWARE).
EXIT_SETUP = 70
_START_TIMEOUT = 30.0
_STOP_TIMEOUT = 30.0
#: How long cMCP waits, as the run ends, for a call still running (it then has
#: 5 s more to record the calls it cancels).
CMCP_DRAIN_SECONDS = 10
#: How long an agent told to stop (an edge asked for it) has before it is killed.
_AGENT_GRACE = 10.0
#: The gateway's approvals rules, with the guidance texts (0600; the agent may
#: read them in the quick tier: they are what it is told on a denial anyway).
APPROVALS_RULES = "approvals-rules.json"
#: How a run its caller re-runs was started (the agentrust command line, its
#: folder, the agent's command): `agentrust rerun` starts it again from this,
#: once its signed run_start shows the agent's command is the one recorded.
LAUNCH = "launch.json"
#: Set by `agentrust rerun` for the command it starts: the run it re-runs and
#: the new attempt's own rules (JSON), read once by the loop that runs it.
RERUN_ENV = "AGENTRUST_RERUN"
#: Who a person is, as the run's blocks name the one running it.
PERSON = "local-user"
#: How often a live run is checkpointed in the run ledger (s): each edge's last block.
LEDGER_EVERY = 5.0
#: Who re-ran a run with `agentrust rerun`, in a terminal (not asked to sign).
COMMAND_LINE = "command-line"
#: The rules of the run's controls as written (patterns, reasons, the text added
#: to each model call) and the salt of their commitments: for the run's owner only.
CONTROLS_FILE = "controls.json"


class RunError(Exception):
    """The run could not be set up. Nothing was started for the agent."""


@dataclass(frozen=True)
class Approvals:
    """Hold each action the model asks for until a person answers it (the
    contract's ``approvals``, docs/rfcs/task-contract.md).

    *timeout_seconds*: an action not answered in time is denied (1 to 3600).
    *except_tools*: tools, by the names the model uses, that run without asking;
    never one that can write files, which could answer for the agent in the quick
    tier. *deny_limit*: after that many denials the run is stopped. *guidance*:
    per tool, the text the agent gets back with a denial, so it can take another
    way; *default_guidance* for a tool without its own. Each text's salted
    commitment is signed into the contract. *aliases*: a name the model uses
    mapped to the name cMCP carries the call under. *explore_all*: every action
    a person denies is explored: the model proposes other ways, the person
    chooses one, and the model goes on with it (without it, a person may still
    ask for that when denying). *approvers*: the person's passkeys
    (approvers.py); with them every answer a person gives must be signed by one
    (docs/rfcs/signed-answers.md in trace-spec).
    """

    timeout_seconds: int = 300
    except_tools: tuple[str, ...] = ()
    deny_limit: int | None = None
    guidance: Mapping[str, str] = field(default_factory=dict)
    default_guidance: str | None = None
    aliases: Mapping[str, str] = field(default_factory=dict)
    explore_all: bool = False
    approvers: tuple[Mapping[str, Any], ...] = ()


@dataclass
class Edge:
    name: str
    key: Ed25519PrivateKey
    url: str = ""
    process: subprocess.Popen[bytes] | None = None
    #: The edge's settings (its key among them), handed to it through a pipe it
    #: inherits, never written to a file the agent could read.
    settings: str | None = None
    stopped_early: int | None = None
    #: Whether its stop was signed as an edge_stopped block.
    stop_recorded: bool = False


@dataclass
class RunResult:
    exit_code: int
    directory: pathlib.Path
    bundle: pathlib.Path | None
    report: dict[str, Any] | None
    notes: list[str] = field(default_factory=list)
    #: The run's id (its run_start's digest), when it started.
    run_id: str | None = None
    #: A person stopped the run to restart it with these rules (its own, added).
    restart: list[str] | None = None
    #: For a re-run: what the next attempt's continues records of the person's
    #: signature (``rules``, ``nonce``, ``signed``), beside ``run`` and ``by``.
    rerun_link: dict[str, Any] | None = None


def prepare_contract(
    template: dict[str, Any], requester: Ed25519PrivateKey, edge_keys: dict[str, Any]
) -> dict[str, Any]:
    """Sign *template* for this run: the requester's key, the run's edge keys."""
    if not isinstance(template, dict):
        raise RunError("the contract must be a JSON object")
    for member in ("sig", "edge_keys"):
        if member in template:
            raise RunError(f"the contract must not hold {member}: the wrapper sets it for each run")
    requester_part = template.get("requester")
    if not isinstance(requester_part, dict) or set(requester_part) != {"id"}:
        raise RunError('the contract must hold "requester": {"id": ...} and nothing else there')
    contract = {
        "v": CONTRACT,
        "tier": "quick",
        **template,
        "requester": {"id": requester_part["id"], "key": key_to_jwk(requester)},
        "edge_keys": {name: [key_to_jwk(key)] for name, key in edge_keys.items()},
    }
    signed = sign_contract(contract, requester)
    checked = verify_contract(signed)
    if checked["classification"] != "verified":
        raise RunError(f"the contract does not verify: {', '.join(checked['codes'])}")
    return signed


TASK_FILE = "task.json"


def task_commitment(statement: str, salt: bytes) -> str:
    """The contract's ``task.statement_commitment`` for *statement*: the task
    contract RFC's ``"sha256:" + hex(SHA-256(salt || UTF-8 statement))``."""
    return "sha256:" + hashlib.sha256(salt + statement.encode("utf-8")).hexdigest()


def _with_task_and_name(
    template: dict[str, Any], task: str | None, name: str | None
) -> tuple[dict[str, Any], bytes | None]:
    """*template* with the task's commitment and the run's name set, and the
    salt drawn for the task. Each is given once: here or in the template."""
    if not isinstance(template, dict):
        raise RunError("the contract must be a JSON object")
    salt = None
    if task is not None:
        if not isinstance(task, str) or not task:
            raise RunError("the task must be non-empty text")
        if "task" in template:
            raise RunError('give the task once: as the task text, or as the contract\'s "task"')
        salt = secrets.token_bytes(32)
        template = {**template, "task": {"statement_commitment": task_commitment(task, salt)}}
    if name is not None:
        if "name" in template and template["name"] != name:
            raise RunError("give the run's name once: as the name, or as the contract's \"name\"")
        template = {**template, "name": name}
    return template, salt


def _with_approvals(
    template: dict[str, Any], approvals: Approvals | None
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """*template* with the contract's approvals, and the rules the gateway holds
    actions by (with the guidance texts), or None when actions are not held."""
    if approvals is None:
        given = template.get("approvals")
        if given is None:
            return template, None
        if not isinstance(given, dict):
            raise RunError('the contract\'s "approvals" must be an object')
        if "guidance" in given or "default_guidance" in given:
            raise RunError("guidance in a contract is a commitment the gateway cannot send: "
                           "give its text as the approvals' guidance instead")
        return template, {k: given[k] for k in ("timeout_seconds", "except", "deny_limit",
                                                "aliases", "explore_all", "approvers")
                          if k in given}
    if "approvals" in template:
        raise RunError('give approvals once: as approvals, or as the contract\'s "approvals"')
    signed: dict[str, Any] = {"timeout_seconds": approvals.timeout_seconds}
    rules: dict[str, Any] = {"timeout_seconds": approvals.timeout_seconds}
    if approvals.except_tools:
        signed["except"] = rules["except"] = list(approvals.except_tools)
    if approvals.deny_limit is not None:
        signed["deny_limit"] = rules["deny_limit"] = approvals.deny_limit

    def committed(text: Any) -> dict[str, str]:
        if not isinstance(text, str) or not text:
            raise RunError("guidance must be non-empty text")
        salt = secrets.token_bytes(32)
        return {"text": text, "salt": _b64(salt), "commitment": task_commitment(text, salt)}

    if approvals.guidance:
        kept = {tool: committed(text) for tool, text in approvals.guidance.items()}
        signed["guidance"] = {tool: g["commitment"] for tool, g in kept.items()}
        rules["guidance"] = kept
    if approvals.default_guidance is not None:
        kept_default = committed(approvals.default_guidance)
        signed["default_guidance"] = kept_default["commitment"]
        rules["default_guidance"] = kept_default
    if approvals.aliases:
        signed["aliases"] = rules["aliases"] = dict(approvals.aliases)
    if approvals.explore_all:
        signed["explore_all"] = rules["explore_all"] = True
    if approvals.approvers:
        signed["approvers"] = rules["approvers"] = [dict(a) for a in approvals.approvers]
    return {**template, "approvals": signed}, rules


def _with_controls(
    template: dict[str, Any], controls: Controls | None, cwd: str
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    """*template* with the contract's controls; the rules the gateway enforces
    them by; and what is kept for the run's owner (controls.json). A tool, model
    or agent is signed by its pattern, anything else by a salted commitment to it,
    as is the text the gateway adds to each model call."""
    if "controls" in template:
        raise RunError('give controls once: as controls, or as the contract\'s "controls"')
    if controls is None or not controls:
        return template, None, None
    from agentrust_runtime.model_gateway.restrict import Restriction, instructions

    salt = secrets.token_bytes(32)
    from agentrust_runtime.controls import RUN

    own = {"layer": "run"}
    signed_restrict = [
        {"kind": r.kind, "pattern": r.pattern, **(own if r.section == RUN else {})}
        if r.kind in ("tool", "model", "agent")
        else {"kind": r.kind, "commitment": task_commitment(r.pattern, salt),
              **(own if r.section == RUN else {})}
        for r in controls.restrict]
    written = [{"kind": r.kind, "pattern": r.pattern, "reason": r.reason,
                **(own if r.section == RUN else {})} for r in controls.restrict]
    text = instructions(tuple(Restriction(r.kind, r.pattern, r.reason)
                              for r in controls.restrict),
                        controls.prefer + tuple(f"For this run: {p}" for p in controls.run_prefer))
    signed: dict[str, Any] = {"restrict": signed_restrict, "limit": controls.limit}
    if text is not None:
        signed["prefer"] = task_commitment(text, salt)
    if controls.explore:
        signed["explore"] = True
    if controls.locked:
        signed["locked"] = True
    if controls.allow:  # a protected place this run may use: signed, its pattern committed
        signed["allow"] = [{"kind": "path", "commitment": task_commitment(r.pattern, salt)}
                           for r in controls.allow]
    allowed = [{"kind": "path", "pattern": r.pattern, "reason": r.reason} for r in controls.allow]
    rules = {"restrict": written, "limit": controls.limit, "explore": controls.explore,
             "instructions": text, "cwd": cwd, "locked": controls.locked}
    kept = {"salt": _b64(salt), "restrict": written, "instructions": text,
            **({"allow": allowed} if allowed else {}),
            **({"run_prefer": list(controls.run_prefer)} if controls.run_prefer else {})}
    return {**template, "controls": signed}, rules, kept


class RecordedRun:
    """One recorded run: its keys, contract, edges and, at the end, its bundle.

    ``run_agent`` drives one around a child process, ``recorded_run`` around the
    calling process; both use ``start``, ``env`` and ``finish``.
    """

    def __init__(
        self,
        template: dict[str, Any],
        requester: Ed25519PrivateKey,
        *,
        runs_dir: pathlib.Path,
        model_upstream: str | Iterable[str] | Mapping[str, str] | None = None,
        cmcp_config: pathlib.Path | None = None,
        keep_content: bool = True,
        task: str | None = None,
        name: str | None = None,
        command: list[str] | None = None,
        parent: Mapping[str, str] | None = None,
        continues: Mapping[str, Any] | None = None,
        delegate: Mapping[str, str] | None = None,
        restartable: bool = False,
        relaunch: Sequence[str] | None = None,
        own_rules: Sequence[str] = (),
        ledger: Ledger | None = None,
        attest: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        honeytokens: bool = False,
        agent: Mapping[str, Any] | None = None,
        approvals: Approvals | None = None,
        watch: Watch | None = None,
        controls: Controls | None = None,
    ) -> None:
        """*task*, the text of what the run is for: its salted commitment goes
        into the signed contract, and the text with its salt is kept in the run
        directory only (``task.json``, 0600). *name*, a name for the run, goes
        into the contract as it is. *command*, the agent's arguments: run_start
        commits to them, and the wrapper keeps them in ``content/`` like any
        other committed content. *parent*, ``{"run", "credential"}``, for a run
        another run delegated: run_start names it. *delegate* maps an agent name
        to the cA2A host that runs it: the run gets a ``ca2a`` edge, reached
        through cMCP's ``agent.delegate`` tool (README, "Handing tasks to other
        agents"). *approvals*: hold each action the model asks for until a person
        answers it (Approvals); it needs a model upstream. *watch*: record what
        the agent does on this machine (watch.py), signed by a ``watch`` edge.
        *controls*: rules the person keeps for the agent (controls.py): the
        gateway refuses what they restrict and adds what they say to each model
        call; the contract signs them."""
        template, salt = _with_task_and_name(template, task, name)
        template, self._approval_rules = _with_approvals(template, approvals)
        template, controls_rules, self._controls_kept = _with_controls(
            template, controls, os.getcwd())
        self.upstreams = _upstreams(model_upstream)
        if self._approval_rules is not None and not self.upstreams:
            raise RunError("approvals hold the actions a model asks for: give a model upstream")
        if controls_rules is not None and not self.upstreams:
            raise RunError("the model gateway enforces the controls: give a model upstream")
        self.cmcp_config = cmcp_config
        self.delegate = dict(delegate or {})
        if self.delegate and cmcp_config is None:
            raise RunError("delegation goes through cMCP's agent.delegate tool: give a cMCP config")
        if self._approval_rules is not None and self.delegate:
            # Allowing a hand-off, the person chooses what of the approvals the
            # child run gets: so a hand-off is always asked.
            from agentrust_trace.signals import same_tool

            from agentrust_runtime.delegation.tool import NAME

            aliases = self._approval_rules.get("aliases", {})
            if any(same_tool(e, NAME, aliases) for e in self._approval_rules.get("except", [])):
                raise RunError(f"{NAME} hands tasks to other agents and is always asked: "
                               "it cannot run without asking")
            self._approval_rules["handoff"] = NAME
        # What the model gateway holds actions by: the approvals, the controls, or both.
        self._gate_rules: dict[str, Any] | None = None
        if self._approval_rules is not None or controls_rules is not None:
            self._gate_rules = (dict(self._approval_rules) if self._approval_rules is not None
                                else {"timeout_seconds": 300, "ask": False})
            if controls_rules is not None:
                self._gate_rules["controls"] = controls_rules
        elif self.upstreams:
            # No approvals, no controls: the gateway still takes the rules a person
            # adds while the run goes on (none are given here).
            self._gate_rules = {"timeout_seconds": 300, "ask": False}
        names = ["wrapper"]
        if self.upstreams:
            names.append("model-gateway")
        if cmcp_config is not None:
            names.append("cmcp")
        if self.delegate:
            names.append("ca2a")
        if watch is not None:
            reason = unavailable()
            if reason is not None:
                raise RunError(f"cannot watch the agent: {reason}")
            names.append("watch")
        self.watch = watch
        self._watch_edge: LiveEdge | None = None
        self.edges = {name: Edge(name, Ed25519PrivateKey.generate()) for name in names}
        # Fake credentials no honest agent uses (honeytokens.py): the model gateway
        # stops the run on one; the watch marks a read of the decoy file.
        self.honeytokens: Honeytokens | None = None
        if honeytokens and "model-gateway" in self.edges and "honeytokens" not in template:
            self.honeytokens = plant(os.environ)
            template = {**template, **contract_member(self.honeytokens)}
            if watch is not None:
                watch.decoys = dict(self.honeytokens.decoys)
        self.contract = prepare_contract(
            template, requester, {n: e.key for n, e in self.edges.items()}
        )
        self.notes: list[str] = []
        self.bundle: pathlib.Path | None = None
        self.report: dict[str, Any] | None = None
        #: The run_end block, once finished.
        self.end: dict[str, Any] | None = None
        self._finished = False
        self._watching = threading.Event()
        self._watcher: threading.Thread | None = None
        self._lock: int | None = None
        #: Why an edge asked to stop the run, once one has.
        self.stopped: str | None = None
        #: The rules a person restarted the run with, once they did.
        self.restart: list[str] | None = None
        #: A person stopped it from the dashboard (a stop, not a block).
        self.person_stopped = False
        #: What run_end records of a person's stop or re-run (who, its signature).
        self.person_stop: dict[str, Any] | None = None
        # A person may restart it from the dashboard: the launcher starts the
        # agent again (asks.RESTARTABLE marks the run so).
        self.restartable = restartable
        self._stop_lock = threading.Lock()  # the watcher's checks and the last one
        #: The agent's process, while run_agent runs one (stopped when an edge asks).
        self.agent: subprocess.Popen[bytes] | None = None
        self._asks_read = 0

        directory = self.directory = _run_directory(runs_dir)
        for sub in ("blocks", "edges", "logs", "tips", *(("content",) if keep_content else ())):
            (directory / sub).mkdir(mode=0o700)
        # Held until the bundle is written: the kernel frees it whenever this
        # process ends, so a free lock on a run with no end means its process is gone.
        os.close(os.open(directory / "blocks" / "wrapper.jsonl",
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600))
        self._hold_lock()
        _write(directory / "contract.json", json.dumps(self.contract, indent=2) + "\n", 0o644)
        if task is not None and salt is not None:
            kept = {"statement": task, "salt": _b64(salt)}
            _write(directory / TASK_FILE, json.dumps(kept) + "\n", 0o600)
        commitment_key = self._commitment_key = new_commitment_key()
        self._keep_content = keep_content
        _write(directory / "commitment.key", _b64(commitment_key) + "\n", 0o600)
        # Every run: a person may revoke what the agent may do, with or without approvals.
        asks.create(directory / asks.ASKS)
        if self.restartable:
            _write(directory / asks.RESTARTABLE, "", 0o600)
            if command is not None and relaunch is not None:
                _write(directory / LAUNCH, json.dumps({
                    "argv": list(relaunch), "cwd": os.getcwd(), "command": list(command),
                    "rules": list(own_rules)}) + "\n", 0o600)
                if watch is not None:  # the agent may not change how it is re-run
                    watch.guard.append((directory / LAUNCH).resolve())
        if watch is not None:
            # The watch holds what breaks a restriction, and keeps the agent off
            # the run's answers (with or without controls).
            from agentrust_runtime.model_gateway.restrict import Restriction

            # The protected places (browser profiles) the controls let the agent use.
            watch.allow(r.pattern for r in (controls.allow if controls else ()))
            watch.govern(((n, r.kind, r.pattern, Restriction(r.kind, r.pattern, r.reason).words())
                          for n, r in enumerate(controls.restrict if controls else ())),
                         directory / asks.ASKS,
                         approvers=(self._approval_rules or {}).get("approvers", ()))
        if self._gate_rules is not None:
            _write(directory / APPROVALS_RULES, json.dumps(self._gate_rules) + "\n", 0o600)
        if self._controls_kept is not None:
            _write(directory / CONTROLS_FILE, json.dumps(self._controls_kept) + "\n", 0o600)

        beat = self.contract.get("heartbeat", {})
        every_seconds = beat.get("every_seconds", HEARTBEAT_EVERY_SECONDS)
        every_blocks = beat.get("every_blocks", HEARTBEAT_EVERY_BLOCKS)
        self._beat = (every_seconds, every_blocks)
        self._tips = TipBoard(directory / "tips")
        committer = Committer(commitment_key, keep=ContentLog(
            directory / "content" / "wrapper.jsonl").keep if keep_content else None)
        chain = start_run(
            self.edges["wrapper"].key,
            contract=contract_digest(self.contract),
            manifest=self.contract.get("manifest"),
            command=committer.json(command) if command is not None else None,
            parent=parent,
            continues=continues,
            # Who the agent was (identity.py): given by the launcher, else from the command.
            agent=dict(agent) if agent is not None
            else identity(command) if command is not None else None,
            watch={"mechanism": MECHANISM, "area": watch.area_commitment(committer)}
            if watch is not None else None,
            sink=JsonlSink(directory / "blocks" / "wrapper.jsonl"),
            # The quick tier attests nothing: its keys are made here, for this run.
            ext={ATTESTATION: "none"},
        )
        self._began = time.monotonic()  # run_start is signed: the time limit runs from here
        self._time_limit: threading.Timer | None = None
        self._wrapper = LiveEdge(
            chain, every_seconds=every_seconds, every_blocks=every_blocks, tips=self._tips
        )
        assert chain.run_id is not None
        self.run_id: str = chain.run_id
        # This machine's ledger: the run is entered as it starts, at checkpoints,
        # and as it ends (trace-spec docs/rfcs/run-ledger.md).
        self.ledger = ledger
        self._entered_tips: dict[str, str] = {}
        self._next_checkpoint = time.monotonic() + LEDGER_EVERY
        self._enter("start", contract=contract_digest(self.contract))
        # This machine's TPM quotes the contract (trace-spec docs/rfcs/tpm-attestation.md);
        # one that cannot is noted, and the run goes on without it.
        if attest is not None:
            try:
                _write(directory / TPM_ATTESTATION,
                       json.dumps(attest(self.contract), indent=1) + "\n", 0o644)
            except (OSError, ValueError, RuntimeError) as exc:
                self.notes.append(f"the TPM did not attest this run: {exc}")
        for edge in self.edges.values():
            if edge.name not in ("wrapper", "watch"):  # the watch's chain is in this process
                edge.settings = json.dumps({
                    "run_id": self.run_id,
                    "edge_key": _b64(edge.key.private_bytes_raw()),
                    "commitment_key": _b64(commitment_key),
                    "blocks": str(directory / "blocks" / f"{edge.name}.jsonl"),
                    "heartbeat": {"every_seconds": every_seconds, "every_blocks": every_blocks},
                    "tips": str(directory / "tips"),
                    # What the edge commits to, for the run's owner only: never
                    # part of the bundle.
                    **({"content": str(directory / "content" / f"{edge.name}.jsonl")}
                       if keep_content else {}),
                })
        self._delegate_token = ""
        self._delegate_settings: str | None = None
        if self.delegate:
            from agentrust_runtime.delegation import delegate_settings

            self._delegate_token, held = delegate_settings(
                requester, self.delegate,
                self.contract.get("scope", {}), directory / asks.ASKS,
                approvals=self._approval_rules is not None,
                restricted=[(r.pattern, r.reason) for r in (controls.restrict if controls else ())
                            if r.kind == "agent"],
                approvers=(self._approval_rules or {}).get("approvers", ()),
            )
            self._delegate_settings = json.dumps(held)
            # Only the agents' names, for the page: the settings hold a key and a token.
            _write(directory / "edges" / PEERS_FILE, json.dumps(sorted(self.delegate)) + "\n",
                   0o600)

    def start(self) -> None:
        """Start the edges. On failure the run is finished (outcome failed) and
        RunError says why; nothing should run as the agent."""
        try:
            limits = self.contract.get("limits", {})
            if "model-gateway" in self.edges:
                _start_model_gateway(self.edges["model-gateway"], self.upstreams, self.directory,
                                     approvals=self._gate_rules is not None, limits=limits,
                                     honeytokens=self.honeytokens)
            env: dict[str, str] = {}
            if "ca2a" in self.edges:
                assert self._delegate_settings is not None
                _start_delegation(self.edges["ca2a"], self.directory, self._delegate_settings)
                # Only cMCP, which starts the agent.delegate tool, gets these; the
                # agent does not (in the quick tier it could still read them).
                env = {"AGENTRUST_DELEGATE_URL": self.edges["ca2a"].url,
                       "AGENTRUST_DELEGATE_TOKEN": self._delegate_token}
            if "cmcp" in self.edges:
                assert self.cmcp_config is not None
                # Tools cMCP starts may ask the person (agentrust-ask-tool): where the
                # run's answers file is. The agent does not get it.
                env = {**env, "AGENTRUST_RUN_DIR": str(self.directory)}
                _start_cmcp(self.edges["cmcp"], self.cmcp_config, self.directory, env,
                            approvals=self._approval_rules is not None,
                            max_steps=limits.get("max_steps"),
                            max_spend=limits.get("max_spend"),
                            approvers=(self._approval_rules or {}).get("approvers", ()))
        except RunError as exc:
            self.notes.append(f"setup failed: {exc}")
            self._record_stops()  # an edge that died while starting, signed
            self.finish("failed")
            raise
        if self.watch is not None:
            self._open_watch_edge(self.watch)
        self._watcher = threading.Thread(target=self._watch, name="edge-watcher", daemon=True)
        self._watcher.start()
        seconds = self.contract.get("limits", {}).get("max_seconds")
        if seconds is not None:
            self._time_limit = threading.Timer(
                max(0.0, seconds - (time.monotonic() - self._began)), self._time_up, (seconds,))
            self._time_limit.daemon = True
            self._time_limit.start()

    def _time_up(self, seconds: int) -> None:
        """The contract's max_seconds passed: stop the run, as an edge would ask."""
        with self._stop_lock:
            if self.stopped is not None or self._finished:
                return
            why = f"the run reached its time limit of {seconds} seconds"
            self.stopped = f"the wrapper stopped the run: {why}"
            self.notes.append(self.stopped)
            self.say_stopped(why, "wrapper")
            self.stop_agent()

    def _open_watch_edge(self, watch: Watch) -> None:
        """The watch edge's chain, in this process."""
        context = RunContext(
            run_id=self.run_id, edge_key=self.edges["watch"].key,
            commitment_key=self._commitment_key,
            blocks=self.directory / "blocks" / "watch.jsonl",
            every_seconds=self._beat[0], every_blocks=self._beat[1],
            tips=self.directory / "tips",
            content=self.directory / "content" / "watch.jsonl" if self._keep_content else None,
        )
        self._watch_edge = open_edge(context, "watch", ext={ATTESTATION: "none"})
        watch.open(self._watch_edge, committer_for(context), self.run_id)

    #: How often the wrapper checks that its edges are still running.
    WATCH_SECONDS = 0.5

    def _watch(self) -> None:
        """Sign an edge_stopped block the moment an edge's process ends on its
        own, and keep the record locked."""
        while not self._watching.wait(self.WATCH_SECONDS):
            self._record_stops()
            self._hold_lock()
            self._check_stop()
            if time.monotonic() >= self._next_checkpoint:
                self._next_checkpoint = time.monotonic() + LEDGER_EVERY
                tips = self._tips.read()
                if tips and tips != self._entered_tips:
                    self._entered_tips = dict(tips)
                    self._enter("checkpoint", tips=dict(sorted(tips.items())))

    def _enter(self, event: str, **members: Any) -> None:
        """Enter an event of this run in the ledger; a ledger that cannot be
        written is noted, and the run goes on."""
        if self.ledger is None:
            return
        try:
            self.ledger.add(event, self.run_id, self.directory.name, **members)
        except (OSError, ValueError) as exc:
            note = f"the run ledger could not be written: {exc}"
            if note not in self.notes:
                self.notes.append(note)

    def _check_stop(self) -> None:
        """Act on an edge's request to stop the run (approvals.jsonl): stop the
        agent, so the run ends blocked."""
        with self._stop_lock:
            self._check_stop_locked()

    def _check_stop_locked(self) -> None:
        if self.stopped is not None:
            return
        entries, self._asks_read = asks.read(self.directory / asks.ASKS, self._asks_read)
        for entry in entries:
            restart = entry.get("restart")
            person = (isinstance(restart, list) and all(isinstance(r, str) for r in restart)) or (
                entry.get("stop") == "person" and entry.get("by") == PERSON)
            if person:
                # Taken only signed, when the contract pins approvers; what run_end
                # (and the next attempt's continues) records of the signature.
                recorded, refused = signed_changes.request(
                    getattr(self, "run_id", None),
                    (self.contract.get("approvals") or {}).get("approvers") or [], entry)
                if refused is not None or recorded is None:
                    nonce = entry.get("nonce")
                    asks.append(self.directory / asks.ASKS,
                                {"unsigned_change": nonce if isinstance(nonce, str) else None,
                                 "edge": "wrapper", "why": refused or "invalid"})
                    continue
                self.person_stop = {"by": PERSON, **recorded}
            if isinstance(restart, list) and all(isinstance(r, str) for r in restart):
                # A person re-runs it: this run stops, and its caller starts the
                # agent again (run_start continues), with exactly these rules as
                # the new attempt's own (none: the first attempt's rules).
                why = "you re-ran it with new rules" if restart else "you re-ran it"
                self.restart = list(restart)
                self.stopped = f"{PERSON} stopped the run: {why}"
                self.notes.append(self.stopped)
                self.say_stopped(why, PERSON)
                self.stop_agent()
                return
            if entry.get("stop") == "person" and entry.get("by") == PERSON:
                # A person stopped it from the dashboard: not blocked by a rule.
                self.person_stopped = True
                self.stopped = f"{PERSON} stopped the run: you stopped it"
                self.notes.append(self.stopped)
                self.say_stopped("you stopped it", PERSON)
                self.stop_agent()
                return
            if isinstance(entry.get("stop"), str):
                if entry["stop"] == "deny_limit":
                    why = f"{entry.get('denied')} actions were not approved (the deny limit)"
                elif entry["stop"] == "controls_limit":
                    why = (f"{entry.get('refused')} actions broke the agent's controls "
                           "(the controls' limit)")
                elif entry["stop"] == "step_limit":
                    why = f"the run reached its limit of {entry.get('limit')} tool calls"
                elif entry["stop"] == "token_limit":
                    kind = "input" if entry.get("limit") == "max_input_tokens" else "output"
                    why = f"the run reached its limit of {entry.get('of')} {kind} tokens"
                elif entry["stop"] == "not_approved":
                    why = (f"the agent ran {entry.get('tool')}, which no one approved; "
                           "it was refused")
                else:
                    why = f"{entry['stop']}"
                self.stopped = f"{entry.get('by', 'an edge')} stopped the run: {why}"
                self.notes.append(self.stopped)
                self.say_stopped(why, str(entry.get("by", "wrapper")))
                self.stop_agent()
                return

    def say_stopped(self, why: str, by: str) -> None:
        """Tell the run's edges, in its answers file, that the run is stopped,
        before the agent is told: cMCP refuses every call from then on, whatever
        was approved. Safe in a signal handler (no lock); said again, cMCP still
        signs the stop once."""
        try:
            asks.append(self.directory / asks.ASKS, {"stopped": why, "by": by})
        except OSError:
            logger.exception("could not tell the run's edges it was stopped")

    def stop_agent(self) -> None:
        """Ask the agent to end (SIGTERM), and kill it if it has not within the grace."""
        agent = self.agent
        if agent is None or agent.poll() is not None:
            return
        with contextlib.suppress(ProcessLookupError):
            agent.terminate()

        watch = self.watch

        def kill() -> None:
            if watch is not None:  # the launcher passes the signal on, and outlives the agent
                if not watch.ended.wait(_AGENT_GRACE):
                    watch.kill()
                return
            try:
                agent.wait(_AGENT_GRACE)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    agent.kill()

        threading.Thread(target=kill, name="agent-stop", daemon=True).start()

    def _hold_lock(self) -> None:
        """Hold an exclusive flock on the file now at blocks/wrapper.jsonl: taken
        at the start, and taken again if that file was replaced, so no copy put in
        its place can be found unlocked while this process runs. Opened
        close-on-exec, so the edges and the agent never hold it."""
        path = self.directory / "blocks" / "wrapper.jsonl"
        try:
            here = os.stat(path, follow_symlinks=False)
            if self._lock is not None:
                held = os.fstat(self._lock)
                if (held.st_dev, held.st_ino) == (here.st_dev, here.st_ino):
                    return
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return  # gone or not a file: nothing to hold
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)  # someone else holds it: they show the run as locked, never as gone
            return
        old, self._lock = self._lock, fd
        if old is not None:
            os.close(old)

    def _release_lock(self) -> None:
        if self._lock is not None:
            os.close(self._lock)
            self._lock = None

    def _record_stops(self) -> None:
        """For each edge whose process has ended and was not stopped by the
        wrapper: edge_stopped, after its last block, with how it ended."""
        for edge in self.edges.values():
            if edge.process is None or edge.stop_recorded:
                continue
            code = edge.process.poll()
            if code is None:
                continue
            edge.stop_recorded = True
            tip = self._tips.read().get(edge.name)
            try:
                self._wrapper.append("edge_stopped", {"edge": edge.name, **_how(code)},
                                     parents=[tip] if tip else [])
            except ValueError as exc:  # the run has ended: nothing follows run_end
                logger.warning("could not record that %s stopped: %s", edge.name, exc)
            self.notes.append(f"{edge.name} stopped on its own ({_how_text(code)}); see its log")

    @property
    def env(self) -> dict[str, str]:
        """What points an agent at this run's edges: each provider SDK's base URL,
        cMCP's MCP endpoint, and the run's id and directory."""
        env = {"AGENTRUST_RUN_ID": self.run_id, "AGENTRUST_RUN_DIR": str(self.directory)}
        gateway = self.edges.get("model-gateway")
        if gateway is not None:
            if DEFAULT in self.upstreams:
                env["ANTHROPIC_BASE_URL"] = env["OPENAI_BASE_URL"] = gateway.url
            for name, variable in (("anthropic", "ANTHROPIC_BASE_URL"),
                                   ("openai", "OPENAI_BASE_URL")):
                if name in self.upstreams:
                    env[variable] = f"{gateway.url}/{name}"
        if "cmcp" in self.edges:
            env["AGENTRUST_CMCP_URL"] = self.edges["cmcp"].url + "/mcp"
        if self.honeytokens is not None:
            env.update(self.honeytokens.env)
        return env

    def finish(self, outcome: str, agent_exit: int | None = None) -> None:
        """Stop the edges, write run_end after their last blocks, delete the edge
        keys, and assemble the bundle. Only the first call does anything.
        *agent_exit*, the agent process's return code (negative: the signal that
        ended it), goes into run_end as exit_code or exit_signal."""
        if self._finished:
            return
        self._finished = True
        if self.honeytokens is not None:  # the agent is done: its decoys go
            self.honeytokens.remove()
        if self._time_limit is not None:
            self._time_limit.cancel()
        self._watching.set()
        if self._watcher is not None and self._watcher is not threading.current_thread():
            self._watcher.join()
        self._record_stops()  # one that ended since the last check
        cmcp = self.edges.get("cmcp")
        if cmcp is not None and cmcp.process is not None and cmcp.process.poll() is None:
            note = _close_cmcp_session(cmcp, self.directory)
            if note:
                self.notes.append(note)
        for edge in self.edges.values():
            if edge.process is not None:
                note = _stop(edge)
                if note:
                    self.notes.append(note)
        if self.watch is not None:
            self.watch.close()  # what the agent did, up to its end
        if self._watch_edge is not None:
            self._watch_edge.close()
        # The edges have written their last blocks; run_end follows all of them.
        self._wrapper.close()
        last = {name: tip for name, tip in self._tips.read().items() if name != "wrapper"}
        how = _how(agent_exit) if agent_exit is not None else {}
        stop = {"stop": self.person_stop} if self.person_stop is not None else {}
        self.end = self._wrapper.append(
            "run_end", {"outcome": outcome, **how, **stop}, parents=sorted(last.values()))
        end = block_digest(self.end)
        self._enter("end", end=end, tips=dict(sorted({**last, "wrapper": end}.items())))
        # Ended: re-run with `agentrust rerun`, no longer from the dashboard.
        (self.directory / asks.RESTARTABLE).unlink(missing_ok=True)
        (self.directory / "edges" / DELEGATE_FILE).unlink(missing_ok=True)
        try:
            self.bundle, self.report = _assemble(self.directory, self.contract)
        finally:
            self._release_lock()  # the run has its end and its bundle


def rerun_request(environ: MutableMapping[str, str] | None = None
                  ) -> tuple[list[str], dict[str, str] | None]:
    """What `agentrust rerun` asked of the command it started: the new attempt's
    own rules and the run it continues, or ([], None). Read once: taken out of
    the environment, so the agent never sees it."""
    environ = os.environ if environ is None else environ
    raw = environ.pop(RERUN_ENV, None)
    if raw is None:
        return [], None
    try:
        asked = json.loads(raw)
        rules, run = asked["rules"], asked["run"]
    except (ValueError, KeyError, TypeError) as exc:
        raise RunError(f"{RERUN_ENV} is not what `agentrust rerun` sets") from exc
    if not isinstance(run, str) or not isinstance(rules, list) \
            or not all(isinstance(r, str) for r in rules):
        raise RunError(f"{RERUN_ENV} is not what `agentrust rerun` sets")
    # From a terminal: no passkey signs there, and it could start any run anyway.
    return list(rules), {"run": run, "by": COMMAND_LINE}


def run_agent(
    template: dict[str, Any],
    requester: Ed25519PrivateKey,
    command: list[str],
    *,
    runs_dir: pathlib.Path,
    model_upstream: str | Iterable[str] | Mapping[str, str] | None = None,
    cmcp_config: pathlib.Path | None = None,
    keep_content: bool = True,
    task: str | None = None,
    name: str | None = None,
    delegate: Mapping[str, str] | None = None,
    approvals: Approvals | None = None,
    on_start: Callable[[pathlib.Path], None] | None = None,
    arguments: Callable[[Mapping[str, str]], Sequence[str]] | None = None,
    watch: Watch | None = None,
    controls: Controls | None = None,
    continues: Mapping[str, Any] | None = None,
    restartable: bool = False,
    relaunch: Sequence[str] | None = None,
    own_rules: Sequence[str] = (),
    ledger: Ledger | None = None,
    attest: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    honeytokens: bool = False,
    agent: Mapping[str, Any] | None = None,
) -> RunResult:
    """Run *command* as a child process, as one recorded run. See the module
    docstring; *task*, *name*, *delegate* and *approvals* as for RecordedRun. A
    run an edge stopped (approvals: too many denials) ends blocked. *on_start* is
    called with the run directory once the edges are up, before the agent starts.
    *arguments*, given the run's environment (the edges' URLs), returns arguments
    to put after the program's name, such as a setting that points the agent at
    the model gateway; run_start's command is the command as given, without them.
    *watch*: record what the agent does on this machine, *controls*: the rules
    the person keeps for it (RecordedRun). *continues*, ``{"run", "by"}``: the
    run this one takes over from, which a person restarted with new rules; a
    run a person restarts returns them (RunResult.restart); only a *restartable*
    run, whose caller starts the agent again, takes a restart. *relaunch*, the
    agentrust command line (after its name) that started it, and *own_rules*,
    the rules a person re-ran it with, are kept for re-running it again."""
    if not command:
        raise RunError("no agent command given")
    recorded = RecordedRun(template, requester, runs_dir=runs_dir,
                           model_upstream=model_upstream, cmcp_config=cmcp_config,
                           keep_content=keep_content,
                           task=task, name=name, command=command, delegate=delegate,
                           approvals=approvals, watch=watch, controls=controls,
                           continues=continues, restartable=restartable,
                           relaunch=relaunch, own_rules=own_rules, ledger=ledger,
                           attest=attest, honeytokens=honeytokens, agent=agent)
    exit_code, outcome = EXIT_SETUP, "failed"
    try:
        recorded.start()
    except RunError:
        pass  # finished already, with the reason in notes
    else:
        returned: int | None = None

        def started(agent: subprocess.Popen[bytes]) -> None:
            if recorded.watch is not None:
                recorded.watch.started()
            recorded.agent = agent
            if recorded.stopped is not None:  # asked for while the agent was starting
                recorded.stop_agent()

        try:
            if on_start is not None:
                on_start(recorded.directory)
            argv = ([command[0], *arguments(recorded.env), *command[1:]]
                    if arguments is not None else command)
            env = {**os.environ, **recorded.env}
            fds: tuple[int, ...] = ()
            if recorded.watch is not None:
                argv, fds = recorded.watch.command(argv, env)
            exit_code, outcome, returned = _run_agent(
                argv, env, started, pass_fds=fds,
                wait=recorded.watch.wait if recorded.watch is not None else None,
                on_stop=lambda: recorded.say_stopped("the wrapper was sent SIGTERM", "signal"))
            # An edge asks to stop before it answers the agent, so by now every
            # request is written; the watcher may not have read it yet.
            recorded._check_stop()
            if recorded.stopped is not None and recorded.restart is None \
                    and not recorded.person_stopped:
                outcome = "blocked"
        finally:
            recorded.finish(outcome, returned)
    stop = recorded.person_stop or {}
    link: dict[str, Any] = {k: stop[k] for k in ("nonce", "signed") if k in stop}
    if "rerun" in stop:
        link["rules"] = stop["rerun"]
    return RunResult(exit_code=exit_code, directory=recorded.directory, bundle=recorded.bundle,
                     report=recorded.report, notes=recorded.notes,
                     run_id=getattr(recorded, "run_id", None), restart=recorded.restart,
                     rerun_link=link if recorded.restart is not None else None)


@contextlib.contextmanager
def recorded_run(
    contract: dict[str, Any] | str | os.PathLike[str],
    requester_key: Ed25519PrivateKey | str | os.PathLike[str],
    *,
    runs_dir: str | os.PathLike[str] = "agentrust-runs",
    model_upstream: str | Iterable[str] | Mapping[str, str] | None = None,
    cmcp_config: str | os.PathLike[str] | None = None,
    keep_content: bool = True,
    task: str | None = None,
    name: str | None = None,
) -> Iterator[RecordedRun]:
    """Record the code inside the block, in this process, as one run::

        with recorded_run("task.json", "requester.pem",
                          model_upstream="https://api.anthropic.com") as run:
            client = anthropic.Anthropic()   # created inside: it reads ANTHROPIC_BASE_URL
            ...
        run.report, run.bundle

    *contract* is the template (a dict or a JSON file) and *requester_key* the
    requester's Ed25519 key (or a PEM file). Inside the block this process's
    environment points SDK clients at the run's edges (``run.env``); the earlier
    values are restored on leaving. Clients created before the block do not see
    it: pass them ``run.env``'s base URLs instead. The run ends completed if the
    block returns, killed on KeyboardInterrupt, and failed on any other
    exception, which is raised as usual. *task* and *name* as for RecordedRun.
    """
    template = (
        contract if isinstance(contract, dict)
        else json.loads(pathlib.Path(contract).read_text(encoding="utf-8"))
    )
    requester = (
        requester_key if isinstance(requester_key, Ed25519PrivateKey)
        else load_key(pathlib.Path(requester_key).read_text(encoding="utf-8"))
    )
    recorded = RecordedRun(
        template, requester, runs_dir=pathlib.Path(runs_dir), model_upstream=model_upstream,
        cmcp_config=pathlib.Path(cmcp_config) if cmcp_config is not None else None,
        keep_content=keep_content,
        task=task, name=name,
    )
    recorded.start()
    saved = {name: os.environ.get(name) for name in recorded.env}
    os.environ.update(recorded.env)
    outcome = "failed"
    try:
        yield recorded
        outcome = "completed"
    except KeyboardInterrupt:
        outcome = "killed"
        raise
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        recorded.finish(outcome)


def _upstreams(value: str | Iterable[str] | Mapping[str, str] | None) -> dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, str):
        value = [value]
    elif isinstance(value, Mapping):
        value = [url if name == DEFAULT else f"{name}={url}" for name, url in value.items()]
    try:
        return parse_upstreams(value)
    except ValueError as exc:
        raise RunError(str(exc)) from exc


def _in_terminal_foreground() -> bool:
    """True when this process group owns the terminal, so a Ctrl-C there already
    reaches the agent, which shares the group."""
    try:
        return os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
    except (OSError, ValueError):
        return False


def _how(code: int) -> dict[str, Any]:
    """A process's return code as run_end and edge_stopped give it: exit_code, or,
    for a negative code (a signal ended it), exit_signal by name."""
    if code < 0:
        try:
            return {"exit_signal": signal.Signals(-code).name}
        except ValueError:
            return {"exit_signal": f"SIG{-code}"}
    return {"exit_code": min(code, 255)}


def _how_text(code: int) -> str:
    how = _how(code)
    return f"exit {how['exit_code']}" if "exit_code" in how else f"killed by {how['exit_signal']}"


def _run_agent(
    command: list[str], env: dict[str, str],
    started: Callable[[subprocess.Popen[bytes]], None] | None = None,
    pass_fds: Sequence[int] = (),
    wait: Callable[[], int] | None = None,
    on_stop: Callable[[], None] | None = None,
) -> tuple[int, str, int | None]:
    """Run the agent, passing SIGTERM, and SIGINT not sent through the terminal,
    on to it; *on_stop* is called on SIGTERM first, as the run is then stopped.
    Returns its exit code (128 + signal when a signal ended it), the run's outcome
    (killed if a signal ended it or the wrapper was told to stop, otherwise
    completed or failed by its exit code), and the process's own return
    code (negative for a signal; None if it never started), for run_end.

    A Ctrl-C at the terminal reaches the agent directly. Passing it on as well
    would deliver it twice, which an interactive agent reads as "quit" rather
    than "interrupt this turn"; and an agent that handles it and carries on has
    not been killed. *pass_fds* stay open in the process started; *wait*, when
    given, says when the agent has ended in place of that process's own end (the
    watch launcher outlives it)."""
    try:
        agent = subprocess.Popen(command, env=env, pass_fds=pass_fds)
    except OSError as exc:
        logger.error("could not start the agent: %s", exc)
        return 127, "failed", None
    if started is not None:
        started(agent)
    interrupted: list[int] = []

    def forward(signum: int, _frame: FrameType | None) -> None:
        interrupted.append(signum)
        if signum == signal.SIGTERM and on_stop is not None:
            on_stop()
        if signum == signal.SIGINT and _in_terminal_foreground():
            return
        with contextlib.suppress(ProcessLookupError):
            agent.send_signal(signum)

    previous = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = wait() if wait is not None else agent.wait()
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)
    if code < 0:
        return 128 - code, "killed", code
    if signal.SIGTERM in interrupted:
        return code if code else 128 + signal.SIGTERM, "killed", code
    return code, "completed" if code == 0 else "failed", code


def _start_model_gateway(
    edge: Edge, upstreams: dict[str, str], directory: pathlib.Path, *, approvals: bool = False,
    limits: Mapping[str, int] | None = None, honeytokens: Honeytokens | None = None,
) -> None:
    port = _free_port()
    edge.url = f"http://127.0.0.1:{port}"
    assert edge.settings is not None
    handed, fd = _handed(edge.settings)
    fds = [fd]
    planted: tuple[str, ...] = ()
    if honeytokens is not None:  # their values over a pipe, never in a file
        given, honey_fd = _handed(honeytokens.handed())
        fds.append(honey_fd)
        planted = ("--honeytokens", given)
    flags = [
        part for name, url in upstreams.items()
        for part in ("--upstream", url if name == DEFAULT else f"{name}={url}")
    ]
    edge.process = _spawn(edge.name, directory, [
        sys.executable, "-m", "agentrust_runtime.model_gateway",
        "--run-file", handed, *flags, "--port", str(port),
        "--asks", str(directory / asks.ASKS),
        *(("--approvals", str(directory / APPROVALS_RULES)) if approvals else ()),
        *(part for limit in ("max_input_tokens", "max_output_tokens") if limit in (limits or {})
          for part in (f"--{limit.replace('_', '-')}", str((limits or {})[limit]))),
        *planted,
    ], pass_fds=tuple(fds))
    _wait_until(edge, lambda: _accepts(port))


def _start_delegation(edge: Edge, directory: pathlib.Path, delegate_settings: str) -> None:
    port = _free_port()
    edge.url = f"http://127.0.0.1:{port}"
    assert edge.settings is not None
    handed, fd = _handed(edge.settings)
    delegated, delegate_fd = _handed(delegate_settings)
    edge.process = _spawn(edge.name, directory, [
        sys.executable, "-m", "agentrust_runtime.delegation",
        "--run-file", handed, "--delegate-file", delegated, "--port", str(port),
    ], pass_fds=(fd, delegate_fd))
    _wait_until(edge, lambda: _accepts(port))


def _start_cmcp(
    edge: Edge, config: pathlib.Path, directory: pathlib.Path, env: Mapping[str, str],
    *, approvals: bool = False, max_steps: int | None = None,
    max_spend: Mapping[str, Any] | None = None,
    approvers: Sequence[Mapping[str, Any]] = (),
) -> None:
    import yaml

    try:
        settings = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise RunError(f"cannot read the cMCP config: {exc}") from exc
    if not isinstance(settings, dict):
        raise RunError("the cMCP config must be a mapping")
    port = _free_port()
    edge.url = f"http://127.0.0.1:{port}"
    assert edge.settings is not None
    handed, fd = _handed(edge.settings)
    settings["listen_addr"] = f"127.0.0.1:{port}"
    # Every run: where a person revokes and restores cMCP's tools and exceptions.
    settings["behavior_trace"] = {"run_file": handed,
                                  "asks": str(directory / asks.ASKS)}
    if max_steps is not None:  # cMCP refuses the first call past the contract's limit
        settings["behavior_trace"]["max_steps"] = max_steps
    if approvers:  # a person's change of a tool or exception counts only signed by one
        settings["behavior_trace"]["approvers"] = [dict(a) for a in approvers]
    # Every call cMCP forwards carries a Commit Guard permit, with the contract's
    # spending cap; a service with a guard holds to it, the others ignore it.
    settings["behavior_trace"]["commit_guard"] = (
        {"budget": dict(max_spend)} if max_spend is not None else {})
    # The run's contract limits its calls; cMCP's own cap per session stays only
    # where the config sets one.
    settings.setdefault("max_tool_calls_per_session", None)
    if approvals:
        # cMCP refuses, before it runs, a call no approval covers.
        settings["behavior_trace"]["approvals"] = {"rules": str(directory / APPROVALS_RULES),
                                                   "asks": str(directory / asks.ASKS)}
    # cMCP's own audit chain for this run, in the run directory: each entry is on
    # disk (SQLite, synchronous) when recorded, so the dashboard shows it live and
    # a crash keeps everything already written.
    settings["audit_db_path"] = str(directory / CMCP_AUDIT)
    derived = directory / "cmcp-config.yaml"
    _write(derived, yaml.safe_dump(settings, sort_keys=True), 0o600)
    _keep_cmcp_inputs(settings, config.resolve().parent, directory)
    # cMCP resolves relative paths in its config from its working directory.
    edge.process = _spawn(edge.name, directory, [
        sys.executable, "-c", "from cmcp_runtime.cli import main; main()",
        "start", "--config", str(derived),
    ], cwd=config.resolve().parent, env={
        # When the run ends, a call still running gets this long to finish with
        # its real outcome; then cMCP cancels it and records it as unknown. Well
        # within _STOP_TIMEOUT, so cMCP is never killed with calls unrecorded.
        "CMCP_SESSION_CLOSE_DRAIN_SECONDS": str(CMCP_DRAIN_SECONDS), **os.environ, **env},
        pass_fds=(fd,))
    _wait_until(edge, lambda: _healthy(f"{edge.url}/health"))


#: Kept copies are bounded: a policy bundle or catalog larger than this is not kept.
KEEP_MAX_BYTES = 16 * 1024 * 1024


def _keep_cmcp_inputs(
    settings: dict[str, Any], base: pathlib.Path, directory: pathlib.Path
) -> None:
    """Copy the policy bundle, the tool catalog and the Agent Manifest (with its
    trust anchor) cMCP is about to load into the run directory (``policies/``,
    ``catalog.json``, ``agent-manifest``, ``agent-manifest-trust-anchor.json``),
    so the dashboard can show them. cMCP states the bundle's hash in its signed heartbeats; the page
    recomputes it from this copy and shows the policies only if they match.
    Regular files only, never symlinks. Defaults as cMCP's config loader has
    them. Best effort: a copy that cannot be made is logged, never fatal."""
    policy = base / str(settings.get("policy_bundle_path", "policy/"))
    catalog = base / str(settings.get("catalog_path", "catalog.json"))
    try:
        files = ([policy] if policy.is_file() else
                 sorted(p for p in policy.rglob("*") if p.is_file() and not p.is_symlink()))
        if sum(p.stat().st_size for p in files) <= KEEP_MAX_BYTES:
            kept = directory / "policies"
            kept.mkdir(mode=0o700, exist_ok=True)
            for source in files:
                relative = (source.name if policy.is_file()
                            else source.relative_to(policy).as_posix())
                target = kept / relative
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _write(target, source.read_text(encoding="utf-8"), 0o600)
        else:
            logger.warning("policy bundle over %d bytes: no copy kept", KEEP_MAX_BYTES)
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("could not keep a copy of the policy bundle: %s", exc)
    try:
        small = catalog.is_file() and catalog.stat().st_size <= KEEP_MAX_BYTES
        if small and not catalog.is_symlink():
            _write(directory / "catalog.json", catalog.read_text(encoding="utf-8"), 0o600)
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("could not keep a copy of the tool catalog: %s", exc)
    manifest = settings.get("agent_manifest")
    if isinstance(manifest, dict):
        # The manifest as bytes: a v0.2 one is a COSE envelope (CBOR), and cMCP
        # states the hash of the file's exact bytes.
        for key, name in (("path", MANIFEST), ("trust_anchor_path", MANIFEST_TRUST_ANCHOR)):
            if not manifest.get(key):
                continue
            source = base / str(manifest[key])
            try:
                if source.is_file() and not source.is_symlink() and \
                        source.stat().st_size <= KEEP_MAX_BYTES:
                    _write(directory / name, source.read_bytes(), 0o600)
            except OSError as exc:
                logger.warning("could not keep a copy of %s: %s", key, exc)


def _handed(text: str) -> tuple[str, int]:
    """*text* in a pipe the child inherits, as a path it reads once (its file
    descriptor, /dev/fd/N): an edge's settings, key and all, never on disk."""
    data = text.encode("utf-8")
    if len(data) > _HANDED_MAX:  # it must fit the pipe, written before the child reads
        raise RunError(f"an edge's settings are {len(data)} bytes, more than {_HANDED_MAX}")
    read, write = os.pipe()
    try:
        os.write(write, data)
    finally:
        os.close(write)
    return f"/dev/fd/{read}", read


#: What a pipe holds before a reader takes it (Linux and macOS: 64 KiB).
_HANDED_MAX = 60_000


def _spawn(
    name: str, directory: pathlib.Path, argv: list[str], cwd: pathlib.Path | None = None,
    env: Mapping[str, str] | None = None, pass_fds: Sequence[int] = (),
) -> subprocess.Popen[bytes]:
    log = (directory / "logs" / f"{name}.log").open("ab")
    try:
        return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, cwd=cwd,
                                start_new_session=True, env=env, pass_fds=tuple(pass_fds))
    except OSError as exc:
        raise RunError(f"cannot start {name}: {exc}") from exc
    finally:
        log.close()
        for fd in pass_fds:  # the child has its copy; ours goes
            os.close(fd)


def _wait_until(edge: Edge, ready: Any) -> None:
    deadline = time.monotonic() + _START_TIMEOUT
    assert edge.process is not None
    while not ready():
        if edge.process.poll() is not None:
            raise RunError(f"{edge.name} exited with {edge.process.returncode} while starting;"
                           f" see logs/{edge.name}.log")
        if time.monotonic() > deadline:
            raise RunError(f"{edge.name} did not start within {_START_TIMEOUT:.0f} s")
        time.sleep(0.05)


#: The ca2a edge's delegation settings (hosts, credential, holder key), 0600,
#: deleted at the end of the run with the edge keys.
DELEGATE_FILE = "ca2a-delegate.json"
#: The agents a run may hand tasks to, by name only (the dashboard shows them).
PEERS_FILE = "ca2a-peers.json"
MANIFEST = "agent-manifest"
MANIFEST_TRUST_ANCHOR = "agent-manifest-trust-anchor.json"
CMCP_AUDIT = "cmcp-audit.db"
CMCP_CLAIM = "cmcp-trace-claim.json"
CMCP_AUDIT_BUNDLE = "cmcp-audit-bundle.json"
#: The TPM's quote over the run's contract, when this machine's TPM is enrolled.
TPM_ATTESTATION = "attestation.json"


def _open_cmcp_session(directory: pathlib.Path) -> str | None:
    """The cMCP session still open in this run's audit database: the one whose
    session_start has no session_end."""
    import sqlite3

    try:
        db = sqlite3.connect(f"file:{directory / CMCP_AUDIT}?mode=ro", uri=True)
        try:
            rows = db.execute("SELECT session_id, entry_type FROM audit_entries "
                              "ORDER BY rowid").fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return None
    started = [sid for sid, kind in rows if kind == "session_start"]
    ended = {sid for sid, kind in rows if kind == "session_end"}
    open_ = [sid for sid in started if sid not in ended]
    return open_[-1] if open_ else None


def _close_cmcp_session(edge: Edge, directory: pathlib.Path) -> str | None:
    """Close cMCP's session before stopping it, so it writes session_end and
    signs its TRACE claim; keep the claim and the signed audit export in the run
    directory. Best effort: a note says why if not (the dashboard then shows the
    run's audit chain as never closed)."""
    session = _open_cmcp_session(directory)
    if session is None:
        return "cMCP's session could not be found in its audit database: no TRACE claim kept"
    try:
        close = urllib.request.Request(f"{edge.url}/sessions/{session}/close", method="POST",
                                       data=b"")
        with urllib.request.urlopen(close, timeout=30) as response:  # noqa: S310 - local URL
            _write(directory / CMCP_CLAIM, response.read().decode("utf-8"), 0o644)
        export = f"{edge.url}/audit/export?session_id={session}"
        with urllib.request.urlopen(export, timeout=30) as response:  # noqa: S310 - local URL
            _write(directory / CMCP_AUDIT_BUNDLE, response.read().decode("utf-8"), 0o644)
    except (urllib.error.URLError, OSError, UnicodeDecodeError) as exc:
        return f"cMCP's session could not be closed ({exc}): no TRACE claim kept"
    return None


def _stop(edge: Edge) -> str | None:
    """Stop an edge so it writes its last heartbeat. A note if it was not running."""
    assert edge.process is not None
    if edge.process.poll() is not None:
        edge.stopped_early = edge.process.returncode
        return f"{edge.name} stopped on its own (exit {edge.process.returncode}); see its log"
    edge.process.send_signal(signal.SIGTERM)
    try:
        edge.process.wait(_STOP_TIMEOUT)
    except subprocess.TimeoutExpired:
        edge.process.kill()
        edge.process.wait()
        return f"{edge.name} did not stop within {_STOP_TIMEOUT:.0f} s and was killed"
    return None


def _assemble(
    directory: pathlib.Path, contract: dict[str, Any]
) -> tuple[pathlib.Path, dict[str, Any]]:
    """bundle.json: the contract, every block written, and the run report."""
    blocks: list[Any] = []
    for path in sorted((directory / "blocks").glob("*.jsonl")):
        blocks.extend(read_jsonl(path))
    report = run_report(blocks, contract)
    bundle = {"bundle": BUNDLE, "contract": contract, "blocks": blocks, "report": report}
    try:
        bundle["attestation"] = json.loads(
            (directory / TPM_ATTESTATION).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass  # no TPM attested this run
    path = directory / "bundle.json"
    _write(path, json.dumps(bundle, indent=1) + "\n", 0o644)
    return path, report


def _run_directory(runs_dir: pathlib.Path) -> pathlib.Path:
    runs_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    directory = runs_dir / f"{stamp}-{secrets.token_hex(4)}"
    directory.mkdir(mode=0o700)
    return directory


def _write(path: pathlib.Path, text: str | bytes, mode: int) -> None:
    """Write a whole file with *mode* from the start, replacing it atomically."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(text.encode("utf-8") if isinstance(text, str) else text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def _accepts(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _healthy(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1) as response:  # noqa: S310 - local URL
            return bool(response.status == 200)
    except (urllib.error.URLError, OSError):
        return False
