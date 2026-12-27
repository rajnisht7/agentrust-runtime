"""Questions to a person about a run's actions, and their answers.

One file in the run directory, ``approvals.jsonl`` (0600), one JSON object per
line, only ever appended to:

- ``{"ask": id, "edge", "call", "index", "tool", "input", "until"}``: the model
  gateway holds action ``index`` of the model call whose block is ``call`` (a
  digest) until it is answered or ``until`` (Unix seconds) passes. ``tool`` and
  ``input`` are what the model asked for, as it asked: kept here, for the person
  deciding, and never in the record, which holds commitments only.
- ``{"answer": id, "allow": bool}``, optionally ``"remember": "action"`` (allow
  this same action again in this run) or ``"tool"`` (allow this tool again), or,
  on a denial, ``"explore": true`` (ask the model for other ways); allowing a
  hand-off to another agent, ``"handover"``: ``"all"``, ``"none"`` or
  ``"selected"`` with ``"keep"``, the items of the ask's ``handover.all`` kept
  (``"deny_limit"``, ``"explore_all"``, ``"aliases"``, ``"except:<tool>"``):
  written by the dashboard or ``agentrust approve``. A hand-off's ask carries
  ``"handover": {"all": approvals}``, what handing over all would give.
- ``{"closed": id, "allow": bool, "by": who, "approval": digest}``: the gateway
  signed its answer. ``by`` is ``local-user``, ``timeout``, ``remembered`` or
  ``shutdown``.
- ``{"granted": approval digest, "tool", "args"}``: the gateway approved an action
  (a person, or a remembered answer): the tool as the model named it and the
  commitment to its arguments, before the agent gets it. cMCP refuses a call no
  grant covers.
- ``{"ways": id, "edge", "call", "paths", "until"}``: after a person denied every
  action of model call ``call``, the model proposed other ways; each path is
  ``{"title", "plan", "tools"}`` as the model wrote it. The gateway waits for a
  choice until ``until``.
- ``{"choose": id, "path": index or null}``: a person chose a path, or none.
- An answer or a choice may carry ``"passkey"``: the person's passkey signature
  over it (a WebAuthn assertion: ``credential``, ``authenticator_data``,
  ``client_data``, ``signature``), which a run whose contract pins approvers
  requires (docs/rfcs/signed-answers.md in trace-spec).
- ``{"unsigned": id, "why": "missing" | "invalid"}``: the gateway did not take a
  person's answer or choice to *id*: it was not signed by one of the contract's
  approvers. The ask (or the ways) is open again.
- ``{"chosen": id, "path": index or null, "by": who, "choice": digest}``: the
  gateway signed the choice (``by`` as for ``closed``; null when declined).
- ``{"stop": reason, "by": edge}``: an edge asks the wrapper to stop the run.
  ``{"stop": "person", "by": "local-user"}``: a person stopped it from the
  dashboard.
- ``{"authority": "revoke" | "restore", "kind", "name"}`` (or ``"approval"``, a
  digest, for an ``allowance``): a person takes back, or gives back, what the
  agent may do (``AUTHORITY``). Each edge enforcing that kind acts on it. With
  ``"nonce"`` and ``"passkey"``: signed by the person (docs/rfcs/signed-answers.md
  in trace-spec); an edge whose run pins approvers takes only a change it can
  check, and writes ``{"unsigned_change": nonce, "edge", "why"}`` for one it
  cannot (a change without a nonce: ``"unsigned_change": null``).
- ``{"signed": change, "edge", "kind", "name" | "approval", "by", "block"}``: an
  edge signed an ``authority`` block (``revoke``, ``restore``, ``allow_once``,
  ``keep``).
- ``{"rule": line, "salt"?, "nonce"?, "passkey"?}``: a person adds a rule to
  the run while it goes on, *line* as in controls.md (restrict or prefer); the
  model gateway signs it and applies it from the next model call, writing
  ``{"rule_added": block, "line", "nonce"}``, or ``{"rule_refused": nonce,
  "why", "line"}`` for one it does not take. *salt* (base64url) is what its commitments
  are made with, so the person can sign them.
- ``{"restart": [line, ...]}``: a person re-runs it: the wrapper stops this run
  and its caller (the launcher, or ``agentrust run``) starts the agent again,
  with exactly these rules (as in controls.md, restrict or prefer) as the new
  attempt's own; none, the first attempt's rules. Its run_start names this one
  (``continues``).
- ``{"held_target": id, "commitment"}``: beside a call the watch held (an ask
  with ``"edge": "watch"``), in a run that pins a person's passkeys, the
  commitment the record makes to its target, which the person's answer signs.
- ``{"ask": id, "edge", "secret": {"in", "kinds", "content"}, "until"}``: the
  model gateway holds a request to the model that carries a real secret of
  those *kinds* (the values are not written anywhere); ``content`` is the
  record's commitment to the request, which a person's signed answer covers.
  Answered ``{"answer": id, "allow": bool}``, signed with ``"nonce"`` and
  ``"passkey"`` where the run pins approvers.
- ``{"ask": id, "edge", "authority": {"kind", "name"}, "until"}``: the agent
  needs what was revoked; the edge holds that use. Answered ``{"answer": id,
  "allow": bool}``, with ``"restore": true`` to give it back for the rest of
  the run; not allowing keeps it revoked. Signed, with ``"nonce"`` and
  ``"passkey"``; an answer the edge cannot check is ``unsigned`` as above.

In the quick tier the agent runs as the same user and could write here too; the
confined tier keeps the run directory from it.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import stat
import time
from typing import Any

ASKS = "approvals.jsonl"
#: In a run's folder when the launcher started it and restarts it on request.
RESTARTABLE = "restartable"
#: Beside the answers file: the rules a person added during the run, as the
#: model gateway signed them ({"block", "salt", "rule"}, 0600).
RULES_KEPT = "rules-added.jsonl"
#: What a person's answer may ask to remember for the rest of the run.
REMEMBER = ("action", "tool")
#: What a person may revoke during a run, and the edges that enforce each kind
#: (docs/rfcs/behavior-trace.md): each signs and holds it on its own chain.
AUTHORITY = {"model": ("model-gateway",), "allowance": ("model-gateway",),
             "exception": ("model-gateway", "cmcp"), "tool": ("cmcp",), "agent": ("ca2a",)}


def create(path: pathlib.Path) -> None:
    """Make the empty file, 0600; it must not exist yet."""
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))


def append(path: pathlib.Path, entry: dict[str, Any]) -> None:
    """Add one line. Never through a symlink, and only to a regular file."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
                 | getattr(os, "O_CLOEXEC", 0))
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        if not _regular(fd):
            raise OSError(f"{path} is not a regular file")
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read(path: pathlib.Path, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """The objects on complete lines from *offset* on, and the offset after them.
    A line still being written waits; a line that is not an object is skipped."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return [], offset
    with os.fdopen(fd, "rb") as handle:
        if not _regular(fd):
            return [], offset
        handle.seek(offset)
        data = handle.read()
    complete = data[: data.rfind(b"\n") + 1]
    entries = []
    for line in complete.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries, offset + len(complete)


def waiting(path: pathlib.Path, now: float | None = None) -> list[dict[str, Any]]:
    """The asks still open: neither answered nor closed, and not past ``until``.
    An answer the gateway did not take (not signed by an approver) leaves its ask
    open, which then says why (``"unsigned"``)."""
    entries, _ = read(path)
    now = time.time() if now is None else now
    asked: dict[str, dict[str, Any]] = {}
    answered: set[str] = set()
    closed: set[str] = set()
    refused: dict[str, str] = {}
    targets: dict[str, str] = {}
    for entry in entries:
        if isinstance(entry.get("ask"), str):
            asked[entry["ask"]] = entry
        if isinstance(entry.get("held_target"), str) and isinstance(entry.get("commitment"), str):
            targets.setdefault(entry["held_target"], entry["commitment"])
        if isinstance(entry.get("answer"), str):
            answered.add(entry["answer"])
        if isinstance(entry.get("closed"), str):
            closed.add(entry["closed"])
        if isinstance(entry.get("unsigned"), str) and entry.get("why") in ("missing", "invalid"):
            answered.discard(entry["unsigned"])
            refused[entry["unsigned"]] = entry["why"]
    return [{**e, **({"unsigned": refused[ask]} if ask in refused else {}),
             **({"commitment": targets[ask]} if ask in targets else {})}
            for ask, e in asked.items()
            if ask not in answered and ask not in closed
            and isinstance(e.get("until"), (int, float)) and e["until"] > now]


#: What a person allowing a hand-off may hand the child run of this run's approvals.
HANDOVER = ("all", "none", "selected")


def answer(path: pathlib.Path, ask: str, allow: bool, remember: str | None = None,
           explore: bool = False, handover: str | None = None,
           keep: list[str] | None = None, restore: bool = False, again: bool = False,
           passkey: dict[str, str] | None = None, nonce: str | None = None,
           input: dict[str, Any] | None = None, salt: str | None = None) -> bool:
    """Answer *ask* if it is still open. False when nothing waits for that answer.
    Allowing an action that may have happened already (``maybe_done``), it is
    retried as the same operation, which a service with a Commit Guard does at
    most once; *again*: do it again, as a new operation.
    *explore*, on a denial: ask the model for other ways. *handover*, allowing a
    hand-off: what of the approvals the child run gets; *keep* with "selected".
    *restore*, allowing a use of what was revoked: give it back for the run."""
    if remember is not None and remember not in REMEMBER:
        raise ValueError(f"remember is one of {', '.join(REMEMBER)}")
    if remember is not None and not allow:
        raise ValueError("only an allowed action can be remembered")
    if explore and allow:
        raise ValueError("only a denied action can be explored")
    if handover is not None and (handover not in HANDOVER or not allow):
        raise ValueError(f"handover is one of {', '.join(HANDOVER)}, allowing a hand-off")
    if (keep is not None) != (handover == "selected") or (keep is not None and not (
            isinstance(keep, list) and all(isinstance(k, str) for k in keep))):
        raise ValueError("keep lists what a selected handover keeps, and goes with it only")
    if restore and not allow:
        raise ValueError("only an allowed use can restore what was revoked")
    open_ = {e["ask"]: e for e in waiting(path)}
    if ask not in open_:
        return False
    if restore and "authority" not in open_[ask]:
        raise ValueError("only a use of what was revoked can be restored")
    if again and (not allow or "maybe_done" not in open_[ask]):
        raise ValueError("only an allowed action that may have happened already is done again")
    entry: dict[str, Any] = {"answer": ask, "allow": allow}
    if remember is not None:
        entry["remember"] = remember
    if explore:
        entry["explore"] = True
    if handover is not None:
        entry["handover"] = handover
    if keep is not None:
        entry["keep"] = keep
    if restore:
        entry["restore"] = True
    if again:
        entry["again"] = True
    # A question: the agent's (person.ask) or a tool's through cMCP (elicitation).
    question = "question" in open_[ask]
    if input is not None and (not allow or not question):
        raise ValueError("an input answers a question the agent or a tool asked, allowing it")
    if nonce is not None and (passkey is None or not (
            "authority" in open_[ask] or open_[ask].get("edge") == "watch" or question
            or "secret" in open_[ask])):
        raise ValueError("a nonce goes with a signed answer to a held use of what was revoked, "
                         "to a call the watch held, to a question, or to a held secret")
    if passkey is not None:
        entry["passkey"] = _passkey(passkey)
    if nonce is not None:
        entry["nonce"] = _nonce(nonce)
    if input is not None:
        if not isinstance(input, dict) or len(json.dumps(input)) > 16384:
            raise ValueError("an input is an object of the fields asked for")
        entry["input"] = input
        if salt is not None:
            if not isinstance(salt, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,86}", salt):
                raise ValueError("a salt is 16 to 64 bytes, base64url")
            entry["salt"] = salt
    elif salt is not None:
        raise ValueError("a salt goes with an input")
    append(path, entry)
    return True


_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")


def _nonce(given: Any) -> str:
    """*given*, if it has the shape of a change's nonce; else ValueError."""
    if not (isinstance(given, str) and _NONCE.fullmatch(given)):
        raise ValueError("a nonce is 16 to 64 base64url characters")
    return given


#: A passkey signature's members, and the longest each may be (as the block schema).
_PASSKEY = {"credential": 1366, "authenticator_data": 4096, "client_data": 8192,
            "signature": 1024}


def _passkey(given: Any) -> dict[str, str]:
    """*given*, if it has the shape of a passkey signature; else ValueError.
    The model gateway checks the signature itself."""
    if not (isinstance(given, dict) and set(given) == set(_PASSKEY) and all(
            isinstance(given[k], str) and 0 < len(given[k]) <= n
            and given[k].replace("-", "").replace("_", "").isalnum() and given[k].isascii()
            for k, n in _PASSKEY.items())):
        raise ValueError("a passkey signature is {credential, authenticator_data, client_data, "
                         "signature}, each base64url")
    return {k: given[k] for k in _PASSKEY}


def add_rule(path: pathlib.Path, line: str, salt: str | None = None, nonce: str | None = None,
             passkey: dict[str, str] | None = None) -> None:
    """A person adds a rule to the run while it goes on (the model gateway checks
    and applies it): *line* as in controls.md; *salt*, base64url, for its
    commitments; with *nonce* and *passkey*, signed."""
    if not isinstance(line, str) or not line.strip() or len(line) > 1024 or "\n" in line:
        raise ValueError("a rule is one line of at most 1024 characters")
    if salt is not None and not (isinstance(salt, str)
                                 and re.fullmatch(r"[A-Za-z0-9_-]{22,88}", salt)):
        raise ValueError("a salt is 16 to 64 bytes, base64url")
    if (nonce is None) != (passkey is None):
        raise ValueError("a signed rule has both a nonce and a passkey signature")
    append(path, {"rule": line.strip(), **({"salt": salt} if salt is not None else {}),
                  **({"nonce": _nonce(nonce), "passkey": _passkey(passkey)}
                     if nonce is not None else {})})


def rule_results(path: pathlib.Path) -> list[dict[str, Any]]:
    """What became of each rule a person added during the run, in order:
    ``{"line", "nonce", "added": block digest or None, "why": reason or None}``."""
    entries, _ = read(path)
    out: list[dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry.get("rule_added"), str):
            out.append({"line": entry.get("line"), "nonce": entry.get("nonce"),
                        "added": entry["rule_added"], "why": None})
        elif "rule_refused" in entry and isinstance(entry.get("why"), str):
            out.append({"line": entry.get("line"), "nonce": entry.get("rule_refused"),
                        "added": None, "why": entry["why"]})
    return out[-50:]


def change(path: pathlib.Path, how: str, kind: str, name: str | None = None,
           approval: str | None = None, nonce: str | None = None,
           passkey: dict[str, str] | None = None) -> None:
    """A person revokes (*how* ``revoke``) or restores what the agent may do: a
    *kind* of ``AUTHORITY`` named *name*, or for an ``allowance`` the *approval*
    (digest) that allowed it for the run; with *nonce* and *passkey*, signed."""
    if (nonce is None) != (passkey is None):
        raise ValueError("a signed change has both a nonce and a passkey signature")
    if how not in ("revoke", "restore"):
        raise ValueError("revoke or restore")
    if kind not in AUTHORITY:
        raise ValueError(f"kind is one of {', '.join(AUTHORITY)}")
    given = approval if kind == "allowance" else name
    other = name if kind == "allowance" else approval
    if not isinstance(given, str) or not given or other is not None:
        raise ValueError("an allowance names its approval; any other kind, its name")
    append(path, {"authority": how, "kind": kind,
                  **({"approval": approval} if kind == "allowance" else {"name": name}),
                  **({"nonce": _nonce(nonce), "passkey": _passkey(passkey)}
                     if nonce is not None else {})})


def revoked(path: pathlib.Path) -> dict[str, list[dict[str, str]]]:
    """What each edge has revoked now, as signed: edge -> [{"kind", "name" or
    "approval"}], in the order revoked."""
    entries, _ = read(path)
    now: dict[str, dict[tuple[str, str], dict[str, str]]] = {}
    for entry in entries:
        how, edge, kind = entry.get("signed"), entry.get("edge"), entry.get("kind")
        key = entry.get("approval") if kind == "allowance" else entry.get("name")
        if not (isinstance(edge, str) and isinstance(kind, str) and isinstance(key, str)):
            continue
        held = now.setdefault(edge, {})
        if how == "revoke":
            held[(kind, key)] = {"kind": kind,
                                 ("approval" if kind == "allowance" else "name"): key}
        elif how == "restore":
            held.pop((kind, key), None)
    return {edge: list(held.values()) for edge, held in now.items() if held}

def ways(path: pathlib.Path, now: float | None = None) -> list[dict[str, Any]]:
    """The lists of ways still waiting for a choice."""
    entries, _ = read(path)
    now = time.time() if now is None else now
    listed: dict[str, dict[str, Any]] = {}
    picked: set[str] = set()
    chosen: set[str] = set()
    refused: dict[str, str] = {}
    for entry in entries:
        if isinstance(entry.get("ways"), str):
            listed[entry["ways"]] = entry
        if isinstance(entry.get("choose"), str):
            picked.add(entry["choose"])
        if isinstance(entry.get("chosen"), str):
            chosen.add(entry["chosen"])
        if isinstance(entry.get("unsigned"), str) and entry.get("why") in ("missing", "invalid"):
            picked.discard(entry["unsigned"])
            refused[entry["unsigned"]] = entry["why"]
    return [{**e, **({"unsigned": refused[w]} if w in refused else {})}
            for w, e in listed.items()
            if w not in picked and w not in chosen
            and isinstance(e.get("until"), (int, float)) and e["until"] > now]


def choose(path: pathlib.Path, ways_id: str, index: int | None,
           passkey: dict[str, str] | None = None) -> bool:
    """Choose path *index* of the ways *ways_id*, or none (*passkey*: the
    person's signature over the choice). False when nothing waits for that
    choice; ValueError for a path the list does not hold."""
    open_ = {e["ways"]: e for e in ways(path)}
    if ways_id not in open_:
        return False
    if index is not None and (isinstance(index, bool) or not isinstance(index, int)
                              or not 0 <= index < len(open_[ways_id]["paths"])):
        raise ValueError("no such path")
    entry: dict[str, Any] = {"choose": ways_id, "path": index}
    if passkey is not None:
        entry["passkey"] = _passkey(passkey)
    append(path, entry)
    return True


def _regular(fd: int) -> bool:
    return stat.S_ISREG(os.fstat(fd).st_mode)


def _unsigned_request(path: pathlib.Path, body: dict[str, Any]
                      ) -> tuple[int, dict[str, Any]] | None:
    """A refusal for a stop or re-run that the run's approvers did not sign (the
    wrapper checks again before it acts), or None."""
    from agentrust_runtime import signed_changes

    run_id, approvers = signed_changes.run_signing(path.parent)
    entry = dict(body)
    if isinstance(entry.get("restart"), list):
        entry["restart"] = [r.strip() for r in entry["restart"] if isinstance(r, str)]
    _, why = signed_changes.request(run_id, approvers, entry)
    if why is None:
        return None
    return 403, {"error": "not taken: this run takes a stop or re-run only signed with your "
                          f"passkey ({why})", "unsigned": why}


def takes_rules(directory: pathlib.Path) -> bool:
    """Whether the run in *directory* had a model gateway, which enforces a run's
    own rules: only then may it be re-run with new ones."""
    try:
        keys = json.loads((directory / "contract.json").read_text(encoding="utf-8")).get(
            "edge_keys", {})
    except (OSError, ValueError, AttributeError):
        return False
    return isinstance(keys, dict) and "model-gateway" in keys


def reply(path: pathlib.Path, body: Any) -> tuple[int, dict[str, Any]]:
    """Take a person's reply from a page or a relay, as (HTTP status, JSON body):
    ``{"id", "allow"}``, optionally ``"remember": "action"`` or ``"tool"``
    (allowing) or ``"explore": true`` (denying), or ``"restore": true``
    (allowing a held use of what was revoked), or ``"again": true`` (allowing,
    as a new operation, an action that may have happened already), answers a
    held action;
    ``{"ways", "path"}`` (a path's number, or null for none) chooses a way;
    ``{"authority": "revoke" | "restore", "kind", "name" | "approval"}``
    revokes or restores what the agent may do."""
    if isinstance(body, dict) and body.get("stop") == "person":
        if not set(body) <= {"stop", "nonce", "passkey"}:
            return 400, {"error": 'send {"stop": "person"}, and optionally "nonce", "passkey"'}
        if (no := _unsigned_request(path, body)) is not None:
            return no
        try:
            append(path, {"stop": "person", "by": "local-user",
                          **{k: body[k] for k in ("nonce", "passkey") if k in body}})
        except OSError:
            return 500, {"error": "the stop could not be written"}
        return 200, {"stop": "person"}
    if isinstance(body, dict) and "restart" in body:
        rules = body["restart"]
        if (not set(body) <= {"restart", "salt", "nonce", "passkey"} or not isinstance(rules, list)
                or len(rules) > 32
                or not all(isinstance(r, str) and len(r) <= 1024 for r in rules)):
            return 400, {"error": 'send {"restart": [up to 32 rule lines]} (none: the first '
                                  "attempt's rules)"}
        if not (path.parent / RESTARTABLE).exists():
            return 409, {"error": "this run cannot be re-run from here: only a live run "
                                  "`agentrust <agent>` or `agentrust run` started is"}
        if rules and not takes_rules(path.parent):
            return 409, {"error": "this run has no model gateway, which enforces a run's rules: "
                                  "re-run it with the first attempt's rules"}
        try:
            from agentrust_runtime import controls

            controls.with_run(controls.Controls(), rules)  # each must be a rule the run takes
        except ValueError as exc:
            return 400, {"error": str(exc)}
        if (no := _unsigned_request(path, body)) is not None:
            return no
        try:
            append(path, {"restart": [r.strip() for r in rules],
                          **{k: body[k] for k in ("salt", "nonce", "passkey") if k in body}})
        except OSError:
            return 500, {"error": "the restart could not be written"}
        return 200, {"restart": len(rules)}
    if isinstance(body, dict) and "rule" in body:
        if not set(body) <= {"rule", "salt", "nonce", "passkey"}:
            return 400, {"error": 'send {"rule": a controls.md rule line, and optionally "salt", '
                                  '"nonce", "passkey"}'}
        try:
            add_rule(path, body["rule"], body.get("salt"), body.get("nonce"), body.get("passkey"))
        except ValueError as exc:
            return 400, {"error": str(exc)}
        except OSError:
            return 500, {"error": "the rule could not be written"}
        return 200, {"rule": body["rule"]}
    if isinstance(body, dict) and "authority" in body:
        if not set(body) <= {"authority", "kind", "name", "approval", "nonce",
                             "passkey"} or not all(
                isinstance(body.get(k), str) for k in ("authority", "kind")):
            return 400, {"error": 'send {"authority": "revoke" or "restore", "kind": text, '
                                  '"name": text} (an allowance: "approval": its digest)'}
        try:
            change(path, body["authority"], body["kind"], body.get("name"),
                   body.get("approval"), body.get("nonce"), body.get("passkey"))
        except ValueError as exc:
            return 400, {"error": str(exc)}
        except OSError:
            return 500, {"error": "the change could not be written"}
        return 200, {body["authority"]: body.get("name") or body.get("approval")}
    if isinstance(body, dict) and {"ways", "path"} <= set(body) <= {"ways", "path", "passkey"}:
        index = body["path"]
        if not isinstance(body["ways"], str) or not (index is None or (
                isinstance(index, int) and not isinstance(index, bool))):
            return 400, {"error": 'send {"ways": text, "path": a number or null}'}
        try:
            done = choose(path, body["ways"], index, body.get("passkey"))
        except ValueError as exc:
            return 400, {"error": str(exc) if "passkey" in str(exc) else "no such way"}
        except OSError:
            return 500, {"error": "the choice could not be written"}
        return (200, {"chosen": body["ways"]}) if done else (
            409, {"error": "nothing is waiting for that choice"})
    if (not isinstance(body, dict)
            or not {"id", "allow"} <= set(body) <= {"id", "allow", "remember", "explore",
                                                    "handover", "keep", "restore", "again",
                                                    "passkey", "nonce", "input", "salt"}
            or body.get("restore") not in (None, True)
            or body.get("again") not in (None, True)
            or not isinstance(body["id"], str) or not isinstance(body["allow"], bool)
            or body.get("remember") not in (None, *REMEMBER)
            or (body.get("remember") is not None and not body["allow"])
            or body.get("explore") not in (None, True)
            or (body.get("explore") is True and body["allow"])):
        return 400, {"error": 'send {"id": text, "allow": true or false} and, to allow again, '
                              '"remember": "action" or "tool", or, denying, "explore": true'}
    try:
        done = answer(path, body["id"], body["allow"], body.get("remember"),
                      explore=body.get("explore") is True, handover=body.get("handover"),
                      keep=body.get("keep"), restore=body.get("restore") is True,
                      again=body.get("again") is True, passkey=body.get("passkey"),
                      nonce=body.get("nonce"), input=body.get("input"),
                      salt=body.get("salt"))
    except ValueError as exc:
        return 400, {"error": str(exc)}
    except OSError:
        return 500, {"error": "the answer could not be written"}
    return (200, {"answered": body["id"]}) if done else (
        409, {"error": "nothing is waiting for that answer"})
