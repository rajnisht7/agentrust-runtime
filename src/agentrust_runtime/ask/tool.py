"""The ``person.ask`` tool: an MCP stdio server for cMCP's catalog, through which
an agent asks the person running it a question and waits for the answer, given
in the dashboard (a form of the fields it asked for).

It signs nothing itself: cMCP records the call (the question) and its result
(the answer, or that none came), as for any tool. The question goes into the
run's answers file (``AGENTRUST_RUN_DIR``, which the wrapper gives cMCP); the
dashboard writes the answer there. In a run that pins the person's passkeys, an
answer counts only signed by one of them, over the question and a commitment
to exactly what it answers (trace-spec docs/rfcs/signed-answers.md, ``input``);
one that is not is said in the file and the question stays open. Outside a run
it still lists the tool and answers every call that no one can be asked.

    servers:
      - name: Person
        command: agentrust-ask-tool
        measure_target: /path/to/agentrust_runtime/ask/tool.py
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import secrets
import sys
import time
from typing import Any

#: The tool's name, as cMCP carries it.
NAME = "person.ask"
#: How long a question waits for the person by default (AGENTRUST_ASK_SECONDS).
WAIT_SECONDS = 300
_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
TYPES = ("text", "number", "yes_no", "choice")
TOOL = {
    "name": NAME,
    "description": "Ask the person running you a question, and wait for their answer (they "
                   "answer in AgenTrust's dashboard). Name the fields you need, each with a "
                   "type, for example a city as text and the number of nights as a number.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "question": {"type": "string", "description": "What to ask, in full"},
            "fields": {
                "type": "array", "maxItems": 12,
                "description": "The answers you need (none: one free text answer)",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "description": "letters, digits and _"},
                        "type": {"enum": list(TYPES)},
                        "label": {"type": "string"},
                        "options": {"type": "array", "items": {"type": "string"},
                                    "description": "for a choice"},
                    },
                    "required": ["name", "type"],
                },
            },
        },
        "required": ["question"],
        "additionalProperties": False,
    },
}


def fields_of(arguments: Any) -> tuple[str, list[dict[str, Any]]] | str:
    """The question and its fields, checked; or what is wrong with them."""
    if not isinstance(arguments, dict) or not isinstance(arguments.get("question"), str):
        return 'give "question"'
    question = arguments["question"].strip()
    if not question or len(question) > 2000:
        return "a question is 1 to 2000 characters"
    given = arguments.get("fields") or [{"name": "answer", "type": "text"}]
    if not isinstance(given, list) or not 1 <= len(given) <= 12:
        return "give 1 to 12 fields"
    fields: list[dict[str, Any]] = []
    for field in given:
        if not isinstance(field, dict) or not _FIELD.fullmatch(str(field.get("name", ""))) \
                or field.get("type") not in TYPES:
            return "each field needs a name (letters, digits, _) and a type: " + ", ".join(TYPES)
        if any(f["name"] == field["name"] for f in fields):
            return f"the field {field['name']} is named twice"
        options = field.get("options")
        if field["type"] == "choice" and not (
                isinstance(options, list) and 1 <= len(options) <= 20
                and all(isinstance(o, str) and 0 < len(o) <= 200 for o in options)):
            return f"the choice {field['name']} needs 1 to 20 options"
        label = field.get("label")
        fields.append({"name": field["name"], "type": field["type"],
                       **({"label": label[:200]} if isinstance(label, str) and label else {}),
                       **({"options": list(options or [])} if field["type"] == "choice" else {})})
    return question, fields


def checked_input(fields: list[dict[str, Any]], given: Any) -> dict[str, Any] | None:
    """*given*, if it answers every field with a value of its type; else None."""
    if not isinstance(given, dict) or set(given) != {f["name"] for f in fields}:
        return None
    for field in fields:
        value = given[field["name"]]
        if field["type"] == "text" and not (isinstance(value, str) and len(value) <= 4000):
            return None
        if field["type"] == "number" and (isinstance(value, bool)
                                          or not isinstance(value, (int, float))):
            return None
        if field["type"] == "yes_no" and not isinstance(value, bool):
            return None
        if field["type"] == "choice" and value not in field["options"]:
            return None
    return dict(given)


def _committed(given: dict[str, Any], salt: Any) -> str | None:
    """The commitment a signed answer covers: over the salt the person's page
    sent with it (base64url, 16 to 64 bytes) then the answer; None without one."""
    import base64
    import binascii

    from agentrust_trace.answers import input_commitment

    if not isinstance(salt, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,86}", salt):
        return None
    try:
        return input_commitment(given, base64.urlsafe_b64decode(salt + "=" * (-len(salt) % 4)))
    except (binascii.Error, ValueError):
        return None


def _run(directory: pathlib.Path) -> tuple[str, list[dict[str, Any]]]:
    """The run's id (its run_start's digest) and the passkeys it pins (none: answers
    need no signature)."""
    from agentrust_trace.behavior import block_digest

    with (directory / "blocks" / "wrapper.jsonl").open(encoding="utf-8") as handle:
        start = json.loads(handle.readline())
    try:
        rules = json.loads((directory / "approvals-rules.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        rules = {}
    approvers = rules.get("approvers", []) if isinstance(rules, dict) else []
    return block_digest(start), [a for a in approvers if isinstance(a, dict)]


def ask(arguments: Any, *, wait: float | None = None, poll: float = 0.2) -> tuple[bool, str]:
    """Ask the person; (answered, the text the agent gets)."""
    from agentrust_runtime import asks

    found = fields_of(arguments)
    if isinstance(found, str):
        return False, found
    question, fields = found
    where = os.environ.get("AGENTRUST_RUN_DIR")
    if not where or not (pathlib.Path(where) / asks.ASKS).exists():
        return False, "no one can be asked: this tool runs outside an AgenTrust run"
    directory = pathlib.Path(where)
    path = directory / asks.ASKS
    run_id, approvers = _run(directory)
    seconds = wait if wait is not None else float(os.environ.get("AGENTRUST_ASK_SECONDS",
                                                                 WAIT_SECONDS))
    ask_id = secrets.token_hex(8)
    until = time.time() + seconds
    asks.append(path, {"ask": ask_id, "edge": "person", "call": None, "index": None,
                       "tool": NAME, "question": question, "fields": fields,
                       "until": round(until, 3)})
    offset = 0
    while time.time() < until:
        entries, offset = asks.read(path, offset)
        for entry in entries:
            if entry.get("answer") != ask_id or not isinstance(entry.get("allow"), bool):
                continue
            if not entry["allow"]:
                asks.append(path, {"closed": ask_id, "allow": False, "by": "local-user"})
                return False, "The person running you declined to answer."
            given = checked_input(fields, entry.get("input"))
            if given is None:
                asks.append(path, {"unsigned": ask_id, "why": "invalid", "edge": "person"})
                continue
            if approvers:
                from agentrust_trace.answers import check_signed

                nonce = entry.get("nonce")
                committed = _committed(given, entry.get("salt"))
                body = {"ask": ask_id, "input": committed, "nonce": nonce,
                        **({"signed": entry["passkey"]}
                           if isinstance(entry.get("passkey"), dict) else {})}
                why = ("missing" if "signed" not in body
                       else "invalid" if not isinstance(nonce, str) or committed is None
                       else check_signed({"run_id": run_id, "kind": "input", "body": body},
                                         approvers))
                if why is not None:
                    asks.append(path, {"unsigned": ask_id, "why": why, "edge": "person"})
                    continue
            asks.append(path, {"closed": ask_id, "allow": True, "by": "local-user"})
            return True, json.dumps({"answer": given, "from": "the person running you"},
                                    ensure_ascii=False)
        time.sleep(poll)
    asks.append(path, {"closed": ask_id, "allow": False, "by": "timeout"})
    return False, f"No one answered in time ({round(seconds)} s); go on without it, or stop."


def handle(message: dict[str, Any]) -> dict[str, Any] | None:
    """The reply to one JSON-RPC message, or None for a notification."""
    if "id" not in message:
        return None
    id_, method, params = message["id"], message.get("method"), message.get("params") or {}
    if method == "initialize":
        result: Any = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                       "serverInfo": {"name": "agentrust-ask", "version": "0.1.0"}}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call" and isinstance(params, dict):
        if params.get("name") != NAME:
            return {"jsonrpc": "2.0", "id": id_,
                    "error": {"code": -32602, "message": f"unknown tool {params.get('name')!r}"}}
        ok, text = ask(params.get("arguments"))
        result = {"content": [{"type": "text", "text": text}], "isError": not ok}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": id_,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def main() -> int:
    for line in sys.stdin:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict):
            continue
        reply = handle(message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
