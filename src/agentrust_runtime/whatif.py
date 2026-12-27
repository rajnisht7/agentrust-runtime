"""What-if replay: which steps of a recorded run a set of rules (controls.md)
would have refused, checked with the code that enforces them (the model
gateway's for actions, models and hand-offs; the watch's for files, hosts and
programs), so a replay never disagrees with a real run.

Names are in the record; commands, files, hosts and programs only in what the
run kept, and a kept value is used only when it matches its commitment under
the run's key. A step whose value was not kept is counted as not checked. A
replay shows what would have been refused, never what the agent would have
done instead; preferences are left out (advice to the model, whose effect no
replay can tell).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import pathlib
from collections.abc import Mapping, Sequence
from typing import Any

from agentrust_trace.behavior import block_digest

from agentrust_runtime import controls as controls_file
from agentrust_runtime.model_gateway.restrict import Restriction, action_rule, named
from agentrust_runtime.watch_launcher import _broken


def kept_values(directory: pathlib.Path) -> dict[str, bytes]:
    """What the run kept, by commitment: only items that match their commitment
    under the run's key (anything else could say anything)."""
    try:
        raw = (directory / "commitment.key").read_text(encoding="utf-8").strip()
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (OSError, ValueError, binascii.Error):
        return {}
    found: dict[str, bytes] = {}
    try:
        files = sorted((directory / "content").glob("*.jsonl"))
    except OSError:
        return {}
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        for line in lines:
            try:
                item = json.loads(line)
                text = item["data"]  # unpadded base64url, as trace-spec's ContentLog keeps it
                data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
            except (ValueError, KeyError, TypeError, binascii.Error):
                continue
            commitment = item.get("commitment")
            mac = "hmac-sha256:" + hmac.new(key, data, hashlib.sha256).hexdigest()
            if isinstance(commitment, str) and hmac.compare_digest(commitment, mac):
                found[commitment] = data
    return found


def _text(kept: Mapping[str, bytes], commitment: Any) -> str | None:
    data = kept.get(commitment) if isinstance(commitment, str) else None
    return data.decode("utf-8", "surrogateescape") if data is not None else None


def _args(kept: Mapping[str, bytes], commitment: Any) -> Any:
    text = _text(kept, commitment)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return text


def replay(blocks: Sequence[Mapping[str, Any]], contract: Mapping[str, Any] | None,
           kept: Mapping[str, bytes], rules: controls_file.Controls) -> dict[str, Any]:
    """The steps of a run (its *blocks*) *rules* would have refused: ``hits``,
    each ``{"block", "index", "rule", "words", "kind", "what", "then"}`` (*then*:
    ``refused`` when the run refused it too, else ``went on``), and ``unchecked``,
    the actions and calls on the machine whose values the run did not keep."""
    # As the gateway holds them: (kind, pattern, reason), in the contract's order.
    restrict = tuple(Restriction(r.kind, r.pattern, r.reason) for r in rules.restrict)
    aliases = ((contract or {}).get("approvals") or {}).get("aliases") or {}
    start = next((b for b in blocks if b.get("kind") == "run_start"), None)
    area = _text(kept, ((start or {}).get("body") or {}).get("watch", {}).get("area")) or "/"
    watch_rules = []
    for n, rule in enumerate(restrict):
        if rule.kind not in ("path", "host", "program"):
            continue
        pattern = rule.pattern
        if rule.kind == "path" and pattern.startswith("~"):
            pattern = os.path.expanduser(pattern)
        elif rule.kind == "path" and not pattern.startswith(("/", "*")):
            pattern = os.path.join(area, pattern)  # as the watch reads it: in the work folder
        watch_rules.append({"rule": n, "kind": rule.kind, "pattern": pattern,
                            "words": rule.words()})
    digests = [block_digest(dict(b)) for b in blocks]
    # What the run refused itself: an action an approval by controls refused, a held call.
    refused_actions = {(b["body"].get("approves"), b["body"].get("index"))
                       for b in blocks if b.get("kind") == "approval"
                       and b.get("body", {}).get("decision") == "rejected"}
    hits: list[dict[str, Any]] = []
    unchecked = {"actions": 0, "machine": 0}

    def hit(digest: str, index: int | None, n: int, what: str, then: str) -> None:
        rule = restrict[n]
        hits.append({"block": digest, "index": index, "rule": n, "words": rule.words(),
                     "kind": rule.kind, "what": what, "then": then})

    for b, digest in zip(blocks, digests, strict=True):
        body = b.get("body") or {}
        kind = b.get("kind")
        if kind == "model_call" and b.get("edge") == "model-gateway":
            model = body.get("model")
            if isinstance(model, str) and (by := named(restrict, "model", model)) is not None:
                hit(digest, None, by, f"the model {model}", "went on")
            for i, action in enumerate(body.get("requested_tools") or []):
                tool, args = action.get("tool"), _args(kept, action.get("args"))
                if not isinstance(tool, str):
                    continue
                if args is None and any(r.kind in ("command", "path", "host") for r in restrict):
                    unchecked["actions"] += 1  # only its name can be checked
                by = action_rule(restrict, tool, args, aliases, area)
                if by is not None:
                    then = "refused" if (digest, i) in refused_actions else "went on"
                    hit(digest, i, by, f"{tool}({json.dumps(args)[:200]})" if args is not None
                        else tool, then)
        elif kind == "delegation":
            agent = body.get("agent")
            if isinstance(agent, str) and (by := named(restrict, "agent", agent)) is not None:
                hit(digest, None, by, f"handing a task to {agent}", "went on")
        elif kind == "activity" and watch_rules:
            for i, entry in enumerate(body.get("entries") or []):
                target = _text(kept, entry.get("target"))
                if target is None:
                    unchecked["machine"] += 1
                    continue
                found = {"op": entry.get("op"), "target": target,
                         "to": _text(kept, entry.get("to")) or ""}
                broken = _broken(watch_rules, found)
                if broken is not None:
                    held = entry.get("held") or {}
                    then = "refused" if held.get("decision") == "refused" else "went on"
                    hit(digest, i, broken["rule"], f"{entry.get('op')} {target}", then)
    return {"hits": hits, "unchecked": unchecked,
            "rules": [r.words() for r in restrict]}


def agent_of(blocks: Sequence[Mapping[str, Any]]) -> str:
    """The agent a run names (its rules are that section's), or '' for none."""
    start = next((b for b in blocks if b.get("kind") == "run_start"), None)
    agent = ((start or {}).get("body") or {}).get("agent") or {}
    return agent.get("name", "") if isinstance(agent, dict) else ""
