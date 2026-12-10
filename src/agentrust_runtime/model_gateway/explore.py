"""Exploring other ways after a person denies what the model asked for.

The model gateway asks the model, in the conversation so far, to propose other
ways through a tool of the gateway's own (PROPOSE), shows them to the person,
and asks the model to go on with the one chosen (chosen_note). The tool is the
gateway's: what the model "calls" it with is the list, never an action.
"""

from __future__ import annotations

from typing import Any

#: The gateway's own tool the model proposes ways through.
PROPOSE = "agentrust_propose_paths"
#: Most ways a list may hold (trace-spec's alternatives block).
MOST = 8
_LONGEST = 4000  # characters of a title or plan kept
_MOST_TOOLS = 32

INSTRUCTION = (
    "The person approving this run's actions did not approve that. Do not do it. "
    "Propose 2 to 5 other ways to reach the user's goal, each clearly different, using only "
    "the tools you have. For each, give a short title, a step-by-step plan, and the names of "
    f"the tools it would use. Answer only by calling {PROPOSE}."
)

#: The tool's input, as JSON Schema.
SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "paths": {
            "type": "array",
            "minItems": 1,
            "maxItems": MOST,
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "A few words."},
                    "plan": {"type": "string", "description": "The steps, in order."},
                    "tools": {"type": "array", "items": {"type": "string"},
                              "description": "The names of the tools the steps use."},
                },
                "required": ["title", "plan", "tools"],
            },
        },
    },
    "required": ["paths"],
}
DESCRIPTION = "Propose other ways to reach the user's goal, for the person to choose from."


def chosen_note(path: dict[str, Any]) -> str:
    """What the model is told when the person chose *path*."""
    return (f"The person approving this run's actions chose this way: {path['title']}\n"
            f"Plan: {path['plan']}\nGo on with it.")


def paths(arguments: Any) -> list[dict[str, Any]] | None:
    """The ways in the tool's input: 1 to MOST, each a non-empty title and plan
    and a list of tool names (texts cut at a few thousand characters, at most 32
    tools); None for anything else."""
    listed = arguments.get("paths") if isinstance(arguments, dict) else None
    if not isinstance(listed, list) or not 1 <= len(listed) <= MOST:
        return None
    out = []
    for path in listed:
        if not isinstance(path, dict):
            return None
        title, plan, tools = path.get("title"), path.get("plan"), path.get("tools")
        if not (isinstance(title, str) and title.strip() and isinstance(plan, str)
                and plan.strip() and isinstance(tools, list)
                and all(isinstance(t, str) and t for t in tools)):
            return None
        out.append({"title": title.strip()[:_LONGEST], "plan": plan.strip()[:_LONGEST],
                    "tools": list(dict.fromkeys(tools))[:_MOST_TOOLS]})
    return out
