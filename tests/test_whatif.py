"""What-if replay (whatif.py): a recorded run checked against rules with the
enforcement code: an action and a model rule by name, a file rule on a
watched run by the kept path; a kept value that does not match its
commitment is not used; rules with mistakes are refused with where."""

from __future__ import annotations

import json
import os
import pathlib
import sys
from typing import Any

import httpx
import pytest

from agentrust_runtime.dashboard import create_app
from agentrust_runtime.run import run_agent
from agentrust_runtime.watch import Watch, unavailable
from tests.conftest import serve
from tests.test_wrapper import AGENT, WEATHER, _template


def _run(setup: dict[str, Any], plan: list[Any], **more: Any) -> Any:
    os.environ["AGENT_PLAN"] = json.dumps(plan)
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"], **more)
    assert result.exit_code == 0, result.notes
    return result


def _whatif(url: str, run: str, rules: str) -> httpx.Response:
    return httpx.post(f"{url}/api/runs/{run}/whatif", content=json.dumps({"rules": rules}),
                      timeout=30)


def test_a_tool_and_a_model_rule_find_their_steps(setup: dict[str, Any]) -> None:
    result = _run(setup, [["model", "fake-tool"], ["tool", "weather.get", WEATHER]])
    url, stop = serve(create_app(setup["tmp"] / "runs"))
    try:
        got = _whatif(url, result.directory.name,
                      "- restrict tool *weather*: not today\n- restrict model `fake-*`").json()
        kinds = sorted((h["kind"], h["then"]) for h in got["hits"])
        assert kinds == [("model", "went on"), ("tool", "went on")]
        tool = next(h for h in got["hits"] if h["kind"] == "tool")
        assert tool["words"] == "the tool *weather* (not today)" and tool["index"] == 0
        assert "Paris" in tool["what"]  # its arguments, from what the run kept
        assert got["rules"][0] == "the tool *weather* (not today)"
        # A rule naming nothing in the run finds nothing.
        assert _whatif(url, result.directory.name, "- restrict tool Bash").json()["hits"] == []
    finally:
        stop()


def test_a_kept_value_that_does_not_match_is_not_used(setup: dict[str, Any]) -> None:
    result = _run(setup, [["model", "fake-tool"]])
    content = result.directory / "content" / "model-gateway.jsonl"
    lines = [json.loads(line) for line in content.read_text().splitlines()]
    import base64

    for item in lines:  # every kept value changed: none matches its commitment now
        item["data"] = base64.urlsafe_b64encode(b'{"city": "Mallory"}').decode().rstrip("=")
    content.write_text("".join(json.dumps(i) + "\n" for i in lines))
    url, stop = serve(create_app(setup["tmp"] / "runs"))
    try:
        got = _whatif(url, result.directory.name, "- restrict host `*`").json()
        assert got["hits"] == [] and got["unchecked"]["actions"] >= 1
    finally:
        stop()


def test_rules_with_mistakes_are_refused_with_where(setup: dict[str, Any]) -> None:
    result = _run(setup, [["model", "fake-text"]])
    url, stop = serve(create_app(setup["tmp"] / "runs"))
    try:
        got = _whatif(url, result.directory.name, "- restrict nonsense here")
        assert got.status_code == 400 and got.json()["problems"][0]["line"] >= 1
        assert _whatif(url, "no-such-run", "- restrict tool x").status_code == 404
    finally:
        stop()


@pytest.mark.skipif(unavailable() is not None or not sys.platform.startswith("linux"),
                    reason="the watch runs here only")
def test_a_file_rule_finds_the_read_on_a_watched_run(setup: dict[str, Any],
                                                     tmp_path: pathlib.Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "secret.txt").write_text("x")
    cwd = os.getcwd()
    os.chdir(work)
    try:
        result = _run(setup, [["shell", "cat secret.txt > /dev/null"]], watch=Watch(work))
    finally:
        os.chdir(cwd)
    url, stop = serve(create_app(setup["tmp"] / "runs"))
    try:
        got = _whatif(url, result.directory.name, "- restrict path `secret.txt`: keep out").json()
        [hit] = [h for h in got["hits"] if h["kind"] == "path"]
        assert hit["what"] == f"read {(work / 'secret.txt').resolve()}"
        assert hit["then"] == "went on"
        recent = httpx.post(f"{url}/api/whatif", content=json.dumps(
            {"controls": "## All agents\n- restrict path `secret.txt`\n"}), timeout=30).json()
        assert recent["runs"][0]["run"] == result.directory.name
        assert recent["runs"][0]["count"] == 1
    finally:
        stop()
