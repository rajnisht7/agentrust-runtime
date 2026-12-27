"""Who the agent was (identity.py): the program a command runs (the script, for
one an interpreter runs), its digest, and its version only when asked; a run
signs it in run_start, and each model call its provider."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
from typing import Any

from agentrust_runtime.identity import identity, program_of, version_of
from agentrust_runtime.run import run_agent
from tests.test_wrapper import AGENT, _template


def test_the_script_an_interpreter_runs_is_the_program(tmp_path: pathlib.Path) -> None:
    script = tmp_path / "my-agent.py"
    script.write_text("print('hi')\n")
    assert program_of([sys.executable, "-u", str(script), "--flag"]) == str(script.resolve())
    found = identity([sys.executable, str(script)])
    assert found == {"name": "my-agent",
                     "program": "sha256:" + hashlib.sha256(script.read_bytes()).hexdigest()}
    # A program on the PATH, by its own file; a name given wins.
    assert program_of(["sh", "-c", "true"]) == os.path.realpath(__import__("shutil").which("sh"))
    assert identity(["sh", "-c", "true"], "my profile")["name"] == "my_profile"
    assert program_of(["no-such-program-anywhere"]) is None
    assert identity(["no-such-program-anywhere"]) is None


def test_a_version_is_asked_only_when_wanted(tmp_path: pathlib.Path) -> None:
    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\necho 'tool 1.2.3 (build 7)'\necho second line\n")
    tool.chmod(0o755)
    assert version_of([str(tool)]) == "tool 1.2.3 (build 7)"
    assert "version" not in identity([str(tool)])
    assert identity([str(tool)], ask_version=True)["version"] == "tool 1.2.3 (build 7)"


def test_a_run_signs_its_agent_and_each_calls_provider(setup: dict[str, Any]) -> None:
    os.environ["AGENT_PLAN"] = json.dumps([["model", "fake-text"]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"])
    assert result.exit_code == 0, result.notes
    blocks = json.loads(result.bundle.read_text())["blocks"]
    [start] = [b for b in blocks if b["kind"] == "run_start"]
    script = pathlib.Path(AGENT[-1])
    assert start["body"]["agent"] == {
        "name": "agent", "program": "sha256:" + hashlib.sha256(script.read_bytes()).hexdigest()}
    [call] = [b for b in blocks if b["kind"] == "model_call"]
    assert call["body"]["provider"] == "127.0.0.1"
    assert result.report["verification"]["classification"] == "verified"
