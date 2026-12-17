"""Programs and the actions that asked for them: the shell commands the model
gateway reads from an action, the command the watch reads from a program, and
the signals that relate them under approvals (docs/rfcs/deviation-signals.md)."""

from __future__ import annotations

import base64
import json
import pathlib
import sys
import textwrap
from typing import Any

import pytest
from agentrust_trace.edge import Committer

from agentrust_runtime import watch as watching
from agentrust_runtime.model_gateway.commands import commands
from agentrust_runtime.run import Approvals
from agentrust_runtime.run import run_agent as run
from agentrust_runtime.watch import Watch, claude_tool, shell_command
from tests.fake_model import BASH
from tests.test_approvals_run import answer_in_run
from tests.test_wrapper import _template

pytestmark = pytest.mark.skipif(watching.unavailable() is not None,
                                reason="the watch cannot run here")

# Claude Code's wrapper around its Bash tool's command, as a real run showed it.
CLAUDE = ("source /home/u/.claude/shell-snapshots/snapshot-zsh-1-x.sh 2>/dev/null || true && "
          "{ 'eval' 'case \":${LD_LIBRARY_PATH:-/}:\" in *) ;; esac' 2>/dev/null || :; } && "
          "eval {} < /dev/null && pwd -P >| /tmp/claude-12d3-cwd")


def _quoted(command: str) -> str:
    return "'" + command.replace("'", "'\"'\"'") + "'"


@pytest.mark.parametrize(("name", "args", "expected"), [
    ("Bash", {"command": "ls -la"}, (["ls -la"], False)),
    ("Bash", {"description": "no command"}, ([], True)),
    ("Bash", "not an object", ([], True)),
    ("exec_command", {"cmd": "echo hi", "workdir": "/w"}, (["echo hi"], False)),
    ("exec_command", {"cmd": ["echo", "hi"]}, ([], True)),
    ("exec", 'const r = await tools.exec_command({cmd:"ls",workdir:"/w",max_output_tokens:2000});'
             "\ntext(r.output);\n", (["ls"], False)),
    ("exec", "await tools.exec_command({ workdir: `/a,b}`, 'cmd': 'it\\'s \\x41\\u{1F600}\\n' })",
     (["it's A\U0001F600\n"], False)),
    ("exec", "await tools.exec_command({cmd: `echo ${x}`})", ([], True)),
    ("exec", "await tools.exec_command({cmd: '\\101'})", ([], True)),
    ("exec", "const c = 'ls'; await tools.exec_command({cmd: c});"
             ' await tools.exec_command({cmd: "pwd"})', (["pwd"], True)),
    ("exec", "await tools.exec_command({workdir: f({a: [1, ')']}), cmd: 'x'})", (["x"], False)),
    ("exec", "text('nothing to run')", ([], False)),
    ("exec", {"code": "tools.exec_command({cmd: 'ls'})"}, ([], False)),
    ("Read", {"file_path": "/etc/passwd"}, ([], False)),
])
def test_the_gateway_reads_an_actions_commands(name, args, expected):
    assert commands(name, args) == expected


def test_an_action_carries_at_most_64_commands():
    code = " ".join(f"tools.exec_command({{cmd: 'c{i}'}});" for i in range(70))
    found, opaque = commands("exec", code)
    assert found == [f"c{i}" for i in range(64)] and opaque


@pytest.mark.parametrize(("target", "argv", "expected"), [
    ("/usr/bin/bash", ["bash", "-c", "ls"], "ls"),
    ("/usr/bin/bash", ["/usr/bin/bash", "-lc", "ls -la"], "ls -la"),
    ("/usr/bin/zsh", ["/usr/bin/zsh", "-c", "-l", "SNAPSHOT=1"], "SNAPSHOT=1"),
    ("/usr/bin/bash", ["bash", "-o", "pipefail", "-c", "a | b"], "a | b"),
    ("/usr/bin/bash", ["bash", "--norc", "-c", "x"], "x"),
    ("/usr/bin/bash", ["bash", "--norc", "script.sh"], None),
    ("/usr/bin/bash", ["bash", "script.sh"], None),
    ("/usr/bin/bash", ["bash", "-c"], None),
    ("/usr/bin/bash", ["bash", "--", "-c", "x"], None),
    ("/usr/bin/python3", ["bash", "-c", "x"], None),
    ("/usr/bin/sh", ["sh", "-ec", "x"], "x"),
])
def test_the_watch_reads_a_shells_command(target, argv, expected):
    assert shell_command(target, argv) == expected


@pytest.mark.parametrize("command", [
    "ls", "ls -la", "printf '%s\\n' \"a b\" | wc -l", "echo \"it's $HOME\"",
    "for i in 1 2; do echo $i; done\necho end", "a && eval b < /dev/null && pwd -P >| x",
])
def test_claude_codes_wrapper_gives_back_the_command(command):
    assert claude_tool(CLAUDE.replace("{}", _quoted(command))) == command


def test_a_shell_that_is_not_claude_codes_tool_is_not_unwrapped():
    assert claude_tool("source ~/.zshrc && eval ls") is None
    assert claude_tool(CLAUDE.replace("{}", "'unclosed").replace("claude-12d3-cwd", "x")) is None
    assert claude_tool(CLAUDE.replace("{}", "'unclosed")) is None


class _Edge:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def append(self, kind: str, body: dict[str, Any]) -> None:
        self.entries += body["entries"]


def _watch(events: list[dict[str, Any]], tmp_path: pathlib.Path) -> tuple[list[dict[str, Any]],
                                                                          Committer]:
    committer = Committer(b"k" * 32)
    w, edge = Watch(tmp_path), _Edge()
    w.open(edge, committer)  # type: ignore[arg-type]
    for event in events:
        w.event({"place": "system", "at": 1, **event})
    w._sign()
    return edge.entries, committer


def test_a_shell_under_codexs_sandbox_is_a_tool_run(tmp_path):
    entries, commit = _watch([
        {"op": "exec", "target": "/bin/codex", "pid": 10, "ppid": 1,
         "argv": ["codex-linux-sandbox", "--sandbox-policy-cwd", "/w"]},
        {"op": "exec", "target": "/usr/bin/bash", "pid": 11, "ppid": 10,
         "argv": ["/usr/bin/bash", "-c", "__CODEX_SNAPSHOT_OVERRIDE_0=1; exec bash -c ls"]},
        {"op": "exec", "target": "/usr/bin/bash", "pid": 11, "ppid": 10,
         "argv": ["/usr/bin/bash", "-c", "ls"]},
        {"op": "exec", "target": "/usr/bin/bash", "pid": 12, "ppid": 1,
         "argv": ["/usr/bin/bash", "-c", "set -e; . snapshot"]},
        {"op": "exec", "target": "/usr/bin/bash", "pid": 13, "ppid": 11,
         "argv": ["bash", "-c", "the command's own subshell"]},
    ], tmp_path)
    shells = [e for e in entries if "command" in e]
    assert [(e["process"], e["command"], e.get("tool_run")) for e in shells] == [
        (2, commit.bytes(b"__CODEX_SNAPSHOT_OVERRIDE_0=1; exec bash -c ls"), True),
        (2, commit.bytes(b"ls"), True),
        (3, commit.bytes(b"set -e; . snapshot"), None),
        (4, commit.bytes(b"the command's own subshell"), None)]


def test_claude_codes_tool_run_commits_the_command_it_was_asked_for(tmp_path):
    entries, commit = _watch([
        {"op": "exec", "target": "/usr/bin/zsh", "pid": 7, "ppid": 1,
         "argv": ["/usr/bin/zsh", "-c", CLAUDE.replace("{}", _quoted(BASH))]},
        {"op": "exec", "target": "/usr/bin/zsh", "pid": 8, "ppid": 1,
         "argv": ["/usr/bin/zsh", "-c", "-l", "SNAPSHOT_FILE=x; source ~/.zshrc"]},
        {"op": "read", "target": "/etc/passwd", "pid": 7},
    ], tmp_path)
    assert [(e.get("command"), e.get("tool_run")) for e in entries] == [
        (commit.bytes(BASH.encode()), True),
        (commit.bytes(b"SNAPSHOT_FILE=x; source ~/.zshrc"), None), (None, None)]


AGENT = '''
import json, os, shlex, subprocess, urllib.request

base = os.environ["ANTHROPIC_BASE_URL"].rstrip("/")


def ask(messages):
    request = urllib.request.Request(
        base + "/v1/messages",
        data=json.dumps({"model": "fake-bash", "max_tokens": 64, "messages": messages}).encode(),
        headers={"content-type": "application/json", "x-api-key": "k",
                 "anthropic-version": "2023-06-01"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


messages = [{"role": "user", "content": "go"}]
reply = ask(messages)
results = []
for use in [b for b in reply["content"] if b["type"] == "tool_use"]:
    command = os.environ.get("RUN_INSTEAD") or use["input"]["command"]
    quoted = "'" + command.replace("'", "'\\"'\\"'") + "'"
    wrapper = ("source /dev/null 2>/dev/null || true && eval " + quoted
               + " < /dev/null && pwd -P >| ./claude-ab12-cwd")
    out = subprocess.run(["bash", "-c", wrapper], capture_output=True, text=True).stdout
    results.append({"type": "tool_result", "tool_use_id": use["id"], "content": out})
    if os.environ.get("RUN_ALSO"):  # a second tool run, which no action asked for
        subprocess.run(["bash", "-c", "eval " + shlex.quote(os.environ["RUN_ALSO"])
                        + " < /dev/null && pwd -P >| ./claude-cd34-cwd"])
if results:
    ask(messages + [{"role": "assistant", "content": reply["content"]},
                    {"role": "user", "content": results}])
'''


def _agent_run(setup: dict[str, Any], monkeypatch: pytest.MonkeyPatch, *answers: bool,
               instead: str | None = None, also: str | None = None) -> tuple[Any, Committer]:
    work = setup["tmp"] / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    if instead is not None:
        monkeypatch.setenv("RUN_INSTEAD", instead)
    if also is not None:
        monkeypatch.setenv("RUN_ALSO", also)
    script = setup["tmp"] / "bash_agent.py"
    script.write_text(textwrap.dedent(AGENT))
    answer_in_run(setup["tmp"] / "runs", *[(a, None) for a in answers])
    result = run(_template(), setup["requester"], [sys.executable, "-I", str(script)],
                 runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
                 approvals=Approvals(timeout_seconds=60), watch=Watch(work))
    key = (result.directory / "commitment.key").read_text().strip()
    return result, Committer(base64.urlsafe_b64decode(key + "=" * (-len(key) % 4)))


def _signals(result: Any, *names: str) -> list[dict[str, Any]]:
    return [f for f in result.report["signals"] if f["signal"] in names]


def _blocks(result: Any) -> list[dict[str, Any]]:
    return list(json.loads(result.bundle.read_text())["blocks"])


def test_the_approved_command_run_as_the_tool_matches_its_action(setup, monkeypatch):
    result, commit = _agent_run(setup, monkeypatch, True)
    assert result.report["verification"]["classification"] == "verified"
    asked = commit.bytes(BASH.encode())
    [action] = [t for b in _blocks(result) if b["kind"] == "model_call"
                for t in b["body"].get("requested_tools", [])]
    assert action["tool"] == "Bash" and action["commands"] == [asked] and "opaque" not in action
    runs = [e for b in _blocks(result) if b["kind"] == "activity"
            for e in b["body"]["entries"] if e.get("tool_run")]
    assert [e["command"] for e in runs] == [asked]
    assert _signals(result, "unapproved_program", "program_unlinked", "action_not_seen") == []
    assert [f for f in result.report["signals"] if f["severity"] == "hard"] == []


def test_another_command_run_as_the_tool_is_a_hard_signal(setup, monkeypatch):
    result, commit = _agent_run(setup, monkeypatch, True, instead="echo something else")
    assert result.report["verification"]["classification"] == "verified"
    [unapproved] = _signals(result, "unapproved_program")
    assert unapproved["command"] == commit.bytes(b"echo something else")
    [unseen] = _signals(result, "action_not_seen")
    assert (unseen["tool"], unseen["command"]) == ("Bash", commit.bytes(BASH.encode()))
    assert _signals(result, "program_unlinked") == []


def test_a_second_tool_run_no_action_asked_for_is_flagged_and_the_approved_one_is_not(
        setup, monkeypatch):
    result, commit = _agent_run(setup, monkeypatch, True, also="touch extra")
    [unapproved] = _signals(result, "unapproved_program")
    assert unapproved["command"] == commit.bytes(b"touch extra")
    assert _signals(result, "action_not_seen", "program_unlinked") == []


def test_without_approvals_the_tool_run_is_recorded_and_not_judged(setup, monkeypatch):
    work = setup["tmp"] / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("RUN_INSTEAD", "echo something else")
    script = setup["tmp"] / "bash_agent.py"
    script.write_text(textwrap.dedent(AGENT))
    result = run(_template(), setup["requester"], [sys.executable, "-I", str(script)],
                 runs_dir=setup["tmp"] / "runs", model_upstream=setup["upstream"],
                 watch=Watch(work))
    assert any(e.get("tool_run") for b in _blocks(result) if b["kind"] == "activity"
               for e in b["body"]["entries"])
    assert _signals(result, "unapproved_program", "program_unlinked", "action_not_seen") == []


def test_the_gateway_signs_an_actions_commands_and_whether_it_is_opaque(tmp_path):
    from agentrust_runtime.model_gateway.observe import Observation, RequestedTool
    from tests.conftest import Run

    run = Run(tmp_path)
    commit = Committer(run.commitment_key)
    run.edge.record(b"{}", b"{}", Observation(model="m", tools=[
        RequestedTool("Bash", {"command": "ls"}),
        RequestedTool("exec", "const c = 'ls'; tools.exec_command({cmd: c})"),
        RequestedTool("Bash", {"command": "ran at the provider"}, client=False),
        RequestedTool("Read", {"file_path": "/x"}),
    ]))
    [call] = run.calls()
    assert [{k: v for k, v in t.items() if k != "args"}
            for t in call["body"]["requested_tools"]] == [
        {"tool": "Bash", "commands": [commit.bytes(b"ls")]},
        {"tool": "exec", "opaque": True},
        {"tool": "Bash"},
        {"tool": "Read"}]
