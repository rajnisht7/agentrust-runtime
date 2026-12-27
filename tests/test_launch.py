"""`agentrust <agent>`: one command records an agent, with the dashboard open on it
(agentrust_runtime.launch)."""

from __future__ import annotations

import io
import json
import os
import pathlib
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from agentrust_runtime import launch
from agentrust_runtime.cli import main
from agentrust_runtime.run import EXIT_SETUP, RunError
from tests.test_wrapper import AGENT, _agent_log


@pytest.fixture
def home(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, str]]:
    """XDG directories of a fresh user; the dashboard a test starts is stopped after."""
    environ = {**os.environ}
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        environ[name] = str(tmp_path / name.lower())
    for name in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "AGENTRUST_RUN_ID"):
        environ.pop(name, None)
    environ["AGENT_LOG"] = str(tmp_path / "agent.log")
    yield environ
    state = launch.state_dir(environ) / "dashboard.json"
    if state.exists():
        pid = json.loads(state.read_text())["pid"]
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def _run(home: dict[str, str], *argv: str, plan: list[Any] | None = None) -> tuple[int, str]:
    environ = {**home, "AGENT_PLAN": json.dumps(plan if plan is not None else [])}
    out = io.StringIO()
    old = dict(os.environ)
    os.environ.clear()
    os.environ.update(environ)  # the agent inherits the wrapper's environment
    try:
        code = launch.launch(list(argv), environ=environ, out=out)
    finally:
        os.environ.clear()
        os.environ.update(old)
    return code, out.getvalue()


# ── One command ──────────────────────────────────────────────────────────────


def test_an_agent_is_recorded_with_no_setup(home, upstream):
    home["ANTHROPIC_BASE_URL"] = upstream  # where the agent's model calls would have gone
    code, said = _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    assert code == 0, said
    runs = list((launch.data_dir(home) / "runs").iterdir())
    [run] = runs
    bundle = json.loads((run / "bundle.json").read_text())
    calls = [b for b in bundle["blocks"] if b["kind"] == "model_call"]
    assert len(calls) == 1 and calls[0]["body"]["model"] == "fake-text"
    assert bundle["report"]["verification"]["classification"] == "verified"
    assert f"recording {pathlib.Path(sys.executable).name} as run {run.name}" in said
    assert f"model calls: through AgenTrust's gateway, to {upstream} (anthropic)" in said
    assert ("programs it and its tools run, the files they use and where they connect: "
            "watched on this machine") in said
    assert f"/#run={run.name}" in said
    assert "made this machine's requester key" in said
    assert "no model calls came through" not in said
    # The contract the run was signed under: this machine's user, no limits.
    assert bundle["contract"]["requester"]["id"].startswith("local:")
    assert "scope" not in bundle["contract"]


def test_the_key_and_the_dashboard_are_reused(home, upstream):
    home["ANTHROPIC_BASE_URL"] = upstream
    _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    state = json.loads((launch.state_dir(home) / "dashboard.json").read_text())
    code, said = _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    assert code == 0 and "made this machine's requester key" not in said
    assert json.loads((launch.state_dir(home) / "dashboard.json").read_text()) == state
    assert f"http://localhost:{state['port']}/#run=" in said
    assert len(list((launch.data_dir(home) / "runs").iterdir())) == 2


def test_a_run_with_no_model_calls_says_so(home, upstream):
    home["ANTHROPIC_BASE_URL"] = upstream
    code, said = _run(home, "--no-open", *AGENT, plan=[["sleep", 0.1]])
    assert code == 0
    assert "no model calls came through AgenTrust" in said


def test_the_agent_gets_its_arguments_and_exit_code(home, upstream):
    home["ANTHROPIC_BASE_URL"] = upstream
    code, _ = _run(home, "--no-open", *AGENT, plan=[["exit", 3]])
    assert code == 3
    assert [s for s in _agent_log({"tmp": pathlib.Path(home["AGENT_LOG"]).parent})
            if s["step"] == "env"]


def test_approvals_hold_actions(home, upstream, monkeypatch):
    home["ANTHROPIC_BASE_URL"] = upstream
    from agentrust_runtime import run as run_module

    seen: dict[str, Any] = {}
    real = run_module.run_agent

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(run_module, "run_agent", spy)
    _run(home, "--no-open", "--approvals", *AGENT, plan=[["sleep", 0.1]])
    assert seen["approvals"] is not None


# ── Refusals ─────────────────────────────────────────────────────────────────


def test_an_unknown_program_is_refused(home):
    code, said = _run(home, "--no-open", "no-such-agent-xyz")
    assert code == EXIT_SETUP and "no program named no-such-agent-xyz" in said
    assert not (launch.data_dir(home) / "runs").exists()


def test_a_run_inside_a_run_is_refused(home):
    home["AGENTRUST_RUN_ID"] = "sha256:" + "1" * 64
    code, said = _run(home, "--no-open", *AGENT)
    assert code == EXIT_SETUP and "already inside a recorded run" in said


def test_a_key_others_can_read_is_refused(home, upstream):
    key = launch.config_dir(home) / "requester.pem"
    launch.requester_key(key)
    os.chmod(key, 0o644)
    home["ANTHROPIC_BASE_URL"] = upstream
    code, said = _run(home, "--no-open", *AGENT)
    assert code == EXIT_SETUP and "can be read by others" in said


@pytest.mark.parametrize(("argv", "message"), [
    ([], "name the agent to run"),
    (["--name"], "--name needs a value"),
    (["--bogus", "claude"], "unknown option --bogus"),
])
def test_bad_options_are_refused(home, argv, message):
    code, said = _run(home, *argv)
    assert code == EXIT_SETUP and message in said and "usage: agentrust" in said


# ── The parts ────────────────────────────────────────────────────────────────


def test_options_end_at_the_agent():
    options, command = launch.parse(["--approvals", "--name", "n", "claude", "--no-open", "-p"])
    assert (options.approvals, options.name, options.open_browser) == (True, "n", True)
    assert command == ["claude", "--no-open", "-p"]  # the agent's own arguments, untouched
    assert launch.parse(["--", "--weird-name"])[1] == ["--weird-name"]


def test_upstreams_follow_what_the_agent_would_have_used():
    claude = launch.PROFILES["claude"]
    assert launch.upstreams(claude, {}) == {"anthropic": "https://api.anthropic.com"}
    assert launch.upstreams(claude, {"ANTHROPIC_BASE_URL": "https://proxy.example/x"}) == {
        "anthropic": "https://proxy.example/x"}
    assert launch.upstreams(launch.generic("mytool"), {"OPENAI_BASE_URL": "https://g.example"}) == {
        "anthropic": "https://api.anthropic.com", "openai": "https://g.example"}


def test_the_key_is_made_once_and_private(tmp_path):
    path = tmp_path / "cfg" / "requester.pem"
    first, made = launch.requester_key(path)
    assert made and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    again, made = launch.requester_key(path)
    assert not made and again.public_key().public_bytes_raw() == \
        first.public_key().public_bytes_raw()


def test_the_requester_id_is_a_block_identifier():
    assert launch.contract("acer") == {"requester": {"id": "local:acer"}}
    assert launch.contract("Dom\\ain user")["requester"]["id"] == "local:Dom-ain-user"
    assert launch.contract("")["requester"]["id"] == "local:user"


def test_a_dead_dashboard_is_replaced(tmp_path):
    state = tmp_path / "state" / "dashboard.json"
    state.parent.mkdir()
    # Recorded for these very runs, but the process is gone.
    state.write_text(json.dumps({"pid": 2**22 + 12345, "port": 1,
                                 "runs_dir": str(tmp_path / "runs")}))
    started: list[list[str]] = []

    def start(argv: list[str], log: pathlib.Path) -> int:
        started.append(argv)  # nothing actually starts, so nothing answers
        return os.getpid()

    with pytest.raises(ValueError, match="did not start"):
        launch.dashboard(tmp_path / "runs", state, start=start, wait_seconds=0.3)
    assert started and started[0][-4:-2] == ["--runs-dir", str(tmp_path / "runs")]


def test_the_dashboard_edits_this_machines_rules(home, upstream, monkeypatch):
    home["ANTHROPIC_BASE_URL"] = upstream
    # Its own port: launches racing for 8700 in parallel tests could meet another's.
    monkeypatch.setattr(launch, "DASHBOARD_PORT", launch._free_port())
    _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    state = json.loads((launch.state_dir(home) / "dashboard.json").read_text())
    assert state["controls"] == str(launch.config_dir(home) / "controls.md")
    got = httpx.get(f"http://127.0.0.1:{state['port']}/api/controls", timeout=10).json()
    assert got["path"] == state["controls"] and got["exists"] is False


def test_a_rules_file_with_a_problem_stops_the_run_before_it_starts(home, upstream):
    home["ANTHROPIC_BASE_URL"] = upstream
    path = launch.config_dir(home) / "controls.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("## All agents\n- restirct tool WebSearch\n")
    code, said = _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    assert code == EXIT_SETUP and "line 2: not a rule" in said
    assert not (launch.data_dir(home) / "runs").exists() or not any(
        (launch.data_dir(home) / "runs").iterdir())
    path.write_text("## All agents\n- restrict tool WebSearch\n")
    assert _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])[0] == 0


def test_the_agents_rules_go_into_its_run(home, upstream):
    home["ANTHROPIC_BASE_URL"] = upstream
    path = launch.config_dir(home) / "controls.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("## All agents\n- restrict tool WebSearch\n\n## fake-agent-x\n"
                    "- restrict model nope-*\n\n## python3\n- prefer: Be brief.\n")
    code, said = _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    assert code == 0, said
    [run] = (launch.data_dir(home) / "runs").iterdir()
    contract = json.loads((run / "bundle.json").read_text())["contract"]
    # The shared rules and this agent's (its program, python3), not another's.
    assert contract["controls"]["restrict"] == [{"kind": "tool", "pattern": "WebSearch"}]
    assert "prefer" in contract["controls"]


def test_the_watch_keeps_the_agent_off_its_rules_and_key(home, upstream, monkeypatch):
    from agentrust_runtime.watch import unavailable

    if unavailable() is not None:
        pytest.skip(str(unavailable()))
    home["ANTHROPIC_BASE_URL"] = upstream
    seen: list[Any] = []

    def fake_run(*args: Any, watch: Any = None, **kw: Any) -> Any:
        seen.append(watch)
        raise RunError("stop here")

    monkeypatch.setattr("agentrust_runtime.run.run_agent", fake_run)
    _run(home, "--no-open", *AGENT, plan=[])
    [watch] = seen
    config = launch.config_dir(home).resolve()
    # The servers file too: an agent may not add a host (or an ssh option) to it; nor
    # a passkey of its own to yours, which every answer must be signed by.
    # And the run ledger, its public key and its key: it may not rewrite what ran.
    from agentrust_runtime import ledger

    kept = [p.resolve() for p in ledger.guarded(launch.data_dir(home) / "runs", home)]
    assert watch.guard == [config / "controls.md", config / "hosts.json",
                           config / "approvers.json", config / "trusted-requesters.json",
                           launch.state_dir(home).resolve() / "witnessed.json",
                           config / "timestamps.json", *kept]
    # The keys it may not even read: the requester's, and the ledger's.
    assert watch.secrets[:2] == [config / "requester.pem", config / "ledger.pem"]
    # The TPM and the attestation key's blobs: with them it could quote any contract.
    assert pathlib.Path("/dev/tpmrm0") in watch.secrets
    assert config / "tpm" / "ak.priv" in watch.secrets
    # Nor use the dashboard's SSH connections to servers.
    assert watch.closed_paths == [str(launch.ssh_folder(home).resolve())]


def test_a_dashboard_for_another_rules_file_is_not_reused(tmp_path, monkeypatch):
    state = tmp_path / "state" / "dashboard.json"
    state.parent.mkdir()
    runs = tmp_path / "runs"
    mine = tmp_path / "cfg" / "controls.md"
    monkeypatch.setattr(launch, "_answers", lambda url: True)  # alive and answering
    started: list[list[str]] = []

    def start(argv: list[str], log: pathlib.Path) -> int:
        started.append(argv)
        return os.getpid()

    for other in (None, str(tmp_path / "elsewhere.md")):
        state.write_text(json.dumps({"pid": os.getpid(), "port": 1, "runs_dir": str(runs),
                                     "controls": other}))
        launch.dashboard(runs, state, start=start, controls=mine)
        assert started.pop()[-2:] == ["--controls", str(mine)]
        assert json.loads(state.read_text())["controls"] == str(mine)
    launch.dashboard(runs, state, start=start, controls=mine)
    assert started == []  # the same runs and rules: reused


def test_unknown_first_words_go_to_the_launcher(monkeypatch):
    seen: list[list[str]] = []
    monkeypatch.setattr(launch, "launch", lambda argv: seen.append(argv) or 0)
    assert main(["claude", "-p", "hi"]) == 0
    assert main(["--approvals", "claude"]) == 0
    assert seen == [["claude", "-p", "hi"], ["--approvals", "claude"]]
    with pytest.raises(SystemExit):
        main(["verify", "--help"])  # a command is still a command
    assert len(seen) == 2


# ── Profiles of your own ─────────────────────────────────────────────────────


def _profiles(tmp_path: pathlib.Path, text: str) -> dict[str, launch.Profile]:
    path = tmp_path / "agents.toml"
    path.write_text(text, encoding="utf-8")
    return launch.profiles(path)


def test_your_profiles_join_the_built_in_ones(tmp_path):
    known = _profiles(tmp_path, """
[agents.myagent]
title = "My agent"
providers = ["openai"]
upstream.openai = "https://api.groq.com/openai/v1"

[agents.claude]
providers = ["anthropic"]
upstream.anthropic = "https://proxy.example"
""")
    mine = known["myagent"]
    assert (mine.title, mine.providers) == ("My agent", ("openai",))
    assert launch.upstreams(mine, {"OPENAI_BASE_URL": "https://elsewhere.example"}) == {
        "openai": "https://api.groq.com/openai/v1"}  # the profile's address wins
    assert known["claude"].title == "claude"  # yours replaces the built-in one
    assert launch.upstreams(known["claude"], {}) == {"anthropic": "https://proxy.example"}


def test_no_file_is_the_built_in_profiles(tmp_path):
    assert launch.profiles(tmp_path / "absent.toml") == launch.PROFILES


@pytest.mark.parametrize("text", [
    "not toml = = =",
    "[other]\nx = 1",
    "agents = 3",
    "[agents.a]\nproviders = ['openai']\ncommand = 'x'",
    "[agents.a]\nproviders = []",
    "[agents.a]\nproviders = ['gemini']",
    "[agents.a]\nproviders = ['openai', 'openai']",
    "[agents.a]\ntitle = ''\nproviders = ['openai']",
    "[agents.a]\nproviders = ['openai']\nupstream.anthropic = 'https://x.example'",
    "[agents.a]\nproviders = ['openai']\nupstream.openai = 'file:///etc/passwd'",
    "[agents.a]\nproviders = ['openai']\nupstream = 'https://x.example'",
])
def test_a_bad_profiles_file_is_refused_whole(tmp_path, text):
    with pytest.raises(ValueError, match="agents.toml"):
        _profiles(tmp_path, text)


def test_a_bad_profiles_file_stops_the_run_before_anything_starts(home):
    path = launch.config_dir(home) / "agents.toml"
    path.parent.mkdir(parents=True)
    path.write_text("[agents.python]\nproviders = 'openai'\n")
    code, said = _run(home, "--no-open", *AGENT)
    assert code == EXIT_SETUP and "providers must list" in said
    assert not (launch.data_dir(home) / "runs").exists()


def test_your_profile_routes_the_agents_calls(home, openai_upstream):
    path = launch.config_dir(home) / "agents.toml"
    path.parent.mkdir(parents=True)
    program = pathlib.Path(AGENT[0]).name
    path.write_text(f'[agents."{program}"]\ntitle = "Test agent"\nproviders = ["openai"]\n'
                    f'upstream.openai = "{openai_upstream}/v1"\n')
    code, said = _run(home, "--no-open", *AGENT, plan=[["openai", "fake-text"]])
    assert code == 0, said
    assert "recording Test agent as run" in said
    assert f"to {openai_upstream}/v1 (openai)" in said and "(anthropic)" not in said
    [run] = list((launch.data_dir(home) / "runs").iterdir())
    bundle = json.loads((run / "bundle.json").read_text())
    assert [b["body"]["model"] for b in bundle["blocks"] if b["kind"] == "model_call"] == [
        "fake-text"]
    assert bundle["contract"]["name"] == "Test agent"


# ── Shims: `agentrust track` ─────────────────────────────────────────────────

PYTHON = pathlib.Path(AGENT[0]).name  # the test agent's interpreter, as a program to track


def _shim_env(home: dict[str, str], upstream: str) -> dict[str, str]:
    """Shims first on PATH, then the real interpreter's directory."""
    shims = str(launch.shim_dir(home))
    return {**home, "PATH": os.pathsep.join([shims, str(pathlib.Path(AGENT[0]).parent),
                                             "/usr/bin", "/bin"]),
            "ANTHROPIC_BASE_URL": upstream}


def test_tracking_makes_a_marked_shim_with_its_options(home, upstream):
    environ = _shim_env(home, upstream)
    out = io.StringIO()
    assert launch.track(["--no-open", "--name", "My run", PYTHON], environ, out) == 0
    shim = launch.shim_dir(home) / PYTHON
    text = shim.read_text()
    assert stat.S_IMODE(shim.stat().st_mode) == 0o755
    assert launch.SHIM_MARK in text and "--from-shim --no-open --name 'My run' --" in text
    assert "is now recorded" in out.getvalue()
    assert "not in effect yet" not in out.getvalue()  # the shims come first here
    listed = io.StringIO()
    launch.tracked(environ, listed)
    assert listed.getvalue() == f"{PYTHON}  in effect\n"


def test_a_tracked_program_runs_recorded_through_its_shim(home, upstream):
    environ = {**_shim_env(home, upstream), "AGENT_PLAN": json.dumps([["model", "fake-text"]])}
    launch.track(["--no-open", PYTHON], environ, io.StringIO())
    done = subprocess.run([PYTHON, AGENT[1]], env=environ, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr
    assert "agentrust: recording" in done.stderr
    [run] = list((launch.data_dir(home) / "runs").iterdir())
    bundle = json.loads((run / "bundle.json").read_text())
    assert [b["kind"] for b in bundle["blocks"]].count("model_call") == 1


def test_inside_a_run_the_shim_runs_the_program_as_it_is(home, upstream):
    environ = {**_shim_env(home, upstream), "AGENTRUST_RUN_ID": "sha256:" + "1" * 64}
    launch.track(["--no-open", PYTHON], environ, io.StringIO())
    done = subprocess.run([PYTHON, "-c", "print('plain')"], env=environ, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0 and done.stdout == "plain\n", done.stderr
    assert not (launch.data_dir(home) / "runs").exists()


def test_the_launcher_never_runs_a_shim_for_the_real_program(home, upstream):
    environ = _shim_env(home, upstream)
    launch.track(["--no-open", PYTHON], environ, io.StringIO())
    assert launch.find(PYTHON, environ) == str(pathlib.Path(AGENT[0]).parent / PYTHON)
    code, said = _run({**environ}, "--no-open", PYTHON, AGENT[1], plan=[["model", "fake-text"]])
    assert code == 0, said
    assert len(list((launch.data_dir(home) / "runs").iterdir())) == 1  # one run, no loop


def test_tracking_says_how_to_put_the_shims_first(home, upstream):
    environ = {**home, "PATH": str(pathlib.Path(AGENT[0]).parent), "SHELL": "/usr/bin/fish"}
    out = io.StringIO()
    assert launch.track([PYTHON], environ, out) == 0
    assert "not in effect yet" in out.getvalue()
    assert f"fish_add_path --move {launch.shim_dir(home)}" in out.getvalue()
    listed = io.StringIO()
    launch.tracked(environ, listed)
    assert "not in effect" in listed.getvalue()


@pytest.mark.parametrize("argv", [[], ["a", "b"], ["../x"], ["a b"], ["no-such-program-xyz"]])
def test_tracking_needs_one_real_program(home, argv):
    assert launch.track(argv, home, io.StringIO()) == 2
    assert not launch.shim_dir(home).exists() or not any(launch.shim_dir(home).iterdir())


def test_a_file_agentrust_did_not_make_is_left_alone(home, upstream):
    environ = _shim_env(home, upstream)
    shims = launch.shim_dir(home)
    shims.mkdir(parents=True)
    (shims / PYTHON).write_text("#!/bin/sh\necho mine\n")
    out = io.StringIO()
    assert launch.track([PYTHON], environ, out) == 2 and "not an agentrust shim" in out.getvalue()
    assert launch.untrack([PYTHON], environ, io.StringIO()) == 2
    assert (shims / PYTHON).read_text() == "#!/bin/sh\necho mine\n"


def test_untracking_removes_the_shim(home, upstream):
    environ = _shim_env(home, upstream)
    launch.track([PYTHON], environ, io.StringIO())
    out = io.StringIO()
    assert launch.untrack([PYTHON], environ, out) == 0 and "unrecorded again" in out.getvalue()
    assert not (launch.shim_dir(home) / PYTHON).exists()
    assert launch.untrack([PYTHON], environ, io.StringIO()) == 2


def test_track_commands_are_commands(monkeypatch):
    seen: list[Any] = []
    monkeypatch.setattr(launch, "track", lambda words: seen.append(("track", words)) or 0)
    monkeypatch.setattr(launch, "untrack", lambda words: seen.append(("untrack", words)) or 0)
    monkeypatch.setattr(launch, "tracked", lambda: seen.append(("tracked",)) or 0)
    main(["track", "--approvals", "claude"])
    main(["untrack", "claude"])
    main(["tracked"])
    assert seen == [("track", ["--approvals", "claude"]), ("untrack", ["claude"]), ("tracked",)]


# ── Codex ────────────────────────────────────────────────────────────────────


def _codex_home(tmp_path: pathlib.Path, auth: Any) -> dict[str, str]:
    home = tmp_path / "codex"
    home.mkdir(parents=True)
    if auth is not None:
        (home / "auth.json").write_text(json.dumps(auth))
    return {"CODEX_HOME": str(home)}


def test_codex_goes_where_its_login_does(tmp_path):
    codex = launch.PROFILES["codex"]
    chatgpt = _codex_home(tmp_path / "a", {"auth_mode": "chatgpt", "tokens": {"x": "secret"}})
    assert launch.upstreams(codex, chatgpt) == {"openai": launch.CHATGPT_CODEX}
    key = _codex_home(tmp_path / "b", {"auth_mode": "apikey", "OPENAI_API_KEY": "sk-x"})
    assert launch.upstreams(codex, key) == {"openai": "https://api.openai.com/v1"}
    assert launch.upstreams(codex, {**key, "OPENAI_BASE_URL": "https://azure.example/v1"}) == {
        "openai": "https://azure.example/v1"}
    assert launch.upstreams(codex, _codex_home(tmp_path / "c", None)) == {
        "openai": "https://api.openai.com/v1"}  # not logged in yet: OpenAI's API


def test_codex_is_pointed_at_the_gateway_by_a_provider_of_its_own():
    words = launch.PROFILES["codex"].arguments({"OPENAI_BASE_URL": "http://127.0.0.1:5/openai"})
    assert words[0::2] == ["-c"] * 6
    assert words[1::2] == [
        "model_provider=agentrust", 'model_providers.agentrust.name="AgenTrust"',
        'model_providers.agentrust.base_url="http://127.0.0.1:5/openai"',
        'model_providers.agentrust.wire_api="responses"',
        "model_providers.agentrust.requires_openai_auth=true",
        "model_providers.agentrust.supports_websockets=false"]


def test_arguments_go_after_the_programs_name_and_not_into_the_record(home, upstream,
                                                                     tmp_path):
    import unittest.mock

    script = tmp_path / "show-args"
    script.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGV_OUT"\n')
    script.chmod(0o755)
    home["ANTHROPIC_BASE_URL"] = upstream
    home["ARGV_OUT"] = str(tmp_path / "argv")
    profile = launch.Profile("x", "X", ("anthropic",), arguments=lambda env: [
        "--base", env["ANTHROPIC_BASE_URL"]])
    with unittest.mock.patch.object(launch, "generic", lambda program: profile):
        code, said = _run(home, "--no-open", str(script), "first", "second")
    assert code == 0, said
    got = (tmp_path / "argv").read_text().splitlines()
    assert got[0] == "--base" and got[1].endswith("/anthropic") and got[2:] == ["first", "second"]
    [run] = list((launch.data_dir(home) / "runs").iterdir())
    import base64

    kept = [json.loads(base64.urlsafe_b64decode(e["data"] + "=" * (-len(e["data"]) % 4)))
            for e in map(json.loads, (run / "content" / "wrapper.jsonl").read_text().splitlines())
            if e["data"].startswith("W")]  # a JSON array, as base64
    assert kept == [[str(script), "first", "second"]]  # the record has the command as given


def test_your_codex_profile_replaces_the_built_in_one(tmp_path):
    known = _profiles(tmp_path, '[agents.codex]\nproviders = ["openai"]\n')
    assert known["codex"].arguments is None and known["codex"].routes is None


def test_codex_waits_as_long_as_a_person_takes_only_when_one_may():
    codex = launch.PROFILES["codex"]
    env = {"OPENAI_BASE_URL": "http://127.0.0.1:5/openai"}
    plain = launch.arguments(codex, False)
    held = launch.arguments(codex, True)
    assert plain is not None and held is not None
    assert held(env) == [*plain(env), "-c",
                         "model_providers.agentrust.stream_idle_timeout_ms=86400000"]
    assert not any("stream_idle_timeout_ms" in word for word in plain(env))
    assert launch.arguments(launch.PROFILES["claude"], True) is None


# ── Watching ─────────────────────────────────────────────────────────────────


def test_a_run_is_watched_unless_told_not_to(home, upstream):
    from agentrust_runtime.watch import unavailable

    if unavailable() is not None:
        pytest.skip(str(unavailable()))
    home["ANTHROPIC_BASE_URL"] = upstream
    code, said = _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    assert code == 0, said
    code, unwatched = _run(home, "--no-open", "--no-watch", *AGENT, plan=[["model", "fake-text"]])
    assert code == 0, unwatched
    assert "programs it runs, files and the network: not recorded (--no-watch)" in unwatched
    watched, plain = sorted((launch.data_dir(home) / "runs").iterdir())
    for run, edges in ((watched, {"wrapper", "model-gateway", "watch"}),
                       (plain, {"wrapper", "model-gateway"})):
        bundle = json.loads((run / "bundle.json").read_text())
        assert {b["edge"] for b in bundle["blocks"]} == edges
        [start] = [b for b in bundle["blocks"] if b["kind"] == "run_start"]
        assert ("watch" in start["body"]) is (run == watched)
        assert bundle["report"]["verification"]["classification"] == "verified"


def test_where_the_watch_cannot_run_the_run_says_so(monkeypatch):
    claude = launch.PROFILES["claude"]
    said = launch.coverage(claude, {"anthropic": "https://x"}, "the watch runs on Linux only")
    assert launch.TOOLS_UNWATCHED in said
    assert ("programs it runs, files and the network: not recorded (the watch runs on Linux "
            "only)") in said
    assert launch.TOOLS_UNWATCHED not in launch.coverage(claude, {"anthropic": "https://x"})


def test_the_no_watch_option_is_typed_back():
    options, command = launch.parse(["--no-watch", "--approvals", "claude", "-p", "x"])
    assert not options.watch and command == ["claude", "-p", "x"]
    assert "--no-watch" in options.words() and "--no-watch" not in launch.Options().words()


def test_known_agents_name_their_own_files():
    assert ".claude" in launch.PROFILES["claude"].own
    assert launch.PROFILES["codex"].own == (".codex",)


# ── Only you may answer ──────────────────────────────────────────────────────


def test_approvals_need_the_watch(home):
    code, said = _run(home, "--no-open", "--no-watch", "--approvals", *AGENT)
    assert code == EXIT_SETUP
    assert "--approvals needs the watch (--no-watch)" in said
    assert not (launch.data_dir(home) / "runs").exists()


def test_agentrust_run_approvals_need_the_watch(tmp_path, capsys):
    contract, key = tmp_path / "task.json", tmp_path / "requester.pem"
    contract.write_text("{}")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    code = main(["run", "--contract", str(contract), "--requester-key", str(key),
                 "--runs-dir", str(tmp_path / "runs"), "--model-upstream", "http://127.0.0.1:9",
                 "--approvals", "--", "true"])
    assert code == EXIT_SETUP
    assert "--approvals needs --watch" in capsys.readouterr().err
    assert not (tmp_path / "runs").exists()


def test_a_dashboard_that_takes_answers_from_anyone_is_not_reused(tmp_path, monkeypatch):
    state = tmp_path / "state" / "dashboard.json"
    state.parent.mkdir()
    runs = tmp_path / "runs"
    monkeypatch.setattr(launch, "_answers", lambda url: True)  # alive and answering
    stopped: list[int] = []
    monkeypatch.setattr(launch, "_stop_dashboard", stopped.append)
    state.write_text(json.dumps({"pid": os.getpid(), "port": 1, "runs_dir": str(runs),
                                 "controls": None}))  # started before sign-in existed
    started: list[list[str]] = []

    def start(argv: list[str], log: pathlib.Path) -> int:
        started.append(argv)
        return os.getpid()

    launch.dashboard(runs, state, start=start)
    # It is stopped, not left taking answers beside the new one.
    assert stopped == [os.getpid()]
    assert len(started) == 1 and json.loads(state.read_text())["sign_in"] is True


def test_a_dashboard_from_before_servers_is_not_reused(tmp_path, monkeypatch):
    """Signed in, but it would not show the servers' runs: replaced; one that
    does is reused."""
    state = tmp_path / "state" / "dashboard.json"
    state.parent.mkdir()
    runs = tmp_path / "runs"
    monkeypatch.setattr(launch, "_answers", lambda url: True)  # alive and answering
    stopped: list[int] = []
    monkeypatch.setattr(launch, "_stop_dashboard", stopped.append)
    started: list[list[str]] = []

    def start(argv: list[str], log: pathlib.Path) -> int:
        started.append(argv)
        return os.getpid()

    state.write_text(json.dumps({"pid": os.getpid(), "port": 1, "runs_dir": str(runs),
                                 "controls": None, "sign_in": True}))
    launch.dashboard(runs, state, start=start)
    assert stopped == [os.getpid()] and len(started) == 1
    assert json.loads(state.read_text())["hosts"] is True
    launch.dashboard(runs, state, start=start)  # now it is one that does
    assert stopped == [os.getpid()] and len(started) == 1


def test_only_a_dashboard_process_is_stopped(monkeypatch):
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(launch.os, "kill", lambda pid, sig: sent.append((pid, sig)))
    launch._stop_dashboard(os.getpid())  # this test process: not a dashboard
    launch._stop_dashboard(2**22 + 12345)  # no such process
    assert sent == []
    dashboard = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)", "agentrust_runtime.cli",
         "dashboard"])
    try:
        deadline = time.monotonic() + 10
        while b"dashboard" not in pathlib.Path(f"/proc/{dashboard.pid}/cmdline").read_bytes():
            assert time.monotonic() < deadline, "the process did not start"
            time.sleep(0.01)
        launch._stop_dashboard(dashboard.pid)
        assert sent == [(dashboard.pid, signal.SIGTERM)]
    finally:
        monkeypatch.undo()  # os.kill is real again, to end it
        dashboard.kill()
        dashboard.wait()


def test_the_browser_opens_signed_in(home, upstream, monkeypatch):
    import httpx

    from agentrust_runtime.dashboard import COOKIE

    home["ANTHROPIC_BASE_URL"] = upstream
    monkeypatch.setattr(launch, "DASHBOARD_PORT", launch._free_port())
    opened: list[str] = []
    monkeypatch.setattr(launch, "open_browser", lambda url: opened.append(url) or True)
    code, said = _run(home, *AGENT, plan=[["model", "fake-text"]])
    assert code == 0, said
    [run] = list((launch.data_dir(home) / "runs").iterdir())
    [link] = opened
    # On localhost (passkeys refuse an IP address); the service listens on 127.0.0.1.
    assert link.startswith(f"http://localhost:{launch.DASHBOARD_PORT}/login?code=")
    assert link.endswith(f"#run={run.name}")
    assert "/login?code=" not in said  # the code is never printed where the agent could see it
    got = httpx.get(link.split("#")[0], follow_redirects=False)
    assert got.status_code == 303 and COOKIE in got.cookies
    url = f"http://127.0.0.1:{launch.DASHBOARD_PORT}"
    assert httpx.get(url + "/api/session", cookies={COOKIE: got.cookies[COOKIE]}).json() == {
        "signed_in": True}

    # `agentrust open` signs another browser in, on the run asked for.
    assert launch.open_dashboard(run.name, None, environ=home, out=io.StringIO()) == 0
    assert opened[-1].startswith(launch.page_url(url) + "/login?code=")
    assert opened[-1].endswith(f"#run={run.name}")


def test_agentrust_open_with_no_dashboard(home, monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(launch, "open_browser", lambda url: pytest.fail("opened " + url))
    assert launch.open_dashboard(None, None, environ=home, out=out) == 1
    assert "no dashboard has been started" in out.getvalue()
    port = launch._free_port()
    assert launch.open_dashboard(None, port, environ=home, out=out) == 1
    assert f"no dashboard answers at http://127.0.0.1:{port}" in out.getvalue()


def test_the_watch_closes_the_dashboard_to_the_agent(home, upstream, monkeypatch):
    from agentrust_runtime import watch as watch_module

    home["ANTHROPIC_BASE_URL"] = upstream
    monkeypatch.setattr(launch, "DASHBOARD_PORT", launch._free_port())
    made: list[Any] = []

    class Seen(watch_module.Watch):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            made.append(self)

    monkeypatch.setattr(watch_module, "Watch", Seen)
    code, said = _run(home, "--no-open", *AGENT, plan=[["model", "fake-text"]])
    assert code == 0, said
    [watch] = made
    assert watch.closed_ports == [launch.DASHBOARD_PORT]


def test_dashboard_link_starts_the_dashboard_runs_use_and_gives_a_code(home, monkeypatch):
    """What `agentrust connect` runs on a server: the dashboard runs use (started
    once, then found again), its port, and a new one-time code each time."""
    import io

    import httpx

    monkeypatch.setattr(launch, "DASHBOARD_PORT", launch._free_port())
    said = []
    for _ in range(2):
        out = io.StringIO()
        assert launch.dashboard_link(home, out) == 0
        said.append(json.loads(out.getvalue()))
    assert said[0]["port"] == said[1]["port"] == launch.DASHBOARD_PORT
    assert said[0]["code"] != said[1]["code"]
    state = json.loads((launch.state_dir(home) / "dashboard.json").read_text())
    assert state["runs_dir"] == str(launch.data_dir(home) / "runs") and state["hosts"] is True
    url = f"http://127.0.0.1:{said[0]['port']}"
    first = httpx.get(f"{url}/login?code={said[0]['code']}", follow_redirects=False)
    assert first.cookies.get("agentrust_session")
    again = httpx.get(f"{url}/login?code={said[0]['code']}", follow_redirects=False)
    assert not again.cookies.get("agentrust_session")  # spent


def test_your_passkeys_are_pinned_in_each_run_with_approvals(home, upstream, monkeypatch):
    """With a passkey set up, a run with approvals pins it (each answer must be
    signed by it); without approvals, there is nothing to sign."""
    from agentrust_runtime import approvers as passkeys
    from tests.passkeys import Passkey

    mine = Passkey().approver()
    passkeys.save(launch.config_dir(home) / passkeys.FILE, [mine])
    home["ANTHROPIC_BASE_URL"] = upstream
    seen: list[Any] = []

    def fake_run(*args: Any, approvals: Any = None, **kw: Any) -> Any:
        seen.append(approvals)
        raise RunError("stop here")

    monkeypatch.setattr("agentrust_runtime.run.run_agent", fake_run)
    _run(home, "--no-open", "--approvals", *AGENT, plan=[])
    _run(home, "--no-open", *AGENT, plan=[])
    assert [a.approvers if a else None for a in seen] == [(mine,), None]
    (launch.config_dir(home) / passkeys.FILE).write_text('{"approvers": [{"credential": "x"}]}')
    code, said = _run(home, "--no-open", "--approvals", *AGENT, plan=[])
    assert code == EXIT_SETUP and "set your passkeys up again" in said


def test_rules_for_this_run_are_options_of_their_own() -> None:
    options, command = launch.parse(["--rule", "restrict tool rm", "--approvals",
                                     "--rule", "prefer: be brief", "claude", "--rule", "x"])
    assert options.rules == ["restrict tool rm", "prefer: be brief"] and options.approvals
    assert command == ["claude", "--rule", "x"]  # the agent's own arguments, untouched
    assert options.words()[-4:] == ["--rule", "restrict tool rm", "--rule", "prefer: be brief"]
    with pytest.raises(ValueError, match="needs a rule"):
        launch.parse(["--rule"])


def test_a_person_restarts_the_agent_with_new_rules(home, upstream):
    """Restarted from the dashboard (its answers-file line): the run stops, the
    launcher starts the agent again with the rules as the new run's own, and the
    new run names the one it takes over from."""
    import threading
    import time

    from agentrust_runtime import asks

    runs = launch.data_dir(home) / "runs"

    def restart() -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            for gateway in (runs.glob("*/blocks/model-gateway.jsonl") if runs.exists() else []):
                if '"model_call"' in gateway.read_text():
                    asks.reply(gateway.parent.parent / asks.ASKS,
                               {"restart": ["prefer: say the date too"]})
                    return
            time.sleep(0.1)

    threading.Thread(target=restart, daemon=True).start()
    plan = [["model", "fake-text"], ["sleep", 4], ["model", "fake-text"]]
    code, said = _run({**home, "ANTHROPIC_BASE_URL": upstream}, "--no-open", *AGENT,
                      plan=plan)
    assert code == 0, said
    assert "re-running" in said and "say the date too" in said
    first, second = sorted(runs.iterdir())
    old = json.loads((first / "bundle.json").read_text())
    new = json.loads((second / "bundle.json").read_text())
    start = next(b for b in new["blocks"] if b["kind"] == "run_start")
    old_start = next(b for b in old["blocks"] if b["kind"] == "run_start")
    from agentrust_trace.behavior import block_digest

    assert start["body"]["continues"] == {"run": block_digest(old_start), "by": "local-user"}
    # The new run's own rule is in its signed contract, its text kept for the owner.
    kept = json.loads((second / "controls.json").read_text())
    assert kept["run_prefer"] == ["say the date too"] and "prefer" in new["contract"]["controls"]
    # The old run stopped because you restarted it, and was not counted as blocked.
    assert old["blocks"][-1]["body"]["outcome"] != "blocked"
    assert [b["kind"] for b in new["blocks"]].count("model_call") == 2  # all of its plan


def test_a_re_run_gets_exactly_its_own_rules_and_a_stop_ends_it(home, upstream):
    """Re-run with new rules, then again with none: the third attempt has the
    first attempt's rules (none of the second's); each names the one before.
    Kept for `agentrust rerun`: how each was started. Then a person's stop ends
    a run, not blocked, and nothing starts again."""
    import threading
    import time

    from agentrust_runtime import asks
    from agentrust_runtime.run import LAUNCH

    runs = launch.data_dir(home) / "runs"
    said_to: list[str] = []

    def answer() -> None:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and len(said_to) < 2:
            for gateway in (sorted(runs.glob("*/blocks/model-gateway.jsonl"))
                            if runs.exists() else []):
                run = gateway.parent.parent
                if run.name in said_to or '"model_call"' not in gateway.read_text():
                    continue
                asks.reply(run / asks.ASKS,
                           {"restart": ["prefer: be brief"] if not said_to else []})
                said_to.append(run.name)
            time.sleep(0.1)

    threading.Thread(target=answer, daemon=True).start()
    plan = [["model", "fake-text"], ["sleep", 4], ["model", "fake-text"]]
    code, said = _run({**home, "ANTHROPIC_BASE_URL": upstream}, "--no-open", *AGENT, plan=plan)
    assert code == 0, said
    assert "with the first attempt's rules" in said
    first, second, third = sorted(runs.iterdir())
    bundles = [json.loads((r / "bundle.json").read_text()) for r in (first, second, third)]
    from agentrust_trace.behavior import block_digest

    starts = [next(b for b in x["blocks"] if b["kind"] == "run_start") for x in bundles]
    assert starts[1]["body"]["continues"]["run"] == block_digest(starts[0])
    assert starts[2]["body"]["continues"]["run"] == block_digest(starts[1])
    assert json.loads((second / "controls.json").read_text())["run_prefer"] == ["be brief"]
    assert not (third / "controls.json").exists() or \
        not json.loads((third / "controls.json").read_text()).get("run_prefer")
    for run in (first, second, third):  # how each was started, for `agentrust rerun`
        kept = json.loads((run / LAUNCH).read_text())
        assert kept["argv"][-len(AGENT):] == AGENT and kept["command"] == AGENT
        assert not (run / asks.RESTARTABLE).exists()  # ended: not re-run from the page

    def stop() -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            fresh = [r for r in sorted(runs.iterdir()) if r not in (first, second, third)]
            gateway = fresh[0] / "blocks" / "model-gateway.jsonl" if fresh else None
            if gateway is not None and gateway.exists() and '"model_call"' in gateway.read_text():
                asks.reply(fresh[0] / asks.ASKS, {"stop": "person"})
                return
            time.sleep(0.1)

    threading.Thread(target=stop, daemon=True).start()
    code, said = _run({**home, "ANTHROPIC_BASE_URL": upstream}, "--no-open", *AGENT, plan=plan)
    assert "you stopped it" in said and "re-running" not in said
    [stopped] = [r for r in sorted(runs.iterdir()) if r not in (first, second, third)]
    end = json.loads((stopped / "bundle.json").read_text())["blocks"][-1]
    assert end["kind"] == "run_end" and end["body"]["outcome"] != "blocked"
