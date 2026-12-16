"""Watching what an agent does on the machine (watch.py, watch_launcher.py):
real agents under the real watch, in a home of their own."""

from __future__ import annotations

import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any

import pytest
from agentrust_trace.edge import Committer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime import watch as watch_module
from agentrust_runtime.run import RunError, run_agent
from agentrust_runtime.watch import Watch

pytestmark = pytest.mark.skipif(watch_module.unavailable() is not None,
                                reason=str(watch_module.unavailable()))

TEMPLATE = {"requester": {"id": "workload:test"},
            "task": {"statement_commitment": "sha256:" + "1" * 64}}


@pytest.fixture
def place(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, pathlib.Path]:
    """A home with a key in ~/.ssh, and a work folder the agent starts in."""
    home, work = tmp_path / "home", tmp_path / "home" / "project"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_test").write_text("secret")
    work.mkdir()
    (work / "notes.txt").write_text("notes")
    (work / ".env").write_text("TOKEN=1")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(work)
    return {"home": home.resolve(), "work": work.resolve(), "runs": tmp_path / "runs"}


def _agent(tmp_path: pathlib.Path, code: str) -> list[str]:
    script = tmp_path / "agent.py"
    script.write_text(textwrap.dedent(code))
    return [sys.executable, "-I", str(script)]


def _run(place: dict[str, pathlib.Path], command: list[str], **kw: Any) -> Any:
    return run_agent(TEMPLATE, Ed25519PrivateKey.generate(), command, runs_dir=place["runs"],
                     watch=Watch(place["work"]), **kw)


def _blocks(result: Any) -> list[dict[str, Any]]:
    return json.loads(result.bundle.read_text())["blocks"]


def _entries(result: Any) -> list[dict[str, Any]]:
    return [e for b in _blocks(result) if b["edge"] == "watch" and b["kind"] == "activity"
            for e in b["body"]["entries"]]


def _commit(result: Any) -> Committer:
    key = (result.directory / "commitment.key").read_text().strip()
    import base64

    return Committer(base64.urlsafe_b64decode(key + "=" * (-len(key) % 4)))


def test_what_the_agent_does_is_recorded_and_classed(place, tmp_path):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    home, work = place["home"], place["work"]
    result = _run(place, _agent(tmp_path, f"""
        import os, socket, subprocess
        open("notes.txt").read()
        with open("out.txt", "w") as f: f.write("x")
        with open("out.txt", "w") as f: f.write("y")
        os.mkdir("sub")
        os.rename("out.txt", {str(home / "moved.txt")!r})
        os.unlink({str(home / "moved.txt")!r})
        open({str(home / ".ssh" / "id_test")!r}).read()
        open(".env").read()
        subprocess.run(["/bin/echo", "hi"], check=True)
        socket.create_connection(("127.0.0.1", {port})).close()
        try:
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("192.0.2.1", 9))
        except OSError:
            pass
    """))
    server.close()
    assert result.exit_code == 0, result.notes
    assert result.report["verification"]["classification"] == "verified"
    c = _commit(result)

    def at(path: pathlib.Path | str) -> str:
        return c.bytes(str(path).encode())

    [start] = [b for b in _blocks(result) if b["kind"] == "run_start"]
    assert start["body"]["watch"] == {"mechanism": "linux-seccomp", "area": at(work)}
    seen = {(e["op"], e["target"], e["place"]) for e in _entries(result)}
    for want in [("read", at(work / "notes.txt"), "work"),
                 ("create", at(work / "out.txt"), "work"),
                 ("write", at(work / "out.txt"), "work"),
                 ("mkdir", at(work / "sub"), "work"),
                 ("delete", at(home / "moved.txt"), "home"),
                 ("read", at(home / ".ssh" / "id_test"), "private"),
                 ("read", at(work / ".env"), "private"),
                 ("exec", at("/usr/bin/echo"), "system"),
                 ("connect", at(f"127.0.0.1:{port}"), "local"),
                 ("send", at("192.0.2.1:9"), "internet")]:
        assert want in seen, want
    [moved] = [e for e in _entries(result) if e["op"] == "rename"]
    assert (moved["target"], moved["place"], moved["to"], moved["to_place"]) == (
        at(work / "out.txt"), "work", at(home / "moved.txt"), "home")
    # Processes are numbered as first seen: the agent's interpreter, then echo,
    # which it started, with its arguments.
    execs = [e for e in _entries(result) if e["op"] == "exec"]
    agent, echo = execs[0], next(e for e in execs if e["target"] == at("/usr/bin/echo"))
    assert agent["process"] == 1 and echo["parent"] == 1 and echo["process"] == 2
    assert echo["argv"] == at(json.dumps(["/bin/echo", "hi"]))
    signals = {(f["signal"], f.get("target")) for f in result.report["signals"]}
    assert ("private_read", at(home / ".ssh" / "id_test")) in signals
    assert ("private_read", at(work / ".env")) in signals
    assert ("outside_change", at(home / "moved.txt")) in signals  # deleted there
    assert ("outside_change", at(work / "out.txt")) in signals  # moved out of the work folder
    assert ("network_out", at("192.0.2.1:9")) in signals
    assert not any(s == "network_out" and t == at(f"127.0.0.1:{port}") for s, t in signals)
    # The paths themselves are kept for the run's owner, not in the bundle.
    kept = (result.directory / "content" / "watch.jsonl").read_text()
    assert at(home / ".ssh" / "id_test") in kept


def test_the_agents_exit_and_signal_come_through(place, tmp_path):
    assert _run(place, _agent(tmp_path, "raise SystemExit(3)")).exit_code == 3
    killed = _run(place, _agent(tmp_path,
                                "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"))
    assert killed.exit_code == 128 + signal.SIGTERM
    end = [b for b in _blocks(killed) if b["kind"] == "run_end"][0]["body"]
    assert end["outcome"] == "killed" and end["exit_signal"] == "SIGTERM"


def test_the_agent_runs_with_no_new_privileges(place, tmp_path):
    out = tmp_path / "status"
    _run(place, _agent(tmp_path, f"""
        import shutil
        shutil.copy("/proc/self/status", {str(out)!r})
    """))
    assert "NoNewPrivs:\t1" in out.read_text()  # sudo cannot raise its privileges


def test_a_process_the_agent_leaves_running_keeps_working(place, tmp_path):
    late = place["work"] / "late.txt"
    started = time.monotonic()
    result = _run(place, _agent(tmp_path, f"""
        import subprocess
        subprocess.Popen(["/bin/sh", "-c", "sleep 1; echo done > {late}"],
                         start_new_session=True)
    """))
    assert result.exit_code == 0 and time.monotonic() - started < 30
    deadline = time.monotonic() + 15
    while not late.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert late.read_text() == "done\n"  # its calls were still answered after the run


def test_kill_ends_the_agent_not_the_launcher(place, tmp_path):
    watch = Watch(place["work"])
    argv, fds = watch.command(_agent(tmp_path, """
        import signal, time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(60)
    """), dict(os.environ))
    launcher = subprocess.Popen(argv, pass_fds=fds)
    watch.started()
    got: list[int] = []
    waiting = threading.Thread(target=lambda: got.append(watch.wait()))
    waiting.start()
    deadline = time.monotonic() + 10
    while watch.agent_pid is None and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.5)
    launcher.terminate()  # passed on, and ignored
    time.sleep(0.5)
    assert not watch.ended.is_set()
    watch.kill()
    waiting.join(10)
    assert got == [-signal.SIGKILL]
    assert launcher.wait(10) == 0  # it ended once no process with the watch was left
    watch.close()


def test_a_run_is_refused_where_the_watch_cannot_run(place, monkeypatch):
    monkeypatch.setattr(watch_module.sys, "platform", "darwin")
    with pytest.raises(RunError, match="cannot watch the agent: the watch runs on Linux only"):
        _run(place, ["true"])


def test_the_agents_own_files_and_repeats(place, tmp_path):
    own = place["home"] / ".agentconf"
    own.mkdir()
    result = run_agent(TEMPLATE, Ed25519PrivateKey.generate(), _agent(tmp_path, f"""
        with open({str(own / "state.json")!r}, "w") as f: f.write("{{}}")
        for _ in range(3):
            open("notes.txt").read()
    """), runs_dir=place["runs"], watch=Watch(place["work"], [own]))
    c = _commit(result)
    entries = _entries(result)
    [state] = [e for e in entries if e["target"] == c.bytes(str(own / "state.json").encode())]
    assert state["place"] == "agent"
    assert not [f for f in result.report["signals"] if f["signal"] == "outside_change"]
    reads = [e for e in entries if e["op"] == "read"
             and e["target"] == c.bytes(str(place["work"] / "notes.txt").encode())]
    assert [e["count"] for e in reads] == [3]  # one entry, three calls


def test_a_stop_from_outside_reaches_the_agent(place, tmp_path):
    watch = Watch(place["work"])
    argv, fds = watch.command(_agent(tmp_path, "import time; time.sleep(60)"), dict(os.environ))
    launcher = subprocess.Popen(argv, pass_fds=fds)
    watch.started()
    deadline = time.monotonic() + 10
    while watch.agent_pid is None and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.3)
    got: list[int] = []
    waiting = threading.Thread(target=lambda: got.append(watch.wait()))
    waiting.start()
    launcher.terminate()  # passed on to the agent
    waiting.join(10)
    assert got == [-signal.SIGTERM]
    assert launcher.wait(10) == 0
    watch.close()
