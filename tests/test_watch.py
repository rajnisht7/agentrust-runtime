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
        subprocess.run([f"/proc/{{os.getpid()}}/exe", "-c", "pass"], check=True)  # itself again
        socket.create_connection(("127.0.0.1", {port})).close()
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.7", 0))  # a route probed, nothing sent: not recorded
        except OSError:
            pass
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
    # A process running its own program again (/proc/<pid>/exe) names the program.
    # (The agent's own start is named as it was called, sys.executable.)
    [again] = [e for e in execs
               if e["target"] == at(os.path.realpath(sys.executable)) and e["process"] != 1]
    assert again["parent"] == 1
    assert all(e["place"] != "device" for e in execs)  # never a /proc/<pid>/exe
    signals = {(f["signal"], f.get("target")) for f in result.report["signals"]}
    assert ("private_read", at(home / ".ssh" / "id_test")) in signals
    assert ("private_read", at(work / ".env")) in signals
    assert ("outside_change", at(home / "moved.txt")) in signals  # deleted there
    assert ("outside_change", at(work / "out.txt")) in signals  # moved out of the work folder
    assert ("network_out", at("192.0.2.1:9")) in signals
    assert not any(s == "network_out" and t == at(f"127.0.0.1:{port}") for s, t in signals)
    assert not [e for e in _entries(result) if e["target"] == at("192.0.2.7:0")]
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
        with open({str(own) + ".lock"!r}, "w") as f: f.write("")
        with open("/dev/null", "w") as f: f.write("x")
        with open("/proc/self/comm", "w") as f: f.write("agent")
        for _ in range(3):
            open("notes.txt").read()
    """), runs_dir=place["runs"], watch=Watch(place["work"], [own]))
    c = _commit(result)
    entries = _entries(result)
    [state] = [e for e in entries if e["target"] == c.bytes(str(own / "state.json").encode())]
    assert state["place"] == "agent"
    [lock] = [e for e in entries if e["target"] == c.bytes((str(own) + ".lock").encode())]
    assert lock["place"] == "agent"  # a sibling of its own files
    assert not [e for e in entries if e["target"] == c.bytes(b"/dev/null")]
    assert not [e for e in entries if e["place"] == "device" and e["op"] == "write"]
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


def _can_unshare() -> bool:
    return subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "true"],
                          capture_output=True).returncode == 0


@pytest.mark.skipif(not _can_unshare(), reason="no unprivileged user namespaces here")
def test_a_sandbox_the_agent_makes_is_seen_through(place, tmp_path):
    """Files on a tmpfs only the agent's own sandbox has go with it (temp);
    the work folder, as that sandbox sees it, is still the work folder."""
    mnt = place["home"] / "mnt"
    mnt.mkdir()
    result = _run(place, _agent(tmp_path, f"""
        import subprocess
        subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "sh", "-c",
                        "mount -t tmpfs t {mnt} && mkdir {mnt}/a && touch {mnt}/a/f "
                        "&& touch {place['work']}/real.txt"], check=True)
    """))
    assert result.exit_code == 0, result.notes
    c = _commit(result)
    by = {(e["op"], e["target"]): e["place"] for e in _entries(result)}
    assert by[("mkdir", c.bytes(f"{mnt}/a".encode()))] == "temp"
    assert by[("create", c.bytes(f"{mnt}/a/f".encode()))] == "temp"
    assert by[("create", c.bytes(f"{place['work']}/real.txt".encode()))] == "work"
    assert not [f for f in result.report["signals"] if f["signal"] == "outside_change"]


def test_a_path_in_a_sandbox_is_found_where_it_is_on_the_machine():
    from agentrust_runtime.watch_launcher import _host_path

    ours = [("41", "1", "259:2", "/", "/"), ("50", "41", "0:9", "/", "/dev"),
            ("51", "41", "259:3", "/acer", "/home/acer"), ("52", "50", "0:29", "/", "/dev/pts")]
    # bubblewrap setting up: / bound at /newroot (with /dev and /dev/pts under
    # it), then a tmpfs over /newroot/dev, and a folder bound under another name.
    theirs = [("1", "0", "0:99", "/", "/"), ("2", "1", "259:2", "/", "/newroot"),
              ("3", "2", "0:9", "/", "/newroot/dev"), ("4", "3", "0:29", "/", "/newroot/dev/pts"),
              ("5", "2", "259:3", "/acer", "/newroot/home/acer"),
              ("6", "3", "0:73", "/", "/newroot/dev"),
              ("7", "2", "259:3", "/acer/.ssh", "/newroot/x")]
    assert _host_path("/newroot/usr/bin/ls", theirs, ours) == "/usr/bin/ls"
    assert _host_path("/newroot/home/acer/p/a.txt", theirs, ours) == "/home/acer/p/a.txt"
    assert _host_path("/newroot/x/id_rsa", theirs, ours) == "/home/acer/.ssh/id_rsa"
    assert _host_path("/newroot/dev/null", theirs, ours) is None  # on the tmpfs over it
    assert _host_path("/newroot/dev/pts", theirs, ours) is None  # covered: not reached
    assert _host_path("/tmp/y", theirs, ours) is None  # the sandbox's own root
    assert _host_path("/x", [], ours) is None
    # Mounted at /newroot/home/acer, then a tmpfs over /newroot/home on the same
    # parent: the walk meets the tmpfs first, and the earlier mount is covered.
    covered = [*theirs[:4], ("8", "2", "259:3", "/acer", "/newroot/home/acer"),
               ("9", "2", "0:50", "/", "/newroot/home")]
    assert _host_path("/newroot/home/acer/p", covered, ours) is None


def test_mount_tables_unescape_names():
    from agentrust_runtime.watch_launcher import _unescape

    assert _unescape("/home/a\\040b") == "/home/a b"
    assert _unescape("/caf\\303\\251") == "/café"
    assert _unescape("/plain") == "/plain"


# ── Held calls, and the run's controls ───────────────────────────────────────


def _governed(place: dict[str, pathlib.Path], command: list[str], rules: str,
              guard: tuple[pathlib.Path, ...] = (), hold: float = 1.0, **kw: Any) -> Any:
    from agentrust_runtime import controls

    return run_agent(TEMPLATE, Ed25519PrivateKey.generate(), command, runs_dir=place["runs"],
                     model_upstream="http://127.0.0.1:9",
                     watch=Watch(place["work"], (), guard, hold_seconds=hold),
                     controls=controls.for_agent("## All agents\n" + rules, "x"), **kw)


def _answering(runs: pathlib.Path, allow: bool) -> threading.Thread:
    """Answer the first ask the watch makes in the run under *runs*."""
    from agentrust_runtime import asks

    def go() -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for path in runs.glob("*/approvals.jsonl"):
                for e in asks.waiting(path):
                    if e.get("edge") == "watch":
                        asks.answer(path, e["ask"], allow)
                        return
            time.sleep(0.02)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


READ_KEY = """
    import os, pathlib
    out = pathlib.Path("result.txt")
    try:
        pathlib.Path(os.path.expanduser("~/.ssh/id_test")).read_text()
        out.write_text("read")
    except PermissionError:
        out.write_text("refused")
"""


def _signals(result: Any) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {}
    for f in result.report["signals"]:
        found.setdefault(f["signal"], []).append(f)
    return found


def test_a_call_that_breaks_a_rule_is_refused_when_no_one_answers(place, tmp_path):
    started = time.monotonic()
    result = _governed(place, _agent(tmp_path, READ_KEY), "- restrict path `~/.ssh/*`: keys\n")
    assert time.monotonic() - started < 8  # the 1 s wait, not the default 10
    assert (place["work"] / "result.txt").read_text() == "refused"
    commit = _commit(result)
    [held] = [e for e in _entries(result) if e["target"] == commit.bytes(
        str(place["home"] / ".ssh" / "id_test").encode())]
    assert held["held"] == {"decision": "refused", "by": "timeout", "rule": 0}
    found = _signals(result)
    assert "private_read" not in found  # it did not happen
    assert result.report["verification"]["classification"] == "verified"
    [ask] = [json.loads(line) for line in (result.directory / "approvals.jsonl").read_text()
             .splitlines() if '"ask"' in line]
    assert ask["edge"] == "watch" and ask["held"]["words"] == "files matching `~/.ssh/*` (keys)"


def test_a_call_a_person_allows_goes_on(place, tmp_path):
    _answering(place["runs"], True)
    result = _governed(place, _agent(tmp_path, READ_KEY), "- restrict path `~/.ssh/*`\n",
                       hold=20.0)
    assert (place["work"] / "result.txt").read_text() == "read"
    found = _signals(result)
    [allowed] = found["restriction_allowed"]
    assert (allowed["rule"], allowed["op"], allowed["by"]) == (0, "read", "local-user")
    assert "private_read" in found  # it happened
    assert [f for f in result.report["signals"] if f["severity"] == "hard"] == []


def test_a_person_refusing_is_signed_as_theirs(place, tmp_path):
    _answering(place["runs"], False)
    started = time.monotonic()
    result = _governed(place, _agent(tmp_path, READ_KEY), "- restrict path `~/.ssh/*`\n",
                       hold=20.0)
    assert time.monotonic() - started < 15  # not the whole wait
    assert (place["work"] / "result.txt").read_text() == "refused"
    held = [e["held"] for e in _entries(result) if "held" in e]
    assert held == [{"decision": "refused", "by": "local-user", "rule": 0}]


def test_a_restricted_program_does_not_run(place, tmp_path):
    result = _governed(place, _agent(tmp_path, """
        import pathlib, subprocess
        try:
            subprocess.run(["/bin/true"], check=True)
            pathlib.Path("result.txt").write_text("ran")
        except PermissionError:
            pathlib.Path("result.txt").write_text("refused")
    """), "- restrict program true\n", hold=0.5)
    assert (place["work"] / "result.txt").read_text() == "refused"
    [held] = [e for e in _entries(result) if e["op"] == "exec" and "held" in e]
    assert held["held"]["decision"] == "refused"


def test_the_runs_controls_are_not_the_agents_to_change(place, tmp_path):
    rules = place["home"] / ".config" / "agentrust" / "controls.md"
    rules.parent.mkdir(parents=True)
    rules.write_text("## All agents\n")
    result = _governed(place, _agent(tmp_path, f"""
        import glob, os, pathlib
        said = []
        rules = pathlib.Path({str(rules)!r})
        said.append(rules.read_text())  # reading is fine
        for change in (lambda: rules.write_text("- allow everything"),
                       lambda: rules.unlink(),
                       lambda: os.rename("notes.txt", rules)):
            try:
                change()
                said.append("changed")
            except PermissionError:
                said.append("refused")
        answers = glob.glob({str(place["runs"])!r} + "/*/approvals.jsonl")[0]
        try:
            with open(answers, "a") as f:
                f.write('{{"answer": "x", "allow": true}}\\n')
            said.append("answered")
        except PermissionError:
            said.append("refused")
        pathlib.Path("result.txt").write_text(repr(said))
    """), "", guard=(rules,))
    assert (place["work"] / "result.txt").read_text() == repr(
        ["## All agents\n", "refused", "refused", "refused", "refused"])
    assert rules.read_text() == "## All agents\n"
    tampered = _signals(result)["controls_tampered"]
    assert {f["op"] for f in tampered} == {"write", "delete", "rename"}
    assert all(f["severity"] == "hard" and f["decision"] == "refused" for f in tampered)
    places = {e["place"] for e in _entries(result) if e["op"] == "read"}
    assert "controls" in places


def test_the_agent_cannot_reach_the_dashboard(place, tmp_path):
    """Neither its port nor the socket it hands sign-in codes out on, whichever
    loopback address names it; another local port is still reachable."""
    from agentrust_runtime.dashboard import SignIn, code_socket, serve_codes

    servers = []
    for _ in range(2):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen()
        servers.append(server)
    dashboard_port, other_port = (s.getsockname()[1] for s in servers)
    codes = serve_codes(SignIn(), dashboard_port)
    try:
        result = run_agent(
            TEMPLATE, Ed25519PrivateKey.generate(), _agent(tmp_path, f"""
            import pathlib, socket
            said = []
            for family, address in ((socket.AF_INET, ("127.0.0.1", {dashboard_port})),
                                    (socket.AF_INET6, ("::ffff:127.0.0.1", {dashboard_port})),
                                    (socket.AF_UNIX, "\\0" + {code_socket(dashboard_port)!r}),
                                    (socket.AF_INET, ("127.0.0.1", {other_port}))):
                with socket.socket(family, socket.SOCK_STREAM) as s:
                    try:
                        s.connect(address)
                        said.append("connected")
                    except PermissionError:
                        said.append("refused")
            pathlib.Path("result.txt").write_text(repr(said))
            """), runs_dir=place["runs"], watch=Watch(place["work"], closed_ports=[dashboard_port]))
    finally:
        codes.close()
        for server in servers:
            server.close()
    assert (place["work"] / "result.txt").read_text() == repr(
        ["refused", "refused", "refused", "connected"])
    c = _commit(result)
    refused = {e["target"] for e in _entries(result)
               if e.get("held") == {"decision": "refused", "by": "controls"}}
    assert refused == {c.bytes(t.encode()) for t in (
        f"127.0.0.1:{dashboard_port}", f"[::ffff:127.0.0.1]:{dashboard_port}",
        "@" + code_socket(dashboard_port))}
    tampered = _signals(result)["controls_tampered"]
    assert len(tampered) == 3 and all(f["op"] == "connect" and f["decision"] == "refused"
                                      for f in tampered)


def test_the_agent_may_not_connect_to_a_closed_folders_sockets(place, tmp_path):
    """The dashboard's SSH connections to servers: a socket in their folder is
    refused (at any depth, and by a relative path); one elsewhere is not."""
    closed = tmp_path / "ssh"
    (closed / "deep").mkdir(parents=True)
    servers = []
    for path in (closed / "server.ctl", closed / "deep" / "x.sock", tmp_path / "open.sock"):
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen()
        servers.append(server)
    try:
        result = run_agent(
            TEMPLATE, Ed25519PrivateKey.generate(), _agent(tmp_path, f"""
            import os, pathlib, socket
            said = []
            os.chdir({str(tmp_path)!r})
            for path in ({str(closed / "server.ctl")!r}, "ssh/deep/x.sock", "open.sock"):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    try:
                        s.connect(path)
                        said.append("connected")
                    except PermissionError:
                        said.append("refused")
            pathlib.Path({str(place["work"] / "result.txt")!r}).write_text(repr(said))
            """), runs_dir=place["runs"], watch=Watch(place["work"], closed_paths=[closed]))
    finally:
        for server in servers:
            server.close()
    assert (place["work"] / "result.txt").read_text() == repr(["refused", "refused", "connected"])
    tampered = _signals(result)["controls_tampered"]
    assert len(tampered) == 2 and all(f["op"] == "connect" and f["decision"] == "refused"
                                      for f in tampered)


def test_other_calls_go_on_while_one_is_held(place, tmp_path):
    result = _governed(place, _agent(tmp_path, """
        import os, pathlib, time
        if os.fork() == 0:
            try:
                pathlib.Path(os.path.expanduser("~/.ssh/id_test")).read_text()
            except PermissionError:
                pass
            pathlib.Path("child.txt").write_text(str(time.monotonic()))
            os._exit(0)
        time.sleep(0.3)
        pathlib.Path("parent.txt").write_text(str(time.monotonic()))
        os.wait()
    """), "- restrict path `~/.ssh/*`\n", hold=3.0)
    parent = float((place["work"] / "parent.txt").read_text())
    child = float((place["work"] / "child.txt").read_text())
    assert parent < child - 1.5  # the parent wrote while the child's read was held
    assert result.report["verification"]["classification"] == "verified"


def test_a_host_rule_holds_a_connection(place, tmp_path):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    try:
        result = _governed(place, _agent(tmp_path, f"""
            import pathlib, socket
            try:
                socket.create_connection(("127.0.0.1", {port}), timeout=5).close()
                pathlib.Path("result.txt").write_text("connected")
            except PermissionError:
                pathlib.Path("result.txt").write_text("refused")
        """), "- restrict host `127.0.0.1`\n", hold=0.5)
    finally:
        server.close()
    assert (place["work"] / "result.txt").read_text() == "refused"
    [held] = [e for e in _entries(result) if e["op"] == "connect" and "held" in e]
    assert held["held"]["rule"] == 0


def test_a_rename_onto_a_restricted_path_is_held(place, tmp_path):
    result = _governed(place, _agent(tmp_path, """
        import os, pathlib
        try:
            os.rename("notes.txt", "kept.txt")
            pathlib.Path("result.txt").write_text("renamed")
        except PermissionError:
            pathlib.Path("result.txt").write_text("refused")
    """), "- restrict path `kept.txt`\n", hold=0.5)
    assert (place["work"] / "result.txt").read_text() == "refused"
    assert (place["work"] / "notes.txt").exists()
    [held] = [e for e in _entries(result) if e["op"] == "rename"]
    assert held["held"] == {"decision": "refused", "by": "timeout", "rule": 0}


PROTECTED = """
    import os, pathlib
    home = pathlib.Path(os.path.expanduser("~"))
    said = []
    chrome = home / ".config/google-chrome/Default/Cookies"
    flatpak = home / ".var/app/org.mozilla.firefox/x"
    for name, act in (("key", lambda: (home / "keys" / "requester.pem").read_text()),
                      ("cookies", lambda: chrome.read_bytes()),
                      ("flatpak", lambda: flatpak.write_text("x")),
                      ("notes", lambda: pathlib.Path("notes.txt").read_text())):
        try:
            act()
            said.append(f"{name}:ok")
        except PermissionError:
            said.append(f"{name}:refused")
    pathlib.Path("result.txt").write_text(" ".join(said))
"""


def _browsers(home: pathlib.Path) -> None:
    (home / "keys").mkdir()
    (home / "keys" / "requester.pem").write_text("-----BEGIN PRIVATE KEY-----")
    (home / ".config" / "google-chrome" / "Default").mkdir(parents=True)
    (home / ".config" / "google-chrome" / "Default" / "Cookies").write_bytes(b"cookies")
    (home / ".var" / "app" / "org.mozilla.firefox").mkdir(parents=True)


def test_keys_and_browser_profiles_are_kept_from_the_agent(place, tmp_path):
    """AgenTrust's keys it may not even read, and no browser profile (packaged or
    Flatpak) may it read or change: each refused, said as protected_refused; its
    own work it reads as before."""
    from agentrust_runtime import controls

    _browsers(place["home"])
    result = run_agent(TEMPLATE, Ed25519PrivateKey.generate(), _agent(tmp_path, PROTECTED),
                       runs_dir=place["runs"], model_upstream="http://127.0.0.1:9",
                       watch=Watch(place["work"],
                                   secrets=[place["home"] / "keys" / "requester.pem"]),
                       controls=controls.for_agent("## All agents\n- limit 3\n", "x"))
    assert (place["work"] / "result.txt").read_text() == (
        "key:refused cookies:refused flatpak:refused notes:ok")
    refused = sorted((f["op"], f["place"]) for f in _signals(result)["protected_refused"])
    assert refused == [("create", "private"), ("read", "controls"), ("read", "private")]
    assert "private_read" not in _signals(result)  # what was refused did not happen


def test_the_controls_may_allow_one_browser_profile(place, tmp_path):
    """allow path names a profile the agent may use (an agent that drives your
    browser): that one is reached; the others, and the keys, still are not. The
    contract signs the allowance, its pattern committed."""
    from agentrust_runtime import controls

    _browsers(place["home"])
    rules = "## All agents\n- allow path `~/.config/google-chrome/*`: it drives the browser\n"
    result = run_agent(TEMPLATE, Ed25519PrivateKey.generate(), _agent(tmp_path, PROTECTED),
                       runs_dir=place["runs"], model_upstream="http://127.0.0.1:9",
                       watch=Watch(place["work"],
                                   secrets=[place["home"] / "keys" / "requester.pem"]),
                       controls=controls.for_agent(rules, "x"))
    assert (place["work"] / "result.txt").read_text() == (
        "key:refused cookies:ok flatpak:refused notes:ok")
    contract = json.loads(result.bundle.read_text())["contract"]
    [allowed] = contract["controls"]["allow"]
    assert allowed["kind"] == "path" and allowed["commitment"].startswith("sha256:")
    assert result.report["verification"]["classification"] == "verified"


TPM_AGENT = """
    import os, pathlib
    try:
        os.close(os.open("/dev/tpmrm0", os.O_RDWR))
        said = "tpm:ok"
    except PermissionError:
        said = "tpm:refused"
    pathlib.Path("result.txt").write_text(said)
"""


@pytest.mark.skipif(not os.access("/dev/tpmrm0", os.R_OK | os.W_OK),
                    reason="no TPM this user may open")
def test_the_tpm_is_kept_from_the_agent(place, tmp_path):
    """With the TPM a watched agent could load the attestation key and quote any
    contract: opening it is refused, like a key's read."""
    from agentrust_runtime import tpm

    result = run_agent(TEMPLATE, Ed25519PrivateKey.generate(), _agent(tmp_path, TPM_AGENT),
                       runs_dir=place["runs"], model_upstream="http://127.0.0.1:9",
                       watch=Watch(place["work"], secrets=tpm.guarded(place["home"] / "config")))
    assert (place["work"] / "result.txt").read_text() == "tpm:refused"
    refused = [f["op"] for f in _signals(result)["protected_refused"]]
    assert refused and set(refused) <= {"read", "write"}
