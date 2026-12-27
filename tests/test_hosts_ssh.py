"""Servers reached over a real SSH connection (hosts.py, agentrust connect): a
private sshd on a free port, for this user, with its own keys; a "server" and a
"laptop" as two sets of XDG folders on this machine."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization

from agentrust_runtime import asks, launch
from agentrust_runtime import hosts as servers
from agentrust_runtime.dashboard import create_app, fetch_code
from tests.conftest import serve, sign_in_pages
from tests.test_dashboard_browser import _open_run, _status, sync_api
from tests.test_e2e_agents import CLI
from tests.test_wrapper import AGENT, WEATHER, _go, _template

SSHD = shutil.which("sshd") or "/usr/sbin/sshd"
pytestmark = pytest.mark.skipif(not (shutil.which("ssh") and os.path.exists(SSHD)),
                                reason="needs OpenSSH (ssh and sshd)")
AGENTRUST = str(pathlib.Path(sys.executable).with_name("agentrust"))


def tpm_unavailable() -> str | None:
    from agentrust_runtime import tpm

    return tpm.unavailable()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest.fixture(scope="module")
def sshd(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    """A private sshd for this user, keys only, local forwarding allowed."""
    folder = tmp_path_factory.mktemp("sshd")
    os.chmod(folder, 0o700)
    for key in ("host_key", "client_key"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(folder / key)],
                       check=True)
    shutil.copy(folder / "client_key.pub", folder / "authorized_keys")
    port = _free_port()
    (folder / "sshd_config").write_text(
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {folder / 'host_key'}\n"
        f"PidFile {folder / 'sshd.pid'}\nAuthorizedKeysFile {folder / 'authorized_keys'}\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n"
        "StrictModes no\nAllowTcpForwarding local\nAllowStreamLocalForwarding local\n"
        "LogLevel ERROR\n")
    process = subprocess.Popen([SSHD, "-D", "-f", str(folder / "sshd_config"),
                                "-E", str(folder / "sshd.log")])
    deadline = time.monotonic() + 10
    while True:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                break
        if time.monotonic() > deadline or process.poll() is not None:
            process.kill()
            pytest.skip(f"sshd did not start: {(folder / 'sshd.log').read_text()[-300:]}")
        time.sleep(0.05)
    yield {"port": port, "key": folder / "client_key", "known": folder / "known_hosts"}
    process.terminate()
    process.wait(10)


def _xdg(base: pathlib.Path) -> dict[str, str]:
    return {"XDG_CONFIG_HOME": str(base / "config"), "XDG_DATA_HOME": str(base / "data"),
            "XDG_STATE_HOME": str(base / "state")}


@pytest.fixture
def sides(tmp_path: pathlib.Path, sshd: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """A server and a laptop (their XDG folders), the ssh options to reach the
    server, and the command that runs agentrust there; everything they start
    is stopped afterwards."""
    server, laptop = tmp_path / "server", tmp_path / "laptop"
    runs = server / "data" / "agentrust" / "runs"
    runs.mkdir(parents=True, mode=0o700)
    os.chmod(runs.parent, 0o700)
    options = [f"Port={sshd['port']}", f"IdentityFile={sshd['key']}",
               f"UserKnownHostsFile={sshd['known']}", "StrictHostKeyChecking=accept-new"]
    command = ["env", *(f"{k}={v}" for k, v in _xdg(server).items()), AGENTRUST]
    # The laptop's own runtime folder, short as a real one is (sockets' paths are short).
    runtime = pathlib.Path(tempfile.mkdtemp(prefix="ar-", dir="/tmp"))
    env = {**os.environ, **_xdg(laptop), "XDG_RUNTIME_DIR": str(runtime)}
    found = {"server": server, "laptop": laptop, "runs": runs, "options": options,
             "command": command, "env": env, "ssh": launch.ssh_folder(env)}
    yield found
    for side in (server, laptop):
        with contextlib.suppress(OSError, ValueError, KeyError):
            pid = json.loads((side / "state" / "agentrust" / "dashboard.json").read_text())["pid"]
            os.kill(int(pid), signal.SIGKILL)
    for control in found["ssh"].glob("*.ctl"):
        subprocess.run(["ssh", "-S", str(control), "-O", "exit", "127.0.0.1"],
                       capture_output=True, check=False)
    shutil.rmtree(runtime, ignore_errors=True)


def _connect(sides: dict[str, Any], *extra: str, name: str = "srv",
             command: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    argv = [AGENTRUST, "connect", "127.0.0.1", "--name", name, "--no-open",
            "--agentrust", " ".join(command or sides["command"])]
    for option in sides["options"]:
        argv += ["-o", option]
    return subprocess.run([*argv, *extra], env=sides["env"], capture_output=True, text=True,
                          timeout=180, check=False)


def _laptop_url(sides: dict[str, Any]) -> str:
    state = json.loads((sides["laptop"] / "state" / "agentrust" / "dashboard.json").read_text())
    return f"http://127.0.0.1:{state['port']}"


def _wait(check: Any, seconds: float = 40.0) -> Any:
    deadline = time.monotonic() + seconds
    while True:
        found = check()
        if found or time.monotonic() > deadline:
            return found
        time.sleep(0.3)


def _host_state(url: str) -> str | None:
    hosts = httpx.get(f"{url}/api/hosts", timeout=10).json()["hosts"]
    return hosts[0]["state"] if hosts else None


def _signed_in(url: str) -> httpx.Cookies:
    port = int(url.rsplit(":", 1)[1])
    response = httpx.get(f"{url}/login?code={fetch_code(port)}", follow_redirects=False)
    return response.cookies


def test_connect_shows_a_servers_runs_here_and_carries_changes(sides, setup) -> None:
    run = _go({**setup, "tmp": sides["server"] / "data" / "agentrust"},
              [["tool", "weather.get", WEATHER]], model=False).directory
    assert run.parent == sides["runs"]
    done = _connect(sides)
    assert done.returncode == 0, done.stderr
    assert "connected: srv (127.0.0.1)" in done.stderr
    laptop = sides["laptop"]
    assert (laptop / "config" / "agentrust" / "hosts.json").stat().st_mode & 0o777 == 0o600
    assert sides["ssh"].stat().st_mode & 0o777 == 0o700
    url = _laptop_url(sides)
    named = f"srv~{run.name}"
    listed = _wait(lambda: [r for r in httpx.get(f"{url}/api/runs").json() if r["name"] == named])
    assert listed and listed[0]["host"] == "srv" and listed[0]["finished"] is True
    got = httpx.get(f"{url}/api/runs/{named}").json()
    assert got["name"] == named  # the page asks for the rest by this name
    assert got["blocks"] == json.loads((run / "bundle.json").read_text())["blocks"]
    with httpx.stream("GET", f"{url}/api/runs/{named}/events", timeout=30) as stream:
        lines = []
        for line in stream.iter_lines():
            lines.append(line)
            if line.startswith("data:"):
                break
    assert "event: finished" in lines and json.loads(lines[-1][5:])["name"] == named
    # A change: refused unless signed in here, from this page; then the server takes it.
    body = json.dumps({"label": "From the laptop"})
    headers = {"content-type": "application/json", "origin": url}
    assert httpx.post(f"{url}/api/runs/{named}/label", content=body,
                      headers=headers).status_code == 401
    cookies = _signed_in(url)
    assert httpx.post(f"{url}/api/runs/{named}/label", content=body, cookies=cookies,
                      headers={**headers, "origin": "http://evil.example"}).status_code == 403
    taken = httpx.post(f"{url}/api/runs/{named}/label", content=body, cookies=cookies,
                       headers=headers)
    assert taken.status_code == 200
    assert json.loads((run / "label.json").read_text()) == {"label": "From the laptop"}
    assert _wait(lambda: httpx.get(f"{url}/api/runs").json()[0].get("label") == "From the laptop")
    # Nothing else reaches it.
    assert httpx.get(f"{url}/api/runs/nope~{run.name}").status_code == 404
    assert httpx.get(f"{url}/api/runs/srv~{run.name}/../../x").status_code == 404
    assert httpx.delete(f"{url}/api/runs/{named}/label").status_code == 405
    # The server's session never comes back to this page.
    assert "set-cookie" not in httpx.get(f"{url}/api/runs/{named}").headers


def test_the_dashboard_reconnects_after_a_drop_and_a_restart(sides, setup) -> None:
    run = _go({**setup, "tmp": sides["server"] / "data" / "agentrust"},
              [["tool", "weather.get", WEATHER]], model=False).directory
    assert _connect(sides).returncode == 0
    url = _laptop_url(sides)
    named = f"srv~{run.name}"
    control = next(sides["ssh"].glob("*.ctl"))
    # The SSH connection falls: the dashboard connects again (with the key, asking nothing).
    subprocess.run(["ssh", "-S", str(control), "-O", "exit", "127.0.0.1"], capture_output=True,
                   check=True)
    assert _wait(lambda: _host_state(url) == "disconnected", 10)
    assert _wait(lambda: _host_state(url) == "connected")
    assert httpx.get(f"{url}/api/runs/{named}", timeout=60).status_code == 200
    # The server's dashboard stops (as a restart does): it exits, open streams and
    # all, and the next request starts it again and signs in to it.
    state = sides["server"] / "state" / "agentrust" / "dashboard.json"
    pid = json.loads(state.read_text())["pid"]
    os.kill(pid, signal.SIGTERM)
    assert _wait(lambda: not _alive(pid), 8), "the stopped dashboard did not exit"
    assert httpx.get(f"{url}/api/runs/{named}", timeout=60).status_code == 200
    assert json.loads(state.read_text())["pid"] != pid
    assert _wait(lambda: _host_state(url) == "connected")
    # This machine's dashboard is replaced while the SSH connection stays, still
    # holding the old dashboard's forward: the new one connects all the same
    # (OpenSSH takes a forward it has as done and makes no socket for it).
    old = json.loads((sides["laptop"] / "state" / "agentrust" / "dashboard.json").read_text())
    os.kill(old["pid"], signal.SIGKILL)
    assert _connect(sides).returncode == 0  # starts this machine's dashboard again
    url = _laptop_url(sides)
    assert _wait(lambda: _host_state(url) == "connected")
    assert httpx.get(f"{url}/api/runs/{named}", timeout=60).status_code == 200


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        return pathlib.Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z"
    except OSError:
        return False


def test_connect_says_what_is_wrong(sides) -> None:
    gone = _connect(sides, command=["/nonexistent/agentrust"])
    assert gone.returncode == 1 and "not on the server's PATH" in gone.stderr
    bad = subprocess.run([AGENTRUST, "connect", "127.0.0.1", "-o", "ProxyCommand=sh -c id",
                          "--no-open"], env=sides["env"], capture_output=True, text=True,
                         timeout=60, check=False)
    assert bad.returncode != 0 and "ProxyCommand" in bad.stderr
    away = subprocess.run([AGENTRUST, "connect", "127.0.0.1", "--name", "away", "--no-open",
                           "-o", f"Port={_free_port()}", "-o", "ConnectTimeout=5"],
                          env=sides["env"], capture_output=True, text=True, timeout=60,
                          check=False)
    assert away.returncode == 1 and "cannot connect to 127.0.0.1" in away.stderr
    deep = sides["laptop"] / ("d" * 90)
    deep.mkdir(parents=True)
    too_deep = subprocess.run(
        [AGENTRUST, "connect", "127.0.0.1", "--no-open", *sum((["-o", o] for o in sides["options"]),
                                                             [])],
        env={**sides["env"], "XDG_RUNTIME_DIR": str(deep)}, capture_output=True, text=True,
        timeout=60, check=False)
    assert too_deep.returncode == 1 and "too deep for a socket's path" in too_deep.stderr
    assert servers.load(sides["laptop"] / "config" / "agentrust" / "hosts.json") == []


def test_hosts_are_listed_and_removed(sides, setup) -> None:
    _go({**setup, "tmp": sides["server"] / "data" / "agentrust"},
        [["tool", "weather.get", WEATHER]], model=False)
    assert _connect(sides).returncode == 0
    url = _laptop_url(sides)
    listed = subprocess.run([AGENTRUST, "hosts"], env=sides["env"], capture_output=True,
                            text=True, timeout=60, check=True).stdout
    assert listed.split() == ["srv", "127.0.0.1", "connected"]
    removed = subprocess.run([AGENTRUST, "hosts", "remove", "srv"], env=sides["env"],
                             capture_output=True, text=True, timeout=60, check=False)
    assert removed.returncode == 0, removed.stderr
    assert servers.load(sides["laptop"] / "config" / "agentrust" / "hosts.json") == []
    assert not list(sides["ssh"].glob("*"))
    # The dashboard lets the server go (it reads the file again as it changes).
    assert _wait(lambda: httpx.get(f"{url}/api/hosts").json()["hosts"] == [], 15)
    assert not [r for r in httpx.get(f"{url}/api/runs").json() if r.get("host")]


# ── In the browser: a server's held action, answered here ───────────────────


def _held_on_server(setup: dict[str, Any], runs: pathlib.Path, config: pathlib.Path | None = None
                    ) -> tuple[subprocess.Popen[str], pathlib.Path]:
    """`agentrust run --approvals` on the server: an agent that asks for the
    weather tool; returns once the action is held."""
    tmp = setup["tmp"]
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--approvals", "--watch",
         "--approval-timeout", "120", "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps([["loop", "fake-agent"]]),
             **({"XDG_CONFIG_HOME": str(config)} if config else {})},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = sorted(runs.glob(f"*/{asks.ASKS}"))
        if found and asks.waiting(found[-1]):
            return process, found[-1].parent
        if process.poll() is not None:
            break
        time.sleep(0.1)
    process.kill()
    raise AssertionError(f"the run never held an action: {process.communicate()[1][-800:]}")


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        launched = p.chromium.launch()
        yield launched
        launched.close()


@pytest.fixture
def page(browser: Any) -> Iterator[Any]:
    context = browser.new_context(viewport={"width": 1400, "height": 900})
    opened = context.new_page()
    sign_in_pages(opened)
    problems: list[str] = []
    opened.on("pageerror", lambda e: problems.append(str(e)))
    opened.problems = problems
    yield opened
    context.close()


def test_a_held_action_on_a_server_is_answered_from_this_machine(sides, setup, page) -> None:
    process, directory = _held_on_server(setup, sides["runs"])
    try:
        assert _connect(sides).returncode == 0
        # This machine's dashboard, in this process (as `agentrust dashboard` makes it).
        local = sides["laptop"] / "runs"
        local.mkdir(mode=0o700)
        url, stop = serve(create_app(local, hosts=sides["laptop"] / "config" / "agentrust"
                                     / servers.HOSTS_FILE,
                                     ssh_folder=sides["ssh"],
                                     poll=0.2))
        try:
            page.goto(url + "/")
            sync_api.expect(page.get_by_test_id("server")).to_have_attribute(
                "data-state", "connected", timeout=40000)
            row = page.get_by_test_id("run-host")
            sync_api.expect(row).to_have_text("srv", timeout=20000)
            _open_run(page, url, f"srv~{directory.name}")
            ask = page.get_by_test_id("ask")
            sync_api.expect(ask).to_be_visible(timeout=20000)
            assert "weather_get" in ask.inner_text()
            page.get_by_test_id("ask-allow").click()
            assert process.wait(60) == 0  # the agent on the server went on
            bundle = json.loads((directory / "bundle.json").read_text())
            [approval] = [b for b in bundle["blocks"] if b["kind"] == "approval"]
            assert approval["body"]["decision"] == "approved"
            assert approval["body"]["approver"] not in ("timeout", "remembered", "controls")
            # Ended and verified here (with info signals only: first uses).
            sync_api.expect(page.get_by_test_id("run-status").first).to_have_text(
                re.compile(r"^(Verified|Worth knowing \d+)$"), timeout=30000)
            # The open run's view learns the run ended a moment after the list does.
            box = page.get_by_test_id("run-view").get_by_test_id("status")
            sync_api.expect(box).not_to_have_attribute("data-state", "live", timeout=20000)
            assert _status(page, f"srv~{directory.name}")[0] in ("info", "none")
        finally:
            stop()
    finally:
        process.kill()
    assert page.problems == []


def test_a_server_pins_your_passkey_and_takes_your_signed_answer(sides, setup, page) -> None:
    """A passkey set up here goes to the server on connect; a run there pins it;
    allowed here, the answer is signed here and taken there. Removed here, it is
    removed there too."""
    from agentrust_trace import answers

    from agentrust_runtime import approvers as passkeys

    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True,
        "automaticPresenceSimulation": True}})
    laptop_keys = sides["laptop"] / "config" / "agentrust" / passkeys.FILE
    server_keys = sides["server"] / "config" / "agentrust" / passkeys.FILE
    local = sides["laptop"] / "runs"
    local.mkdir(parents=True, mode=0o700)
    app = create_app(local, hosts=sides["laptop"] / "config" / "agentrust" / servers.HOSTS_FILE,
                     ssh_folder=sides["ssh"], approvers=laptop_keys, poll=0.2)
    url, stop = serve(app)
    here = url.replace("127.0.0.1", "localhost")
    process = None
    try:
        page.goto(f"{here}/login?code={app.state.sign_in.code()}")
        page.get_by_test_id("passkeys-open").click()
        page.get_by_test_id("passkey-name").fill("laptop")
        page.get_by_test_id("passkey-add").click()
        sync_api.expect(page.get_by_test_id("passkey")).to_have_count(1, timeout=15000)
        page.get_by_test_id("passkeys-close").click()
        [mine] = passkeys.load(laptop_keys)
        assert _connect(sides).returncode == 0
        assert passkeys.load(server_keys) == [mine]  # copied on connect
        process, directory = _held_on_server(setup, sides["runs"], sides["server"] / "config")
        contract = json.loads((directory / "contract.json").read_text())
        assert contract["approvals"]["approvers"] == [mine]
        sync_api.expect(page.get_by_test_id("server")).to_have_attribute(
            "data-state", "connected", timeout=40000)
        page.goto(f"{here}/#run=srv~{directory.name}")
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=20000)
        page.get_by_test_id("ask-allow").click()
        assert process.wait(60) == 0  # signed here, taken there
        bundle = json.loads((directory / "bundle.json").read_text())
        [approval] = [b for b in bundle["blocks"] if b["kind"] == "approval"]
        assert answers.check_signed(approval, [mine]) is None
        # Taken away here: the dashboard takes it away there too.
        page.get_by_test_id("passkeys-open").click()
        page.get_by_test_id("passkey-remove").click()
        sync_api.expect(page.get_by_test_id("passkeys-none")).to_be_visible()
        assert _wait(lambda: passkeys.load(server_keys) == [], 20)
    finally:
        if process is not None:
            process.kill()
        stop()
    assert page.problems == []


def test_machines_witness_each_others_run_ledgers(sides, monkeypatch) -> None:
    """Connected, the laptop holds the server's ledger to the head it kept of
    it, and leaves its own ledger's head with the server, every one kept there;
    a ledger rewritten on either side, even signed again with its own key, is
    found from the laptop."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agentrust_runtime import ledger as runs_ledger
    from agentrust_runtime import witness as witnesses

    monkeypatch.setattr(servers, "WITNESS_EVERY", 0.5)
    run = "sha256:" + "1" * 64
    server_key, laptop_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    server_at = runs_ledger.location(sides["runs"], _xdg(sides["server"]))
    runs_ledger.Ledger(server_at, server_key).add("start", run, "on-server",
                                                  contract="sha256:" + "a" * 64)
    local = sides["laptop"] / "runs"
    local.mkdir(mode=0o700, parents=True)
    laptop_at = runs_ledger.location(local)
    runs_ledger.Ledger(laptop_at, laptop_key).add("start", run, "on-laptop",
                                                  contract="sha256:" + "b" * 64)
    assert _connect(sides).returncode == 0
    witnessed = sides["laptop"] / "state" / "agentrust" / witnesses.FILE
    url, stop = serve(create_app(local, hosts=sides["laptop"] / "config" / "agentrust"
                                 / servers.HOSTS_FILE, ssh_folder=sides["ssh"],
                                 witnessed=witnessed, poll=0.2))

    def witness(want: dict[str, str]) -> dict[str, Any]:
        deadline = time.monotonic() + 60
        while True:
            [host] = httpx.get(f"{url}/api/hosts").json()["hosts"]
            if host.get("witness") == want or time.monotonic() > deadline:
                return host
            time.sleep(0.3)

    try:
        assert witness({"ledger": "verified", "yours": "verified"})["witness"] == {
            "ledger": "verified", "yours": "verified"}
        # The server keeps the laptop's head; the laptop keeps the server's.
        kept = json.loads((sides["server"] / "state" / "agentrust" / witnesses.FILE).read_text())
        assert [d["head"]["seq"] for [d] in kept["deposits"].values()] == [0]
        assert json.loads(witnessed.read_text())["seen"]["srv"]["head"]["seq"] == 0
        # The server's ledger rewritten with its own key: found here.
        (server_at / runs_ledger.FILE).unlink()
        runs_ledger.Ledger(server_at, server_key).add("start", "sha256:" + "2" * 64, "other",
                                                      contract="sha256:" + "a" * 64)
        assert witness({"ledger": "rewritten", "yours": "verified"})["witness"]["ledger"] == (
            "rewritten")
        # And the laptop's own: the server's heads of it no longer held.
        (laptop_at / runs_ledger.FILE).unlink()
        runs_ledger.Ledger(laptop_at, laptop_key).add("start", "sha256:" + "3" * 64, "other",
                                                      contract="sha256:" + "b" * 64)
        assert witness({"ledger": "rewritten", "yours": "rewritten"})["witness"]["yours"] == (
            "rewritten")
    finally:
        stop()


@pytest.mark.skipif(tpm_unavailable() is not None, reason="no usable TPM here")
def test_a_server_tpm_is_enrolled_by_this_machine(sides) -> None:
    """`agentrust tpm enroll --server`: the server makes its attestation key, this
    machine runs the challenge against its EK and signs; a run's quote on the
    server then verifies as enrolled by this machine's key."""
    import base64

    from agentrust_trace import tpm as attestation
    from cryptography.hazmat.primitives import serialization

    from agentrust_runtime import launch, tpm

    assert _connect(sides).returncode == 0
    done = subprocess.run([AGENTRUST, "tpm", "enroll", "--server", "srv"], env=sides["env"],
                          capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stderr
    assert "srv's TPM is enrolled, signed by this machine" in done.stderr
    server_config = sides["server"] / "config" / "agentrust"
    kept = tpm.enrolled(server_config)
    assert kept is not None and kept["by"]["kind"] == "machine"
    laptop_key, _ = launch.requester_key(sides["laptop"] / "config" / "agentrust" / "requester.pem")
    raw = laptop_key.public_key().public_bytes(serialization.Encoding.Raw,
                                               serialization.PublicFormat.Raw)
    assert base64.urlsafe_b64decode(kept["by"]["key"]["x"] + "=") == raw
    contract = {"v": "a run on the server"}
    checked = attestation.verify_attestation(tpm.quote(server_config, contract), contract,
                                             attestation.known_roots())
    assert checked == {"classification": "attested", "codes": [],
                       "enrolled_by": {"kind": "machine", "key": kept["by"]["key"]},
                       "boot_state_changed": False}
