"""The servers file, the ssh commands made from it, and how a server's runs are
named and timed here (hosts.py). The SSH connections themselves: test_hosts_ssh.py."""

from __future__ import annotations

import asyncio
import json
import shlex

import pytest

from agentrust_runtime import hosts
from agentrust_runtime.hosts import Host, HostsError


def test_a_host_is_checked_when_made() -> None:
    Host("prod-1", "deploy@prod.example.com", ("env", "A=b c", "/opt/agentrust"),
         ("Port=2222", "IdentityFile=/home/me/.ssh/id ed", "StrictHostKeyChecking=yes"))
    Host("box", "box")  # an SSH config alias


@pytest.mark.parametrize("name, destination, options", [
    ("Prod", "a@b", ()),                      # upper case
    ("-x", "a@b", ()),
    ("a" * 33, "a@b", ()),
    ("ok", "-oProxyCommand=sh", ()),           # an option, not a server
    ("ok", "-v@host", ()),
    ("ok", "a@-host", ()),
    ("ok", "a b", ()),
    ("ok", "a@b", ("ProxyCommand=sh -c id",)),  # runs a command
    ("ok", "a@b", ("LocalCommand=id",)),
    ("ok", "a@b", ("PermitLocalCommand=yes",)),
    ("ok", "a@b", ("KnownHostsCommand=id",)),
    ("ok", "a@b", ("Port",)),                  # no value
    ("ok", "a@b", ("Port=-1",)),
    ("ok", "a@b", ("IdentityFile=a\nb",)),
])
def test_a_host_that_could_run_a_command_or_is_malformed_is_refused(
        name: str, destination: str, options: tuple[str, ...]) -> None:
    with pytest.raises(HostsError):
        Host(name, destination, options=options)


def test_the_command_on_the_server_has_words_without_control_characters() -> None:
    with pytest.raises(HostsError):
        Host("a", "b", ())
    with pytest.raises(HostsError):
        Host("a", "b", ("agentrust\x00",))


def test_the_hosts_file_round_trips_readable_by_you_only(tmp_path) -> None:
    path = tmp_path / "conf" / "hosts.json"
    assert hosts.load(path) == []  # none yet
    listed = [Host("a", "u@a"), Host("b", "b", ("x",), ("Port=22",))]
    hosts.save(path, listed)
    assert path.stat().st_mode & 0o777 == 0o600
    assert hosts.load(path) == listed
    assert [p.name for p in path.parent.iterdir()] == ["hosts.json"]  # no temp file left


@pytest.mark.parametrize("text", [
    "not json", "[]", '{"hosts": {}}', '{"hosts": [{"name": "a"}]}',
    '{"hosts": [{"name": "a", "destination": "b"}, {"name": "a", "destination": "c"}]}',
    '{"hosts": [{"name": "a", "destination": "b", "options": ["ProxyCommand=x"]}]}',
])
def test_a_bad_hosts_file_is_refused_with_where_it_is(tmp_path, text: str) -> None:
    path = tmp_path / "hosts.json"
    path.write_text(text)
    with pytest.raises(HostsError, match=str(path)):
        hosts.load(path)


def test_a_name_is_made_from_the_server() -> None:
    assert hosts.name_for("deploy@Prod.example.com") == "prod"
    assert hosts.name_for("10.0.0.5") == "10"
    assert hosts.name_for("me@my_box") == "my-box"
    assert hosts.name_for("@@") == "server"


def test_ssh_never_asks_and_takes_the_server_after_dash_dash(tmp_path) -> None:
    host = Host("a", "u@h", options=("Port=2222",))
    argv = hosts.ssh_argv(host, tmp_path / "a.ctl")
    assert argv == ["ssh", "-S", str(tmp_path / "a.ctl"), "-o", "BatchMode=yes", "-o", "Port=2222"]
    assert "BatchMode=yes" not in hosts.ssh_argv(host, tmp_path / "a.ctl", batch=False)
    master = hosts.master_argv(host, tmp_path / "a.ctl", batch=True)
    assert master[-2:] == ["--", "u@h"] and "-M" in master and "ControlPersist=yes" in master
    assert "-f" in master and "-N" in master


def test_the_command_on_the_server_is_quoted_word_by_word() -> None:
    host = Host("a", "b", ("env", "X=$(id) y", "/opt/my agentrust"))
    line = hosts.remote_command(host, "dashboard-link")
    assert shlex.split(line) == ["env", "X=$(id) y", "/opt/my agentrust", "dashboard-link"]


@pytest.mark.parametrize("output, ok", [
    ('{"port": 8700, "code": "' + "a" * 43 + '"}\n', True),
    ('noise\n{"port": 8700, "code": "' + "a" * 43 + '"}', True),  # the last line
    ('{"port": 0, "code": "' + "a" * 43 + '"}', False),
    ('{"port": true, "code": "' + "a" * 43 + '"}', False),
    ('{"port": 8700, "code": "short"}', False),
    ('{"port": 8700, "code": "' + "a" * 40 + ';rm"}', False),
    ("", False), ("not json", False),
])
def test_what_the_server_printed_is_checked(output: str, ok: bool) -> None:
    if ok:
        assert hosts.parse_link(output) == (8700, "a" * 43)
    else:
        with pytest.raises(HostsError):
            hosts.parse_link(output)


def test_a_servers_run_is_named_and_timed_here() -> None:
    summary = {"name": "20261225T080131Z-c651f7b7", "finished": False, "written_at": 1000.5}
    got = hosts.local_summary(summary, "prod", offset=30.0)  # the server's clock runs 30 s ahead
    assert got == {"name": "prod~20261225T080131Z-c651f7b7", "host": "prod", "finished": False,
                   "written_at": 970.5}
    assert summary["name"] == "20261225T080131Z-c651f7b7"  # the server's copy untouched
    odd = hosts.local_summary({"name": "20261225T080131Z-c651f7b7", "written_at": True}, "p", 5.0)
    assert odd["written_at"] is True  # not a time
    assert hosts.REMOTE_RUN.match("prod~20261225T080131Z-c651f7b7")
    assert not hosts.REMOTE_RUN.match("prod~../x")


def test_server_sent_events_are_read_whole() -> None:
    class Lines:
        async def aiter_lines(self):  # noqa: ANN202 - as httpx.Response
            for line in ["retry: 1000", "", "event: now", "data: 12.5", "",
                         "event: runs", 'data: [{"name":', 'data: "x"}]', "",
                         "event: bad", "data: {", "", "data: 7", ""]:
                yield line

    async def read() -> list[tuple[str, object]]:
        return [e async for e in hosts._events(Lines())]  # type: ignore[arg-type]

    assert asyncio.run(read()) == [("now", 12.5), ("runs", [{"name": "x"}]), ("message", 7)]


def test_the_hub_follows_the_file_as_it_changes(tmp_path) -> None:
    """Hosts added, changed and removed in the file are followed, stopped and
    started again; a bad file keeps what was followed (no connection is made
    here: each Remote's follow is replaced)."""
    started: list[str] = []

    async def go() -> None:
        path = tmp_path / "hosts.json"
        hub = hosts.Hub(path, tmp_path / "ssh")

        async def follow(self: hosts.Remote) -> None:
            started.append(self.host.destination)
            await asyncio.sleep(3600)

        original = hosts.Remote.follow
        hosts.Remote.follow = follow  # type: ignore[method-assign]
        try:
            await hub.refresh()
            assert hub.remotes == {}
            hosts.save(path, [Host("a", "a1"), Host("b", "b1")])
            await hub.refresh()
            await asyncio.sleep(0)
            assert sorted(hub.remotes) == ["a", "b"]
            assert (tmp_path / "ssh").stat().st_mode & 0o777 == 0o700
            hosts.save(path, [Host("a", "a2")])  # a changed, b gone
            await hub.refresh()
            await asyncio.sleep(0)
            assert sorted(hub.remotes) == ["a"] and hub.remotes["a"].host.destination == "a2"
            path.write_text("broken")
            await hub.refresh()
            assert hub.problem and sorted(hub.remotes) == ["a"]
            await hub.stop()
        finally:
            hosts.Remote.follow = original  # type: ignore[method-assign]

    asyncio.run(go())
    assert started == ["a1", "b1", "a2"]


def test_only_a_run_name_from_a_server_is_listed(tmp_path) -> None:
    """A server's list is kept only for names a run can have: they go into links."""
    listed = [{"name": "20261225T080131Z-c651f7b7"}, {"name": "../x"}, {"name": "x~y"},
              {"name": "20261225T080131Z-c651f7b7/../a"}, {"nope": 1}, "text", None]
    assert [s["name"] for s in hosts.usable(listed)] == ["20261225T080131Z-c651f7b7"]
    remote = hosts.Remote(Host("a", "b"), tmp_path)
    remote.summaries = hosts.usable(listed)
    assert json.dumps(remote.status()) == json.dumps(
        {"name": "a", "destination": "b", "state": "connecting", "problem": None, "runs": 1,
         "witness": {"ledger": None, "yours": None}})
