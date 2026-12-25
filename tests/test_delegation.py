"""A run hands a task to an agent hosted for other runs: two linked runs that
verify as a group (docs/rfcs/run-groups.md in trace-spec)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
from typing import Any

import pytest
from agentrust_trace.group import verify_run_group
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

pytest.importorskip("ca2a_runtime")

from agentrust_runtime import delegation  # noqa: E402
from agentrust_runtime.delegation import tool  # noqa: E402
from agentrust_runtime.host import AgentHost, create_app, narrowed  # noqa: E402
from agentrust_runtime.run import run_agent  # noqa: E402
from tests.conftest import serve  # noqa: E402

AGENTS = pathlib.Path(__file__).resolve().parent / "agents"
# The installed entry point beside this interpreter (see delegation/tool.py).
SCRIPT = pathlib.Path(sys.executable).parent / "agentrust-delegate-tool"
POLICY = ('@id("delegation-permitted")\n'
          'permit (principal, action == Action::"Agent.delegate", resource);\n')


def delegation_cmcp_setup(directory: pathlib.Path) -> pathlib.Path:
    """A cMCP setup whose one server is the agent.delegate tool, pinned by its script."""
    demo = pathlib.Path(__file__).resolve().parents[2] / "integrations" / "demos" / \
        "demo-10-model-gateway"
    policies = directory / "policies"
    policies.mkdir(parents=True)
    (policies / "allow.cedar").write_text(POLICY)
    for name in ("manifest.json", "schema.cedarschema"):
        (policies / name).write_text((demo / "policies" / name).read_text())
    (directory / "servers.yaml").write_text(
        f"servers:\n  - name: Agents\n    command: {SCRIPT}\n"
        f"    measure_target: {tool.__file__}\n"
        "    compliance_domain: internal\n    sensitivity_level: public\n"
        "    requires_baa: false\n")
    subprocess.run([sys.executable, "-c", "from cmcp_runtime.cli import main; main()",
                    "catalog", "generate", "--servers", "servers.yaml",
                    "--approved-by", "test-setup"], cwd=directory, check=True,
                   capture_output=True)
    config = directory / "cmcp-config.yaml"
    config.write_text("attestation:\n  provider: auto\n  enforcement_mode: enforcing\n"
                      "  validity_seconds: 3600\n  allow_unmeasured_spawn: false\n"
                      "policy_bundle_path: ./policies/\ncatalog_path: ./catalog.json\n")
    return config


def _bundle(directory: pathlib.Path) -> dict[str, Any]:
    bundle = json.loads((directory / "bundle.json").read_text())
    return {"contract": bundle["contract"], "blocks": bundle["blocks"]}


@pytest.fixture
def hosted(tmp_path: pathlib.Path, monkeypatch: Any) -> Any:
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    requester = Ed25519PrivateKey.generate()
    host = AgentHost(
        "worker", [sys.executable, str(AGENTS / "worker.py")],
        {"requester": {"id": "workload:worker-host"}, "scope": {"tools": ["search", "fetch"]}},
        Ed25519PrivateKey.generate(),
        [requester.public_key().public_bytes_raw().hex()],
        runs_dir=tmp_path / "runs")
    url, stop = serve(create_app(host))
    yield {"tmp": tmp_path, "requester": requester, "host": host, "url": url}
    stop()


def test_a_delegated_task_makes_two_runs_that_verify_as_a_group(hosted: dict[str, Any]) -> None:
    tmp = hosted["tmp"]
    result = run_agent(
        {"requester": {"id": "workload:parent"}, "scope": {"tools": ["agent.delegate", "search"]}},
        hosted["requester"],
        [sys.executable, str(AGENTS / "delegator.py"), "worker", "find the tallest tree"],
        runs_dir=tmp / "runs", cmcp_config=delegation_cmcp_setup(tmp / "cmcp"),
        delegate={"worker": hosted["url"]}, task="Ask the worker about trees")
    hosted["host"].wait()
    assert result.exit_code == 0, (result.notes, (result.directory / "logs").iterdir())
    assert result.report is not None
    assert result.report["verification"]["classification"] == "verified"

    [child_dir] = [d for d in (tmp / "runs").iterdir() if d != result.directory]
    parent, child = _bundle(result.directory), _bundle(child_dir)
    group = verify_run_group([parent, child], trusted_requesters=[
        parent["contract"]["requester"]["key"]])
    assert (group["classification"], group["codes"], group["gaps"]) == ("verified", [], [])

    kinds = [b["kind"] for b in parent["blocks"] if b["edge"] == "ca2a"]
    assert "delegation" in kinds and "delegation_result" in kinds
    # The hand-off relates to cMCP's call by equal commitments: the delegation's
    # args are the call's, its result is the call's result.
    [call] = [b for b in parent["blocks"] if b["kind"] == "tool_call"]
    [answer] = [b for b in parent["blocks"] if b["kind"] == "tool_result"]
    [handed] = [b for b in parent["blocks"] if b["kind"] == "delegation"]
    [back] = [b for b in parent["blocks"] if b["kind"] == "delegation_result"]
    assert handed["body"]["args"] == call["body"]["args"]
    assert back["body"]["result"] == answer["body"]["result"]
    [start] = [b for b in child["blocks"] if b["kind"] == "run_start"]
    assert start["body"]["parent"]["run"] == group["runs"][0]["run_id"]
    # The child may use only what the parent may: search, not fetch.
    assert child["contract"]["scope"]["tools"] == ["search"]
    assert (child_dir / "answer.txt").read_text() == "done: find the tallest tree\n"


def test_a_requester_the_host_does_not_trust_cannot_delegate(hosted: dict[str, Any]) -> None:
    tmp = hosted["tmp"]
    result = run_agent(
        {"requester": {"id": "workload:stranger"}},
        Ed25519PrivateKey.generate(),
        [sys.executable, str(AGENTS / "delegator.py"), "worker", "anything"],
        runs_dir=tmp / "runs", cmcp_config=delegation_cmcp_setup(tmp / "cmcp"),
        delegate={"worker": hosted["url"]}, task="Try to use the worker")
    assert result.exit_code == 1
    assert list((tmp / "runs").iterdir()) == [result.directory]  # no child run
    blocks = _bundle(result.directory)["blocks"]
    [handed] = [b for b in blocks if b["kind"] == "delegation"]
    assert "child_run" not in handed["body"]  # recorded, linking nothing
    assert result.report is not None
    assert result.report["verification"]["classification"] == "verified"


def test_delegation_needs_cmcp(tmp_path: pathlib.Path) -> None:
    from agentrust_runtime.run import RunError

    with pytest.raises(RunError, match="cMCP"):
        run_agent({"requester": {"id": "x"}}, Ed25519PrivateKey.generate(), ["true"],
                  runs_dir=tmp_path, delegate={"worker": "http://127.0.0.1:1"})


def test_the_tool_refuses_calls_outside_a_delegating_run(monkeypatch: Any) -> None:
    monkeypatch.delenv("AGENTRUST_DELEGATE_URL", raising=False)
    reply = tool.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "agent.delegate",
                                    "arguments": {"agent": "a", "task": "b"}}})
    assert reply is not None and reply["result"]["isError"] is True
    assert tool.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_scope_is_narrowed_to_what_the_delegation_gave() -> None:
    template = {"scope": {"tools": ["search", "fetch"]}}
    assert narrowed(template, {"tools": ["search", "book"]}) == {"scope": {"tools": ["search"]}}
    assert narrowed({}, {"models": ["m"]}) == {"scope": {"models": ["m"]}}
    assert narrowed(template, None) == template


def test_agent_names_are_checked(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ValueError, match="agent name"):
        delegation.write_delegate_file(tmp_path / "d.json", Ed25519PrivateKey.generate(),
                                       {"Bad Name": "http://x"}, {})


def test_a_hosted_agent_can_delegate_in_turn(hosted: dict[str, Any]) -> None:
    """Three levels: the parent hands to a relay, whose runs hand on to the worker."""
    tmp = hosted["tmp"]
    relay_key = Ed25519PrivateKey.generate()
    worker = hosted["host"].node
    relay_hex = relay_key.public_key().public_bytes_raw().hex()
    worker.trusted_root_issuers = frozenset({*worker.trusted_root_issuers, relay_hex})
    relay = AgentHost(
        "relay", [sys.executable, str(AGENTS / "delegator.py"), "worker"],
        {"requester": {"id": "workload:relay-host"}}, relay_key,
        [hosted["requester"].public_key().public_bytes_raw().hex()],
        runs_dir=tmp / "runs", cmcp_config=delegation_cmcp_setup(tmp / "cmcp-relay"),
        delegate={"worker": hosted["url"]})
    relay_url, stop = serve(create_app(relay))
    try:
        result = run_agent(
            {"requester": {"id": "workload:parent"}, "scope": {"tools": ["agent.delegate"]}},
            hosted["requester"],
            [sys.executable, str(AGENTS / "delegator.py"), "relay", "pass it on"],
            runs_dir=tmp / "runs", cmcp_config=delegation_cmcp_setup(tmp / "cmcp"),
            delegate={"relay": relay_url}, task="Three levels")
        relay.wait()
        hosted["host"].wait()
    finally:
        stop()
    assert result.exit_code == 0, result.notes
    runs = [_bundle(d) for d in sorted((tmp / "runs").iterdir())]
    assert len(runs) == 3
    [root] = [r for r in runs
              if "parent" not in next(b for b in r["blocks"] if b["kind"] == "run_start")["body"]]
    group = verify_run_group(runs, trusted_requesters=[root["contract"]["requester"]["key"]])
    assert (group["classification"], group["codes"], group["gaps"]) == ("verified", [], [])


def test_a_child_that_fails_gives_its_parent_an_error_not_a_crash(
        tmp_path: pathlib.Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    requester = Ed25519PrivateKey.generate()
    failing = AgentHost(
        "flaky", [sys.executable, "-c", "import sys; print('boom'); sys.exit(2)"],
        {"requester": {"id": "workload:flaky-host"}}, Ed25519PrivateKey.generate(),
        [requester.public_key().public_bytes_raw().hex()], runs_dir=tmp_path / "runs")
    url, stop = serve(create_app(failing))
    try:
        result = run_agent(
            {"requester": {"id": "workload:parent"}}, requester,
            [sys.executable, str(AGENTS / "delegator.py"), "flaky", "try this"],
            runs_dir=tmp_path / "runs", cmcp_config=delegation_cmcp_setup(tmp_path / "cmcp"),
            delegate={"flaky": url}, task="Delegate to a flaky agent")
        failing.wait()
    finally:
        stop()
    # The delegating agent got a tool error and carried on (it exits 1 on its own
    # because its one task failed); its run is whole.
    assert result.exit_code == 1
    assert result.report is not None
    assert result.report["verification"]["classification"] == "verified"
    parent = _bundle(result.directory)
    [back] = [b for b in parent["blocks"] if b["kind"] == "delegation_result"]
    [answer] = [b for b in parent["blocks"] if b["kind"] == "tool_result"]
    assert back["body"]["outcome"] == "failed" and answer["body"]["status"] == "error"
    assert back["body"]["result"] == answer["body"]["result"]  # the text the agent got
    log = (result.directory / "content" / "cmcp.jsonl").read_text()
    assert any(b"flaky's run ended: failed (exit 2). It printed: boom" in _data(line)
               for line in log.splitlines())
    [child_dir] = [d for d in (tmp_path / "runs").iterdir() if d != result.directory]
    child = _bundle(child_dir)
    end = [b for b in child["blocks"] if b["kind"] == "run_end"][0]
    assert end["body"] == {"outcome": "failed", "exit_code": 2}
    group = verify_run_group([parent, child], trusted_requesters=[
        parent["contract"]["requester"]["key"]])
    assert group["classification"] == "verified"


def _data(line: str) -> bytes:
    import base64

    data = json.loads(line)["data"]
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def test_a_host_that_stops_answering_ends_the_wait() -> None:
    """A host that died must not hold the delegating agent: the wait gives up."""
    edge = delegation.DelegationEdge.__new__(delegation.DelegationEdge)
    edge.wait_seconds, edge.unreachable_seconds, edge.poll_seconds = 30.0, 0.3, 0.05
    started = __import__("time").monotonic()
    ended, why = edge._wait("http://127.0.0.1:9", "sha256:" + "0" * 64, "token")
    assert ended is None and "stopped answering" in why
    assert __import__("time").monotonic() - started < 5


def test_a_revoked_agent_is_asked_for_and_kept_from_its_tasks(hosted: dict[str, Any],
                                                               monkeypatch: Any) -> None:
    import threading
    import time

    from agentrust_trace.signals import run_report

    from agentrust_runtime import asks

    tmp = hosted["tmp"]
    runs = tmp / "runs"

    def person() -> None:
        deadline = time.monotonic() + 90
        # After the first hand-off ends (its child run has a bundle), revoke the agent.
        while time.monotonic() < deadline and not list(runs.glob("*/bundle.json")):
            time.sleep(0.05)
        [path] = [p for p in runs.glob(f"*/{asks.ASKS}")
                  if not (p.parent / "bundle.json").exists()]
        asks.change(path, "revoke", "agent", "worker")
        for allow in (True, False):
            while time.monotonic() < deadline:
                open_ = [e["ask"] for e in asks.waiting(path) if "authority" in e]
                if open_:
                    asks.answer(path, open_[0], allow)
                    break
                time.sleep(0.05)

    threading.Thread(target=person, daemon=True).start()
    monkeypatch.setenv("DELEGATOR_PAUSE", "3")
    result = run_agent(
        {"requester": {"id": "workload:parent"}, "scope": {"tools": ["agent.delegate", "search"]}},
        hosted["requester"],
        [sys.executable, str(AGENTS / "delegator.py"), "worker", "one", "two", "three"],
        runs_dir=runs, cmcp_config=delegation_cmcp_setup(tmp / "cmcp"),
        delegate={"worker": hosted["url"]}, task="Ask the worker three things")
    hosted["host"].wait()
    assert result.exit_code == 1  # the third hand-off was refused
    parent = _bundle(result.directory)
    ca2a = [(b["kind"], b["body"].get("change") or b["body"].get("agent"))
            for b in parent["blocks"] if b["edge"] == "ca2a"
            and b["kind"] in ("authority", "delegation")]
    assert ca2a == [("delegation", "worker"), ("authority", "revoke"),
                    ("authority", "allow_once"), ("delegation", "worker"), ("authority", "keep")]
    assert len([d for d in runs.iterdir() if d != result.directory]) == 2  # no third child
    report = run_report(parent["blocks"], parent["contract"])
    assert report["verification"] == {"classification": "verified", "codes": []}
    assert [f for f in report["signals"] if f["severity"] == "hard"] == []


def test_a_restricted_agent_is_refused_before_anything_is_sent(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "d.json"
    delegation.write_delegate_file(path, Ed25519PrivateKey.generate(),
                                   {"worker": "http://127.0.0.1:9", "planner": "http://127.0.0.1:9"},
                                   {}, restricted=[("w*", "it is slow"), ("x", None)])
    assert json.loads(path.read_text())["restricted"] == [["w*", "it is slow"], ["x", None]]
    edge = delegation.DelegationEdge.__new__(delegation.DelegationEdge)
    edge.peers = {"worker": "http://127.0.0.1:9", "x": "http://127.0.0.1:9"}
    edge.restricted = [("w*", "it is slow"), ("x", None)]
    edge.authority = None
    edge.added_path = None
    ok, why = edge.delegate("worker", "find trees")
    assert not ok and why == ("handing tasks to worker breaks a rule the person running you set: "
                              "it is slow; do the task another way")
    ok, why = edge.delegate("x", "find trees")
    assert not ok and why.startswith("handing tasks to x breaks a rule") and "set;" in why


def test_an_agent_a_rule_added_during_the_run_forbids_is_refused(tmp_path: pathlib.Path) -> None:
    """The model gateway signs and keeps a rule a person adds mid-run
    (RULES_KEPT); the edge reads it before each hand-off."""
    from agentrust_runtime.model_gateway.approvals import RULES_KEPT

    edge = delegation.DelegationEdge.__new__(delegation.DelegationEdge)
    edge.peers = {"worker": "http://127.0.0.1:9", "planner": "http://127.0.0.1:9"}
    edge.restricted = []
    edge.authority = None
    edge.added_path = tmp_path / RULES_KEPT
    kept = [{"block": "sha256:" + "1" * 64, "salt": "c2FsdA", "rule": "prefer: be brief"},
            {"block": "sha256:" + "2" * 64, "salt": "c2FsdA", "rule": "restrict tool worker"},
            {"block": "sha256:" + "3" * 64, "salt": "c2FsdA",
             "rule": "restrict agent work*: it costs too much"}]
    edge.added_path.write_text("".join(json.dumps(k) + "\n" for k in kept) + "not json\n")
    ok, why = edge.delegate("worker", "find trees")
    assert not ok and why == ("handing tasks to worker breaks a rule the person running you set: "
                              "it costs too much; do the task another way")
    assert edge._added() == [("work*", "it costs too much")]  # a tool rule is not an agent's
    edge.added_path.unlink()
    assert edge._added() == []
