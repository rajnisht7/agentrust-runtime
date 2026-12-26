"""A person's stop and re-run, signed with their passkey when the run's contract
pins approvers (docs/rfcs/signed-answers.md in trace-spec): the service refuses
an unsigned one at once, the wrapper checks again before it acts, run_end
records the signature, and the next attempt's continues carries it."""

from __future__ import annotations

import base64
import json
import pathlib
import threading
import time

from agentrust_trace.behavior import block_digest

from agentrust_runtime import approvers as passkeys
from agentrust_runtime import asks, launch
from agentrust_runtime.signed_changes import request, rules_commitment
from tests.passkeys import Passkey
from tests.test_launch import AGENT, _run, home  # noqa: F401 - a fixture

RUN = "sha256:" + "1" * 64
SALT = base64.urlsafe_b64encode(bytes([7]) * 32).rstrip(b"=").decode()
NONCE = "nonce" + "N" * 20


def test_a_stop_or_re_run_is_taken_only_signed_by_an_approver() -> None:
    me, someone = Passkey(), Passkey()
    pinned = [me.approver()]
    # No approvers: taken as it is; a re-run's rules still committed.
    assert request(RUN, [], {"stop": "person"}) == ({}, None)
    assert request(RUN, [], {"restart": ["prefer: x"], "salt": SALT}) == (
        {"rerun": rules_commitment(["prefer: x"], SALT)}, None)
    # Approvers: a stop with none, by someone else, or for another run is refused.
    assert request(RUN, pinned, {"stop": "person"}) == (None, "missing")
    for signer, run in ((someone, RUN), (me, "sha256:" + "2" * 64)):
        signed = signer.sign_body("stop", run, {"nonce": NONCE})
        assert request(RUN, pinned, {"stop": "person", "nonce": NONCE, "passkey": signed})[1] \
            == "invalid"
    signed = me.sign_body("stop", RUN, {"nonce": NONCE})
    assert request(RUN, pinned, {"stop": "person", "nonce": NONCE, "passkey": signed}) == (
        {"nonce": NONCE, "signed": signed}, None)
    # A re-run: signed over the rules it will start with, not others.
    rules = ["prefer: say the date", "restrict tool rm"]
    committed = rules_commitment(rules, SALT)
    signed = me.sign_body("rerun", RUN, {"rules": committed, "nonce": NONCE})
    entry = {"restart": rules, "salt": SALT, "nonce": NONCE, "passkey": signed}
    assert request(RUN, pinned, entry) == (
        {"rerun": committed, "nonce": NONCE, "signed": signed}, None)
    assert request(RUN, pinned, {**entry, "restart": [*rules, "prefer: more"]})[1] == "invalid"
    assert request(RUN, pinned, {**entry, "salt": "short"})[1] == "invalid"
    assert request(RUN, pinned, {**entry, "nonce": "too-short"})[1] == "invalid"
    assert request(None, pinned, entry)[1] == "invalid"  # no run to sign for


def _signed_run(tmp_path: pathlib.Path, me: Passkey) -> pathlib.Path:
    """A run's folder as the service reads it: its contract pins *me*."""
    (tmp_path / "blocks").mkdir()
    (tmp_path / "blocks" / "wrapper.jsonl").write_text(json.dumps({"kind": "run_start"}) + "\n")
    (tmp_path / "contract.json").write_text(json.dumps({
        "approvals": {"approvers": [me.approver()]}, "edge_keys": {"model-gateway": {}}}))
    (tmp_path / asks.RESTARTABLE).touch()
    asks.create(tmp_path / asks.ASKS)
    return tmp_path / asks.ASKS


def test_the_service_refuses_an_unsigned_stop_or_re_run_at_once(tmp_path: pathlib.Path) -> None:
    me = Passkey()
    path = _signed_run(tmp_path, me)
    run_id = block_digest({"kind": "run_start"})
    status, said = asks.reply(path, {"stop": "person"})
    assert status == 403 and said["unsigned"] == "missing" and "passkey" in said["error"]
    status, said = asks.reply(path, {"restart": [], "salt": SALT})
    assert status == 403 and said["unsigned"] == "missing"
    assert asks.read(path)[0] == []  # nothing written for the wrapper
    signed = me.sign_body("stop", run_id, {"nonce": NONCE})
    assert asks.reply(path, {"stop": "person", "nonce": NONCE, "passkey": signed})[0] == 200
    committed = rules_commitment([], SALT)
    signed = me.sign_body("rerun", run_id, {"rules": committed, "nonce": NONCE})
    assert asks.reply(path, {"restart": [], "salt": SALT, "nonce": NONCE, "passkey": signed}
                      )[0] == 200
    written = asks.read(path)[0]
    assert written[0]["stop"] == "person" and written[0]["passkey"]["credential"] == me.credential
    assert written[1]["restart"] == [] and written[1]["salt"] == SALT


def test_a_signed_re_run_and_stop_are_recorded_and_an_unsigned_one_refused(
        home: dict[str, str], upstream: str) -> None:  # noqa: F811 - the fixture
    """--approvals pins the person's passkey: an unsigned re-run the agent could
    have written is refused by the wrapper; a signed one re-runs, its signature
    in the old run's run_end and the new attempt's run_start; a signed stop ends
    the new attempt. Both verify, with no unsigned answer."""
    me = Passkey()
    passkeys.save(launch.config_dir(home) / passkeys.FILE, [me.approver()])
    runs = launch.data_dir(home) / "runs"
    rules = ["prefer: say the date too"]
    done: list[str] = []

    def answer() -> None:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and len(done) < 2:
            found = sorted(runs.glob("*/blocks/model-gateway.jsonl")) if runs.exists() else []
            for gateway in found:
                run = gateway.parent.parent
                if run.name in done or '"model_call"' not in gateway.read_text():
                    continue
                run_id = block_digest(json.loads(
                    (run / "blocks" / "wrapper.jsonl").read_text().splitlines()[0]))
                if not done:
                    # Written as the agent could: unsigned, straight into the file.
                    asks.append(run / asks.ASKS, {"restart": rules, "salt": SALT})
                    time.sleep(1)
                    committed = rules_commitment(rules, SALT)
                    signed = me.sign_body("rerun", run_id, {"rules": committed, "nonce": NONCE})
                    asks.append(run / asks.ASKS, {"restart": rules, "salt": SALT, "nonce": NONCE,
                                                  "passkey": signed})
                else:
                    nonce = "second" + "S" * 20
                    signed = me.sign_body("stop", run_id, {"nonce": nonce})
                    asks.append(run / asks.ASKS, {"stop": "person", "by": "local-user",
                                                  "nonce": nonce, "passkey": signed})
                done.append(run.name)
            time.sleep(0.1)

    threading.Thread(target=answer, daemon=True).start()
    plan = [["model", "fake-text"], ["sleep", 4], ["model", "fake-text"]]
    code, said = _run({**home, "ANTHROPIC_BASE_URL": upstream}, "--no-open", "--approvals",
                      *AGENT, plan=plan)
    assert "re-running" in said and "you stopped it" in said, said
    first, second = sorted(runs.iterdir())
    refused = [e for e in asks.read(first / asks.ASKS)[0] if "unsigned_change" in e]
    assert refused == [{"unsigned_change": None, "edge": "wrapper", "why": "missing"}]
    old, new = (json.loads((r / "bundle.json").read_text()) for r in (first, second))
    end = old["blocks"][-1]["body"]["stop"]
    assert end["by"] == "local-user" and end["rerun"] == rules_commitment(rules, SALT)
    assert end["nonce"] == NONCE and end["signed"]["credential"] == me.credential
    start = next(b for b in new["blocks"] if b["kind"] == "run_start")
    old_start = next(b for b in old["blocks"] if b["kind"] == "run_start")
    assert start["body"]["continues"] == {"run": block_digest(old_start), "by": "local-user",
                                          "rules": end["rerun"], "nonce": NONCE,
                                          "signed": end["signed"]}
    assert new["blocks"][-1]["body"]["stop"]["signed"]["credential"] == me.credential
    for bundle in (old, new):
        assert bundle["report"]["verification"]["classification"] == "verified"
        assert [f for f in bundle["report"]["signals"] if f["signal"] == "answer_unsigned"] == []
