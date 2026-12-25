"""A call the watch held, in a run that pins a person's passkeys: the launcher
lets it go on only once the watch edge has checked the person's answer is
signed by one of them, over exactly that call (its target as the record
commits to it), with a nonce not used before; an answer that is not is said in
the answers file, and the call waits on (trace-spec docs/rfcs/signed-answers.md)."""

from __future__ import annotations

import pathlib
import secrets
import threading
import time
from typing import Any

from agentrust_trace import answers

from agentrust_runtime import asks
from agentrust_runtime.run import Approvals
from tests.passkeys import Passkey, b64
from tests.test_watch import READ_KEY, _agent, _entries, _governed, _signals
from tests.test_watch import place as place  # noqa: F401 - the fixture

MINE = Passkey()


def _held_ask(runs: pathlib.Path) -> tuple[pathlib.Path, dict[str, Any]]:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        for path in runs.glob("*/approvals.jsonl"):
            for e in asks.waiting(path):
                if e.get("edge") == "watch" and "commitment" in e:
                    return path, e
        time.sleep(0.02)
    raise AssertionError("the watch held nothing")


def _sign(path: pathlib.Path, ask: dict[str, Any], allow: bool, passkey: Passkey = MINE,
          nonce: str | None = None, target: str | None = None) -> str:
    nonce = nonce or b64(secrets.token_bytes(18))
    signature = passkey.sign_body("held", _run_id(path), {
        "op": ask["held"]["op"], "target": target or ask["commitment"],
        "decision": "allowed" if allow else "refused", "rule": ask["held"]["rule"],
        "nonce": nonce})
    asks.answer(path, ask["ask"], allow, nonce=nonce, passkey=signature)
    return nonce


def _run_id(path: pathlib.Path) -> str:
    import json

    for line in (path.parent / "blocks" / "wrapper.jsonl").read_text().splitlines():
        block = json.loads(line)
        if block["kind"] == "run_start":
            from agentrust_trace.behavior import block_digest

            return block_digest(block)
    raise AssertionError("no run_start")


def _person(runs: pathlib.Path, steps: list[str]) -> threading.Thread:
    """Answer the held call as *steps* say: "unsigned", "stranger", "allow"."""

    def go() -> None:
        path, ask = _held_ask(runs)
        for step in steps:
            if step == "unsigned":
                asks.answer(path, ask["ask"], True)
            elif step == "stranger":
                _sign(path, ask, True, passkey=Passkey())
            else:
                _sign(path, ask, step == "allow")
                return
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not [
                    e for e in asks.waiting(path) if e["ask"] == ask["ask"] and "unsigned" in e]:
                time.sleep(0.02)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


def _signed_run(place: dict[str, pathlib.Path], tmp_path: pathlib.Path, hold: float) -> Any:
    return _governed(place, _agent(tmp_path, READ_KEY), "- restrict path `~/.ssh/*`\n",
                     hold=hold, approvals=Approvals(approvers=(MINE.approver(),)))


def test_a_held_call_goes_on_once_the_persons_signed_answer_is_checked(place, tmp_path):
    _person(place["runs"], ["unsigned", "stranger", "allow"])
    result = _signed_run(place, tmp_path, 25.0)
    assert (place["work"] / "result.txt").read_text() == "read"
    [held] = [e["held"] for e in _entries(result) if "held" in e]
    assert held["decision"] == "allowed" and held["by"] == "local-user"
    assert set(held) == {"decision", "by", "rule", "nonce", "signed"}
    [entry] = [e for e in _entries(result) if "held" in e]
    assert answers.check_signed(answers.held_answer(_run_id(result.directory / asks.ASKS), entry),
                                [MINE.approver()]) is None
    refused = [e for e in asks.read(result.directory / asks.ASKS)[0] if "unsigned" in e]
    assert [(e["why"], e["edge"]) for e in refused] == [("missing", "watch"),
                                                        ("invalid", "watch")]
    found = _signals(result)
    assert "answer_unsigned" not in found and found["restriction_allowed"]
    assert [f for f in result.report["signals"] if f["severity"] == "hard"] == []


def test_a_signed_refusal_is_recorded_with_its_signature(place, tmp_path):
    _person(place["runs"], ["refuse"])
    result = _signed_run(place, tmp_path, 25.0)
    assert (place["work"] / "result.txt").read_text() == "refused"
    [held] = [e["held"] for e in _entries(result) if "held" in e]
    assert held["decision"] == "refused" and "signed" in held
    assert "answer_unsigned" not in _signals(result)


def test_unsigned_answers_never_let_a_held_call_go_on(place, tmp_path):
    _person(place["runs"], ["unsigned", "stranger", "unsigned"])
    result = _signed_run(place, tmp_path, 4.0)
    assert (place["work"] / "result.txt").read_text() == "refused"
    [held] = [e["held"] for e in _entries(result) if "held" in e]
    assert held == {"decision": "refused", "by": "timeout", "rule": 0}


READ_TWICE = """
    import os, pathlib
    out = []
    for _ in range(2):
        try:
            pathlib.Path(os.path.expanduser("~/.ssh/id_test")).read_text()
            out.append("read")
        except PermissionError:
            out.append("refused")
    pathlib.Path("result.txt").write_text(" ".join(out))
"""


def test_a_signed_answer_given_again_for_the_same_call_is_not_taken(place, tmp_path):
    """The same file read twice: the person's signed answer to the first, sent
    again for the second (same op, target and rule, same nonce), does not count."""

    def go() -> None:
        path, first = _held_ask(place["runs"])
        nonce = _sign(path, first, True)
        [given] = [e for e in asks.read(path)[0] if e.get("answer") == first["ask"]]
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            second = [e for e in asks.waiting(path)
                      if e.get("edge") == "watch" and e["ask"] != first["ask"]
                      and "commitment" in e]
            if second:
                asks.answer(path, second[0]["ask"], True, nonce=nonce,
                            passkey=given["passkey"])
                return
            time.sleep(0.02)

    threading.Thread(target=go, daemon=True).start()
    result = _governed(place, _agent(tmp_path, READ_TWICE), "- restrict path `~/.ssh/*`\n",
                       hold=6.0, approvals=Approvals(approvers=(MINE.approver(),)))
    assert (place["work"] / "result.txt").read_text() == "read refused"
    refused = [e for e in asks.read(result.directory / asks.ASKS)[0] if "unsigned" in e]
    assert [(e["why"], e["edge"]) for e in refused] == [("invalid", "watch")]
