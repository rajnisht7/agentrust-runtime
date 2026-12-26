"""The person.ask tool: a question the agent asks the person running it, answered
in the dashboard through the run's answers file (signed when the run pins the
person's passkeys)."""

from __future__ import annotations

import json
import pathlib
import secrets
import threading
import time
from typing import Any

import pytest
from agentrust_trace.behavior import block_digest

from agentrust_runtime import asks
from agentrust_runtime.ask import tool
from tests.passkeys import Passkey, b64

MINE = Passkey()
START = {"v": "behavior-trace-block/experimental-v1", "edge": "wrapper", "seq": 0, "prev": None,
         "parents": [], "kind": "run_start", "t": {"observed_at": 1}, "body": {}}


def _run(tmp: pathlib.Path, approvers: list[dict[str, Any]] | None = None) -> pathlib.Path:
    (tmp / "blocks").mkdir(parents=True)
    (tmp / "blocks" / "wrapper.jsonl").write_text(json.dumps(START) + "\n")
    asks.create(tmp / asks.ASKS)
    if approvers is not None:
        (tmp / "approvals-rules.json").write_text(json.dumps({"timeout_seconds": 60,
                                                              "approvers": approvers}))
    return tmp


def _answering(directory: pathlib.Path, *answers: dict[str, Any]) -> threading.Thread:
    """Answer the question once it is asked, with each of *answers* in turn."""

    def go() -> None:
        path = directory / asks.ASKS
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            asked = [e for e in asks.waiting(path) if e.get("edge") == "person"]
            if asked:
                for answer in answers:
                    asks.append(path, {"answer": asked[0]["ask"], **answer})
                    time.sleep(0.3)
                return
            time.sleep(0.05)

    thread = threading.Thread(target=go, daemon=True)
    thread.start()
    return thread


FIELDS = [{"name": "city", "type": "text"}, {"name": "nights", "type": "number"},
          {"name": "breakfast", "type": "yes_no"},
          {"name": "stars", "type": "choice", "options": ["3", "4", "5"]}]


def test_a_question_and_its_fields_are_checked():
    assert tool.fields_of({"question": "Where?"}) == (
        "Where?", [{"name": "answer", "type": "text"}])
    found = tool.fields_of({"question": " Where? ", "fields": FIELDS})
    assert not isinstance(found, str)
    question, fields = found
    assert question == "Where?" and fields[3]["options"] == ["3", "4", "5"]
    for bad in ({}, {"question": ""},
                {"question": "x", "fields": [{"name": "1a", "type": "text"}]},
                {"question": "x", "fields": [{"name": "a", "type": "date"}]},
                {"question": "x", "fields": [{"name": "a", "type": "choice"}]},
                {"question": "x", "fields": [{"name": "a", "type": "text"}] * 2}):
        assert isinstance(tool.fields_of(bad), str), bad
    good = {"city": "Paris", "nights": 2, "breakfast": True, "stars": "4"}
    assert tool.checked_input(FIELDS, good) == good
    for bad in ({**good, "nights": "2"}, {**good, "nights": True}, {**good, "breakfast": 1},
                {**good, "stars": "6"}, {**good, "city": 5},
                {**good, "extra": 1}, {"city": "Paris"}, ["Paris"]):
        assert tool.checked_input(FIELDS, bad) is None, bad


def test_the_person_answers_and_the_agent_gets_it(tmp_path, monkeypatch):
    directory = _run(tmp_path)
    monkeypatch.setenv("AGENTRUST_RUN_DIR", str(directory))
    good = {"city": "Paris", "nights": 2, "breakfast": True, "stars": "4"}
    _answering(directory, {"allow": True, "input": {"city": "Paris"}},
               {"allow": True, "input": good})
    ok, text = tool.ask({"question": "Where and how long?", "fields": FIELDS}, wait=20, poll=0.05)
    assert ok and json.loads(text) == {"answer": good, "from": "the person running you"}
    entries = asks.read(directory / asks.ASKS)[0]
    assert {"unsigned": entries[0]["ask"], "why": "invalid", "edge": "person"} in entries
    assert entries[-1] == {"closed": entries[0]["ask"], "allow": True, "by": "local-user"}
    assert entries[0]["question"] == "Where and how long?"
    assert entries[0]["fields"][0]["name"] == "city"


def test_declined_or_unanswered(tmp_path, monkeypatch):
    directory = _run(tmp_path)
    monkeypatch.setenv("AGENTRUST_RUN_DIR", str(directory))
    _answering(directory, {"allow": False})
    assert tool.ask({"question": "Where?"}, wait=20, poll=0.05) == (
        False, "The person running you declined to answer.")
    ok, text = tool.ask({"question": "Again?"}, wait=0.3, poll=0.05)
    assert not ok and text.startswith("No one answered in time")
    assert asks.read(directory / asks.ASKS)[0][-1]["by"] == "timeout"


def test_outside_a_run_no_one_is_asked(monkeypatch):
    monkeypatch.delenv("AGENTRUST_RUN_DIR", raising=False)
    assert tool.ask({"question": "Where?"})[0] is False


def _signed(answer: dict[str, Any], ask_id: str, nonce: str | None = None) -> dict[str, Any]:
    """Signed as the page signs it: over a commitment to the answer, with the
    salt the page chose sent beside it."""
    from agentrust_trace.answers import input_commitment

    nonce = nonce or b64(secrets.token_bytes(18))
    salt = secrets.token_bytes(18)
    committed = input_commitment(answer, salt)
    return {"allow": True, "input": answer, "nonce": nonce, "salt": b64(salt),
            "passkey": MINE.sign_body("input", block_digest(START),
                                      {"ask": ask_id, "input": committed, "nonce": nonce})}


def test_with_passkeys_only_a_signed_answer_counts(tmp_path, monkeypatch):
    directory = _run(tmp_path, [MINE.approver()])
    monkeypatch.setenv("AGENTRUST_RUN_DIR", str(directory))
    path = directory / asks.ASKS

    def go() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            asked = [e for e in asks.waiting(path) if e.get("edge") == "person"]
            if asked:
                ask_id = asked[0]["ask"]
                asks.append(path, {"answer": ask_id, "allow": True, "input": {"answer": "x"}})
                time.sleep(0.3)
                asks.append(path, {"answer": ask_id, **_signed({"answer": "Rome"}, "other")})
                time.sleep(0.3)
                asks.append(path, {"answer": ask_id, **{**_signed({"answer": "Paris"}, ask_id),
                                                        "salt": "short"}})
                time.sleep(0.3)
                stray = _signed({"answer": "Paris"}, ask_id)  # base64 would skip the "!"
                asks.append(path, {"answer": ask_id, **stray, "salt": "!" + stray["salt"]})
                time.sleep(0.3)
                asks.append(path, {"answer": ask_id, **_signed({"answer": "Paris"}, ask_id)})
                return
            time.sleep(0.05)

    threading.Thread(target=go, daemon=True).start()
    ok, text = tool.ask({"question": "Where?"}, wait=20, poll=0.05)
    assert ok and json.loads(text)["answer"] == {"answer": "Paris"}
    refused = [e["why"] for e in asks.read(path)[0] if "unsigned" in e]
    assert refused == ["missing", "invalid", "invalid", "invalid"]


def test_the_tool_answers_mcp(monkeypatch):
    monkeypatch.delenv("AGENTRUST_RUN_DIR", raising=False)
    listed = tool.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed and listed["result"]["tools"][0]["name"] == "person.ask"
    called = tool.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                          "params": {"name": "person.ask", "arguments": {"question": "Where?"}}})
    assert called and called["result"]["isError"] is True
    assert tool.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    wrong = tool.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "x"}})
    assert wrong and wrong["error"]["code"] == -32602


@pytest.mark.parametrize("value", [{"a": 1}])
def test_an_input_goes_only_to_a_question_the_agent_asked(tmp_path, value):
    path = tmp_path / asks.ASKS
    asks.create(path)
    asks.append(path, {"ask": "a1", "edge": "model-gateway", "call": None, "index": 0,
                       "tool": "t", "until": time.time() + 60})
    with pytest.raises(ValueError, match="question the agent or a tool asked"):
        asks.answer(path, "a1", True, input=value)
    asks.append(path, {"ask": "p1", "edge": "person", "tool": "person.ask", "question": "q",
                       "fields": [], "until": time.time() + 60})
    asks.append(path, {"ask": "p2", "edge": "person", "tool": "person.ask", "question": "q",
                       "fields": [], "until": time.time() + 60})
    with pytest.raises(ValueError):  # declining carries no input
        asks.answer(path, "p2", False, input=value)
    assert asks.answer(path, "p1", True, input=value)
    assert not asks.answer(path, "p1", True, input=value)  # answered: nothing waits now
