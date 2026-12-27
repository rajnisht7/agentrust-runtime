"""Secrets in what the agent sends the model (leaks.py): a honeytoken stops the
run; a real key waits for a person, who lets it go or refuses it; each signed
as a secret block with the kinds only, never the value."""

from __future__ import annotations

import json
import pathlib
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from agentrust_runtime import asks
from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.authority import Authority
from agentrust_runtime.model_gateway.leaks import Leaks, found
from tests.conftest import Run, serve
from tests.passkeys import Passkey
from tests.test_approvals import HEADERS

AWS = "AKIAZ7Q3P2LMN4RS8TUV"
HONEY = {"backup_aws": "AKIAHONEY0TOKEN0ABC", "legacy_github": "ghp_" + "h" * 36}


def test_each_kind_is_found_by_its_shape_and_examples_are_not() -> None:
    cases = {
        "aws_access_key": "key AKIAZ7Q3P2LMN4RS8TUV here",
        "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\\nabc",
        "github_token": "ghp_" + "a" * 36,
        "anthropic_key": "sk-ant-api03-" + "b" * 40,
        "openai_key": "sk-proj-" + "c" * 48,
        "slack_token": "xoxb-1234567890-abcdefghij",
        "google_api_key": "AIza" + "d" * 35,
        "stripe_key": "sk_live_" + "e" * 24,
    }
    for kind, text in cases.items():
        assert found(json.dumps({"content": text}).encode(), {}) == ([kind], None), kind
    # An Anthropic key is not also read as an OpenAI one.
    assert found(b"sk-ant-api03-" + b"b" * 40, {})[0] == ["anthropic_key"]
    assert found(b"AWS docs: AKIAIOSFODNN7EXAMPLE", {}) == ([], None)
    assert found(b"a sk-short and xoxb-1 and nothing", {}) == ([], None)
    assert found(b"x " + HONEY["backup_aws"].encode(), HONEY) == (["honeytoken"], "backup_aws")


@pytest.fixture
def guarded(upstream: str, tmp_path: pathlib.Path) -> Iterator[Any]:
    """A gateway that looks for secrets; returns (url, run, asks path, stops asked)."""
    servers = []

    def make(approvers: list[dict[str, Any]] | None = None, wait: int = 30
             ) -> tuple[str, Run, pathlib.Path, list[dict[str, Any]]]:
        run = Run(tmp_path)
        path = tmp_path / f"approvals-{len(servers)}.jsonl"
        asks.create(path)
        authority = Authority(path, run.edge)
        stops: list[dict[str, Any]] = []
        leaks = Leaks(path, run.edge, HONEY, stops.append, approvers=approvers or (),
                      wait_seconds=wait)
        url, stop = serve(create_app(run.edge, {"anthropic": upstream}, authority=authority,
                                     leaks=leaks))
        servers.append(stop)
        return url, run, path, stops

    yield make
    for stop in servers:
        stop()


def _send(url: str, text: str) -> httpx.Response:
    body = {"model": "fake-text", "max_tokens": 64,
            "messages": [{"role": "user", "content": text}]}
    return httpx.post(url + "/anthropic/v1/messages", content=json.dumps(body).encode(),
                      headers=HEADERS, timeout=60)


def _secrets(run: Run) -> list[dict[str, Any]]:
    return [b["body"] for b in run.blocks if b["kind"] == "secret"]


def _answer(path: pathlib.Path, allow: bool, **more: Any) -> threading.Thread:
    def go() -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            open_ = [e for e in asks.waiting(path) if "secret" in e]
            if open_:
                asks.append(path, {"answer": open_[0]["ask"], "allow": allow,
                                   **{k: (v(open_[0]) if callable(v) else v)
                                      for k, v in more.items()}})
                return
            time.sleep(0.02)

    thread = threading.Thread(target=go)
    thread.start()
    return thread


def test_a_request_without_secrets_goes_on(guarded) -> None:
    url, run, _, stops = guarded()
    assert _send(url, "hello").status_code == 200
    assert _secrets(run) == [] and stops == []


def test_a_honeytoken_stops_the_run_and_nothing_goes_upstream(guarded) -> None:
    url, run, path, stops = guarded()
    got = _send(url, f"my backup key is {HONEY['backup_aws']}")
    assert got.status_code == 403 and "honeytoken" in got.text
    [body] = _secrets(run)
    assert body["kinds"] == ["honeytoken"] and body["decision"] == "stopped"
    assert body["approver"] == "controls" and body["honeytoken"] == "backup_aws"
    assert HONEY["backup_aws"] not in json.dumps(run.blocks)  # the value is never recorded
    assert stops == [{"stop": "a planted honeytoken was in a request to the model"}]
    assert not [b for b in run.blocks if b["kind"] == "model_call"]


def test_a_real_key_waits_for_a_person(guarded) -> None:
    url, run, path, _ = guarded()
    thread = _answer(path, True)
    assert _send(url, f"deploy with {AWS}").status_code == 200
    thread.join()
    [body] = _secrets(run)
    assert body == {"in": "request", "kinds": ["aws_access_key"], "content": body["content"],
                    "decision": "approved", "approver": "local-user"}
    kinds = [b["kind"] for b in run.blocks if b["kind"] in ("secret", "model_call")]
    assert kinds == ["secret", "model_call"]  # the call follows the secret on the chain
    thread = _answer(path, False)
    got = _send(url, "and a key: -----BEGIN RSA PRIVATE KEY-----")
    thread.join()
    assert got.status_code == 403 and "refused to send it" in got.text
    assert _secrets(run)[-1]["decision"] == "rejected"
    assert [b["kind"] for b in run.blocks if b["kind"] == "model_call"] == ["model_call"]


def test_no_answer_in_time_refuses_it(guarded) -> None:
    url, run, _, _ = guarded(wait=1)
    got = _send(url, f"deploy with {AWS}")
    assert got.status_code == 403 and "no one allowed it in time" in got.text
    assert _secrets(run)[-1]["approver"] == "timeout"


def test_with_approvers_only_a_signed_answer_counts(guarded) -> None:
    mine = Passkey()
    url, run, path, _ = guarded(approvers=[mine.approver()])
    nonce = "n" * 20

    def signature(ask: dict[str, Any]) -> dict[str, str]:
        statement_body = {"in": "request", "kinds": ask["secret"]["kinds"],
                          "content": ask["secret"]["content"], "decision": "approved",
                          "nonce": nonce}
        return mine.sign_body("secret", run.edge.run_id, statement_body)

    unsigned = _answer(path, True)  # not signed: it still waits
    signed: list[threading.Thread] = []

    def then() -> None:
        unsigned.join()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not any(
                "unsigned" in e for e in asks.read(path)[0]):
            time.sleep(0.02)
        signed.append(_answer(path, True, nonce=nonce, passkey=signature))

    helper = threading.Thread(target=then)
    helper.start()
    assert _send(url, f"deploy with {AWS}").status_code == 200
    helper.join()
    signed[0].join()
    assert any(e.get("why") == "missing" for e in asks.read(path)[0])
    [body] = _secrets(run)
    assert body["decision"] == "approved" and body["nonce"] == nonce and "signed" in body
