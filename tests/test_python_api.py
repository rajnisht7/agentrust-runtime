"""Runs with an upstream per provider, and the Python API (``recorded_run``)."""

from __future__ import annotations

import json
import os
from typing import Any

import anthropic
import openai
import pytest
from cryptography.hazmat.primitives import serialization

from agentrust_runtime import RunError, recorded_run, run_agent
from tests.test_wrapper import AGENT, WEATHER, _agent_log, _bundle, _of, _template

MESSAGES = [{"role": "user", "content": "hi"}]
ENV = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "AGENTRUST_CMCP_URL", "AGENTRUST_RUN_ID",
       "AGENTRUST_RUN_DIR")


def _both(setup: dict[str, Any]) -> list[str]:
    return [f"anthropic={setup['upstream']}", f"openai={setup['openai_upstream']}/v1"]


def _run(setup: dict[str, Any], plan: list[Any], upstreams: Any, cmcp: bool = False) -> Any:
    os.environ["AGENT_PLAN"] = json.dumps(plan)
    return run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                     model_upstream=upstreams,
                     cmcp_config=setup["cmcp_config"] if cmcp else None)


# ── A run with two providers ─────────────────────────────────────────────────


def test_a_run_records_both_providers_on_one_chain(setup: dict[str, Any]) -> None:
    plan = [["model", "fake-tool"], ["openai", "gpt-tool"], ["openai", "gpt-two-tools", "stream"]]
    result = _run(setup, plan, _both(setup))
    assert result.exit_code == 0
    env, *steps = _agent_log(setup)
    assert env["base_url"].endswith("/anthropic") and env["openai_base_url"].endswith("/openai")
    assert [s["tools"] for s in steps] == [["get_weather"], ["get_weather"],
                                           ["get_weather", "get_time"]]
    calls = _of(_bundle(result), "model-gateway", "model_call")
    assert [c["body"]["model"] for c in calls] == ["fake-tool", "gpt-tool", "gpt-two-tools"]
    assert result.report["verification"]["classification"] == "verified"


def test_an_openai_agent_loop_through_cmcp(setup: dict[str, Any]) -> None:
    """The OpenAI SDK drives the model, cMCP runs the tools, one run records both."""
    result = _run(setup, [["openai-loop", "gpt-agent"]],
                  [f"openai={setup['openai_upstream']}/v1"], cmcp=True)
    assert result.exit_code == 0
    [loop] = [e for e in _agent_log(setup) if e["step"] == "loop"]
    assert loop["called"] == ["weather.get"] and "Paris" in loop["answer"]
    bundle = _bundle(result)
    first, second = _of(bundle, "model-gateway", "model_call")
    assert first["body"]["requested_tools"][0]["tool"] == "weather_get"
    assert "requested_tools" not in second["body"]
    assert [c["body"]["tool"] for c in _of(bundle, "cmcp", "tool_call")] == ["weather.get"]
    assert result.report["verification"]["classification"] == "verified"


def test_a_bare_upstream_points_both_sdks_at_the_gateway(setup: dict[str, Any]) -> None:
    result = _run(setup, [["openai", "gpt-text"]], f"{setup['openai_upstream']}/v1")
    env, step = _agent_log(setup)
    assert env["base_url"] == env["openai_base_url"] and step == {"step": "openai", "tools": []}
    assert result.report["verification"]["classification"] == "verified"


def test_bad_upstreams_fail_before_the_run_starts(setup: dict[str, Any]) -> None:
    with pytest.raises(RunError, match="unknown provider"):
        _run(setup, [], ["gemini=https://g"])
    assert not (setup["tmp"] / "runs").exists()


# ── recorded_run: this process as the agent ──────────────────────────────────


def _clean_env(monkeypatch: Any) -> None:
    for name in ENV:
        monkeypatch.delenv(name, raising=False)


def test_recorded_run_records_this_process(setup: dict[str, Any], monkeypatch: Any) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setenv("OPENAI_BASE_URL", "http://before")
    with recorded_run(_template(), setup["requester"], runs_dir=setup["tmp"] / "runs",
                      model_upstream={"anthropic": setup["upstream"],
                                      "openai": setup["openai_upstream"] + "/v1"},
                      cmcp_config=setup["cmcp_config"]) as run:
        assert {name: os.environ[name] for name in ENV} == run.env
        anthropic.Anthropic(api_key="k", max_retries=0).messages.create(
            model="fake-tool", max_tokens=64, messages=MESSAGES)
        openai.OpenAI(api_key="k", max_retries=0).chat.completions.create(
            model="gpt-tool", messages=MESSAGES)
        assert run.report is None  # not finished yet
    assert os.environ["OPENAI_BASE_URL"] == "http://before"
    assert not any(name in os.environ for name in ENV if name != "OPENAI_BASE_URL")
    bundle = _bundle(run)
    assert _of(bundle, "wrapper")[-1]["body"] == {"outcome": "completed"}
    calls = _of(bundle, "model-gateway", "model_call")
    assert [c["body"]["model"] for c in calls] == ["fake-tool", "gpt-tool"]
    assert run.report["verification"]["classification"] == "verified"
    assert not list((run.directory / "edges").iterdir())  # edge keys gone


def test_recorded_run_reaches_cmcp(setup: dict[str, Any], monkeypatch: Any) -> None:
    import asyncio

    from tests.agents.agent import call_tools

    _clean_env(monkeypatch)
    with recorded_run(_template(), setup["requester"], runs_dir=setup["tmp"] / "runs",
                      cmcp_config=setup["cmcp_config"]) as run:
        [result] = asyncio.run(call_tools([("weather.get", WEATHER)]))
    assert result["is_error"] is False
    assert [c["body"]["tool"] for c in _of(_bundle(run), "cmcp", "tool_call")] == ["weather.get"]


@pytest.mark.parametrize("error, outcome", [(ValueError, "failed"), (KeyboardInterrupt, "killed")])
def test_how_the_block_ends_is_the_outcome(setup: dict[str, Any], monkeypatch: Any,
                                           error: type[BaseException], outcome: str) -> None:
    _clean_env(monkeypatch)
    with pytest.raises(error):
        with recorded_run(_template(), setup["requester"], runs_dir=setup["tmp"] / "runs",
                          model_upstream=setup["upstream"]) as run:
            raise error("stop")
    assert _of(_bundle(run), "wrapper")[-1]["body"] == {"outcome": outcome}
    assert "ANTHROPIC_BASE_URL" not in os.environ
    assert run.report["verification"]["classification"] == "verified"


def test_a_setup_failure_raises_and_leaves_a_failed_run(setup: dict[str, Any],
                                                        monkeypatch: Any) -> None:
    _clean_env(monkeypatch)
    (setup["cmcp_config"].parent / "catalog.json").write_text("not json")
    entered = False
    with pytest.raises(RunError, match="cmcp exited"):
        with recorded_run(_template(), setup["requester"], runs_dir=setup["tmp"] / "runs",
                          cmcp_config=setup["cmcp_config"]):
            entered = True
    assert not entered and "AGENTRUST_RUN_ID" not in os.environ
    [directory] = (setup["tmp"] / "runs").iterdir()
    bundle = json.loads((directory / "bundle.json").read_text())
    assert _of(bundle, "wrapper")[-1]["body"] == {"outcome": "failed"}


def test_recorded_run_takes_files(setup: dict[str, Any], monkeypatch: Any) -> None:
    _clean_env(monkeypatch)
    contract = setup["tmp"] / "task.json"
    contract.write_text(json.dumps(_template()))
    key = setup["tmp"] / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    with recorded_run(contract, key, runs_dir=setup["tmp"] / "runs") as run:
        pass
    assert run.report["verification"]["classification"] == "verified"
    assert set(_bundle(run)["contract"]["edge_keys"]) == {"wrapper"}


def test_finish_runs_once(setup: dict[str, Any], monkeypatch: Any) -> None:
    _clean_env(monkeypatch)
    with recorded_run(_template(), setup["requester"], runs_dir=setup["tmp"] / "runs") as run:
        pass
    before = run.bundle.read_bytes()
    run.finish("failed")
    assert run.bundle.read_bytes() == before
