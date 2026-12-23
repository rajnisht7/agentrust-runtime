"""The contract's limits, enforced: cMCP counts tool calls (max_steps), the
model gateway counts tokens (max_input_tokens, max_output_tokens), and the
wrapper keeps time (max_seconds). The first use past a limit is refused and the
run is stopped, ending blocked."""

from __future__ import annotations

import signal
import time
from typing import Any

import pytest
import yaml

from agentrust_runtime import asks
from tests.test_wrapper import (
    WEATHER,
    _agent_log,
    _bundle,
    _cli_run,
    _go,
    _of,
    _only_bundle,
    _wait_for,
)


def _stops(result: Any) -> list[dict[str, Any]]:
    return [e for e in asks.read(result.directory / asks.ASKS)[0] if "stop" in e or "stopped" in e]


def _signals(result: Any, name: str) -> list[dict[str, Any]]:
    return [f for f in result.report["signals"] if f["signal"] == name]


def test_the_call_past_max_steps_is_refused_and_the_run_stopped(setup):
    started = time.monotonic()
    result = _go(setup, [["tool", "weather.get", WEATHER]] * 3 + [["sleep", 30]],
                 limits={"max_steps": 2})
    assert time.monotonic() - started < 30  # stopped, not left hanging
    # The stop can end the agent before it logs the refusal: the record decides.
    log = [e for e in _agent_log(setup) if e["step"] == "tool"]
    assert [e["is_error"] for e in log[:2]] == [False, False]
    assert all(e["is_error"] and "step limit" in e["text"][0] for e in log[2:])
    bundle = _bundle(result)
    calls = _of(bundle, "cmcp", "tool_call")
    assert [c["body"]["decision"] for c in calls] == ["allow", "allow", "deny"]
    assert calls[2]["body"]["rule"] == "agentrust:step-limit"
    assert _of(bundle, "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    assert any("limit of 2 tool calls" in n for n in result.notes)
    assert _stops(result)[0] == {"stop": "step_limit", "by": "cmcp", "limit": 2}
    assert result.report["verification"]["classification"] == "verified"
    assert _signals(result, "limit_exceeded") == []
    config = yaml.safe_load((result.directory / "cmcp-config.yaml").read_text())
    assert config["behavior_trace"]["max_steps"] == 2


def test_without_a_limit_more_than_ten_calls_run(setup):
    """cMCP's cap of 10 calls per session is off in a run: the contract limits it."""
    result = _go(setup, [["tool", "weather.get", WEATHER]] * 11)
    assert [e["is_error"] for e in _agent_log(setup) if e["step"] == "tool"] == [False] * 11
    config = yaml.safe_load((result.directory / "cmcp-config.yaml").read_text())
    assert config["max_tool_calls_per_session"] is None
    assert "max_steps" not in config["behavior_trace"]


@pytest.mark.parametrize("of", [30, 34])
def test_the_model_call_past_a_token_limit_is_refused_and_the_run_stopped(setup, of):
    """Each fake call uses 34 output tokens: the first reaches a limit of 30, or
    of exactly 34, so the second does not go ahead."""
    result = _go(setup, [["model", "fake-text"], ["model", "fake-text"], ["sleep", 30]], cmcp=False,
                 limits={"max_output_tokens": of})
    log = [e for e in _agent_log(setup) if e["step"] == "model"]
    assert "error" not in log[0]
    assert all(e["error"] == "PermissionDeniedError" for e in log[1:])  # if it got to log it
    bundle = _bundle(result)
    assert len(_of(bundle, "model-gateway", "model_call")) == 1
    assert _of(bundle, "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    assert any(f"limit of {of} output tokens" in n for n in result.notes)
    assert _stops(result)[0] == {"stop": "token_limit", "limit": "max_output_tokens", "of": of,
                                 "by": "model-gateway"}
    [full] = [f for f in _signals(result, "budget")
              if f["limit"] == "max_output_tokens" and f["percent"] == 100]
    assert full["used"] == 34 and full["of"] == of


def test_an_input_limit_not_reached_stops_nothing(setup):
    result = _go(setup, [["model", "fake-text"], ["model", "fake-text"]], cmcp=False,
                 limits={"max_input_tokens": 1000})
    assert len(_of(_bundle(result), "model-gateway", "model_call")) == 2
    assert _of(_bundle(result), "wrapper", "run_end")[0]["body"]["outcome"] == "completed"


def test_the_time_limit_stops_the_run(setup):
    started = time.monotonic()
    result = _go(setup, [["sleep", 30]], limits={"max_seconds": 1})
    assert time.monotonic() - started < 20
    assert _of(_bundle(result), "wrapper", "run_end")[0]["body"]["outcome"] == "blocked"
    assert any("time limit of 1 seconds" in n for n in result.notes)
    assert _stops(result) == [{"stopped": "the run reached its time limit of 1 seconds",
                               "by": "wrapper"}]


def test_after_a_stop_neither_tools_nor_models_run(setup):
    """The run is stopped (here by SIGTERM to the wrapper, once the agent ignores
    it) and the agent goes on: cMCP refuses its tool call and the gateway its
    model call, as the run was stopped."""
    proc = _cli_run(setup, [["ignore-term"], ["sleep", 2], ["tool", "weather.get", WEATHER],
                            ["model", "fake-text"]],
                    "--cmcp-config", str(setup["cmcp_config"]),
                    "--model-upstream", setup["upstream"])
    _wait_for(setup, "ignore-term")
    proc.send_signal(signal.SIGTERM)
    proc.communicate(timeout=120)
    tool, model = [e for e in _agent_log(setup) if e["step"] in ("tool", "model")]
    assert tool["is_error"] is True and "this run was stopped" in tool["text"][0]
    assert model["error"] == "PermissionDeniedError"
    bundle = _only_bundle(setup)
    [call] = _of(bundle, "cmcp", "tool_call")
    assert call["body"]["rule"] == "agentrust:stopped"
    assert _of(bundle, "model-gateway", "model_call") == []
    assert bundle["report"]["verification"]["classification"] == "verified"
    assert not [f for f in bundle["report"]["signals"] if f["signal"] in (
        "stopped_used", "limit_exceeded")]


def test_a_call_still_running_when_the_run_stops_is_recorded_unknown(setup):
    """The tool never answers; the run is stopped while the call runs. cMCP
    gives it its drain, then records it as unknown (it may have reached the
    tool), says so in the answer file, and the signals report it."""
    from agentrust_trace.behavior import block_digest

    from tests.tool_server import NEVER

    proc = _cli_run(setup, [["tool", "weather.get", {"city": NEVER}]],
                    "--cmcp-config", str(setup["cmcp_config"]))
    deadline = time.monotonic() + 60
    while not any('"tool_call"' in p.read_text()
                  for p in (setup["tmp"] / "runs").glob("*/blocks/cmcp.jsonl")):
        assert time.monotonic() < deadline, "cMCP never signed the call"
        time.sleep(0.05)
    stopped = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    proc.communicate(timeout=120)
    # Cut off at cMCP's drain (10 s), not at its 30 s upstream timeout.
    assert time.monotonic() - stopped < 25
    bundle = _only_bundle(setup)
    [call] = _of(bundle, "cmcp", "tool_call")
    [outcome] = _of(bundle, "cmcp", "tool_result")
    assert outcome["body"] == {"tool": "weather.get", "status": "unknown"}
    [directory] = (setup["tmp"] / "runs").iterdir()
    [said] = [e for e in asks.read(directory / asks.ASKS)[0] if "unknown" in e]
    assert said == {"unknown": block_digest(call), "edge": "cmcp", "tool": "weather.get",
                    "args": call["body"]["args"]}
    assert [f["tool"] for f in bundle["report"]["signals"]
            if f["signal"] == "outcome_unknown"] == ["weather.get"]
    assert bundle["report"]["verification"]["classification"] == "verified"
