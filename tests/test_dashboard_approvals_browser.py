"""Approvals in the dashboard, in a real browser, on a real run: the held action
is shown where its block will come, answered there, and the answer is in the
record as the run goes on."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import time
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization

from agentrust_runtime import asks
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, sign_in_pages
from tests.test_dashboard_browser import _open_run, _status, sync_api
from tests.test_e2e_agents import CLI
from tests.test_wrapper import AGENT, _template

GUIDE = "Tell the user you could not check the weather."


@pytest.fixture(scope="module")
def browser() -> Iterator[Any]:
    with sync_api.sync_playwright() as p:
        try:
            launched = p.chromium.launch(executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM"))
        except Exception as exc:  # noqa: BLE001 - no browser here
            pytest.skip(f"no Chromium for Playwright: {exc}")
        yield launched
        launched.close()


@pytest.fixture
def page(browser: Any) -> Iterator[Any]:
    context = browser.new_context()
    opened = context.new_page()
    sign_in_pages(opened)
    opened.problems = []
    opened.on("console", lambda m: m.type == "error" and opened.problems.append(m.text))
    opened.on("pageerror", lambda e: opened.problems.append(str(e)))
    yield opened
    context.close()


def _claude_code(setup: dict[str, Any]) -> tuple[list[str], dict[str, str], pathlib.Path]:
    """Claude Code itself, isolated as in test_e2e_agents, every model call to the
    fake model ("fake-agent" asks for the weather tool, then answers with its result)."""
    import shutil

    if shutil.which("claude") is None:
        pytest.skip("needs Claude Code (`claude`)")
    tmp = setup["tmp"]
    (tmp / "mcp.json").write_text(json.dumps(
        {"mcpServers": {"cmcp": {"type": "http", "url": "${AGENTRUST_CMCP_URL}"}}}))
    home, project = tmp / "home", tmp / "project"
    home.mkdir()
    project.mkdir()
    command = ["claude", "-p", "What is the weather in Paris?", "--model", "fake-agent",
               "--mcp-config", str(tmp / "mcp.json"), "--strict-mcp-config",
               "--allowedTools", "mcp__cmcp", "--output-format", "json"]
    env = {"HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
           "ANTHROPIC_API_KEY": "test-key", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
           "DISABLE_AUTOUPDATER": "1", "ENABLE_TOOL_SEARCH": "false"}
    return command, env, project


def _held_run(setup: dict[str, Any], agent: list[str] | None = None,
              env: dict[str, str] | None = None, cwd: pathlib.Path | None = None,
              options: tuple[str, ...] = ()) -> tuple[subprocess.Popen[str], pathlib.Path]:
    """Start `agentrust run --approvals` with an agent that asks for the weather
    tool (our test agent, or *agent*); return once the action is held."""
    tmp, runs = setup["tmp"], setup["tmp"] / "runs"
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
         "--approval-timeout", "120", "--deny-guidance", f"weather_get={GUIDE}",
         "--deny-guidance", f"mcp__cmcp__weather_get={GUIDE}", *options, "--",
         *(agent or AGENT)],
        env={**os.environ, "AGENT_PLAN": json.dumps([["loop", "fake-agent"]]), **(env or {})},
        cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = sorted(runs.glob(f"*/{asks.ASKS}")) if runs.exists() else []
        if found and asks.waiting(found[-1]):
            return process, found[-1].parent
        if process.poll() is not None:
            break
        time.sleep(0.1)
    process.kill()
    raise AssertionError(f"the run never held an action: {process.communicate()[1][-800:]}")


def _steps(page: Any) -> list[str]:
    return [t.strip() for t in page.get_by_test_id("steps").locator("li").all_inner_texts()]


def test_an_action_is_approved_where_its_block_will_come(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        page.goto(url + "/")
        sync_api.expect(page.get_by_test_id("run-waiting")).to_have_text("Needs you 1",
                                                                       timeout=10000)
        sync_api.expect(page.get_by_test_id("waiting-all")).to_contain_text("1 action waits")
        _open_run(page, url, directory.name)
        ask = page.get_by_test_id("ask")
        sync_api.expect(ask).to_be_visible(timeout=10000)
        assert "weather_get" in ask.inner_text() and "Paris" in ask.inner_text()
        steps = _steps(page)
        at = next(i for i, s in enumerate(steps) if s.startswith("Approve?"))
        assert "asks for weather_get" in steps[at - 1]  # right after the call that asked
        sync_api.expect(page.get_by_test_id("graph-ask")).to_be_visible()
        from tests.test_dashboard_graph_browser import OVERLAPS

        assert page.evaluate(OVERLAPS) == []  # under its call, below its real height
        # Waiting is not missing: no approval_missing while the person decides.
        assert "approval_missing" not in page.get_by_test_id("run-view").inner_text()
        assert int(page.get_by_test_id("ask-left").inner_text().split()[0]) > 100
        page.get_by_test_id("ask-allow").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        assert page.get_by_test_id("ask").count() == 0
        steps = _steps(page)
        assert any("approved: weather_get (person)" in s for s in steps), steps
        assert any("weather.get: allow" in s for s in steps), steps
        assert _status(page)[0] in ("info", "none")  # verified, no hard rule
    finally:
        stop()
    assert page.problems == []


def test_a_denied_action_shows_what_the_agent_got_instead(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        page.get_by_test_id("ask").get_by_role("button", name=re.compile("Approve\\?")).click()
        detail = page.get_by_test_id("ask-detail")
        sync_api.expect(detail).to_be_visible()
        assert json.loads(page.get_by_test_id("ask-input").inner_text()) == {"city": "Paris",
                                                                             "days": 3}
        page.get_by_test_id("detail-deny").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        page.get_by_test_id("details").click()
        denied = page.get_by_test_id("steps").locator("li", has_text="denied: weather_get")
        sync_api.expect(denied).to_have_count(1, timeout=10000)
        denied.click()
        block = page.get_by_role("region", name="Block")
        sync_api.expect(block).to_contain_text(GUIDE, timeout=10000)
        sync_api.expect(block).to_contain_text("never reached the agent")
        assert page.get_by_test_id("steps").locator("li", has_text="weather.get").count() == 0
    finally:
        stop()
    assert page.problems == []


def test_an_answer_that_comes_too_late_says_so(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=10000)
        # Answered elsewhere first (agentrust approve): the page's answer finds nothing waiting.
        [held] = asks.waiting(directory / asks.ASKS)
        page.route(f"**/api/runs/{directory.name}/asks", lambda route: (
            asks.answer(directory / asks.ASKS, held["ask"], True), route.continue_()))
        page.get_by_test_id("ask-deny").click()
        sync_api.expect(page.get_by_test_id("answer-problem")).to_contain_text(
            "nothing is waiting", timeout=10000)
        assert process.wait(60) == 0
    finally:
        stop()
    # The refused answer (409) is the only thing the browser reports.
    assert all("409" in p for p in page.problems), page.problems


# ── Claude Code ──────────────────────────────────────────────────────────────


def test_claude_code_runs_the_action_approved_in_the_dashboard(page, setup):
    process, directory = _held_run(setup, *_claude_code(setup))
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        ask = page.get_by_test_id("ask")
        sync_api.expect(ask).to_be_visible(timeout=10000)
        assert "mcp__cmcp__weather_get" in ask.inner_text() and "Paris" in ask.inner_text()
        page.get_by_test_id("ask-allow").click()
        out, err = process.communicate(timeout=120)
        assert process.returncode == 0, err[-800:]
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        steps = _steps(page)
        assert any("approved: mcp__cmcp__weather_get (person)" in s for s in steps), steps
        assert any("weather.get: allow" in s for s in steps), steps
        assert _status(page)[0] in ("info", "none")
    finally:
        stop()
    bundle = json.loads((directory / "bundle.json").read_text())
    assert bundle["report"]["verification"] == {"classification": "verified", "codes": []}
    assert [f for f in bundle["report"]["signals"] if f["severity"] == "hard"] == []
    assert page.problems == []


def test_claude_code_gets_the_guidance_for_an_action_denied_in_the_dashboard(page, setup):
    command, env, project = _claude_code(setup)
    process, directory = _held_run(setup, command, env, project, ("--deny-limit", "1"))
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=10000)
        page.get_by_test_id("ask-deny").click()
        out, err = process.communicate(timeout=120)
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        steps = _steps(page)
        assert any("denied: mcp__cmcp__weather_get (person)" in s for s in steps), steps
        assert not any("weather.get:" in s for s in steps), steps  # cMCP never saw it
        # The deny limit (1) was reached: the run ends blocked, even though
        # Claude Code ended its turn before the wrapper's next look.
        assert "run ended: blocked" in steps[-1], steps
    finally:
        stop()
    assert json.loads(out)["result"].endswith(GUIDE)
    bundle = json.loads((directory / "bundle.json").read_text())
    assert bundle["report"]["verification"] == {"classification": "verified", "codes": []}
    signals = [f["signal"] for f in bundle["report"]["signals"]]
    assert "approval_denied" in signals
    assert [f for f in bundle["report"]["signals"] if f["severity"] == "hard"] == []
    assert page.problems == []


# ── Exploring other ways ─────────────────────────────────────────────────────


def _never(page: Any) -> list[str]:
    return [t.strip() for t in page.get_by_test_id("graph-never").all_inner_texts()]


def test_a_denied_action_is_explored_and_a_way_chosen(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=10000)
        page.get_by_test_id("ask-explore").click()
        # The ways open by themselves, each with its plan and tools.
        detail = page.get_by_test_id("ways-detail")
        sync_api.expect(detail).to_be_visible(timeout=15000)
        sync_api.expect(page.get_by_test_id("way")).to_have_count(2)
        assert "Use the forecast" in page.get_by_test_id("way").first.inner_text()
        assert page.get_by_test_id("way-plan").first.inner_text() == (
            "1. Call get_forecast for Paris.\n2. Summarise it.")
        sync_api.expect(page.get_by_test_id("ways")).to_contain_text("Use the forecast")
        sync_api.expect(page.get_by_test_id("graph-ways")).to_be_visible()
        page.get_by_test_id("way-choose").first.click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        assert page.get_by_test_id("ways").count() == 0
        steps = _steps(page)
        for said in ("denied, exploring other ways: weather_get (person)",
                     "asks model fake-agent for other ways, after the denial",
                     "2 other ways proposed", "way 0 chosen (person)",
                     "goes on after the person's answer: model fake-agent"):
            assert any(said in s for s in steps), (said, steps)
        assert _status(page)[0] in ("info", "none")  # verified, no hard rule
        # What never ran branches off where it would have: the denied action,
        # and the way not chosen.
        never = _never(page)
        assert any("weather_get (denied)" in n for n in never), never
        assert any("way 1" in n and "way 0" not in n for n in never), never
        # With details, the ways read as the model wrote them, checked.
        page.get_by_test_id("details").click()
        page.get_by_test_id("steps").locator("li", has_text="2 other ways proposed").click()
        block = page.get_by_role("region", name="Block")
        sync_api.expect(block).to_contain_text("Use the forecast", timeout=10000)
        sync_api.expect(block).to_contain_text("Ask the user which source to trust.")
    finally:
        stop()
    assert page.problems == []


def test_explore_all_and_no_way_chosen(page, setup):
    process, directory = _held_run(setup, options=("--explore-all",))
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("ask")).to_be_visible(timeout=10000)
        page.get_by_test_id("ask-deny").click()  # explored all the same: the contract says so
        sync_api.expect(page.get_by_test_id("ways")).to_be_visible(timeout=15000)
        page.get_by_test_id("ways-decline").click()
        assert process.wait(60) == 0
        sync_api.expect(page.get_by_test_id("status")).not_to_have_attribute("data-state", "live",
                                                                             timeout=15000)
        steps = _steps(page)
        assert any("no way chosen (person)" in s for s in steps), steps
        assert not any("goes on after the person's answer" in s for s in steps), steps
        assert any("way 0" in n and "way 1" in n for n in _never(page)), _never(page)
    finally:
        stop()
    assert page.problems == []


def test_explore_from_the_graph(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("graph-ask")).to_be_visible(timeout=10000)
        page.get_by_test_id("graph-ask-explore").click()
        sync_api.expect(page.get_by_test_id("ways-detail")).to_be_visible(timeout=15000)
        page.get_by_test_id("ways-none").click()
        assert process.wait(60) == 0
    finally:
        stop()
    assert page.problems == []


# ── Handing over approvals ───────────────────────────────────────────────────


HANDED_ALL = {"timeout_seconds": 60, "deny_limit": 3, "explore_all": True,
              "aliases": {"web": "search"}, "except": ["search"]}


def _waiting(tmp_path: pathlib.Path, *entries: dict[str, Any]) -> tuple[pathlib.Path, pathlib.Path]:
    """A live run whose answer file holds *entries*: (runs directory, the file)."""
    from tests.test_dashboard import _live_run

    root = tmp_path / "runs"
    root.mkdir()
    path = _live_run(root) / asks.ASKS
    asks.create(path)
    for entry in entries:
        asks.append(path, {"until": time.time() + 300, **entry})
    return root, path


def _last(path: pathlib.Path) -> dict[str, Any]:
    return asks.read(path)[0][-1]


HAND_OFF = {"ask": "h1", "edge": "model-gateway", "call": None, "index": 0,
            "tool": "mcp__cmcp__agent_delegate", "input": {"agent": "worker", "task": "find trees"},
            "handover": {"all": HANDED_ALL}}


def test_a_hand_off_hands_over_a_selection(page, tmp_path):
    from tests.test_dashboard import NAME

    root, path = _waiting(tmp_path, HAND_OFF)
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        row = page.get_by_test_id("ask")
        sync_api.expect(row).to_contain_text("Hand off?", timeout=10000)
        sync_api.expect(page.get_by_test_id("ask-explore")).to_have_count(0)
        page.get_by_test_id("ask-handover-choose").click()
        detail = page.get_by_test_id("handoff-detail")
        sync_api.expect(detail).to_be_visible()
        sync_api.expect(detail).to_contain_text("waiting up to 60 s")
        for item in ("deny_limit", "explore_all", "aliases", "except:search"):
            sync_api.expect(page.get_by_test_id(f"handover-{item}")).to_be_checked()
        page.get_by_test_id("handover-explore_all").uncheck()
        page.get_by_test_id("handover-except:search").uncheck()
        page.get_by_test_id("handover-selected").click()
        sync_api.expect(page.get_by_test_id("ask")).to_have_count(0, timeout=10000)
    finally:
        stop()
    last = _last(path)
    assert (last["answer"], last["allow"], last["handover"]) == ("h1", True, "selected")
    assert sorted(last["keep"]) == ["aliases", "deny_limit"]
    assert page.problems == []


@pytest.mark.parametrize("button, handover", [("handover-none", "none"), ("handover-all", "all")])
def test_a_hand_off_with_all_or_none(page, tmp_path, button, handover):
    from tests.test_dashboard import NAME

    root, path = _waiting(tmp_path, HAND_OFF)
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        page.get_by_test_id("ask-handover-choose").click()
        sync_api.expect(page.get_by_test_id("handover-warning")).to_contain_text(
            "acts without asking you")
        page.get_by_test_id(button).click()
        sync_api.expect(page.get_by_test_id("ask")).to_have_count(0, timeout=10000)
    finally:
        stop()
    assert _last(path) == {"answer": "h1", "allow": True, "handover": handover}
    assert page.problems == []


def test_the_other_agents_questions_are_answered_here(page, tmp_path):
    from tests.test_dashboard import NAME

    root, path = _waiting(
        tmp_path,
        {"ask": "c1-a1", "edge": "ca2a", "agent": "worker", "child_run": "sha256:" + "1" * 64,
         "call": None, "index": 0, "tool": "Bash", "input": {"command": "ls"}},
        {"ways": "c1-w1", "edge": "ca2a", "agent": "worker", "child_run": "sha256:" + "1" * 64,
         "call": None, "paths": [{"title": "Ask the user", "plan": "Ask.", "tools": []}]})
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        sync_api.expect(page.get_by_test_id("ask-agent")).to_have_text("worker", timeout=10000)
        sync_api.expect(page.get_by_test_id("ways-agent")).to_have_text("worker")
        page.get_by_test_id("ask").get_by_role("button", name=re.compile("Approve\\?")).click()
        sync_api.expect(page.get_by_test_id("ask-detail")).to_contain_text(
            "worker's run asks to run Bash")
        page.get_by_test_id("detail-allow").click()
        sync_api.expect(page.get_by_test_id("ask")).to_have_count(0, timeout=10000)
    finally:
        stop()
    assert _last(path) == {"answer": "c1-a1", "allow": True}
    assert page.problems == []


@pytest.fixture
def hosted_worker(setup: dict[str, Any]) -> Iterator[dict[str, Any]]:
    from tests.test_handover_e2e import start_worker

    hosted, stop = start_worker(setup)
    yield hosted
    stop()


def test_two_agents_answered_in_the_parents_page(page, setup, hosted_worker):
    """The parent run (the CLI, approvals on) hands a task to a hosted worker:
    the hand-off is chosen from its node in the graph, the worker's action is
    answered here, and each question is counted once."""
    from tests.test_delegation import delegation_cmcp_setup

    tmp, runs = setup["tmp"], setup["tmp"] / "runs"
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template(scope={"tools": ["agent.delegate", "weather.get"]})))
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(delegation_cmcp_setup(tmp / "parent-cmcp")),
         "--delegate", f"worker={hosted_worker['url']}", "--approvals", "--watch",
         "--approval-timeout", "120",
         "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps([["loop", "fake-delegator"]])},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    url, stop = serve(create_app(runs, poll=0.1))
    try:
        deadline = time.monotonic() + 60
        while not (runs.exists() and any(runs.iterdir())) and time.monotonic() < deadline:
            time.sleep(0.1)
        [directory] = list(runs.iterdir())
        _open_run(page, url, directory.name)
        node = page.get_by_test_id("graph-ask")
        sync_api.expect(node).to_contain_text("Hand off?", timeout=20000)
        page.get_by_test_id("graph-ask-handover-choose").click()
        page.get_by_test_id("handover-all").click()
        relayed = page.get_by_test_id("ask-agent")
        sync_api.expect(relayed).to_have_text("worker", timeout=30000)
        sync_api.expect(page.get_by_test_id("waiting-all")).to_contain_text(
            "1 action waits for your approval")
        page.get_by_test_id("ask-allow").click()
        assert process.wait(90) == 0, process.communicate()[1][-800:]
        hosted_worker["host"].wait()
    finally:
        stop()
    assert page.problems == []


def _in_view(page: Any, row: Any) -> bool:
    box = page.get_by_test_id("steps-scroll").bounding_box()
    mine = row.bounding_box()
    return bool(box and mine and mine["y"] >= box["y"] and
                mine["y"] + mine["height"] <= box["y"] + box["height"])


def test_the_steps_keep_to_the_latest_and_bring_a_question_into_view(page, setup):
    """A live run longer than the list: it follows the latest steps; read
    further up, new steps wait behind a button; the action to approve comes
    into view whatever the reader was looking at."""
    tmp, runs = setup["tmp"], setup["tmp"] / "runs"
    key = tmp / "requester.pem"
    key.write_bytes(setup["requester"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    task = tmp / "task.json"
    task.write_text(json.dumps(_template()))
    plan = [["model", "fake-text"]] * 25 + [["sleep", 4]] + [["model", "fake-text"]] * 10 + [
        ["sleep", 3], ["loop", "fake-agent"]]
    process = subprocess.Popen(
        [str(CLI), "run", "--contract", str(task), "--requester-key", str(key),
         "--runs-dir", str(runs), "--model-upstream", setup["upstream"],
         "--cmcp-config", str(setup["cmcp_config"]), "--approvals", "--watch",
         "--approval-timeout", "120",
         "--", *AGENT],
        env={**os.environ, "AGENT_PLAN": json.dumps(plan)},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    url, stop = serve(create_app(runs, poll=0.1))
    page.set_viewport_size({"width": 1400, "height": 800})
    try:
        deadline = time.monotonic() + 60
        while not (runs.exists() and any(runs.iterdir())) and time.monotonic() < deadline:
            time.sleep(0.1)
        [directory] = list(runs.iterdir())
        steps = page.get_by_test_id("steps").locator("li")
        _open_run(page, url, directory.name)
        tab = page.get_by_role("tab", name=re.compile(r"^Steps \("))

        def count() -> int:
            found = re.search(r"Steps \((\d+)", tab.inner_text())
            return int(found.group(1)) if found else 0

        deadline = time.monotonic() + 30
        while count() < 25 and time.monotonic() < deadline:
            time.sleep(0.2)
        time.sleep(1)
        # Following: the latest step shown is in view.
        assert _in_view(page, steps.last)
        # Opened again now, with more steps than fit: it opens at the latest.
        _open_run(page, url, directory.name)
        time.sleep(1)
        assert page.get_by_test_id("steps-scroll").evaluate("el => el.scrollTop") > 0
        assert _in_view(page, steps.last)
        # Reading further up: the list stays; new steps wait behind a button.
        page.get_by_test_id("steps-scroll").evaluate("el => { el.scrollTop = 0; }")
        latest = page.get_by_test_id("steps-latest")
        sync_api.expect(latest).to_be_visible(timeout=30000)
        assert page.get_by_test_id("steps-scroll").evaluate("el => el.scrollTop") < 30
        # The action to approve comes into view all the same.
        ask = page.get_by_test_id("ask")
        sync_api.expect(ask).to_be_visible(timeout=30000)
        time.sleep(0.5)
        assert _in_view(page, ask)
        page.get_by_test_id("ask-allow").click()
        assert process.wait(60) == 0
    finally:
        stop()
    assert page.problems == []


def test_the_agents_panel_describes_the_runs_agent(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        page.get_by_test_id("agents-open").click()
        panel = page.get_by_test_id("agents-panel")
        sync_api.expect(panel).to_be_visible()
        sync_api.expect(page.get_by_test_id("agents-count")).to_have_text("1 agent in this run")
        tool = page.get_by_test_id("agent-tool").filter(has_text="weather.get")
        sync_api.expect(tool.get_by_test_id("agent-tool-status")).to_have_text("asks first")
        sync_api.expect(page.get_by_test_id("agent-oversight")).to_contain_text(
            "each action waits up to 120 s for a person")
        sync_api.expect(page.get_by_test_id("agent-identity")).to_contain_text("workload:test")
        page.keyboard.press("Escape")
        sync_api.expect(panel).to_have_count(0)
        page.get_by_test_id("ask-allow").click()
        assert process.wait(60) == 0
    finally:
        stop()
    assert page.problems == []


def test_a_model_revoked_from_the_agents_panel_is_asked_for_in_the_steps(page, setup):
    process, directory = _held_run(setup)
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        _open_run(page, url, directory.name)
        page.get_by_test_id("agents-open").click()
        revoke = page.locator('[data-testid="authority-control"][data-kind="model"]'
                              '[data-key="fake-agent"]')
        sync_api.expect(revoke).to_have_text("Revoke")
        revoke.click()
        # Signed by the model gateway: the button becomes Restore.
        sync_api.expect(revoke).to_have_text("Restore", timeout=10000)
        badge = page.get_by_test_id("agent-model").filter(has_text="fake-agent") \
            .get_by_test_id("revoked-badge")
        sync_api.expect(badge).to_be_visible()
        revoke.click()  # restored from the panel
        sync_api.expect(revoke).to_have_text("Revoke", timeout=10000)
        sync_api.expect(badge).to_have_count(0)
        revoke.click()  # and revoked again
        sync_api.expect(revoke).to_have_text("Restore", timeout=10000)
        page.keyboard.press("Escape")
        page.get_by_test_id("ask-allow").click()  # the held action; the next call needs the model
        sync_api.expect(page.get_by_test_id("ask-revoked")).to_have_text(
            "needs the model fake-agent", timeout=20000)
        # The graph and the list view offer what the steps do, never Explore.
        box = page.get_by_test_id("graph-ask")
        sync_api.expect(box).to_have_attribute("data-kind", "authority")
        assert [box.get_by_test_id(f"graph-ask-{x}").count()
                for x in ("allow-once", "restore", "keep", "explore")] == [1, 1, 1, 0]
        page.get_by_test_id("view-list").click()
        card = page.get_by_test_id("list-ask")
        sync_api.expect(card).to_have_attribute("data-kind", "authority")
        sync_api.expect(card.get_by_test_id("list-ask-word")).to_have_text("Revoked:")
        assert card.get_by_test_id("list-ask-explore").count() == 0
        card.get_by_test_id("list-ask-restore").click()  # restored from the list view
        assert process.wait(60) == 0
    finally:
        stop()
    assert page.problems == []
    bundle = json.loads((directory / "bundle.json").read_text())
    changes = [(b["body"]["change"], b["body"]["by"]) for b in bundle["blocks"]
               if b["kind"] == "authority"]
    assert changes == [("revoke", "local-user"), ("restore", "local-user"),
                       ("revoke", "local-user"), ("restore", "local-user")]
    assert [f for f in bundle["report"]["signals"] if f["severity"] == "hard"] == []


def test_an_action_that_may_have_happened_is_shown_with_the_warning(page, tmp_path):
    from tests.test_dashboard import NAME

    plain = {"ask": "a1", "edge": "model-gateway", "call": None, "index": 0, "tool": "pay",
             "input": {"to": "bob", "amount": 50}}
    root, path = _waiting(tmp_path, {**plain, "maybe_done": "sha256:" + "9" * 64})
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        row = page.get_by_test_id("ask")
        sync_api.expect(row).to_contain_text("pay", timeout=10000)
        row.click()
        detail = page.get_by_test_id("ask-detail")
        sync_api.expect(detail).to_be_visible()
        sync_api.expect(page.get_by_test_id("ask-maybe-done")).to_contain_text(
            "may have happened already")
        sync_api.expect(page.get_by_test_id("detail-allow")).to_have_text(
            "Retry the same operation")
        page.get_by_test_id("detail-allow").click()
        sync_api.expect(page.get_by_test_id("ask")).to_have_count(0, timeout=10000)
        assert _last(path) == {"answer": "a1", "allow": True}
    finally:
        stop()


def test_an_action_that_may_have_happened_can_be_done_again(page, tmp_path):
    from tests.test_dashboard import NAME

    plain = {"ask": "a1", "edge": "model-gateway", "call": None, "index": 0, "tool": "pay",
             "input": {"to": "bob", "amount": 50}}
    root, path = _waiting(tmp_path, {**plain, "maybe_done": "sha256:" + "9" * 64})
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        page.get_by_test_id("ask").click()
        page.get_by_test_id("detail-again").click()
        sync_api.expect(page.get_by_test_id("ask")).to_have_count(0, timeout=10000)
        assert _last(path) == {"answer": "a1", "allow": True, "again": True}
    finally:
        stop()


def test_an_action_with_no_warning_has_no_do_it_again(page, tmp_path):
    from tests.test_dashboard import NAME

    root, _ = _waiting(tmp_path, {"ask": "a1", "edge": "model-gateway", "call": None,
                                  "index": 0, "tool": "pay", "input": {}})
    url, stop = serve(create_app(root, poll=0.1))
    try:
        _open_run(page, url, NAME)
        page.get_by_test_id("ask").click()
        sync_api.expect(page.get_by_test_id("detail-allow")).to_have_text("Allow")
        sync_api.expect(page.get_by_test_id("detail-again")).to_have_count(0)
    finally:
        stop()


def test_two_actions_held_from_one_call_stack_without_covering(page, setup):
    """Two actions the model asked for in one call wait under it, one below the
    other, below the call's real height: no box covers another."""
    from tests.test_dashboard_graph_browser import OVERLAPS

    plan = json.dumps([["model", "fake-two-tools"]])
    process, directory = _held_run(setup, env={"AGENT_PLAN": plan})
    url, stop = serve(create_app(directory.parent, poll=0.1))
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and len(asks.waiting(directory / asks.ASKS)) < 2:
            time.sleep(0.1)
        _open_run(page, url, directory.name)
        sync_api.expect(page.get_by_test_id("graph-ask")).to_have_count(2, timeout=15000)
        page.wait_for_timeout(800)  # measured and placed
        assert page.evaluate(OVERLAPS) == []
        upper, lower = sorted(page.get_by_test_id("graph-ask").evaluate_all(
            "els => els.map(e => {"
            " const r = e.closest('.react-flow__node').getBoundingClientRect();"
            " return [r.top, r.bottom]; })"))
        assert lower[0] > upper[1]  # one under the other
    finally:
        process.kill()
        stop()
    assert page.problems == []
