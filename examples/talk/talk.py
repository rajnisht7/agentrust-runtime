"""Talking to a run, with a real model: three sample runs for the dashboard.

    GROQ_API_KEY=... python examples/talk/talk.py [--out DIR] [--runs-dir DIR] [NAME ...]

Run from agentrust-runtime, with agentrust-runtime, cmcp-runtime, the MCP SDK
(2.x) and Playwright's Chromium installed.

NAME is hotel, weather or rule (default all three). A small agent loop on
Groq's openai/gpt-oss-120b, its tools through cMCP: person.ask (it asks you),
and sample travel tools (travel_server.py, built on the MCP SDK). Chromium
answers in the dashboard, as a person would:

hotel    the agent asks where you are going (person.ask); the booking tool then
         asks, in its own form, how many nights and whether with breakfast
weather  run with --approvals: the first forecast it asks for is allowed, the
         second denied with guidance
rule     no approvals; after the first city, "Add a rule" tells the agent to
         also give the chance of rain, and the cities after show it

The runs are written to DIR/runs (or --runs-dir, such as the folder your
dashboard shows); transcripts to DIR/talk-<name>.md and screenshots to
DIR/talk-<name>*.png. DIR defaults to ./talk-out.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import subprocess
import sys
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
OUT = pathlib.Path(os.environ.get("TALK_OUT", "talk-out")).resolve()
RUNS = pathlib.Path(os.environ.get("TALK_RUNS", OUT / "runs")).resolve()
SETUP = OUT / "setup"
GROQ_MODEL = "openai/gpt-oss-120b"
GUIDE = "Do not look this one up. Say the forecast was not allowed, and answer without it."
RAIN = "Also give the chance of rain for each city, and say whether to take an umbrella."

SCRIPTS: dict[str, dict[str, Any]] = {
    "hotel": {
        "name": "Talk: the agent and a tool ask you", "tools": ["person.ask", "hotels.book"],
        "task": "Book a hotel for the person's trip, asking them where they are going",
        "system": "You are a travel assistant. You do not know where the person is going: "
                  "ask them with the person_ask tool (one text field named city), then book "
                  "with hotels_book. Do not ask for the number of nights: the booking tool "
                  "asks itself. Answer in one or two sentences.",
        "turns": ["Please book me a hotel for my trip."], "pause": 0,
    },
    "weather": {
        "name": "Talk: a run seeking approvals", "tools": ["weather.get"],
        "task": "Tomorrow's weather in Paris and Tokyo", "approvals": True,
        "system": "You are a travel assistant. Use weather_get for each city, one call per "
                  "city. Answer in one or two sentences.",
        "turns": ["What is the weather tomorrow in Paris and in Tokyo?"], "pause": 0,
    },
    "rule": {
        "name": "Talk: asking the agent mid-run", "tools": ["weather.get"],
        "task": "Tomorrow's temperature in three cities, one at a time",
        "system": "You are a travel assistant. Use weather_get, then answer in one sentence.",
        "turns": ["How warm will it be tomorrow in London?",
                  "And in Rome?", "And in Berlin?"], "pause": 25,
    },
}


async def agent(kind: str) -> None:
    """The model loop for one script; a transcript as it goes."""
    import openai
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    script = SCRIPTS[kind]
    out = OUT / f"talk-{kind}.md"
    client = openai.OpenAI(base_url=os.environ["OPENAI_BASE_URL"],
                           api_key=os.environ["GROQ_API_KEY"], max_retries=8)
    lines = [f"# {script['name']} (Groq {GROQ_MODEL})\n"]
    async with streamable_http_client(os.environ["AGENTRUST_CMCP_URL"]) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            listed = (await session.list_tools()).tools
            names = {t.name.replace(".", "_"): t.name for t in listed}
            tools = [{"type": "function", "function": {
                "name": t.name.replace(".", "_"), "description": t.description or "",
                "parameters": t.input_schema}} for t in listed]
            messages: list[dict[str, Any]] = [{"role": "system", "content": script["system"]}]
            for n, question in enumerate(script["turns"]):
                if n and script["pause"]:
                    time.sleep(script["pause"])  # time for the person to say something
                messages.append({"role": "user", "content": question})
                lines.append(f"## You: {question}\n")
                answer = "(no answer within 6 steps)"
                for _ in range(6):
                    message = client.chat.completions.create(
                        model=GROQ_MODEL, messages=messages, tools=tools).choices[0].message
                    if not message.tool_calls:
                        answer = message.content or ""
                        break
                    messages.append({"role": "assistant", "content": message.content or "",
                                     "tool_calls": [c.model_dump(exclude_none=True)
                                                    for c in message.tool_calls]})
                    for call in message.tool_calls:
                        arguments = json.loads(call.function.arguments or "{}")
                        result = await session.call_tool(
                            names.get(call.function.name, call.function.name), arguments)
                        text = "\n".join(c.text for c in result.content if c.type == "text")
                        lines.append(f"- tool {call.function.name}({json.dumps(arguments)}): "
                                     f"{text[:300]}\n")
                        messages.append({"role": "tool", "tool_call_id": call.id,
                                         "content": text[:4000]})
                messages.append({"role": "assistant", "content": answer})
                lines.append(f"Agent: {answer}\n")
                lines.append(f"<!-- turn {n + 1} done -->\n")
                out.write_text("\n".join(lines))


def serve(app: Any) -> tuple[str, Any]:
    """Run the dashboard *app* on a free local port in a thread: its URL, a stopper."""
    import socket
    import threading

    import uvicorn

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)

    def stop() -> None:
        server.should_exit = True
        thread.join(10)

    return f"http://127.0.0.1:{port}", stop


def prepare() -> tuple[pathlib.Path, pathlib.Path]:
    """cMCP's setup for the demo tools, and a requester key: their paths."""
    SETUP.mkdir(parents=True, exist_ok=True)
    requester = OUT / "requester.pem"
    if not requester.exists():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        requester.write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        requester.chmod(0o600)
    server = SETUP / "travel_server.py"
    # Run by this interpreter as named, so the SDK installed beside it is found.
    server.write_text(f"#!{sys.executable}\n" + (HERE / "travel_server.py").read_text())
    server.chmod(0o755)
    ask = pathlib.Path(sys.executable).parent / "agentrust-ask-tool"
    from agentrust_runtime.ask import tool

    policies = SETUP / "policies"
    policies.mkdir(exist_ok=True)
    (policies / "allow.cedar").write_text("".join(
        f'@id("{a.lower().replace(".", "-")}-permitted")\n'
        f'permit (principal, action == Action::"{a}", resource);\n'
        for a in ("Person.ask", "Weather.get", "Hotels.book")))
    for name in ("manifest.json", "schema.cedarschema"):
        (policies / name).write_text((HERE / "policies" / name).read_text())
    (SETUP / "servers.yaml").write_text(
        f"servers:\n  - name: Person\n    command: {ask}\n    measure_target: {tool.__file__}\n"
        "    compliance_domain: internal\n    sensitivity_level: public\n    requires_baa: false\n"
        f"  - name: Travel\n    command: {server}\n    measure_target: {server}\n"
        "    compliance_domain: internal\n    sensitivity_level: public\n    requires_baa: false\n")
    (SETUP / "catalog.json").unlink(missing_ok=True)
    subprocess.run([sys.executable, "-c", "from cmcp_runtime.cli import main; main()", "catalog",
                    "generate", "--servers", "servers.yaml", "--approved-by", "talk-demo"],
                   cwd=SETUP, check=True, capture_output=True)
    config = SETUP / "cmcp-config.yaml"
    config.write_text("attestation:\n  provider: auto\n  enforcement_mode: enforcing\n"
                      "  validity_seconds: 3600\n  allow_unmeasured_spawn: false\n"
                      "policy_bundle_path: ./policies/\ncatalog_path: ./catalog.json\n")
    return config, requester


def fill(page: Any) -> None:
    """Fill the form of the question shown: a city, a number of nights, yes."""
    form = page.get_by_test_id("question-detail")
    for field in form.locator("[data-testid^='question-']").all():
        testid = field.get_attribute("data-testid") or ""
        tag = field.evaluate("e => e.tagName.toLowerCase()")
        kind = field.get_attribute("type") or ""
        if tag == "select":
            field.select_option(index=1)
        elif kind == "checkbox":
            field.check()
        elif kind == "number":
            field.fill("3")
        elif tag == "input":
            name = testid.removeprefix("question-")
            field.fill("Lisbon" if any(w in name for w in ("city", "destination", "where", "place"))
                       else "Lisbon, for 3 nights from Friday")


def drive(kind: str) -> None:
    """One sample run: start it, then answer in the dashboard with Chromium."""
    from playwright import sync_api

    from agentrust_runtime.dashboard import create_app

    script = SCRIPTS[kind]
    config, requester = prepare()
    contract = SETUP / f"{kind}-task.json"
    contract.write_text(json.dumps({"requester": {"id": "workload:travel-agent"},
                                    "scope": {"tools": script["tools"]}}))
    (OUT / f"talk-{kind}.md").unlink(missing_ok=True)
    RUNS.mkdir(parents=True, exist_ok=True)
    before = set(RUNS.iterdir())
    key = os.environ["GROQ_API_KEY"]
    # Approvals need the watch, so the agent cannot answer its own.
    approvals = ["--approvals", "--watch", "--approval-timeout", "300",
                 "--deny-guidance", f"*={GUIDE}"] if script.get("approvals") else []
    run = subprocess.Popen([
        sys.executable, "-m", "agentrust_runtime.cli", "run", "--contract", str(contract),
        "--requester-key", str(requester), "--runs-dir", str(RUNS),
        "--model-upstream", "openai=https://api.groq.com/openai/v1", "--cmcp-config", str(config),
        *approvals, "--task", script["task"], "--name", script["name"],
        "--", sys.executable, str(pathlib.Path(__file__).resolve()), "--agent", kind,
    ], env={**os.environ, "GROQ_API_KEY": key, "CMCP_DEV_MODE": "1"},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    app = create_app(RUNS, poll=0.2)
    url, stop_dashboard = serve(app)
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not set(RUNS.iterdir()) - before:
            time.sleep(0.2)
        [directory] = set(RUNS.iterdir()) - before
        with sync_api.sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1500, "height": 950})
            page.goto(f"{url}/login?code={app.state.sign_in.code()}")
            page.goto(f"{url}/#run={directory.name}")
            page.get_by_test_id("run-view").wait_for(timeout=30000)
            asked, ruled = 0, False
            while run.poll() is None:
                if kind == "rule" and not ruled:
                    said = OUT / "talk-rule.md"
                    if said.exists() and "turn 1 done" in said.read_text():
                        page.get_by_test_id("rule-open").click()
                        menu = page.get_by_test_id("rule-menu")
                        menu.get_by_test_id("rule-mode").select_option("prefer")
                        menu.get_by_test_id("rule-text").fill(RAIN)
                        page.screenshot(path=str(OUT / "talk-rule-adding.png"))
                        menu.get_by_test_id("rule-add").click()
                        menu.get_by_test_id("rule-result").wait_for(timeout=30000)
                        print("rule:", menu.get_by_test_id("rule-result").inner_text(), flush=True)
                        page.keyboard.press("Escape")
                        ruled = True
                    time.sleep(0.5)
                    continue
                ask = page.get_by_test_id("ask")
                try:
                    ask.first.wait_for(timeout=1000)
                except sync_api.TimeoutError:
                    continue
                asked += 1
                print(f"ask {asked}: {ask.first.inner_text()!r}", flush=True)
                if page.get_by_test_id("ask-answer").count():  # a question: its form
                    page.get_by_test_id("ask-answer").first.click()
                    page.get_by_test_id("question-detail").wait_for(timeout=10000)
                    fill(page)
                    page.screenshot(path=str(OUT / f"talk-{kind}-question{asked}.png"))
                    page.get_by_test_id("question-send").click()
                else:  # an action held for approval: allow the first, deny after
                    if asked == 1:
                        page.screenshot(path=str(OUT / f"talk-{kind}-ask.png"))
                    page.get_by_test_id("ask-allow" if asked == 1 else "ask-deny").first.click()
                ask.first.wait_for(state="detached", timeout=60000)
            out, err = run.communicate(timeout=60)
            print(f"run exit {run.returncode}: {directory.name}", flush=True)
            print("\n".join(line for line in err.splitlines() if line.startswith("agentrust:")))
            page.reload()
            page.get_by_test_id("status").wait_for(timeout=30000)
            time.sleep(2)
            page.screenshot(path=str(OUT / f"talk-{kind}.png"), full_page=True)
            browser.close()
    finally:
        if run.poll() is None:
            run.kill()
        stop_dashboard()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--agent"]:
        asyncio.run(agent(sys.argv[2]))
    else:
        import argparse

        parser = argparse.ArgumentParser(description="Record the talk sample runs.")
        parser.add_argument("--out", default="talk-out", help="transcripts, screenshots, setup")
        parser.add_argument("--runs-dir", help="where the runs go (default OUT/runs)")
        parser.add_argument("runs", nargs="*", help=f"which: {', '.join(SCRIPTS)} (default all)")
        given = parser.parse_args()
        if unknown := set(given.runs) - set(SCRIPTS):
            parser.error(f"no such run: {', '.join(sorted(unknown))}")
        # The agent runs as a child of agentrust: it finds the folders the same way.
        os.environ["TALK_OUT"] = str(pathlib.Path(given.out).resolve())
        os.environ["TALK_RUNS"] = str(pathlib.Path(given.runs_dir or
                                                   pathlib.Path(given.out) / "runs").resolve())
        OUT = pathlib.Path(os.environ["TALK_OUT"])
        RUNS = pathlib.Path(os.environ["TALK_RUNS"])
        SETUP = OUT / "setup"
        for name in given.runs or list(SCRIPTS):
            drive(name)
