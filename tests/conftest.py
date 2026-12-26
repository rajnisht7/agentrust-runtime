from __future__ import annotations

import pathlib
import re
import socket
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

import uvicorn
from agentrust_trace import behavior, key_to_jwk
from agentrust_trace.edge import RunContext, new_commitment_key, start_run
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentrust_runtime.model_gateway.app import create_app
from agentrust_runtime.model_gateway.edge import ModelEdge
from tests import fake_model, fake_openai, tool_server


@pytest.fixture(scope="session", autouse=True)
def _own_user_directories(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Every test, and every program it starts, keeps its AgenTrust config, data
    and state in folders of its own, never the person's (their requester key,
    ledger, dashboard); a test that needs others sets them itself."""
    import os

    base = tmp_path_factory.mktemp("user")
    old = {name: os.environ.get(name) for name in
           ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME")}
    for name in old:
        os.environ[name] = str(base / name.lower())
    try:
        yield
    finally:
        for name, value in old.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


#: The sign-in of each dashboard serve() started, by its URL (signed_in).
SIGN_INS: dict[str, Any] = {}


def signed_in(url: str) -> dict[str, str]:
    """The cookies of a browser signed in to the dashboard at *url*, as a person
    signs in: a one-time code spent at /login."""
    from agentrust_runtime.dashboard import COOKIE

    got = httpx.get(f"{url}/login?code={SIGN_INS[url].code()}", follow_redirects=False)
    assert got.status_code == 303, got.text
    return {COOKIE: got.cookies[COOKIE]}


def sign_in_pages(page: Any) -> None:
    """Sign *page*'s browser in to each dashboard it first goes to, as a person
    who opened it from agentrust is: a one-time code spent at /login. Dashboards
    serve() started give their code; one started as a process hands one out on
    its socket, to this user."""
    from agentrust_runtime.dashboard import fetch_code

    original, signed = page.goto, set()

    def goto(target: str, *args: Any, **kwargs: Any) -> Any:
        found = re.match(r"http://127\.0\.0\.1:(\d+)", target)
        if found and found[0] not in signed:
            signed.add(found[0])
            sign_in = SIGN_INS.get(found[0])
            code = sign_in.code() if sign_in is not None else fetch_code(int(found[1]))
            if code is not None:
                original(f"{found[0]}/login?code={code}")
        return original(target, *args, **kwargs)

    page.goto = goto


def serve(app: Any) -> tuple[str, Callable[[], None]]:
    """Run *app* on a free local port in a thread. Returns its URL and a stopper."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("server did not start")
        time.sleep(0.01)

    def stop() -> None:
        server.should_exit = True
        thread.join(10)

    url = f"http://127.0.0.1:{port}"
    sign_in = getattr(getattr(app, "state", None), "sign_in", None)
    if sign_in is not None:
        SIGN_INS[url] = sign_in
    return url, stop


class Run:
    """A wrapper chain and the model-gateway edge of one run."""

    def __init__(self, tmp_path: Any, sink: Callable[[dict[str, Any]], None] | None = None,
                 every: int = 100) -> None:
        self.wrapper_key = Ed25519PrivateKey.generate()
        self.edge_key = Ed25519PrivateKey.generate()
        self.commitment_key = new_commitment_key()
        self.wrapper_blocks: list[dict[str, Any]] = []
        self.wrapper = start_run(self.wrapper_key, sink=self.wrapper_blocks.append)
        self.blocks: list[dict[str, Any]] = []
        self._sink = sink
        context = RunContext(
            run_id=self.wrapper.run_id, edge_key=self.edge_key,
            commitment_key=self.commitment_key, blocks=tmp_path / "model.jsonl",
            every_seconds=3600, every_blocks=every,  # timed heartbeats: see test_wrapper.py
        )
        self.edge = ModelEdge(context, sink=self._record, timer=False)

    def _record(self, block: dict[str, Any]) -> None:
        if self._sink is not None:
            self._sink(block)
        self.blocks.append(block)

    def calls(self) -> list[dict[str, Any]]:
        return [b for b in self.blocks if b["kind"] == "model_call"]

    def verify(self) -> dict[str, Any]:
        self.wrapper.append("run_end", {"outcome": "completed"})
        pinned = {
            "wrapper": [key_to_jwk(self.wrapper_key)],
            "model-gateway": [key_to_jwk(self.edge_key)],
        }
        return behavior.verify_run(self.wrapper_blocks + self.blocks, pinned)


_UPSTREAM: dict[str, str] = {}


def upstream_url(_gateway_url: str) -> str:
    """The fake upstream the test gateways forward to."""
    return _UPSTREAM["url"]


@pytest.fixture(scope="session")
def upstream() -> Iterator[str]:
    url, stop = serve(fake_model.app)
    _UPSTREAM["url"] = url
    yield url
    stop()


@pytest.fixture(scope="session")
def openai_upstream() -> Iterator[str]:
    url, stop = serve(fake_openai.app)
    yield url
    stop()


@pytest.fixture
def gateway(upstream: str, tmp_path: Any) -> Iterator[Callable[..., tuple[str, Run]]]:
    """Start a gateway for a fresh run; returns (url, run)."""
    stops = []

    def make(**run_options: Any) -> tuple[str, Run]:
        run = Run(tmp_path, **run_options)
        url, stop = serve(create_app(run.edge, upstream))
        stops.append(stop)
        return url, run

    yield make
    for stop in stops:
        stop()


@pytest.fixture(scope="session")
def tools() -> Any:
    url, stop = serve(tool_server.app)
    yield url + "/mcp"
    stop()


@pytest.fixture
def setup(tmp_path: pathlib.Path, upstream: str, openai_upstream: str, tools: str,
          monkeypatch: Any) -> dict[str, Any]:
    monkeypatch.setenv("CMCP_DEV_MODE", "1")
    monkeypatch.setenv("AGENT_LOG", str(tmp_path / "agent.log"))
    return {
        "tmp": tmp_path,
        "upstream": upstream,
        "openai_upstream": openai_upstream,
        "cmcp_config": tool_server.write_cmcp_setup(tmp_path / "cmcp", tools),
        "requester": Ed25519PrivateKey.generate(),
    }
