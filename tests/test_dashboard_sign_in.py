"""Signing in to the dashboard: only a browser signed in with a one-time code
may answer, label or change the rules; a program that only sends the page's
headers, the agent included, may not."""

from __future__ import annotations

import json
import os
import pathlib
import socket
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from agentrust_runtime import asks, dashboard
from agentrust_runtime.dashboard import COOKIE, SignIn, create_app, fetch_code, serve_codes
from tests.conftest import serve, signed_in
from tests.test_dashboard import NAME, _live_run


@pytest.fixture
def served(tmp_path: pathlib.Path) -> Iterator[tuple[str, pathlib.Path, SignIn]]:
    root = tmp_path / "runs"
    root.mkdir()
    sign_in = SignIn()
    url, stop = serve(create_app(root, static=tmp_path / "static", poll=0.05,
                                 controls=tmp_path / "controls.md", sign_in=sign_in))
    yield url, root, sign_in
    stop()


def _holding(root: pathlib.Path) -> pathlib.Path:
    directory = _live_run(root)
    path = directory / asks.ASKS
    asks.create(path)
    asks.append(path, {"ask": "a1", "edge": "model-gateway", "call": "sha256:" + "c" * 64,
                       "index": 0, "tool": "Bash", "input": {"command": "ls"},
                       "until": time.time() + 60})
    return directory


def _changes(url: str) -> list[tuple[str, Any]]:
    """Every request that changes something, as the page sends it."""
    return [(f"/api/runs/{NAME}/asks", {"id": "a1", "allow": True}),
            (f"/api/runs/{NAME}/label", {"label": "mine"}),
            ("/api/controls", {"text": "## shared\n", "version": None})]


def _post(url: str, path: str, body: Any, cookies: dict[str, str] | None = None
          ) -> httpx.Response:
    return httpx.post(url + path, content=json.dumps(body), cookies=cookies,
                      headers={"content-type": "application/json", "origin": url})


def test_the_page_headers_alone_change_nothing(served):
    url, root, _ = served
    directory = _holding(root)
    for path, body in _changes(url):
        got = _post(url, path, body)
        assert got.status_code == 401, path
        assert "agentrust open" in got.json()["error"]
    assert not any("answer" in line for line in (directory / asks.ASKS).read_text().splitlines())
    assert not (root / NAME / "label").exists()
    assert not (root.parent / "controls.md").exists()


def test_a_signed_in_browser_changes_them(served):
    url, root, _ = served
    directory = _holding(root)
    cookies = signed_in(url)
    for path, body in _changes(url):
        assert _post(url, path, body, cookies).status_code == 200, path
    [answer] = [json.loads(line) for line in (directory / asks.ASKS).read_text().splitlines()
                if '"answer"' in line]
    assert answer["answer"] == "a1" and answer["allow"] is True


def test_signing_in_still_needs_the_pages_origin(served):
    url, root, _ = served
    _holding(root)
    cookies = signed_in(url)
    got = httpx.post(url + f"/api/runs/{NAME}/asks", json={"id": "a1", "allow": True},
                     cookies=cookies, headers={"origin": "https://evil.example"})
    assert got.status_code == 403


def test_a_code_signs_in_once(served):
    url, _, sign_in = served
    code = sign_in.code()
    first = httpx.get(f"{url}/login?code={code}", follow_redirects=False)
    again = httpx.get(f"{url}/login?code={code}", follow_redirects=False)
    assert first.status_code == again.status_code == 303
    assert first.headers["location"] == again.headers["location"] == "/"
    assert COOKIE in first.cookies and COOKIE not in again.cookies
    cookie = first.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie


@pytest.mark.parametrize("code", ["", "nope", "a" * 43])
def test_a_code_it_did_not_make_signs_no_one_in(served, code):
    url, _, _ = served
    got = httpx.get(f"{url}/login", params={"code": code}, follow_redirects=False)
    assert got.status_code == 303 and COOKIE not in got.cookies


def test_a_code_expires(served, monkeypatch):
    url, _, sign_in = served
    code = sign_in.code()
    later = time.time() + dashboard.CODE_SECONDS + 1
    monkeypatch.setattr(dashboard.time, "time", lambda: later)
    got = httpx.get(f"{url}/login?code={code}", follow_redirects=False)
    assert COOKIE not in got.cookies


def test_a_made_up_cookie_is_not_signed_in(served):
    url, root, _ = served
    _holding(root)
    got = _post(url, f"/api/runs/{NAME}/asks", {"id": "a1", "allow": True},
                {COOKIE: "made-up"})
    assert got.status_code == 401


def test_the_page_can_ask_whether_it_is_signed_in(served):
    url, _, _ = served
    assert httpx.get(url + "/api/session").json() == {"signed_in": False}
    assert httpx.get(url + "/api/session", cookies=signed_in(url)).json() == {"signed_in": True}


def test_codes_not_spent_are_bounded():
    sign_in = SignIn()
    first = sign_in.code()
    for _ in range(dashboard.MAX_CODES):
        sign_in.code()
    assert sign_in.redeem(first) is None  # the oldest made room


def test_reads_need_no_sign_in(served):
    url, root, _ = served
    _holding(root)
    assert httpx.get(url + "/api/runs").status_code == 200
    assert httpx.get(url + f"/api/runs/{NAME}/asks").status_code == 200


# ── Handing out codes ────────────────────────────────────────────────────────


def _port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_a_program_of_this_user_gets_a_code_on_the_socket():
    sign_in, port = SignIn(), _port()
    listener = serve_codes(sign_in, port)
    try:
        code = fetch_code(port)
        assert code is not None and sign_in.redeem(code) is not None
        assert fetch_code(port + 1 if port < 65535 else port - 1) is None  # no dashboard there
    finally:
        listener.close()


def test_a_program_of_another_user_gets_none(monkeypatch):
    sign_in, port = SignIn(), _port()
    listener = serve_codes(sign_in, port)
    name = dashboard.code_socket(port)
    try:
        # As if the dashboard ran as another user: this connection's uid differs.
        me = os.getuid()
        monkeypatch.setattr(dashboard.os, "getuid", lambda: me + 1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect("\0" + name)
            assert client.recv(256) == b""
    finally:
        listener.close()


def test_the_socket_name_is_one_the_watch_refuses():
    from agentrust_runtime.watch import DASHBOARD_CODES

    assert dashboard.code_socket(8700).startswith(DASHBOARD_CODES)
