"""Who may be said to have started a run: this machine's requester key and the
ones this user trusts (requesters.py), the page's way to change them (signed in
only), and the run's origin in the dashboard."""

from __future__ import annotations

import json
import pathlib
import shutil
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright import sync_api

from agentrust_trace.sign import jwk_thumbprint, key_to_jwk
from agentrust_runtime import requesters
from agentrust_runtime.dashboard import COOKIE, create_app
from tests.conftest import serve
from tests.test_dashboard_browser import _open_run
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_dashboard_browser import recorded as recorded  # noqa: F401 - a fixture


def test_the_trusted_list_takes_public_keys_by_name(tmp_path: pathlib.Path) -> None:
    path = tmp_path / requesters.FILE
    assert requesters.load(path) == []
    key = key_to_jwk(Ed25519PrivateKey.generate())
    [one] = requesters.add(path, key, " the build server ")
    assert one["key"] == key and one["name"] == "the build server"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    # Trusting the same key again names it anew, once.
    assert [r["name"] for r in requesters.add(path, key, "ci")] == ["ci"]
    for bad_key, bad_name in (({**key, "d": "x" * 43}, "x"), ({"kty": "RSA"}, "x"), (key, ""),
                              (key, "x" * 65)):
        with pytest.raises(requesters.RequestersError):
            requesters.add(path, bad_key, bad_name)
    assert requesters.remove(path, jwk_thumbprint(key)) == []
    assert requesters.own(tmp_path) is None
    mine = Ed25519PrivateKey.generate()
    (tmp_path / requesters.OWN).write_bytes(mine.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    assert requesters.own(tmp_path) == key_to_jwk(mine)  # the public part only


def test_only_a_signed_in_page_changes_who_is_trusted(tmp_path: pathlib.Path) -> None:
    config = tmp_path / "config"
    (tmp_path / "runs").mkdir()
    app = create_app(tmp_path / "runs", requesters=config / requesters.FILE)
    url, stop = serve(app)
    key = key_to_jwk(Ed25519PrivateKey.generate())
    try:
        assert httpx.get(f"{url}/api/requesters").json() == {
            "own": None, "trusted": [], "available": True}
        body = json.dumps({"add": {"key": key, "name": "ci"}})
        headers = {"content-type": "application/json", "origin": url}
        assert httpx.post(f"{url}/api/requesters", content=body, headers=headers).status_code in (
            401, 403)
        assert requesters.load(config / requesters.FILE) == []
        cookies = {COOKIE: httpx.get(f"{url}/login?code={app.state.sign_in.code()}",
                                     follow_redirects=False).cookies[COOKIE]}
        sent = httpx.post(f"{url}/api/requesters", content=body, headers=headers, cookies=cookies)
        assert sent.status_code == 200, sent.text
        assert [r["name"] for r in requesters.load(config / requesters.FILE)] == ["ci"]
    finally:
        stop()


def _config(tmp_path: pathlib.Path, own: Ed25519PrivateKey | None) -> pathlib.Path:
    config = tmp_path / "config"
    config.mkdir()
    if own is not None:
        (config / requesters.OWN).write_bytes(own.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    return config


def test_a_run_started_with_this_machines_key_is_yours(
        page: Any, recorded: pathlib.Path, setup: dict[str, Any],  # noqa: F811
        tmp_path: pathlib.Path) -> None:
    config = _config(tmp_path, setup["requester"])
    url, stop = serve(create_app(recorded.parent, requesters=config / requesters.FILE))
    try:
        _open_run(page, url, recorded.name)
        origin = page.get_by_test_id("run-origin")
        sync_api.expect(origin).to_have_attribute("data-kind", "you", timeout=20000)
        sync_api.expect(origin).to_contain_text("Started by you")
        page.get_by_test_id("scan-open").click()
        sync_api.expect(page.get_by_test_id("scan-origin")).to_have_attribute("data-kind", "you")
    finally:
        stop()
    assert page.problems == []


def test_a_run_by_a_key_not_trusted_is_said_and_can_be_trusted(
        page: Any, recorded: pathlib.Path, tmp_path: pathlib.Path) -> None:  # noqa: F811
    runs = tmp_path / "copy"
    runs.mkdir()
    shutil.copytree(recorded, runs / recorded.name)
    config = _config(tmp_path, Ed25519PrivateKey.generate())  # another key is this machine's
    url, stop = serve(create_app(runs, requesters=config / requesters.FILE))
    try:
        _open_run(page, url, recorded.name)
        origin = page.get_by_test_id("run-origin")
        sync_api.expect(origin).to_have_attribute("data-kind", "untrusted", timeout=20000)
        sync_api.expect(origin).to_contain_text("not shown to be yours")
        page.get_by_test_id("origin-trust").click()
        page.get_by_test_id("origin-name").fill("the demo machine")
        page.get_by_test_id("origin-trust-send").click()
        sync_api.expect(origin).to_have_attribute("data-kind", "trusted", timeout=20000)
        sync_api.expect(origin).to_contain_text(
            "Started by the demo machine, a requester you trust")
        assert [r["name"] for r in requesters.load(config / requesters.FILE)] == [
            "the demo machine"]
    finally:
        stop()
