"""The graph keeps its links drawn when you switch between runs: each view
draws as many links as it does when the run is opened on its own."""

from __future__ import annotations

import json
import time
from typing import Any

from tests.conftest import serve
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_dashboard_browser import create_app
from tests.test_wrapper import WEATHER, _go

EDGES = "(name) => document.querySelector(`[data-testid=run-view][data-run='${name}']`)" \
        "?.querySelectorAll('.react-flow__edge').length ?? -1"


def _settled(page: Any, name: str) -> int:
    """The links *name*'s graph draws once it is the view shown and they stop
    changing (-1: it was never shown)."""
    last, same = -2, 0
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and same < 6:
        now = page.evaluate(EDGES, name)
        same = same + 1 if now == last and now >= 0 else 0
        last = now
        time.sleep(0.1)
    return last


def test_switching_runs_keeps_every_link_drawn(page: Any, setup: dict[str, Any]) -> None:
    step = [["model", "fake-text"], ["tool", "weather.get", WEATHER]]
    plans = [[["loop", "fake-agent"], *step * 3], step * 5, [["model", "fake-text"]] * 4 + step * 2]
    names = [_go(setup, plan).directory.name for plan in plans]
    runs = setup["tmp"] / "runs"
    url, stop = serve(create_app(runs, poll=0.2))
    try:
        page.goto(url + "/")
        expected = {}
        for name in names:  # each opened on its own: what it draws
            page.goto(f"{url}/#run={name}")
            page.reload()
            expected[name] = _settled(page, name)
            assert expected[name] > 0, (name, json.dumps(expected))
        # Switched as the run list and the address do, quickly and slowly: the
        # view that comes in draws every link (a race once left some with none).
        order = [names[(i * 2 + i // 3) % 3] for i in range(45)]
        for i, name in enumerate(order):
            page.evaluate(f"location.hash = '#run={name}'")
            time.sleep((0.1, 0.5, 1.2)[i % 3])
            drawn = _settled(page, name)
            assert drawn == expected[name], (i, name, drawn, expected[name])
    finally:
        stop()
    assert page.problems == []
