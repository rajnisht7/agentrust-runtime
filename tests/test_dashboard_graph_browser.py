"""The graph keeps its links drawn when you switch between runs: each view
draws as many links as it does when the run is opened on its own."""

from __future__ import annotations

import json
import os
import time
from typing import Any

from tests.conftest import serve
from tests.test_dashboard_browser import browser as browser  # noqa: F401 - a fixture
from tests.test_dashboard_browser import page as page  # noqa: F401 - a fixture
from tests.test_dashboard_browser import create_app, sync_api
from tests.test_wrapper import WEATHER, _go

#: Pairs of boxes in the shown graph that overlap, with how much.
OVERLAPS = """() => { const v = document.querySelector('[data-testid=run-view]');
  const boxes = [...v.querySelectorAll('.react-flow__node')]
    .map(e => [e.dataset.id, e.getBoundingClientRect()]);
  const out = [];
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
    const [a, r] = boxes[i], [b, s] = boxes[j];
    const w = Math.min(r.right, s.right) - Math.max(r.left, s.left);
    const h = Math.min(r.bottom, s.bottom) - Math.max(r.top, s.top);
    if (w > 1 && h > 1) out.push([a, b, Math.round(w), Math.round(h)]);
  }
  return out; }"""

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


def test_a_box_under_another_never_covers_it(page: Any, setup: dict[str, Any]) -> None:
    """What never ran sits under the denied action, below its real height (a box
    grows by a line for each signal), and its lane grows to hold it: no box
    covers another, and each lane's name stays beside its lane."""
    from tests.test_approvals_run import answer_in_run
    from tests.test_wrapper import AGENT, _template

    from agentrust_runtime.run import Approvals, run_agent

    answer_in_run(setup["tmp"] / "runs", (False, None))
    os.environ["AGENT_PLAN"] = json.dumps([["loop", "fake-agent"]])
    result = run_agent(_template(), setup["requester"], AGENT, runs_dir=setup["tmp"] / "runs",
                       model_upstream=setup["upstream"], cmcp_config=setup["cmcp_config"],
                       approvals=Approvals(timeout_seconds=30))
    url, stop = serve(create_app(result.directory.parent, poll=0.2))
    try:
        page.goto(f"{url}/#run={result.directory.name}")
        assert _settled(page, result.directory.name) > 0
        never = page.get_by_test_id("graph-never")
        sync_api.expect(never).to_have_count(1)
        assert page.evaluate(OVERLAPS) == []
        # Each lane's name stays level with its lane: the wrapper's with run_start,
        # the gateway's (the lane that grew) with its approval, and every lane
        # below it moved down as much.
        at = page.evaluate("""() => {
          const v = document.querySelector('[data-testid=run-view]');
          const label = (name) => [...v.querySelectorAll('[data-testid=lane-label]')]
            .find(l => l.innerText.trim() === name)?.getBoundingClientRect().top;
          const box = (kind) => [...v.querySelectorAll('.react-flow__node')]
            .find(n => n.innerText.startsWith(kind))?.getBoundingClientRect();
          const node = (kind) => { const r = box(kind); return r ? (r.top + r.bottom) / 2 : null; };
          return {wrapper: [label('wrapper'), node('run_start')],
                  gateway: [label('model-gateway'), node('approval')]}; }""")
        for lane, (label, box) in at.items():
            assert label is not None and box is not None and abs(label - box) < 30, (lane, at)
    finally:
        stop()
    assert page.problems == []
