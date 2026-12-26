"""The rules file (controls.md): its format, the dashboard's API, the CLI."""

from __future__ import annotations

import pathlib
import subprocess
import sys
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from agentrust_runtime import controls
from agentrust_runtime.dashboard import create_app
from tests.conftest import serve, signed_in

FILE = """\
# Mine

Notes before any section, even lists:
- anything here

## All agents

- restrict tool WebSearch: no web searches
- restrict command `git push --force*`
- prefer: Use pytest for tests.

A note in a section.

## claude

- restrict model claude-opus-*
- prefer: Keep answers short.
- limit 5

```
- not a rule, in a code block
```
"""


# ── The format ───────────────────────────────────────────────────────────────


def test_a_run_gets_the_shared_rules_then_its_agents() -> None:
    got = controls.for_agent(FILE, "Claude")
    assert [(r.kind, r.pattern, r.reason, r.section) for r in got.restrict] == [
        ("tool", "WebSearch", "no web searches", "All agents"),
        ("command", "git push --force*", None, "All agents"),
        ("model", "claude-opus-*", None, "claude"),
    ]
    assert got.prefer == ("Use pytest for tests.", "Keep answers short.")
    assert got.limit == 5
    other = controls.for_agent(FILE, "codex")
    assert [r.pattern for r in other.restrict] == ["WebSearch", "git push --force*"]
    assert other.limit == controls.DEFAULT_LIMIT


def test_no_file_and_an_empty_file_are_no_rules(tmp_path: pathlib.Path) -> None:
    assert controls.load(tmp_path / "none.md", "claude") == controls.Controls()
    assert not controls.load(tmp_path / "none.md", "claude")
    assert not controls.for_agent(controls.TEMPLATE, "claude")


@pytest.mark.parametrize(("line", "kind", "pattern", "reason"), [
    ("- restrict tool WebSearch", "tool", "WebSearch", None),
    ("- restrict tool WebSearch: why", "tool", "WebSearch", "why"),
    ("- restrict tool WebSearch : why", "tool", "WebSearch", "why"),
    ("- restrict host localhost:8080", "host", "localhost:8080", None),
    ("- restrict host localhost:8080: no", "host", "localhost:8080", "no"),
    ("- restrict command `rm -rf *`: never", "command", "rm -rf *", "never"),
    ("- restrict command `a: b`", "command", "a: b", None),
    ("- restrict path `~/.ssh/*`:", "path", "~/.ssh/*", None),
])
def test_a_restriction_line(line: str, kind: str, pattern: str, reason: str | None) -> None:
    sections, problems = controls.parse(f"## x\n{line}\n")
    assert problems == []
    (rule,) = sections["x"].restrict
    assert (rule.kind, rule.pattern, rule.reason, rule.line) == (kind, pattern, reason, 2)


@pytest.mark.parametrize(("line", "says"), [
    ("- restirct tool X", "not a rule"),
    ("- restrict", "say what to restrict"),
    ("- restrict tool", "a pattern is missing"),
    ("- restrict file X", "cannot be restricted"),
    ("- restrict command `a b", "closing ` is missing"),
    ("- restrict command ``", "the pattern is empty"),
    ("- restrict command ` `", "the pattern is empty"),
    ("- restrict tool X Y", "only ': reason' may follow"),
    ("- prefer:", "needs its text"),
    ("- prefer", "not a rule"),
    ("- limit 0", "from 1 to 100"),
    ("- limit 101", "from 1 to 100"),
    ("- limit three", "from 1 to 100"),
    ("* restrict tool X", "not a rule"),
    ("- a plain note", "not a rule"),
    ("- restrict tool " + "x" * controls.MAX_TEXT, "at most"),
])
def test_a_list_line_in_a_section_is_a_rule_or_a_problem(line: str, says: str) -> None:
    _, problems = controls.parse(f"## x\n{line}\n")
    assert [p.line for p in problems] == [2]
    assert says in problems[0].message


def test_an_agents_limit_replaces_the_shared_one() -> None:
    text = "## All agents\n- limit 2\n## claude\n- limit 5\n"
    assert controls.for_agent(text, "claude").limit == 5
    assert controls.for_agent(text, "codex").limit == 2


def test_a_code_block_ends_only_at_its_own_fence() -> None:
    _, problems = controls.parse("## x\n```\n~~~\n- not a rule\n```\n- nope\n")
    assert [p.line for p in problems] == [6]


def test_notes_and_code_blocks_are_not_rules() -> None:
    sections, problems = controls.parse(FILE)
    assert problems == []
    assert list(sections) == ["All agents", "claude"]
    # Four spaces is code, not a list item; a ### heading is not a section.
    _, problems = controls.parse("## x\n    - not a rule\n### Sub\n- prefer: ok\n")
    assert problems == []


@pytest.mark.parametrize(("text", "says"), [
    ("## a\n## A\n", "appears twice"),
    ("## All agents\n## all AGENTS\n", "appears twice"),
    ("##\n", "needs a name"),
    ("## x\n- limit 2\n- limit 3\n", "already sets a limit"),
    ("## x\n```\n- prefer: x\n", "not closed"),
])
def test_file_problems(text: str, says: str) -> None:
    _, problems = controls.parse(text)
    assert len(problems) == 1 and says in problems[0].message


def test_too_many_rules_is_a_problem() -> None:
    text = "## x\n" + "".join(f"- prefer: {i}\n" for i in range(controls.MAX_RULES + 1))
    assert [p.message for p in controls.parse(text)[1]] == [f"at most {controls.MAX_RULES} rules"]
    assert controls.parse("## x\n" + "- prefer: a\n" * controls.MAX_RULES)[1] == []


def test_a_file_with_problems_gives_no_rules() -> None:
    with pytest.raises(controls.ControlsError, match="line 2: not a rule"):
        controls.for_agent("## All agents\n- restirct tool X\n- restrict tool Y\n", "claude")


def test_a_problem_in_another_agents_section_still_stops_the_run() -> None:
    # Half-applied rules could be wrong either way: the whole file must be right.
    with pytest.raises(controls.ControlsError):
        controls.for_agent("## codex\n- nope\n", "claude")


@pytest.mark.parametrize(("pattern", "value", "fold", "matches"), [
    ("WebSearch", "WebSearch", False, True),
    ("WebSearch", "WebSearch2", False, False),
    ("WebSearch", "websearch", False, False),
    ("git push --force*", "git push --force-with-lease", False, True),
    ("git push --force*", "cd x && git push --force", False, False),
    ("*git push --force*", "cd x && git push --force", False, True),
    ("a*b*c", "abc", False, True),
    ("a*b*c", "aXbYc", False, True),
    ("a*b*c", "acb", False, False),
    ("a*a", "a", False, False),
    ("a*a", "aa", False, True),
    ("*", "", False, True),
    ("*.example.com", "API.Example.com", True, True),
    ("*.example.com", "example.com", True, False),
    ("*.example.com", "api.example.com.evil.net", True, False),
    ("a*c", "abd", False, False),
    ("a*b*c", "aXbYcZ", False, False),
])
def test_glob(pattern: str, value: str, fold: bool, matches: bool) -> None:
    assert controls.glob(pattern, value, fold=fold) is matches


# ── Adding a rule ────────────────────────────────────────────────────────────


def test_a_rule_goes_at_the_end_of_its_sections_rules() -> None:
    text, added = controls.add(FILE, "all agents", "restrict tool WebFetch")
    assert added
    lines = text.splitlines()
    at = lines.index("- prefer: Use pytest for tests.")
    assert lines[at + 1] == "- restrict tool WebFetch"
    assert lines[at + 2] == ""  # the note after it stays apart
    assert controls.for_agent(text, "x").restrict[-1].pattern == "WebFetch"
    # Everything else is as it was.
    assert text.replace("- restrict tool WebFetch\n", "", 1) == FILE


def test_the_same_rule_is_not_added_twice() -> None:
    text, added = controls.add(FILE, "claude", "- prefer: Keep answers short.")
    assert (text, added) == (FILE, False)


def test_a_new_section_is_made_at_the_end() -> None:
    text, added = controls.add(FILE, "codex", "restrict tool Bash")
    assert added and text == FILE + "\n## codex\n\n- restrict tool Bash\n"
    assert [r.pattern for r in controls.for_agent(text, "codex").restrict][-1] == "Bash"


def test_the_first_rule_of_a_section_with_notes() -> None:
    text, _ = controls.add("## x\n\nA note.\n", "x", "prefer: a")
    assert text == "## x\n\n- prefer: a\n\nA note.\n"
    text, _ = controls.add("## x\nA note.\n", "x", "prefer: a")
    assert text == "## x\n\n- prefer: a\n\nA note.\n"
    text, _ = controls.add(controls.TEMPLATE, controls.SHARED, "prefer: a")
    assert text == controls.TEMPLATE.rstrip("\n") + "\n\n- prefer: a\n"


@pytest.mark.parametrize(("section", "rule", "says"), [
    ("x", "restirct tool X", "not a rule"),
    ("x", "restrict tool X\n- prefer: y", "one line"),
    ("", "prefer: a", "section name"),
    ("## y", "prefer: a", "section name"),
])
def test_a_bad_rule_or_section_is_refused(section: str, rule: str, says: str) -> None:
    with pytest.raises(ValueError, match=says):
        controls.add(FILE, section, rule)


def test_a_rule_is_not_added_to_a_file_with_problems() -> None:
    with pytest.raises(controls.ControlsError):
        controls.add("## x\n- nope\n", "x", "prefer: a")


def test_the_file_is_written_whole_and_private(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "cfg" / controls.FILE
    controls.write(path, "## x\n")
    assert path.read_text() == "## x\n"
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert [p.name for p in path.parent.iterdir()] == [controls.FILE]


def test_a_huge_file_is_refused(tmp_path: pathlib.Path) -> None:
    path = tmp_path / controls.FILE
    path.write_text("x" * (controls.MAX_BYTES + 1))
    with pytest.raises(controls.ControlsError, match="over"):
        controls.load(path, "claude")


# ── The dashboard's API ──────────────────────────────────────────────────────


@pytest.fixture
def served(tmp_path: pathlib.Path) -> Iterator[tuple[str, pathlib.Path]]:
    (tmp_path / "runs").mkdir()
    path = tmp_path / "config" / controls.FILE
    url, stop = serve(create_app(tmp_path / "runs", static=tmp_path / "static", poll=0.05,
                                 controls=path))
    yield url, path
    stop()


def _post(url: str, body: Any, **headers: str) -> httpx.Response:
    return httpx.post(url + "/api/controls", json=body, cookies=signed_in(url),
                      headers={"content-type": "application/json", "origin": url, **headers})


def test_before_the_file_exists_the_template_is_shown(served) -> None:
    url, path = served
    got = httpx.get(url + "/api/controls").json()
    assert got["path"] == str(path) and got["exists"] is False and got["version"] is None
    assert got["text"] == controls.TEMPLATE and got["problems"] == []
    assert set(got["kinds"]) == set(controls.KINDS)
    assert not path.exists()


def test_save_then_save_again_against_the_new_version(served) -> None:
    url, path = served
    first = _post(url, {"text": FILE, "version": None})
    assert first.status_code == 200, first.text
    assert path.read_text() == FILE and path.stat().st_mode & 0o777 == 0o600
    state = first.json()
    assert state["exists"] and state["sections"] == [
        {"name": "All agents", "restrict": 2, "prefer": 1, "limit": None},
        {"name": "claude", "restrict": 1, "prefer": 1, "limit": 5}]
    changed = FILE + "\n## codex\n\n- prefer: hi\n"
    assert _post(url, {"text": changed, "version": state["version"]}).status_code == 200
    assert path.read_text() == changed


def test_a_save_over_a_changed_file_is_refused(served) -> None:
    url, path = served
    state = _post(url, {"text": FILE, "version": None}).json()
    path.write_text(FILE + "- prefer: edited elsewhere\n")
    stale = _post(url, {"text": "## x\n", "version": state["version"]})
    assert stale.status_code == 409
    assert stale.json()["controls"]["text"].endswith("edited elsewhere\n")
    assert path.read_text().endswith("edited elsewhere\n")
    # Saving as if it did not exist, once it does, is refused too.
    assert _post(url, {"text": "## x\n", "version": None}).status_code == 409


def test_a_file_with_problems_is_not_saved(served) -> None:
    url, path = served
    got = _post(url, {"text": "## x\n- nope\n- limit 0\n", "version": None})
    assert got.status_code == 400
    assert [p["line"] for p in got.json()["problems"]] == [2, 3]
    assert not path.exists()


def test_adding_a_rule_from_the_page(served) -> None:
    url, path = served
    got = _post(url, {"section": "claude", "rule": "restrict tool Bash: no shell"})
    assert got.status_code == 200 and got.json()["added"] is True
    text = path.read_text()
    assert text.startswith(controls.TEMPLATE.rstrip("\n"))
    assert controls.for_agent(text, "claude").restrict[0].pattern == "Bash"
    again = _post(url, {"section": "claude", "rule": "restrict tool Bash: no shell"})
    assert again.json()["added"] is False and path.read_text() == text
    bad = _post(url, {"section": "claude", "rule": "restrict thing X"})
    assert bad.status_code == 400 and "cannot be restricted" in bad.json()["error"]
    assert path.read_text() == text


@pytest.mark.parametrize("body", [
    {}, {"text": "x"}, {"text": 1, "version": None}, {"text": "x", "version": 1},
    {"section": "x"}, {"section": 1, "rule": "prefer: a"}, {"text": "x", "version": None, "y": 1},
    "text",
])
def test_a_malformed_request_is_refused(served, body: Any) -> None:
    url, path = served
    assert _post(url, body).status_code == 400
    assert not path.exists()


def test_a_huge_save_is_refused(served) -> None:
    url, path = served
    big = "## x\n" + "a" * controls.MAX_BYTES
    assert _post(url, {"text": big, "version": None}).status_code == 400
    assert not path.exists()


@pytest.mark.parametrize("headers", [
    {"origin": "https://evil.example"},
    {"origin": "null"},
    {"content-type": "text/plain"},
])
def test_only_the_page_itself_may_change_the_rules(served, headers: dict[str, str]) -> None:
    url, path = served
    assert _post(url, {"text": FILE, "version": None}, **headers).status_code == 403
    no_origin = httpx.post(url + "/api/controls", json={"text": FILE, "version": None})
    assert no_origin.status_code == 403
    assert not path.exists()


def test_a_dashboard_with_no_rules_file(tmp_path: pathlib.Path) -> None:
    (tmp_path / "runs").mkdir()
    url, stop = serve(create_app(tmp_path / "runs", static=tmp_path / "static"))
    try:
        # Read: not an error (the page says how to get one); a save is refused.
        assert httpx.get(url + "/api/controls").json() == {"available": False}
        assert _post(url, {"text": FILE, "version": None}).status_code == 404
    finally:
        stop()


def test_an_unreadable_file_is_an_error_not_the_template(served) -> None:
    url, path = served
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe")
    got = httpx.get(url + "/api/controls")
    assert got.status_code == 500 and "could not be read" in got.json()["error"]
    # Never overwritten with the template on a save either.
    assert _post(url, {"text": "## x\n", "version": None}).status_code == 500
    assert path.read_bytes() == b"\xff\xfe"


# ── The command line ─────────────────────────────────────────────────────────


def _cli(tmp_path: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path / "cfg")}
    return subprocess.run([sys.executable, "-m", "agentrust_runtime.cli", "controls", *args],
                          capture_output=True, text=True, env=env, timeout=60)


def test_the_cli_says_where_the_file_is_and_checks_it(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "cfg" / "agentrust" / controls.FILE
    none = _cli(tmp_path)
    assert none.returncode == 0 and str(path) in none.stdout and "none yet" in none.stdout
    controls.write(path, FILE)
    good = _cli(tmp_path, "--agent", "claude")
    assert good.returncode == 0, good.stderr
    assert "5 rules in 2 sections" in good.stdout
    assert "restrict model claude-opus-*  (claude, line 16)" in good.stdout
    assert "prefer: Keep answers short." in good.stdout and "limit 5" in good.stdout
    controls.write(path, "## x\n- nope\n")
    bad = _cli(tmp_path)
    assert bad.returncode == 1 and f"{path}:2: not a rule" in bad.stderr


def test_explore_is_a_rule_of_its_own() -> None:
    assert controls.for_agent("## All agents\n- explore\n", "x").explore
    assert controls.for_agent("## claude\n- explore\n", "claude").explore
    assert not controls.for_agent("## claude\n- explore\n", "codex").explore
    both = "## All agents\n- prefer: a\n## claude\n- explore\n"
    assert controls.for_agent(both, "claude").explore
    assert not controls.for_agent(both, "codex").explore
    _, problems = controls.parse("## x\n- explore\n- explore\n")
    assert [p.message for p in problems] == ["this section already says explore"]
    assert controls.parse("## x\n- explore now\n")[1][0].message.startswith("not a rule")


@pytest.mark.parametrize(("line", "ok"), [
    ("- restrict tool mcp__cmcp__*", True),
    ("- restrict model claude-opus-5.5", True),
    ("- restrict agent `my agent`", False),  # the contract names it in the clear, as a name
    ("- restrict tool `a,b`", False),
    ("- restrict command `a,b c`", True),  # committed, not named
    ("- restrict host `a b`", True),
])
def test_names_in_the_clear_are_names(line: str, ok: bool) -> None:
    problems = controls.parse(f"## x\n{line}\n")[1]
    assert (problems == []) is ok
    if not ok:
        assert "pattern is letters, digits" in problems[0].message


def test_a_runs_kept_controls_are_served_in_their_shape_only(served) -> None:
    import json

    url, _ = served
    runs = pathlib.Path(url and served[1]).parent.parent / "runs"
    directory = runs / "20261217T000000Z-00000000"
    for sub in ("blocks", "edges", "logs", "tips"):
        (directory / sub).mkdir(parents=True)
    (directory / "contract.json").write_text("{}")
    (directory / "controls.json").write_text(json.dumps({
        "salt": "c2FsdA", "instructions": "RULES", "extra": "no", "run_prefer": ["be brief", 7],
        "restrict": [{"kind": "tool", "pattern": "x", "reason": "why", "other": 1, "layer": "run"},
                     "bad", {"kind": 5}]}))
    got = httpx.get(f"{url}/api/runs/{directory.name}/inputs").json()
    assert got["controls"] == {
        "salt": "c2FsdA", "instructions": "RULES", "run_prefer": ["be brief"],
        "restrict": [{"kind": "tool", "pattern": "x", "reason": "why", "layer": "run"}, {}]}
    (directory / "controls.json").write_text('["not", "kept"]')
    assert httpx.get(f"{url}/api/runs/{directory.name}/inputs").json()["controls"] is None


def test_a_runs_own_rules_add_to_the_files() -> None:
    base = controls.for_agent("## All agents\n- restrict tool rm\n- prefer: be brief\n- limit 2\n",
                              "x")
    got = controls.with_run(base, ["restrict path `~/secret/*`: private", "- prefer: say the date"])
    assert [(r.kind, r.pattern, r.section) for r in got.restrict] == [
        ("tool", "rm", controls.SHARED), ("path", "~/secret/*", controls.RUN)]
    assert got.prefer == ("be brief",) and got.run_prefer == ("say the date",)
    assert got.limit == 2  # the file's
    assert controls.with_run(base, []) is base
    assert controls.with_run(controls.Controls(), ["prefer: hi"])  # rules from nothing but the run


@pytest.mark.parametrize(("rule", "says"), [
    ("limit 9", "may restrict or prefer"), ("explore", "may restrict or prefer"),
    ("restrict weather", "cannot be restricted"), ("prefer:", "needs its text"),
    ("do something", "not a rule"),
])
def test_a_bad_run_rule_stops_the_run(rule: str, says: str) -> None:
    with pytest.raises(controls.ControlsError) as caught:
        controls.with_run(controls.Controls(), ["prefer: fine", rule])
    assert says in str(caught.value) and "this run's rules (--rule)" in str(caught.value)
    assert "rule 2" in str(caught.value)


def test_a_protected_place_is_allowed_by_its_path_only():
    from agentrust_runtime import controls

    got = controls.for_agent("## All agents\n- allow path `~/.config/google-chrome/*`: "
                             "it drives the browser\n## claude\n- allow path `~/snap/firefox/*`\n",
                             "claude")
    assert [(r.kind, r.pattern, r.reason) for r in got.allow] == [
        ("path", "~/.config/google-chrome/*", "it drives the browser"),
        ("path", "~/snap/firefox/*", None)]
    assert bool(got)
    sections, problems = controls.parse("## All agents\n- allow tool WebSearch\n- allow\n")
    assert [p.line for p in problems] == [2, 3]
    assert all("only a path can be allowed" in p.message for p in problems)
    # Not a rule a run may give itself: allowing is the file's to say.
    import pytest

    with pytest.raises(controls.ControlsError, match="allow are set in the file"):
        controls.with_run(controls.Controls(), ["allow path `~/.mozilla/*`"])
