import { describe as group, expect, it } from "vitest";
import { ago, dayOf, keeps, pillOf, standingOf, startedMs, type RunFacts } from "../src/home";

const facts = (over: Partial<RunFacts> = {}): RunFacts =>
  ({ finished: true, waiting: 0, status: { state: "none" }, quiet: null, ...over });

group("the home page and the run list", () => {
  it("reads a run's start from its name", () => {
    expect(startedMs("20261225T080131Z-c651f7b7")).toBe(Date.UTC(2026, 11, 25, 8, 1, 31));
    expect(startedMs("my-run")).toBeNull();
    // A server's run, named host~run.
    expect(startedMs("prod-1~20261225T080131Z-c651f7b7")).toBe(Date.UTC(2026, 11, 25, 8, 1, 31));
    expect(startedMs("~20261225T080131Z-c651f7b7")).toBeNull();
  });

  it("says how long ago, as a reader does", () => {
    const now = Date.UTC(2026, 11, 25, 12, 0, 0);
    expect([10, 300, 3 * 3600, 26 * 3600, 3 * 86400].map((s) => ago(now - s * 1000, now)))
      .toEqual(["just now", "5\u00a0min ago", "3\u00a0h ago", "yesterday", "3\u00a0days ago"]);
    expect(ago(now + 5000, now)).toBe("just now"); // a clock a little ahead
  });

  it("heads each day: today, yesterday, then the date", () => {
    const now = new Date(2026, 11, 25, 15, 0, 0).getTime();
    const name = (d: Date) => `${d.toISOString().replace(/[-:]/g, "").slice(0, 15)}Z-x`;
    expect(dayOf(name(new Date(2026, 11, 25, 9, 0, 0)), now)).toBe("Today");
    expect(dayOf(name(new Date(2026, 11, 24, 23, 0, 0)), now)).toBe("Yesterday");
    expect(dayOf(name(new Date(2026, 11, 20, 9, 0, 0)), now)).not.toMatch(/Today|Yesterday|2026/);
    expect(dayOf(name(new Date(2025, 5, 2, 9, 0, 0)), now)).toMatch(/2025/);
    expect(dayOf("no-time", now)).toBe("Undated");
  });

  it("gives each run its standing and its pill", () => {
    expect([standingOf(facts({ waiting: 2 })), pillOf(facts({ waiting: 2 })).text]).toEqual(["waiting", "Needs you 2"]);
    expect([standingOf(facts({ finished: false })), pillOf(facts({ finished: false })).text]).toEqual(["live", "Live"]);
    const quiet = facts({ finished: false, quiet: { short: "no end, quiet 10 min", gone: false } });
    expect([standingOf(quiet), pillOf(quiet)]).toEqual(["quiet", { text: "no end, quiet 10 min", tone: "warn" }]);
    const gone = facts({ finished: false, quiet: { short: "no end, process exited", gone: true } });
    expect([standingOf(gone), pillOf(gone).tone]).toEqual(["problem", "bad"]);
    expect(pillOf(facts({ status: { state: "hard", count: 5 } }))).toEqual({ text: "Hard rule 5", tone: "bad" });
    expect(pillOf(facts({ status: { state: "info", count: 3 } }))).toEqual({ text: "Worth knowing 3", tone: "warn" });
    expect(pillOf(facts({ status: { state: "failed", reasons: [] } })).text).toBe("Verification failed");
    expect(pillOf(facts({ status: { state: "truncated" } })).text).toBe("Truncated");
    expect(pillOf(facts())).toEqual({ text: "Verified", tone: "good" });
    expect([standingOf(facts({ status: null })), pillOf(facts({ status: null })).text]).toEqual(["checking", "Checking…"]);
  });

  it("keeps the runs a filter and a search ask for", () => {
    const hard = facts({ status: { state: "hard", count: 1 } });
    expect(keeps(hard, "problems", "", "a", "n")).toBe(true);
    expect(keeps(facts(), "problems", "", "a", "n")).toBe(false);
    expect(keeps(facts({ waiting: 1 }), "waiting", "", "a", "n")).toBe(true);
    expect(keeps(facts({ finished: false }), "live", "", "a", "n")).toBe(true);
    expect(keeps(facts(), "live", "", "a", "n")).toBe(false);
    expect(keeps(facts(), "all", "WEATHER", "Weather agent", "2026x")).toBe(true);
    expect(keeps(facts(), "all", "2026x", "Weather agent", "20261225T-2026x")).toBe(true);
    expect(keeps(facts(), "all", "stars", "Weather agent", "n")).toBe(false);
  });
});
