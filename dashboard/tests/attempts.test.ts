import { describe as group, expect, it } from "vitest";
import { attemptsOf, latestAttempts, type Attempted } from "../src/attempts";

const run = (name: string, run_id: string, continues?: string): Attempted => ({ name, run_id, ...(continues ? { continues } : {}) });

group("a run re-run is its attempts", () => {
  const runs = [run("20261226T100000Z-a", "A"), run("20261226T100500Z-b", "B", "A"), run("20261226T101000Z-c", "C", "B"),
                run("20261226T101500Z-d", "D", "A"),  // re-run from attempt 1, after 3
                run("20261226T090000Z-x", "X")];
  it("numbers them in the order they started, from any of them", () => {
    for (const name of ["20261226T100000Z-a", "20261226T101000Z-c", "20261226T101500Z-d"]) {
      expect(attemptsOf(runs, name).map((a) => [a.number, a.from])).toEqual([[1, null], [2, 1], [3, 2], [4, 1]]);
    }
    expect(attemptsOf(runs, "20261226T090000Z-x")).toEqual([{ name: "20261226T090000Z-x", number: 1, from: null }]);
  });
  it("lists each once, as its latest attempt, with how many it has", () => {
    expect(latestAttempts(runs).map((l) => [l.run.name, l.attempts]))
      .toEqual([["20261226T101500Z-d", 4], ["20261226T090000Z-x", 1]]);
  });
  it("a run continuing one not listed, or a loop, stands on its own", () => {
    expect(latestAttempts([run("1-a", "A", "gone")]).map((l) => l.attempts)).toEqual([1]);
    const loop = [run("1-a", "A", "B"), run("2-b", "B", "A")];
    expect(latestAttempts(loop).length).toBeGreaterThanOrEqual(1);
    expect(attemptsOf(loop, "1-a").length).toBeGreaterThanOrEqual(1);
  });
});
