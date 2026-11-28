import { describe as group, expect, it } from "vitest";
import { groupOf, inTreeOrder, visibleRows, type Placed } from "../src/linked";

const run = (name: string, id: string | null, parent?: string): Placed => ({
  name, finished: true, run_id: id, parent: parent ? { run: parent, credential: "c" } : null,
});

group("placing runs", () => {
  // Newest first, as the service lists them: the children started after their parent.
  const list = [run("c2", "C2", "P"), run("other", "O"), run("g", "G", "C1"), run("c1", "C1", "P"), run("p", "P")];

  it("puts each child right under the run that delegated it", () => {
    expect(inTreeOrder(list).map(({ run: r, depth }) => [r.name, depth])).toEqual([
      ["other", 0], ["p", 0], ["c1", 1], ["g", 2], ["c2", 1], // children by start
    ]);
  });

  it("leaves a run whose parent is not listed where it was", () => {
    expect(inTreeOrder([run("x", "X", "ABSENT"), run("y", "Y")]).map(({ run: r, depth }) => [r.name, depth]))
      .toEqual([["x", 0], ["y", 0]]);
  });

  it("never hides a run, even in a parent loop no real record can make", () => {
    const loop = [run("a", "A", "B"), run("b", "B", "A")];
    expect(inTreeOrder(loop).map(({ run: r }) => r.name).sort()).toEqual(["a", "b"]);
    expect(groupOf(loop, "a").map((r) => r.name).sort()).toEqual(["a", "b"]);
  });

  it("finds the whole group from any member, and nothing outside it", () => {
    for (const name of ["p", "c1", "g"]) {
      expect(groupOf(list, name).map((r) => r.name)).toEqual(["p", "c1", "c2", "g"]); // children by start
    }
    expect(groupOf(list, "other").map((r) => r.name)).toEqual(["other"]);
  });
});

group("collapsing sub-runs", () => {
  const list = [run("c2", "C2", "P"), run("other", "O"), run("g", "G", "C1"), run("c1", "C1", "P"), run("p", "P")];
  const names = (rows: { run: Placed }[]) => rows.map((r) => r.run.name);

  it("counts each run's listed sub-runs", () => {
    expect(inTreeOrder(list).map((r) => [r.run.name, r.children, r.parent])).toEqual([
      ["other", 0, null], ["p", 2, null], ["c1", 1, "p"], ["g", 0, "c1"], ["c2", 0, "p"],
    ]);
  });

  it("hides sub-runs until their run is expanded, level by level", () => {
    const rows = inTreeOrder(list);
    expect(names(visibleRows(rows, new Set(), null))).toEqual(["other", "p"]);
    expect(names(visibleRows(rows, new Set(["p"]), null))).toEqual(["other", "p", "c1", "c2"]);
    expect(names(visibleRows(rows, new Set(["p", "c1"]), null))).toEqual(["other", "p", "c1", "g", "c2"]);
    expect(names(visibleRows(rows, new Set(["c1"]), null))).toEqual(["other", "p"]); // its parent is closed
  });

  it("never hides the selected run: its parents open for it", () => {
    expect(names(visibleRows(inTreeOrder(list), new Set(), "g"))).toEqual(["other", "p", "c1", "g", "c2"]);
  });
});
