import { describe as group, expect, it } from "vitest";
import { listItems, type Item } from "../src/list";
import type { Link, Node } from "../src/model";

const node = (digest: string, kind: string, rank: number, extra: Partial<Node> = {}, body: Record<string, unknown> = {},
              edge = "model-gateway") =>
  ({ digest, block: { kind, edge, seq: rank, body }, lane: 0, rank, signals: [], reasons: [], ...extra }) as unknown as Node;
const shape = (items: Item[]) => items.map((i) => (i.type === "section" ? `[${i.title}]` : i.type === "block" ? i.key
  : `${i.type}:${"text" in i ? i.text : i.type === "gap" ? i.label : i.key}`));

group("the run as a list", () => {
  it("starts a turn at each model call, with the start and the end", () => {
    const nodes = [node("S", "run_start", 0, {}, {}, "wrapper"), node("M1", "model_call", 1), node("T", "tool_call", 2, {}, {}, "cmcp"),
                   node("M2", "model_call", 3), node("E", "run_end", 4, {}, {}, "wrapper")];
    expect(shape(listItems(nodes, [], false))).toEqual(["[Start]", "S", "[Turn 1]", "M1", "T", "[Turn 2]", "M2", "[End]", "E"]);
  });

  it("opens on a turn when the run's first block is a model call, and marks a missing end", () => {
    expect(shape(listItems([node("M", "model_call", 0)], [], true))).toEqual(["[Turn 1]", "M", "open-end:open-end"]);
  });

  it("names the agent of a turn in a group", () => {
    const [section] = listItems([node("M", "model_call", 0, {}, {}, "planner · model-gateway")], [], false);
    expect(section).toEqual({ type: "section", key: "section:M", title: "Turn 1", agent: "planner" });
  });

  it("marks a block at the same point as the one before (no signed link orders them)", () => {
    const items = listItems([node("A", "model_call", 0), node("B", "heartbeat", 1), node("C", "heartbeat", 1)], [], false);
    const parallel = items.flatMap((i) => (i.type === "block" ? [[i.key, i.parallel]] : []));
    expect(parallel).toEqual([["A", false], ["B", false], ["C", true]]);
  });

  it("gives each block the lines into it, and out of it, as the graph draws them", () => {
    const nodes = [node("S", "run_start", 0), node("M", "model_call", 1), node("T", "tool_call", 2), node("R", "tool_result", 3)];
    const links: Link[] = [
      { from: "S", to: "M", type: "chain" }, // the faint link from the run's start: left out
      { from: "M", to: "T", type: "derived", label: "asked for" },
      { from: "T", to: "R", type: "chain", label: "result" },
      { from: "T", to: "R", type: "chain" }, // a plain link to the previous block: the order says it
      { from: "M", to: "T", type: "parent", via: "body" },
    ];
    const byKey = new Map(listItems(nodes, links, false).flatMap((i) => (i.type === "block" ? [[i.key, i]] : [])));
    expect(byKey.get("M")?.into).toEqual([]);
    expect(byKey.get("T")?.into).toEqual([{ other: "M", label: "asked for", type: "derived" },
                                          { other: "M", label: null, type: "parent", via: "body" }]);
    expect(byKey.get("T")?.out).toEqual([{ other: "R", label: "result", type: "chain" }]);
    expect(byKey.get("R")?.into).toEqual([{ other: "T", label: "result", type: "chain" }]);
  });

  it("puts a hole in the record just before the block it leads into", () => {
    const nodes = [node("A", "model_call", 0), node("B", "heartbeat", 1)];
    const links: Link[] = [{ from: "A", to: "B", type: "gap", label: "2 blocks missing", severity: "failure" }];
    const items = listItems(nodes, links, false);
    expect(shape(items)).toEqual(["[Turn 1]", "A", "gap:2 blocks missing", "B"]);
    expect(items[2]).toMatchObject({ severity: "failure" });
  });

  it("lists what never ran: a denied action, and the ways not chosen", () => {
    const denied = node("D", "approval", 1, {}, { decision: "rejected", approves: "M", tool: "pay" });
    const proposed = node("W", "alternatives", 2, {}, { paths: [{ tools: ["a"] }, { tools: [] }, { tools: ["b", "c"] }] });
    const chose = node("C", "path_choice", 3, {}, { alternatives: "W", decision: "chosen", index: 1 });
    const items = listItems([node("M", "model_call", 0), denied, proposed, chose], [], false);
    expect(shape(items)).toEqual(["[Turn 1]", "M", "D", "never:pay (denied)", "W", "never:way 0 · way 2", "C"]);
    const never = items.filter((i) => i.type === "never");
    expect(never.map((i) => i.type === "never" && i.of)).toEqual(["D", "W"]);
    expect(never[1]).toMatchObject({ title: "Never run, not chosen: way 0: a; way 2: b, c" });
  });

  it("lists nothing as never run while the ways still wait for a choice", () => {
    const proposed = node("W", "alternatives", 1, {}, { paths: [{ tools: ["a"] }] });
    expect(shape(listItems([node("M", "model_call", 0), proposed], [], false))).toEqual(["[Turn 1]", "M", "W"]);
  });

  it("places held actions and ways as the step list does", () => {
    const ask = { id: "x", call: "M", index: 0, tool: "t", input: {}, seconds_left: 9 };
    const ways = { id: "w", call: "M", paths: [], seconds_left: 9 };
    const nodes = [node("M", "model_call", 0), node("W", "alternatives", 1, {}, { paths: [] }), node("B", "heartbeat", 2)];
    expect(shape(listItems(nodes, [], false, [ask], [ways]))).toEqual(["[Turn 1]", "M", "ask:ask:x", "W", "ways:ways:w", "B"]);
  });

  it("lists a missing block where the run expects it", () => {
    const items = listItems([node("M", "model_call", 0), node("X", "", 1, { missing: "prev" })], [], false);
    expect(items.at(-1)).toMatchObject({ type: "block", key: "X" });
  });
});
