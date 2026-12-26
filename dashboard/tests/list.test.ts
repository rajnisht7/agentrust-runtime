import { describe as group, expect, it } from "vitest";
import { categoryOf, isFlagged, isProblem, listItems, outcomeOf, shows, sinceStart, took, turnsOf, unitsOf, type Item } from "../src/list";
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

group("turns, filters and what each step says first", () => {
  const at = (n: Node, ms: number) => ({ ...n, block: { ...n.block, t: { observed_at: ms } } }) as Node;
  const hard = { name: "out_of_scope.tool", severity: "hard", type: "signal" };
  const info = { name: "first_touch.tool", severity: "info", type: "signal" };
  const failed = (n: Node) => n.block.body?.outcome === "failed";

  it("sums up each turn: steps, tool calls, denials, problems, signals, waiting, model and time", () => {
    const nodes = [
      at(node("M", "model_call", 0, {}, { model: "m1" }), 1000),
      at(node("A", "approval", 1, {}, { decision: "rejected" }), 1500),
      at(node("T", "tool_call", 2, { reasons: [hard] } as Partial<Node>, { decision: "deny" }, "cmcp"), 2000),
      at(node("U", "tool_call", 3, { reasons: [info] } as Partial<Node>, { decision: "allow" }, "cmcp"), 4000),
      // At the same point, listed after it, observed earlier: the turn still ends at 4000.
      at(node("H", "heartbeat", 3, {}, {}, "wrapper"), 1200),
    ];
    const ask = { id: "x", call: "M", index: 0, tool: "t", input: {}, seconds_left: 9 };
    const [turn] = turnsOf(listItems(nodes, [], false, [ask]), failed);
    expect(turn).toMatchObject({ title: "Turn 1", model: "m1", start: 1000, end: 4000,
                                 counts: { steps: 5, tools: 2, denied: 2, problems: 1, signals: 1, waiting: 1 } });
  });

  it("opens a Start turn for what comes before the first model call", () => {
    const turns = turnsOf(listItems([node("S", "run_start", 0), node("M", "model_call", 1)], [], false), failed);
    expect(turns.map((t) => [t.title, t.items.length])).toEqual([["Start", 1], ["Turn 1", 1]]);
  });

  it("tells a problem (hard, failed, a hole, missing, no end) from an info signal", () => {
    const block = (extra: Partial<Node>, body = {}) =>
      ({ type: "block", key: "k", node: node("k", "tool_call", 0, extra, body), parallel: false, into: [], out: [] }) as Item;
    expect(isProblem(block({ reasons: [hard] } as Partial<Node>), failed)).toBe(true);
    expect(isProblem(block({ reasons: [info] } as Partial<Node>), failed)).toBe(false);
    expect(isFlagged(block({ reasons: [info] } as Partial<Node>))).toBe(true);
    expect(isProblem(block({}, { outcome: "failed" }), failed)).toBe(true);
    expect(isProblem(block({ missing: "prev" }), failed)).toBe(true);
    expect(isProblem({ type: "gap", key: "g", label: "x", severity: "info" }, failed)).toBe(true);
    expect(isProblem({ type: "open-end", key: "o" }, failed)).toBe(true);
    expect(isProblem(block({}), failed)).toBe(false);
  });

  it("filters by what a step is about, what needs a person, and a search", () => {
    const tool = { type: "block", key: "t", node: node("t", "tool_call", 0), parallel: false, into: [], out: [] } as Item;
    const model = { type: "block", key: "m", node: node("m", "model_call", 0), parallel: false, into: [], out: [] } as Item;
    const ask = { type: "ask", key: "ask:x", ask: { id: "x", call: null, index: 0, tool: "t", input: {}, seconds_left: 1 } } as Item;
    const none = () => false;
    expect([tool, model, ask].map((i) => shows(i, "tool", "", "", none))).toEqual([true, false, false]);
    expect([tool, model, ask].map((i) => shows(i, "model", "", "", none))).toEqual([false, true, false]);
    expect([tool, model, ask].map((i) => shows(i, "waiting", "", "", none))).toEqual([false, false, true]);
    expect(shows(tool, "all", "WEATHER", "cmcp weather.get allow", none)).toBe(true);
    expect(shows(tool, "all", "admin", "cmcp weather.get allow", none)).toBe(false);
    expect(shows(tool, "tool", "  ", "x", none)).toBe(true);
    expect(categoryOf("activity")).toBe("machine");
    expect(categoryOf("something_new")).toBe("other");
  });

  it("says time as a reader does", () => {
    expect([0, 420, 9_960, 12_400, 192_000, 3_840_000].map(sinceStart))
      .toEqual(["+0.0\u00a0s", "+0.4\u00a0s", "+10.0\u00a0s", "+12\u00a0s", "+3\u00a0min\u00a012\u00a0s", "+1\u00a0h\u00a04\u00a0min"]);
    expect([120, 2_300, 243_000].map(took)).toEqual(["120\u00a0ms", "2.3\u00a0s", "4\u00a0min\u00a03\u00a0s"]);
    expect(sinceStart(-1)).toBe("");
  });

  it("names each step's outcome, with its tone", () => {
    const of = (kind: string, body: Record<string, unknown>) => outcomeOf(node("x", kind, 0, {}, body));
    expect(of("tool_call", { decision: "allow" })).toEqual({ text: "Allowed", tone: "good" });
    expect(of("tool_call", { decision: "deny" })).toEqual({ text: "Denied", tone: "bad" });
    expect(of("tool_call", { decision: "advisory_deny" })).toEqual({ text: "Advisory deny", tone: "warn" });
    expect(of("tool_result", { status: "unknown" })).toEqual({ text: "Unknown", tone: "warn" });
    expect(of("approval", { decision: "rejected", approver: "timeout" })).toEqual({ text: "No answer", tone: "bad" });
    expect(of("approval", { approver: "controls" })).toEqual({ text: "Refused by your rules", tone: "bad" });
    expect(of("run_end", { outcome: "blocked" })).toEqual({ text: "Blocked", tone: "bad" });
    expect(of("run_end", { outcome: "completed" })).toEqual({ text: "Completed", tone: "good" });
    expect(of("heartbeat", {})).toBeNull();
  });
});

group("the watch's batches, folded", () => {
  const batch = (key: string, counts: number[], extra: Partial<Node> = {}) =>
    ({ type: "block", key, parallel: false, into: [], out: [],
       node: node(key, "activity", 0, extra, { entries: counts.map((count) => ({ op: "open", count })) }, "watch") }) as Item;
  const step = { type: "block", key: "M", parallel: false, into: [], out: [], node: node("M", "model_call", 0) } as Item;
  const shape = (units: ReturnType<typeof unitsOf>) =>
    units.map((u) => (u.type === "machine" ? `machine(${u.items.map((i) => i.key).join(",")}):${u.calls}` : u.item.key));

  it("folds two or more batches in a row into one line, with their calls added up", () => {
    expect(shape(unitsOf([batch("a", [500, 12]), batch("b", [3]), step, batch("c", [1])], true)))
      .toEqual(["machine(a,b):515", "M", "c"]);
  });

  it("keeps a batch with a signal on it, and splits the run there", () => {
    const flagged = batch("x", [1], { reasons: [{ name: "private_read", severity: "info", type: "signal" }] } as Partial<Node>);
    expect(shape(unitsOf([batch("a", [1]), batch("b", [1]), flagged, batch("c", [1]), batch("d", [2])], true)))
      .toEqual(["machine(a,b):2", "x", "machine(c,d):3"]);
  });

  it("folds nothing when asked not to (a search or a filter shows each batch)", () => {
    expect(shape(unitsOf([batch("a", [1]), batch("b", [1])], false))).toEqual(["a", "b"]);
  });
});
