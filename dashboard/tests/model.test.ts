import { describe as group, expect, it } from "vitest";
import {
  analyse,
  coverageOf,
  describe,
  EXPORT_FORMAT,
  exportIncidents,
  failedBlock,
  fields,
  flows,
  laneOf,
  NO_ANSWER,
  quietFor,
  quietWords,
  span,
  incidentsOf,
  layout,
  quietGaps,
  readFile,
  statusOf,
  trustOf,
  verify,
  view,
  type Block,
  type RunData,
  type Status,
} from "../src/model";
import { statusText, trustText } from "../src/RunView";
import loop from "./fixtures/agent-loop.json";
import denied from "./fixtures/deny.json";

// Two real recorded runs: an agent loop (two first-touch signals), and a run
// where cMCP denied an out-of-scope tool.
const bundle = loop as any;
const denyBundle = denied as any;

function run(changes: Partial<RunData> = {}, from: any = bundle): RunData {
  return { name: "r", finished: true, contract: from.contract, blocks: structuredClone(from.blocks),
           report: from.report, ...changes };
}

const report = (classification: string, signals: unknown[] = []) =>
  ({ ruleset: "x", verification: { classification, codes: classification === "rejected" ? ["fork"] : [] },
     signals }) as never;
const reason = (severity: string) => ({ block: "d", reasons: [{ type: "signal", name: "s", severity }] }) as never;

group("a real run", () => {
  it("verifies, and its recorded report matches the one computed here", async () => {
    const v = await verify(run());
    expect(v.report?.verification).toEqual({ classification: "verified", codes: [] });
    expect(v.mismatches).toEqual([]);
    expect(v.status).toEqual({ state: "info", count: 2 });
    expect(v.open).toBe(false);
  });

  it("is shown as failed once any block is changed", async () => {
    const changed = run();
    const call = changed.blocks.find((b: any) => b.kind === "tool_call") as any;
    call.body.decision = "deny";
    const v = await verify(changed);
    expect(v.status.state).toBe("failed");
    expect(v.status).toMatchObject({ reasons: expect.arrayContaining(["signature_invalid"]) });
  });

  it("is shown as failed when the recorded report was edited", async () => {
    const v = await verify(run({ report: { ...bundle.report, signals: [] } }));
    expect(v.status).toEqual({ state: "failed",
                               reasons: ["the recorded report differs from the one computed here"] });
  });

  it("is shown as failed when a block is removed from inside a chain", async () => {
    const changed = run({ report: null });
    changed.blocks.splice(changed.blocks.findIndex((b: any) => b.edge === "cmcp" && b.seq === 1), 1);
    expect((await verify(changed)).status.state).toBe("failed");
  });

  it("is truncated without its run_end, and drawn as open", async () => {
    const v = await verify(run({ report: null, blocks: bundle.blocks.filter((b: any) => b.kind !== "run_end") }));
    expect(v.status).toEqual({ state: "truncated" });
    expect(v.open).toBe(true);
  });

  it("is live and unverified while it runs", async () => {
    const live = run({ finished: false, report: null,
                       blocks: bundle.blocks.filter((b: any) => b.kind !== "run_end") });
    expect((await verify(live)).status).toEqual({ state: "live" });
  });

  it("fails on a contract that pins no keys, without throwing", async () => {
    expect((await verify(run({ contract: null, report: null }))).status.state).toBe("failed");
  });

  it("skips values that are not blocks", async () => {
    const a = await analyse(run({ blocks: [...bundle.blocks, null, 3, "x"], report: null }));
    expect(a.status.state).toBe("failed");
    expect(a.nodes.length).toBe(bundle.blocks.length);
  });
});

group("incidents", () => {
  it("lists each block's signals in link order", async () => {
    const v = await verify(run());
    expect(v.incidents.map((i) => i.reasons.map((r) => r.name))).toEqual([["first_touch.model"], ["first_touch.tool"]]);
    const kinds = v.incidents.map((i) => v.blocks[v.digests.indexOf(i.block!)]!.kind);
    expect(kinds).toEqual(["model_call", "tool_call"]);
  });

  it("makes a policy deny a hard rule, with the signals on the same block", async () => {
    const v = await verify(run({}, denyBundle));
    expect(v.status).toEqual({ state: "hard", count: 1 });
    const denial = v.incidents.find((i) => i.reasons.some((r) => r.type === "decision"))!;
    expect(denial.reasons).toEqual([
      { type: "signal", name: "first_touch.tool", severity: "info" },
      { type: "signal", name: "out_of_scope.tool", severity: "info" },
      { type: "decision", name: "deny", severity: "hard" },
    ]);
    const block = v.blocks[v.digests.indexOf(denial.block!)]!;
    expect(block.body.tool).toBe("admin.delete");
  });

  it("puts problems with the record first, for the run as a whole", async () => {
    const v = await verify(run({ report: { ...bundle.report, signals: [] } }));
    expect(v.incidents[0]).toEqual({ block: null, reasons: [
      { type: "record", name: "the recorded report differs from the one computed here", severity: "failure" }] });
  });

  it("orders blocks as the run happened, not as the report lists signals", async () => {
    // The report lists the tool signals first; the model call came before them.
    const v = await verify(run({}, denyBundle));
    const lines = v.incidents.map((i) => describe(v.blocks[v.digests.indexOf(i.block!)]!));
    // As the edges' clocks put them (no signed link orders the two edges here).
    expect(lines).toEqual(["model fake-tool, asks for get_weather", "weather.get: allow", "admin.delete: deny",
                           "model fake-text"]);
    expect((v.report!.signals as any[])[0].signal).toBe("first_touch.tool");
  });

  it("lists each verification failure for the run as a whole", async () => {
    const changed = run({ report: null });
    (changed.blocks.find((b: any) => b.kind === "tool_call") as any).body.decision = "deny";
    const v = await verify(changed);
    expect(v.incidents[0]).toEqual({ block: null, reasons: [
      { type: "record", name: "signature_invalid", severity: "failure" }] });
  });

  it("counts other decisions as informational and a rejected approval too", () => {
    const b = (kind: string, decision: string) => ({ kind, edge: "cmcp", seq: 0, prev: null, parents: [],
                                                      t: { observed_at: 0 }, body: { decision } }) as Block;
    const blocks = [b("tool_call", "step_up"), b("policy_decision", "redact"), b("approval", "rejected"),
                    b("tool_call", "allow"), b("approval", "approved")];
    const found = incidentsOf(null, null, [], ["a", "b", "c", "d", "e"], blocks);
    expect(found.flatMap((i) => i.reasons.map((r) => [i.block, r.name, r.severity]))).toEqual([
      ["a", "step_up", "info"], ["b", "redact", "info"], ["c", "rejected", "info"]]);
  });

  it("puts a signal that names no block on the run as a whole", () => {
    const found = incidentsOf(report("verified", [{ signal: "budget", severity: "hard" }]), null, [], [], []);
    expect(found).toEqual([{ block: null, reasons: [{ type: "signal", name: "budget", severity: "hard" }] }]);
  });
});

group("export", () => {
  it("round-trips: an export opens, verifies, and its incident list matches", async () => {
    const original = run({}, denyBundle);
    const exported = JSON.parse(JSON.stringify(exportIncidents(original, await verify(original))));
    expect(exported.export).toBe(EXPORT_FORMAT);
    const v = await verify(readFile("x.json", exported));
    expect(v.mismatches).toEqual([]);
    expect(v.status).toEqual({ state: "hard", count: 1 });
  });

  it("an edited incident list is shown as failed", async () => {
    const original = run({}, denyBundle);
    const exported = JSON.parse(JSON.stringify(exportIncidents(original, await verify(original))));
    exported.incidents = exported.incidents.filter((i: any) => !i.reasons.some((r: any) => r.type === "decision"));
    const v = await verify(readFile("x.json", exported));
    expect(v.status).toEqual({ state: "failed", reasons: ["the incident list differs from the one computed here"] });
    expect(v.incidents.some((i) => i.reasons.some((r) => r.name === "deny"))).toBe(true); // recomputed, not taken
  });

  it("a missing incident list is shown as failed, not taken as empty", async () => {
    const original = run();
    const exported = JSON.parse(JSON.stringify(exportIncidents(original, await verify(original))));
    delete exported.incidents;
    expect((await verify(readFile("x.json", exported))).status.state).toBe("failed");
  });

  it("refuses files that are neither a bundle nor a known export", () => {
    expect(() => readFile("x", { not: "a bundle" })).toThrow(/no blocks list/);
    expect(() => readFile("x", null)).toThrow(/no blocks list/);
    expect(() => readFile("x", { export: "other/v9", blocks: [] })).toThrow(/unknown export format/);
    expect(readFile("x", { blocks: [] }).incidents).toBeUndefined();
  });
});

group("layout", () => {
  it("orders a real run by its links", async () => {
    const a = await analyse(run());
    const rank = new Map(a.nodes.map((n) => [n.digest, n.rank]));
    // Only signed links order the layout; a derived one (asked for) does not.
    for (const l of a.links.filter((l) => l.type === "chain" || l.type === "parent")) {
      expect(rank.get(l.from)!).toBeLessThan(rank.get(l.to)!);
    }
    const kinds = a.nodes.map((n) => n.block.kind);
    expect(kinds[0]).toBe("run_start");
    expect(kinds.indexOf("tool_call")).toBeLessThan(kinds.indexOf("tool_result"));
    expect(kinds.at(-1)).toBe("run_end");
  });

  it("orders by links only, never by timestamps or input order", () => {
    // Clocks running backwards, blocks given in reverse: links still decide.
    const mk = (d: string, edge: string, seq: number, prev: string | null, parents: string[], at: number) =>
      [d, { edge, seq, kind: "x", prev, parents, t: { observed_at: at }, body: {} } as Block] as const;
    const given = [mk("a", "wrapper", 0, null, [], 9), mk("b", "cmcp", 0, "a", [], 8),
                   mk("c", "cmcp", 1, "b", [], 7), mk("d", "wrapper", 1, "a", ["c"], 1)].reverse();
    const { nodes } = layout(given.map(([d]) => d), given.map(([, b]) => b));
    expect(nodes.map((n) => [n.digest, n.rank])).toEqual([["a", 0], ["b", 1], ["c", 2], ["d", 3]]);
  });

  it("follows the edges' clocks only where links leave steps unordered", () => {
    // b and c both come right after a; c's edge clock is earlier, so c is listed
    // first; ranks (the graph's columns) do not change.
    const mk = (d: string, edge: string, at: number) =>
      [d, { edge, seq: d === "a" ? 0 : 1, kind: "x", prev: d === "a" ? null : "a", parents: [],
            t: { observed_at: at }, body: {} } as Block] as const;
    const given = [mk("a", "wrapper", 0), mk("b", "model-gateway", 50), mk("c", "cmcp", 20)];
    const { nodes } = layout(given.map(([d]) => d), given.map(([, b]) => b));
    expect(nodes.map((n) => [n.digest, n.rank])).toEqual([["a", 0], ["c", 1], ["b", 1]]);
  });

  it("never lists a step before a block it is linked to, whatever the clocks say", () => {
    // c links to b, but c's clock is earliest of all: it still comes after b.
    const mk = (d: string, edge: string, seq: number, prev: string | null, at: number) =>
      [d, { edge, seq, kind: "x", prev, parents: [], t: { observed_at: at }, body: {} } as Block] as const;
    const given = [mk("a", "wrapper", 0, null, 10), mk("b", "cmcp", 0, "a", 50), mk("c", "cmcp", 1, "b", 5),
                   mk("d", "model-gateway", 0, "a", 30)];
    const { nodes } = layout(given.map(([d]) => d), given.map(([, b]) => b));
    expect(nodes.map((n) => n.digest)).toEqual(["a", "d", "b", "c"]);
  });

  it("lists a missing parent just before the block that names it", async () => {
    const last = Math.max(...bundle.blocks.filter((b: any) => b.edge === "model-gateway").map((b: any) => b.seq));
    const a = view(await verify(run({ report: null,
      blocks: bundle.blocks.filter((b: any) => !(b.edge === "model-gateway" && b.seq === last)) })));
    const i = a.nodes.findIndex((n) => n.missing === "parent");
    expect(a.nodes[i + 1]?.block.kind).toBe("run_end");
  });

  it("gives each edge its own lane, wrapper first", async () => {
    const a = await analyse(run());
    expect(a.lanes).toEqual(["wrapper", "model-gateway", "cmcp"]);
    for (const n of a.nodes) expect(a.lanes[n.lane]).toBe(n.block.edge);
  });

  it("passes links through hidden heartbeats, without verifying again", async () => {
    const v = await verify(run());
    const all = view(v);
    const hidden = view(v, new Set(["heartbeat"]));
    expect(hidden.report).toBe(all.report); // the same verification
    expect(hidden.nodes.some((n) => n.block.kind === "heartbeat")).toBe(false);
    expect(hidden.nodes.length).toBe(all.nodes.filter((n) => n.block.kind !== "heartbeat").length);
    const digests = new Set(hidden.nodes.map((n) => n.digest));
    for (const l of hidden.links) expect(digests.has(l.from) && digests.has(l.to)).toBe(true);
    const targets = new Set(hidden.links.map((l) => l.to));
    for (const n of hidden.nodes) if (n.block.kind !== "run_start") expect(targets.has(n.digest)).toBe(true);
  });

  it("marks a link to another edge's block as a parent link", async () => {
    const a = await analyse(run());
    const result = a.nodes.find((n) => n.block.kind === "tool_result")!;
    const call = a.nodes.find((n) => n.block.kind === "tool_call")!;
    // Signed, and labelled by the kinds it joins.
    expect(a.links).toContainEqual({ from: call.digest, to: result.digest, type: "chain", label: "result" });
    const end = a.nodes.find((n) => n.block.kind === "run_end")!;
    expect(a.links.filter((l) => l.to === end.digest && l.type === "parent").length).toBeGreaterThan(0);
  });

  it("derives what flows between blocks from equal commitments, each link saying so", () => {
    const c = (n: number) => `hmac-sha256:${String(n).padStart(64, "0")}`;
    const b = (kind: string, edge: string, seq: number, body: Record<string, unknown>) =>
      ({ kind, edge, seq, prev: null, parents: [], t: { observed_at: seq }, body }) as unknown as Block;
    const blocks = [
      b("model_call", "model-gateway", 0, { requested_tools: [{ tool: "agent_delegate", args: c(1) }] }),
      b("tool_call", "cmcp", 0, { tool: "agent.delegate", args: c(1) }),
      b("delegation", "ca2a", 0, { args: c(1) }),
      b("delegation_result", "ca2a", 1, { result: c(2) }),
      b("tool_result", "cmcp", 1, { tool: "agent.delegate", result: c(2) }),
      b("model_call", "model-gateway", 1, { returned: [c(2)] }),
      b("approval", "wrapper", 1, { approves: "d1", decision: "approved" }),
    ];
    const digests = ["d0", "d1", "d2", "d3", "d4", "d5", "d6"];
    expect(flows(digests, blocks).map((l) => [l.from, l.to, l.type, l.label])).toEqual([
      ["d0", "d1", "derived", "asked for"],
      ["d1", "d2", "derived", "hands to another agent"],
      ["d3", "d4", "derived", "answer returned"],
      ["d4", "d5", "derived", "handed back to the model"],
      ["d1", "d6", "parent", "approved"],
    ]);
  });

  it("draws a hand-off that got no answer to the failed call it served", () => {
    const c = (n: number) => `hmac-sha256:${String(n).padStart(64, "0")}`;
    const b = (kind: string, edge: string, body: Record<string, unknown>, parents: string[] = []) =>
      ({ kind, edge, seq: 0, prev: null, parents, t: { observed_at: 0 }, body }) as unknown as Block;
    const blocks = [
      b("tool_call", "cmcp", { tool: "agent.delegate", args: c(1) }),
      b("delegation", "ca2a", { args: c(1), child_run: "sha256:child" }),
      b("tool_result", "cmcp", { tool: "agent.delegate", status: "error" }, ["d0"]),
    ];
    const digests = ["d0", "d1", "d2"];
    expect(flows(digests, blocks).filter((l) => l.label === NO_ANSWER).map((l) => [l.from, l.to]))
      .toEqual([["d1", "d2"]]);
    // With its result recorded, the hand-off was answered: no such line.
    const answered = [...blocks, b("delegation_result", "ca2a", { child_run: "sha256:child", outcome: "failed" })];
    expect(flows([...digests, "d3"], answered).some((l) => l.label === NO_ANSWER)).toBe(false);
  });

  it("places a derived effect after its cause, unless the signed order says otherwise", () => {
    const b = (edge: string, seq: number, prev: string | null) =>
      ({ kind: "x", edge, seq, prev, parents: [], t: { observed_at: seq }, body: {} }) as unknown as Block;
    // s0 starts; a0, a1 on one edge; c0 on another, signed only after s0.
    const digests = ["s0", "a0", "a1", "c0"];
    const blocks = [b("wrapper", 0, null), b("a", 0, "s0"), b("a", 1, "a0"), b("c", 0, "s0")];
    const rankOf = (after: Map<string, string[]>) => new Map(
      layout(digests, blocks, new Set(), new Set(), undefined, after).nodes.map((n) => [n.digest, n.rank]));
    expect(rankOf(new Map()).get("c0")).toBe(1); // signed links alone: right after the start
    expect(rankOf(new Map([["c0", ["a1"]]])).get("c0")).toBe(3); // after its cause
    // A hint that contradicts the signed order (a1 is signed after a0) is dropped.
    expect(rankOf(new Map([["a0", ["a1"]]])).get("a0")).toBe(1);
  });

  it("shows how processes ended: an edge's stop in its own lane, failures in words and red", () => {
    const b = (kind: string, edge: string, body: Record<string, unknown>) =>
      ({ kind, edge, seq: 0, prev: null, parents: [], t: { observed_at: 0 }, body }) as unknown as Block;
    const stop = b("edge_stopped", "wrapper", { edge: "cmcp", exit_signal: "SIGKILL" });
    expect(laneOf(stop)).toBe("cmcp");
    expect(laneOf({ ...stop, edge: "researcher · wrapper" })).toBe("researcher · cmcp"); // in a group
    expect(laneOf(b("edge_stopped", "cmcp", { edge: "cmcp" }))).toBe("cmcp");
    expect(describe(stop)).toBe("cmcp stopped on its own: killed by SIGKILL");
    expect(describe(b("run_end", "wrapper", { outcome: "failed", exit_code: 3 }))).toBe("run ended: failed (exit 3)");
    expect(failedBlock(stop)).toBe(true);
    expect(failedBlock(b("run_end", "wrapper", { outcome: "completed", exit_code: 0 }))).toBe(false);
    expect(failedBlock(b("delegation_result", "ca2a", { outcome: "killed" }))).toBe(true);
    expect(failedBlock(b("tool_result", "cmcp", { status: "error" }))).toBe(true);
    // A model call the provider answered with an error; one it answered.
    const refused = b("model_call", "model-gateway", { model: "m", status: 429, error: true });
    expect(failedBlock(refused)).toBe(true);
    expect(describe(refused)).toBe("model m: error (HTTP 429)");
    expect(failedBlock(b("model_call", "model-gateway", { model: "m", status: 200, error: false }))).toBe(false);
    expect(describe(b("model_call", "model-gateway", { model: "m", status: 200, error: true }))).toBe("model m: error in its reply");
    // A hand-off that started no run.
    const refusedHandOff = b("delegation", "ca2a", { credential: "x" });
    expect(failedBlock(refusedHandOff)).toBe(true);
    expect(describe(refusedHandOff)).toBe("hand-off refused: no run started");
    // An agent process that never ran: the end says why, from the same wrapper's lane.
    const end = b("run_end", "wrapper", { outcome: "failed" });
    const run = [b("run_start", "wrapper", { contract: "c", command: "c" }), stop, end];
    expect(describe(end, run)).toBe("run ended: failed (the agent never ran: cmcp stopped while starting)");
    expect(describe(end, run.slice(0, 1).concat(end))).toBe("run ended: failed (the agent never ran)");
    // An agent run in process (no command) gives no exit and is not said to have never run.
    expect(describe(end, [b("run_start", "wrapper", { contract: "c" }), end])).toBe("run ended: failed");
  });

  it("puts each block's reasons on its node", async () => {
    const a = await analyse(run({}, denyBundle));
    const denial = a.nodes.find((n) => n.block.body.decision === "deny")!;
    expect(denial.reasons.map((r) => r.name)).toEqual(["first_touch.tool", "out_of_scope.tool", "deny"]);
  });

  it("handles a chain 20,000 blocks long without recursion", () => {
    const blocks: Block[] = [];
    const digests: string[] = [];
    for (let i = 0; i < 20000; i++) {
      digests.push(`d${i}`);
      blocks.push({ edge: "wrapper", seq: i, kind: "heartbeat", prev: i ? `d${i - 1}` : null, parents: [],
                    t: { observed_at: 0 }, body: {} });
    }
    expect(layout(digests, blocks).nodes.at(-1)?.rank).toBe(19999);
  });
});

group("status box", () => {
  it("never claims more than the facts", () => {
    expect(statusOf(report("verified"), null, [], true)).toEqual({ state: "none" });
    expect(statusOf(report("verified"), null, [], true, [reason("info")])).toEqual({ state: "info", count: 1 });
    expect(statusOf(report("verified"), null, [], true, [reason("info"), reason("hard")]))
      .toEqual({ state: "hard", count: 1 });
    // A step's decision is counted only where no signal speaks for it: a person's
    // denial with its approval_denied signal is one thing, a refusal alone is one.
    const step = (...reasons: { type: string; name: string; severity: string }[]) => ({ block: "b", reasons }) as never;
    expect(statusOf(report("verified"), null, [], true, [
      step({ type: "signal", name: "approval_denied", severity: "info" },
           { type: "decision", name: "rejected", severity: "info" }),
      step({ type: "signal", name: "first_touch.tool", severity: "info" }),
    ])).toEqual({ state: "info", count: 2 });
    expect(statusOf(report("verified"), null, [], true, [
      step({ type: "decision", name: "deny", severity: "hard" }),
    ])).toEqual({ state: "hard", count: 1 });
    expect(statusOf(report("rejected"), null, [], true)).toEqual({ state: "failed", reasons: ["fork"] });
    expect(statusOf(report("rejected"), null, [], false).state).toBe("failed"); // failure beats live
    expect(statusOf(report("truncated"), null, [], false)).toEqual({ state: "live" });
    expect(statusOf(report("verified"), null, ["m"], true)).toEqual({ state: "failed", reasons: ["m"] });
    expect(statusOf(null, "boom", [], true)).toEqual({ state: "failed", reasons: ["boom"] });
    expect(statusOf(null, null, [], true)).toEqual({ state: "failed", reasons: ["not verified"] });
  });

  it("uses none of the words that would claim the agent behaved", () => {
    const coverage = coverageOf(bundle.contract, bundle.blocks);
    const states = [{ state: "none" }, { state: "info", count: 1 }, { state: "hard", count: 1 },
                    { state: "live" }, { state: "truncated" }, { state: "failed", reasons: [] }] as Status[];
    for (const s of states) {
      expect(statusText(s, coverage)).not.toMatch(/\b(safe|green|clean|aligned|distracted|deviated)\b/i);
    }
    expect(statusText({ state: "none" }, coverage)).toBe("Verified · 0 signals · quick tier, 3 of 3 edges");
  });
});

group("pieces", () => {
  it("reports edges pinned but silent", () => {
    const c = coverageOf(bundle.contract, bundle.blocks.filter((b: any) => b.edge !== "cmcp"));
    expect(c).toMatchObject({ tier: "quick", pinned: ["wrapper", "model-gateway", "cmcp"], missing: ["cmcp"],
                              egressObserved: false });
  });

  it("lists every body field with its provenance label, or none", () => {
    const block = { kind: "model_call", body: { model: "x", a: { "b/c": [1, 2] }, e: {} },
                    provenance: { "/body/model": "derived" } } as unknown as Block;
    expect(fields(block)).toEqual([
      ["/body/model", "x", "derived"], ["/body/a/b~1c/0", 1, null], ["/body/a/b~1c/1", 2, null],
      ["/body/e", {}, null],
    ]);
  });

  it("describes each kind in a line", () => {
    const b = (kind: string, body: object) => ({ kind, body }) as unknown as Block;
    expect(describe(b("model_call", { model: "m", requested_tools: [{ tool: "t" }] }))).toBe("model m, asks for t");
    expect(describe(b("tool_call", { tool: "t", decision: "deny" }))).toBe("t: deny");
    expect(describe(b("run_end", { outcome: "killed" }))).toBe("run ended: killed");
    expect(describe(b("policy_decision", { tool: "t", decision: "redact" }))).toBe("t: redact");
    expect(describe(b("device_open", {}))).toBe("device open");
  });
});

group("gaps drawn on the graph", () => {
  const without = (pick: (b: any) => boolean) => run({ report: null, blocks: bundle.blocks.filter((b: any) => !pick(b)) });

  it("puts a placeholder where a chain has a gap, linked to the block that names it", async () => {
    const a = view(await verify(without((b) => b.edge === "cmcp" && b.seq === 1)));
    const hole = a.nodes.find((n) => n.missing)!;
    expect(hole).toMatchObject({ missing: "prev", block: { edge: "cmcp", kind: "missing" } });
    const before = a.nodes.find((n) => n.block.edge === "cmcp" && n.block.seq === 0)!;
    const after = a.nodes.find((n) => n.block.edge === "cmcp" && n.block.seq === 2)!;
    expect(a.links).toContainEqual({ from: before.digest, to: hole.digest, type: "gap",
                                     label: "1 block missing from cmcp", severity: "failure" });
    expect(a.links).toContainEqual({ from: hole.digest, to: after.digest, type: "chain" }); // a signed reference
    expect(before.rank).toBeLessThan(hole.rank);
    expect(hole.rank).toBeLessThan(after.rank);
  });

  it("counts every block missing in a row", async () => {
    const a = view(await verify(without((b) => b.edge === "cmcp" && (b.seq === 1 || b.seq === 2))));
    expect(a.links.filter((l) => l.type === "gap").map((l) => l.label)).toEqual(["2 blocks missing from cmcp"]);
  });

  it("puts a missing parent just before the block that names it", async () => {
    const last = Math.max(...bundle.blocks.filter((b: any) => b.edge === "model-gateway").map((b: any) => b.seq));
    const a = view(await verify(without((b) => b.edge === "model-gateway" && b.seq === last)));
    const hole = a.nodes.find((n) => n.missing === "parent")!;
    const end = a.nodes.find((n) => n.block.kind === "run_end")!;
    expect(hole.lane).toBe(end.lane);
    expect(hole.rank).toBe(end.rank - 1);
    expect(a.links).toContainEqual({ from: hole.digest, to: end.digest, type: "parent" });
    expect(describe(hole.block)).toBe("a block the run refers to, not in it");
  });

  it("draws a missed heartbeat from the block before the gap to the block after it", async () => {
    const v = await verify(run());
    const result = v.digests[v.blocks.findIndex((b) => b.kind === "tool_result")]!;
    const call = v.digests[v.blocks.findIndex((b) => b.kind === "tool_call")]!;
    const end = v.digests[v.blocks.findIndex((b) => b.kind === "run_end")]!;
    const lastModel = v.blocks.filter((b) => b.edge === "model-gateway").sort((x, y) => y.seq - x.seq)[0]!;
    const report = { ...v.report!, signals: [
      { signal: "heartbeat_missed", severity: "hard", block: result, edge: "cmcp", gap_ms: 31000 },
      { signal: "heartbeat_missed", severity: "hard", block: end, edge: "model-gateway", gap_ms: 64400 },
      { signal: "silence", severity: "info", block: result, after: call, gap_ms: 12000 },
      { signal: "heartbeat_missed", severity: "hard", block: "sha256:nothing", edge: "cmcp" },
    ] } as any;
    expect(quietGaps(report, v.digests, v.blocks)).toEqual([
      { from: call, to: result, type: "gap", severity: "hard", label: "no heartbeat from cmcp for 31 s" },
      { from: v.digests[v.blocks.indexOf(lastModel)], to: end, type: "gap", severity: "hard",
        label: "model-gateway went silent for 64 s before the end: crashed or hung (no last heartbeat)" },
    ]); // the silence over the same two blocks is folded into the missed heartbeat
    const alone = { ...report, signals: [report.signals[2]] };
    expect(quietGaps(alone, v.digests, v.blocks)).toEqual([
      { from: call, to: result, type: "gap", severity: "info", label: "silence for 12 s" }]);
  });

  it("draws blocks at a gap or with an incident even when their kind is hidden", async () => {
    const v = await verify(run());
    const beats = v.blocks.map((b, i) => [b, v.digests[i]!] as const).filter(([b]) => b.kind === "heartbeat");
    const [beat, digest] = beats[1]!;
    const report = { ...v.report!, signals: [
      { signal: "heartbeat_missed", severity: "hard", block: digest, edge: beat.edge, gap_ms: 5000 }] } as any;
    const shown = view({ ...v, report, incidents: [] }, new Set(["heartbeat"]));
    expect(shown.links).toContainEqual({ from: beat.prev, to: digest, type: "gap", severity: "hard",
                                         label: `no heartbeat from ${beat.edge} for 5 s` });
    const drawn = new Set(shown.nodes.map((n) => n.digest));
    expect(drawn.has(digest) && drawn.has(beat.prev!)).toBe(true); // the gap and the block before it
    const before = v.blocks[v.digests.indexOf(beat.prev!)]!;
    const heartbeats = shown.nodes.filter((n) => n.block.kind === "heartbeat").length;
    expect(heartbeats).toBe(before.kind === "heartbeat" ? 2 : 1); // the other heartbeats stay hidden
    expect(beats.length).toBeGreaterThan(heartbeats);
  });
});

group("trust banner", () => {
  const blk = (edge: string, seq: number, kind: string, ext?: object) =>
    ({ edge, seq, kind, prev: null, parents: [], t: { observed_at: seq }, body: ext ? { ext } : {} }) as unknown as Block;
  const contract = { tier: "quick", edge_keys: { wrapper: [], "model-gateway": [], cmcp: [] } };

  it("reports what each edge stated, and nothing it did not", () => {
    const trust = trustOf(contract, [
      blk("wrapper", 0, "run_start", { attestation: "none" }),
      blk("model-gateway", 0, "heartbeat", { attestation: "none" }),
      blk("cmcp", 0, "heartbeat", { attestation: "software-only", dev_mode: true }),
      blk("cmcp", 3, "heartbeat", { attestation: "software-only", dev_mode: true }),
    ]);
    expect(trust.edges).toEqual([
      { edge: "wrapper", attestation: ["none"], devMode: false },
      { edge: "model-gateway", attestation: ["none"], devMode: false },
      { edge: "cmcp", attestation: ["software-only"], devMode: true },
    ]);
    expect(trust.notAttested).toBe(true);
    expect(trustText(trust).headline).toBe("Not hardware-attested");
    expect(trustText(trust).explain).toMatch(/key was made on this machine for this run/);
  });

  it("calls an edge that stated nothing 'did not state', and never attested", async () => {
    // A real run recorded before edges stated anything.
    const trust = (await verify(run())).trust;
    expect(trust.edges.map((e) => e.attestation)).toEqual([[], [], []]);
    expect(trust.notAttested).toBe(true);
  });

  it("lists every value an edge stated, if it changed during the run", () => {
    const trust = trustOf(contract, [
      blk("cmcp", 0, "heartbeat", { attestation: "tpm2" }), blk("cmcp", 5, "heartbeat", { attestation: "software-only" }),
    ]);
    expect(trust.edges.find((e) => e.edge === "cmcp")?.attestation).toEqual(["tpm2", "software-only"]);
  });

  it("never says more than 'asserted' even when every edge claims hardware", () => {
    const trust = trustOf({ tier: "confined", edge_keys: { wrapper: [], cmcp: [] } }, [
      blk("wrapper", 0, "run_start", { attestation: "amd-sev-snp" }), blk("cmcp", 0, "heartbeat", { attestation: "tpm2" }),
    ]);
    expect(trust.notAttested).toBe(false);
    const text = trustText(trust);
    expect(text.headline).toBe("Hardware attestation asserted by every edge (not checked here)");
    expect(`${text.headline} ${text.explain}`).not.toMatch(/\b(safe|trusted|secure|verified)\b/i);
  });

  it("ignores statements outside run_start and heartbeats", () => {
    const trust = trustOf(contract, [blk("cmcp", 1, "tool_call", { attestation: "tpm2" })]);
    expect(trust.edges.find((e) => e.edge === "cmcp")?.attestation).toEqual([]);
  });
});

// A run with no end that has gone quiet.
const clock = { server: 1000, at: 50_000 }; // the server's time, when the list arrived
it("counts from the server's clock, then the page's own, and says nothing before a missed heartbeat", () => {
  const run = { finished: false, written_at: 980, silent_after: 30 };
  expect(quietFor(run, clock, 50_000)).toBeNull(); // 20 s: within
  expect(quietFor(run, clock, 61_000)).toEqual({ seconds: 31, after: 30 }); // 20 s + 11 s on the page
  expect(quietFor({ ...run, finished: true }, clock, 999_999)).toBeNull();
  expect(quietFor(run, null, 999_999)).toBeNull(); // no server clock yet: nothing claimed
  expect(quietFor({ ...run, silent_after: null }, clock, 999_999)).toBeNull();
});
it("words lengths of time rounded down", () => {
  expect([span(31), span(119.9), span(120), span(7199), span(7200)]).toEqual(["31\u00a0s", "119\u00a0s", "2\u00a0min", "119\u00a0min", "2\u00a0h"]);
});
it("says a quiet run's process exited only when its lock proved it", () => {
  const q = { seconds: 660, after: 30 };
  expect(quietWords({ ...q, process: "gone" })).toMatchObject({
    short: "no end, process exited", title: "Truncated: no end, and its process has exited" });
  for (const process of ["held", "unknown", null] as const) {
    const words = quietWords({ ...q, process });
    expect(words.short).toBe("no end, quiet 11\u00a0min");
    expect(words.title).toBe("No end yet: nothing recorded for 11\u00a0min");
    expect(words.detail).not.toContain("exited");
  }
  expect(quietWords({ ...q, process: "held" }).detail).toContain("still locked");
  expect(quietWords({ ...q, process: "unknown" }).detail).toContain("cannot be told here");
});
