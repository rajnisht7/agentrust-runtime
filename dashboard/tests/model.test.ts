import { describe as group, expect, it } from "vitest";
import { analyse, coverageOf, describe, fields, layout, statusOf, type Block, type RunData, type Status } from "../src/model";
import { statusText } from "../src/RunView";
import fixture from "./fixtures/agent-loop.json";

const bundle = fixture as any;

function run(changes: Partial<RunData> = {}): RunData {
  return { name: "r", finished: true, contract: bundle.contract, blocks: structuredClone(bundle.blocks),
           report: bundle.report, ...changes };
}

const report = (classification: string, signals: unknown[] = []) =>
  ({ ruleset: "x", verification: { classification, codes: classification === "rejected" ? ["fork"] : [] },
     signals }) as never;

group("a real run", () => {
  it("verifies, and its recorded report matches the one computed here", async () => {
    const a = await analyse(run());
    expect(a.report?.verification).toEqual({ classification: "verified", codes: [] });
    expect(a.recordedMatches).toBe(true);
    expect(a.status).toEqual({ state: "info", count: 2 });
    expect(a.open).toBe(false);
  });

  it("is shown as failed once any block is changed", async () => {
    const changed = run();
    const call = changed.blocks.find((b: any) => b.kind === "tool_call") as any;
    call.body.decision = "deny";
    const a = await analyse(changed);
    expect(a.status.state).toBe("failed");
    expect(a.status).toMatchObject({ reasons: expect.arrayContaining(["signature_invalid"]) });
  });

  it("is shown as failed when the recorded report was edited", async () => {
    const a = await analyse(run({ report: { ...bundle.report, signals: [] } }));
    expect(a.recordedMatches).toBe(false);
    expect(a.status).toEqual({ state: "failed",
                               reasons: ["the recorded report differs from the one computed here"] });
  });

  it("is shown as failed when a block is removed from inside a chain", async () => {
    const changed = run({ report: null });
    const i = changed.blocks.findIndex((b: any) => b.edge === "cmcp" && b.seq === 1);
    changed.blocks.splice(i, 1);
    expect((await analyse(changed)).status.state).toBe("failed");
  });

  it("is truncated without its run_end, and drawn as open", async () => {
    const changed = run({ report: null, blocks: bundle.blocks.filter((b: any) => b.kind !== "run_end") });
    const a = await analyse(changed);
    expect(a.status).toEqual({ state: "truncated" });
    expect(a.open).toBe(true);
  });

  it("is live and unverified while it runs", async () => {
    const live = run({ finished: false, report: null,
                       blocks: bundle.blocks.filter((b: any) => b.kind !== "run_end") });
    expect((await analyse(live)).status).toEqual({ state: "live" });
  });

  it("fails on a contract that pins no keys, without throwing", async () => {
    const a = await analyse(run({ contract: null, report: null }));
    expect(a.status.state).toBe("failed");
  });

  it("puts each signal on the block it names", async () => {
    const a = await analyse(run());
    const signalled = a.nodes.filter((n) => n.signals.length);
    expect(signalled.map((n) => n.block.kind).sort()).toEqual(["model_call", "tool_call"]);
  });

  it("skips values that are not blocks", async () => {
    const a = await analyse(run({ blocks: [...bundle.blocks, null, 3, "x"], report: null }));
    expect(a.status.state).toBe("failed");
    expect(a.nodes.length).toBe(bundle.blocks.length);
  });
});

group("layout", () => {
  it("orders a real run by its links", async () => {
    const a = await analyse(run());
    const rank = new Map(a.nodes.map((n) => [n.digest, n.rank]));
    for (const l of a.links) expect(rank.get(l.from)!).toBeLessThan(rank.get(l.to)!);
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

  it("gives each edge its own lane, wrapper first", async () => {
    const a = await analyse(run());
    expect(a.lanes).toEqual(["wrapper", "model-gateway", "cmcp"]);
    for (const n of a.nodes) expect(a.lanes[n.lane]).toBe(n.block.edge);
  });

  it("passes links through hidden heartbeats", async () => {
    const all = await analyse(run());
    const hidden = await analyse(run(), new Set(["heartbeat"]));
    expect(hidden.nodes.some((n) => n.block.kind === "heartbeat")).toBe(false);
    expect(hidden.nodes.length).toBe(all.nodes.filter((n) => n.block.kind !== "heartbeat").length);
    const digests = new Set(hidden.nodes.map((n) => n.digest));
    for (const l of hidden.links) {
      expect(digests.has(l.from) && digests.has(l.to)).toBe(true);
    }
    // Every visible block except run_start still links back to something.
    const targets = new Set(hidden.links.map((l) => l.to));
    for (const n of hidden.nodes) if (n.block.kind !== "run_start") expect(targets.has(n.digest)).toBe(true);
  });

  it("marks a link to another edge's block as a parent link", async () => {
    const a = await analyse(run());
    const result = a.nodes.find((n) => n.block.kind === "tool_result")!;
    const call = a.nodes.find((n) => n.block.kind === "tool_call")!;
    expect(a.links).toContainEqual({ from: call.digest, to: result.digest, type: "chain" });
    const end = a.nodes.find((n) => n.block.kind === "run_end")!;
    expect(a.links.filter((l) => l.to === end.digest && l.type === "parent").length).toBeGreaterThan(0);
  });

  it("handles a chain 20,000 blocks long without recursion", () => {
    const blocks: Block[] = [];
    const digests: string[] = [];
    for (let i = 0; i < 20000; i++) {
      digests.push(`d${i}`);
      blocks.push({ edge: "wrapper", seq: i, kind: "heartbeat", prev: i ? `d${i - 1}` : null, parents: [],
                    t: { observed_at: 0 }, body: {} });
    }
    const { nodes } = layout(digests, blocks);
    expect(nodes.at(-1)?.rank).toBe(19999);
  });
});

group("status box", () => {
  it("never claims more than the facts", () => {
    expect(statusOf(report("verified"), null, true, true)).toEqual({ state: "none" });
    expect(statusOf(report("verified", [{ severity: "info" }]), null, true, true)).toEqual({ state: "info", count: 1 });
    expect(statusOf(report("verified", [{ severity: "info" }, { severity: "hard" }]), null, null, true))
      .toEqual({ state: "hard", count: 1 });
    expect(statusOf(report("rejected"), null, null, true)).toEqual({ state: "failed", reasons: ["fork"] });
    expect(statusOf(report("rejected"), null, null, false).state).toBe("failed"); // failure beats live
    expect(statusOf(report("truncated"), null, null, false)).toEqual({ state: "live" });
    expect(statusOf(null, "boom", null, true)).toEqual({ state: "failed", reasons: ["boom"] });
    expect(statusOf(null, null, null, true)).toEqual({ state: "failed", reasons: ["not verified"] });
  });

  it("uses none of the words that would claim the agent behaved", () => {
    const coverage = coverageOf(bundle.contract, bundle.blocks);
    const states = [{ state: "none" }, { state: "info", count: 1 }, { state: "hard", count: 1 },
                    { state: "live" }, { state: "truncated" }, { state: "failed", reasons: [] }] as Status[];
    for (const s of states) {
      expect(statusText(s, coverage)).not.toMatch(/\b(safe|green|clean|aligned|distracted|deviated)\b/i);
    }
    expect(statusText({ state: "none" }, coverage)).toBe("0 signals · quick tier, 3 of 3 edges");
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
    expect(describe(b("policy_decision", {}))).toBe("policy decision");
  });
});
