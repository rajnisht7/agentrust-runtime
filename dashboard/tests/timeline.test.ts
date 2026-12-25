import { describe as group, expect, it } from "vitest";
import type { Ask } from "../src/asks";
import type { Node } from "../src/model";
import { tickStep, timelineOf, YOU } from "../src/timeline";

let n = 0;
function node(edge: string, kind: string, at: number, body: Record<string, unknown> = {},
              extra: { digest?: string; parents?: string[]; duration?: number; missing?: Node["missing"];
                       hard?: boolean } = {}): Node {
  n += 1;
  return {
    digest: extra.digest ?? `d${n}`,
    block: { edge, seq: n, kind, prev: null, parents: extra.parents ?? [],
             t: { observed_at: at, ...(extra.duration !== undefined ? { duration_ms: extra.duration } : {}) },
             body } as never,
    lane: 0, rank: n, missing: extra.missing, signals: [],
    reasons: extra.hard ? [{ type: "decision", name: "deny", severity: "hard" }] : [],
  };
}

group("a run in time", () => {
  const start = node("wrapper", "run_start", 1000);
  const call = node("model-gateway", "model_call", 5000, { model: "m" }, { digest: "M", duration: 3000 });
  const asked = node("model-gateway", "approval", 9000, { approver: "person", approves: "M", decision: "approved",
                                                          tool: "pay" }, { parents: ["M"] });
  const remembered = node("model-gateway", "approval", 9001, { approver: "remembered", approves: "M",
                                                               decision: "approved", tool: "pay" });
  const tool = node("cmcp", "tool_call", 9500, { tool: "pay", decision: "allow" }, { digest: "T" });
  const result = node("cmcp", "tool_result", 12_000, { tool: "pay", status: "ok" }, { parents: ["T"] });
  const refused = node("cmcp", "tool_call", 13_000, { tool: "rm", decision: "deny" }, { hard: true });
  const gone = node("cmcp", "tool_call", 99_999, {}, { missing: "prev" });
  const end = node("wrapper", "run_end", 14_000, { outcome: "completed" });
  const got = timelineOf([start, call, asked, remembered, tool, result, refused, gone, end]);
  const of = (key: string) => got.spans.find((s) => s.key === key);

  it("draws a model call over its signed duration", () => {
    expect(of("M")).toMatchObject({ lane: "model-gateway", start: 2000, end: 5000, kind: "model" });
  });

  it("draws a tool from its call to its result, once", () => {
    expect(of("T")).toMatchObject({ lane: "cmcp", start: 9500, end: 12_000, kind: "tool", label: "pay: allow, ok" });
    expect(got.spans.filter((s) => s.lane === "cmcp")).toHaveLength(2);  // the result is drawn with its call
    expect(of(refused.digest)).toMatchObject({ start: 13_000, end: 13_000, flagged: "hard" });
  });

  it("puts the time the run waited for you on your row, not a remembered answer", () => {
    expect(of(asked.digest)).toMatchObject({ lane: YOU, start: 5000, end: 9000, kind: "wait",
                                             label: "pay: allowed by person" });
    expect(of(remembered.digest)).toMatchObject({ lane: "model-gateway", kind: "point" });
  });

  it("orders the rows as the record does, yours after the model's, and spans the run", () => {
    expect(got.lanes).toEqual(["wrapper", "model-gateway", YOU, "cmcp"]);
    expect([got.start, got.end]).toEqual([1000, 14_000]);
    expect(got.spans.some((s) => s.key === gone.digest)).toBe(false);
  });

  it("shows a question still open, waiting until now", () => {
    const ask: Ask = { id: "q1", call: "M", index: 0, tool: "pay", input: {}, seconds_left: 30 };
    const live = timelineOf([start, call], [ask], [], 20_000);
    expect(live.spans.find((s) => s.key === "ask:q1")).toMatchObject({
      lane: YOU, start: 5000, end: 20_000, open: true, select: "ask:q1" });
    expect(live.end).toBe(20_000);
  });

  it("picks round ticks about 90 px apart", () => {
    expect(tickStep(60_000, 900)).toBe(10_000);
    expect(tickStep(1000, 900)).toBe(100);
    expect(tickStep(10 * 3_600_000, 900)).toBe(3_600_000);
  });
});

group("row names", () => {
  it("names an edge in words, after its agent's name in a group", async () => {
    const { laneWord } = await import("../src/Timeline");
    expect(laneWord("cmcp")).toBe("tools");
    expect(laneWord("worker · model-gateway")).toBe("worker · model");
    expect(laneWord("odd-edge")).toBe("odd-edge");
  });
});

group("the timeline's words and totals", () => {
  it("names each bar briefly and marks what was refused, denied or failed", () => {
    const call = node("model-gateway", "model_call", 5000, { model: "openai/gpt-x" }, { digest: "MM", duration: 1000 });
    const denied = node("model-gateway", "approval", 6000, { approver: "me", approves: "MM", decision: "rejected", tool: "pay" });
    const silent = node("model-gateway", "approval", 6500, { approver: "timeout", approves: "MM", decision: "rejected", tool: "pay" });
    const refused = node("cmcp", "tool_call", 7000, { tool: "rm", decision: "deny" });
    const broken = node("cmcp", "tool_call", 8000, { tool: "get", decision: "allow" }, { digest: "TT" });
    const error = node("cmcp", "tool_result", 9000, { tool: "get", status: "error" }, { parents: ["TT"] });
    const spans = timelineOf([call, denied, silent, refused, broken, error]).spans;
    const by = (d: string) => spans.find((s) => s.select === d);
    expect(by("MM")).toMatchObject({ short: "gpt-x" });
    expect(by(denied.digest)).toMatchObject({ short: "denied", tone: "denied" });
    expect(by(silent.digest)).toMatchObject({ short: "no answer", tone: "failed" });
    expect(by(refused.digest)).toMatchObject({ short: "rm", tone: "denied" });
    expect(by("TT")).toMatchObject({ short: "get", tone: "failed" });
  });

  it("counts time once where spans overlap, kind by kind", async () => {
    const { covered, timeShares } = await import("../src/timeline");
    expect(covered([{ start: 0, end: 10 }, { start: 5, end: 15 }, { start: 20, end: 25 }, { start: 30, end: 30 }])).toBe(20);
    expect(covered([])).toBe(0);
    const shares = timeShares({ start: 0, end: 100, spans: [
      { kind: "model", start: 0, end: 10 }, { kind: "model", start: 5, end: 20 }, { kind: "tool", start: 30, end: 40 },
      { kind: "point", start: 50, end: 50 }] as never });
    expect(shares).toEqual([{ kind: "model", ms: 20, count: 2 }, { kind: "tool", ms: 10, count: 1 }]);
  });
});
