import { describe as group, expect, it } from "vitest";
import type { Answer } from "../src/answers";
import { busiestTools, dayOf, daysOf, usageOf } from "../src/usage";

const T = new Date(2026, 11, 20, 15, 0).getTime();
function block(kind: string, edge: string, body: Record<string, unknown> = {}, at = T) {
  return { kind, edge, seq: 0, body, t: { observed_at: at } };
}

group("usage", () => {
  it("reads a run's day, outcome, tokens and tools from its blocks", () => {
    const blocks = [block("run_start", "wrapper"),
                    block("model_call", "model-gateway", { usage: { input_tokens: 100, output_tokens: 20 } }),
                    block("model_call", "model-gateway", { usage: { input_tokens: 5, output_tokens: -3 } }),
                    block("tool_call", "cmcp", { tool: "search", decision: "allow" }),
                    block("tool_call", "cmcp", { tool: "search", decision: "deny" }),
                    block("tool_call", "watch", { tool: "search", decision: "deny" }),
                    block("run_end", "wrapper", { outcome: "killed" })];
    expect(usageOf(blocks as never)).toEqual({ day: dayOf(T), outcome: "failed", tokensIn: 105, tokensOut: 20,
                                               tools: { search: { calls: 2, refused: 1 } } });
    expect(usageOf([block("run_start", "wrapper")] as never)?.outcome).toBe("live");
    expect(usageOf([{ kind: "run_start", edge: "wrapper", seq: 0 }] as never)).toBeNull();
  });

  it("adds runs and answers to their days, the last ones only", () => {
    const run = { day: dayOf(T), outcome: "completed" as const, tokensIn: 1, tokensOut: 2,
                  tools: { a: { calls: 3, refused: 1 } } };
    const old = { ...run, day: "2020-01-01" };
    const answer = (kind: Answer["kind"], waited: number | null, at = T) =>
      ({ run: "r", step: "s", at, kind, approver: "me", tool: null, remember: null, explore: false, way: null, waited });
    const days = daysOf([run, old], [answer("allowed", 1000), answer("denied", 500), answer("timeout", 9000),
                                     answer("chose", 100)], T + 86_400_000, 3);
    expect(days.map((d) => d.day)).toEqual([dayOf(T - 86_400_000), dayOf(T), dayOf(T + 86_400_000)]);
    expect(days[1]).toMatchObject({ runs: { completed: 1, failed: 0, blocked: 0, live: 0 }, tokensIn: 1, tokensOut: 2,
                                    allowed: 1, denied: 1, unanswered: 1, refused: 1, waited: 1500 });
    expect(days[0]!.runs.completed + days[2]!.runs.completed).toBe(0);
  });

  it("ranks the busiest tools", () => {
    const r = (tools: Record<string, { calls: number; refused: number }>) =>
      ({ day: "d", outcome: "completed" as const, tokensIn: 0, tokensOut: 0, tools });
    expect(busiestTools([r({ b: { calls: 2, refused: 0 }, a: { calls: 2, refused: 1 } }),
                         r({ c: { calls: 5, refused: 5 } })], 2))
      .toEqual([{ tool: "c", calls: 5, refused: 5 }, { tool: "a", calls: 2, refused: 1 }]);
  });
});
