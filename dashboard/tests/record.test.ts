import { describe as group, expect, it } from "vitest";
import type { Block } from "../src/model";
import { recordOf, scorecards, type RunRecord } from "../src/record";

const block = (kind: string, edge: string, at: number, body: Record<string, unknown> = {}): Block =>
  ({ kind, edge, seq: 0, prev: null, parents: [], t: { observed_at: at }, body }) as Block;

function run(name: string, at: number, opts: { program?: string; version?: string; hard?: number; tools?: string[];
                                                 models?: string[]; outcome?: string } = {}): RunRecord {
  const blocks = [
    block("run_start", "wrapper", at, { agent: { name, program: opts.program ?? "sha256:" + "a".repeat(64),
                                                   ...(opts.version ? { version: opts.version } : {}) } }),
    ...(opts.models ?? ["claude-x"]).map((m) => block("model_call", "model-gateway", at + 1,
      { model: m, provider: "api.anthropic.com", usage: { input_tokens: 10, output_tokens: 5 } })),
    ...(opts.tools ?? []).map((t) => block("tool_call", "cmcp", at + 2, { tool: t, decision: "allow" })),
    block("run_end", "wrapper", at + 1000, { outcome: opts.outcome ?? "completed" }),
  ];
  const signals = Array.from({ length: opts.hard ?? 0 }, () => ({ signal: "unapproved_action", severity: "hard" }));
  return recordOf(`run-${at}`, blocks, signals, []) as RunRecord;
}

group("an agent's track record", () => {
  it("reads a run's agent, outcome, tokens, time, models and tools", () => {
    const r = run("claude", 1000, { version: "2.1.0", tools: ["search", "search", "write"] });
    expect(r.agent).toEqual({ name: "claude", program: "sha256:" + "a".repeat(64), version: "2.1.0" });
    expect([r.outcome, r.tokensIn, r.tokensOut, r.durationMs]).toEqual(["completed", 10, 5, 1000]);
    expect(r.models).toEqual(["api.anthropic.com/claude-x"]);
    expect(r.tools).toEqual(["search", "write"]);
  });

  it("groups runs by agent and averages over them", () => {
    const [card] = scorecards([run("claude", 1000, { hard: 2 }), run("claude", 5000, { outcome: "blocked" })],
                              new Map([["claude", 1]]));
    expect(card?.runs).toBe(2);
    expect(card?.outcomes).toEqual({ completed: 1, blocked: 1, failed: 0, live: 0 });
    expect([card?.hardPerRun, card?.runsWithHard, card?.unverified]).toEqual([1, 1, 1]);
    expect([card?.tokensPerRun, card?.timePerRun]).toEqual([15, 1000]);
  });

  it("marks a new version, and how its behaviour changed after", () => {
    const old = "sha256:" + "a".repeat(64);
    const updated = "sha256:" + "b".repeat(64);
    const [card] = scorecards([
      run("claude", 1000, { program: old, version: "2.0", tools: ["search"] }),
      run("claude", 2000, { program: old, version: "2.0", tools: ["search"] }),
      run("claude", 3000, { program: updated, version: "2.1", tools: ["search", "Bash"], hard: 3 }),
    ]);
    expect(card?.versions.map((v) => [v.version, v.runs])).toEqual([["2.0", 2], ["2.1", 1]]);
    expect(card?.drifts).toEqual([{ at: 3000, what: "version", from: "2.0", to: "2.1", hardBefore: 0, hardAfter: 3,
                                    newTools: ["Bash"] }]);
  });

  it("marks a change of models too, and leaves out runs naming no agent", () => {
    const unnamed = { ...run("x", 500), agent: null };
    const cards = scorecards([unnamed, run("codex", 1000, { models: ["gpt-a"] }), run("codex", 2000, { models: ["gpt-b"] })]);
    expect(cards.map((c) => c.name)).toEqual(["codex"]);
    expect(cards[0]?.drifts[0]).toMatchObject({ what: "models", from: "api.anthropic.com/gpt-a", to: "api.anthropic.com/gpt-b" });
  });
});
