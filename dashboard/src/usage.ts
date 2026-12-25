// Usage across runs, for the home page's charts: read from records this page
// verified (a run that did not verify adds nothing), day by day in local time.

import type { Answer } from "./answers";
import type { Block } from "./model";

/** How a run ended, as the charts group it ("failed" includes killed and abandoned). */
export type Outcome = "completed" | "blocked" | "failed" | "live";
export const OUTCOMES: readonly Outcome[] = ["completed", "failed", "blocked", "live"];

/** What one verified run adds to the charts. */
export interface RunUsage {
  /** The day it started (YYYY-MM-DD, local time), from its signed run_start. */
  day: string;
  outcome: Outcome;
  tokensIn: number;
  tokensOut: number;
  /** Each tool cMCP decided on: how many calls, and how many it refused. */
  tools: Record<string, { calls: number; refused: number }>;
}

/** The local day (YYYY-MM-DD) of a time in ms. */
export function dayOf(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function whole(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
}

/** What a verified run's *blocks* add, or null when it has no timed run_start. */
export function usageOf(blocks: readonly Block[]): RunUsage | null {
  const start = blocks.find((b) => b.kind === "run_start" && b.edge === "wrapper");
  const at = start?.t?.observed_at;
  if (typeof at !== "number") return null;
  const end = blocks.find((b) => b.kind === "run_end" && b.edge === "wrapper");
  const said = (end?.body as { outcome?: unknown } | undefined)?.outcome;
  const outcome: Outcome = !end ? "live" : said === "completed" ? "completed" : said === "blocked" ? "blocked" : "failed";
  const out: RunUsage = { day: dayOf(at), outcome, tokensIn: 0, tokensOut: 0, tools: {} };
  for (const b of blocks) {
    const body = (b.body ?? {}) as Record<string, unknown>;
    if (b.kind === "model_call" && b.edge === "model-gateway") {
      const usage = (body.usage ?? {}) as Record<string, unknown>;
      out.tokensIn += whole(usage.input_tokens);
      out.tokensOut += whole(usage.output_tokens);
    } else if (b.kind === "tool_call" && b.edge === "cmcp" && typeof body.tool === "string") {
      const tool = (out.tools[body.tool] ??= { calls: 0, refused: 0 });
      tool.calls += 1;
      if (body.decision === "deny") tool.refused += 1;
    }
  }
  return out;
}

/** One day of the charts. */
export interface Day {
  day: string;
  runs: Record<Outcome, number>;
  tokensIn: number;
  tokensOut: number;
  allowed: number;
  denied: number;
  /** Actions no one answered in time. */
  unanswered: number;
  /** Tool calls cMCP's policy refused. */
  refused: number;
  /** How long agents waited for your answers, in ms. */
  waited: number;
}

/** The *days* days up to *today* (ms), oldest first, from each run's usage and
 * your answers (counted on the day you gave them). */
export function daysOf(runs: readonly RunUsage[], answers: readonly Answer[], today: number, days = 30): Day[] {
  const out: Day[] = [];
  const index = new Map<string, Day>();
  const noon = new Date(today);
  noon.setHours(12, 0, 0, 0);
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(noon);
    d.setDate(noon.getDate() - i);
    const day: Day = { day: dayOf(d.getTime()), runs: { completed: 0, blocked: 0, failed: 0, live: 0 },
                       tokensIn: 0, tokensOut: 0, allowed: 0, denied: 0, unanswered: 0, refused: 0, waited: 0 };
    out.push(day);
    index.set(day.day, day);
  }
  for (const r of runs) {
    const day = index.get(r.day);
    if (!day) continue;
    day.runs[r.outcome] += 1;
    day.tokensIn += r.tokensIn;
    day.tokensOut += r.tokensOut;
    day.refused += Object.values(r.tools).reduce((n, t) => n + t.refused, 0);
  }
  for (const a of answers) {
    const day = index.get(dayOf(a.at));
    if (!day || (a.kind !== "allowed" && a.kind !== "denied" && a.kind !== "timeout")) continue;
    if (a.kind === "allowed") day.allowed += 1;
    else if (a.kind === "denied") day.denied += 1;
    else day.unanswered += 1;
    if (a.kind !== "timeout" && a.waited !== null) day.waited += a.waited;
  }
  return out;
}

/** The tools called most across *runs* (whatever day), at most *top*: name,
 * calls, refused; ties by name. */
export function busiestTools(runs: readonly RunUsage[], top = 8): { tool: string; calls: number; refused: number }[] {
  const all = new Map<string, { calls: number; refused: number }>();
  for (const r of runs) {
    for (const [tool, n] of Object.entries(r.tools)) {
      const t = all.get(tool) ?? { calls: 0, refused: 0 };
      t.calls += n.calls;
      t.refused += n.refused;
      all.set(tool, t);
    }
  }
  return [...all].map(([tool, n]) => ({ tool, ...n }))
    .sort((a, b) => b.calls - a.calls || a.tool.localeCompare(b.tool)).slice(0, top);
}
