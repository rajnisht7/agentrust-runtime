// Two runs side by side: their figures, how their contracts differ, the tools
// and signals of each, and the first step where they part ways. Read from
// records this page verified.

import { answersOf } from "./answers";
import type { Block, Verified } from "./model";
import { usageOf } from "./usage";

/** The figures of one run. */
export interface Figures {
  outcome: string;
  /** From the run's first block to its last (ms), when both are timed. */
  duration: number | null;
  modelCalls: number;
  tokensIn: number;
  tokensOut: number;
  toolCalls: number;
  refused: number;
  allowed: number;
  denied: number;
  unanswered: number;
  hard: number;
  info: number;
}

export function figuresOf(name: string, v: Pick<Verified, "blocks" | "digests" | "report">): Figures {
  const times = v.blocks.map((b) => b.t?.observed_at).filter((t): t is number => typeof t === "number");
  const usage = usageOf(v.blocks);
  const tools = Object.values(usage?.tools ?? {});
  const answers = answersOf(name, v.blocks, v.digests);
  const signals = (v.report?.signals ?? []) as { severity?: string }[];
  const end = v.blocks.find((b) => b.kind === "run_end" && b.edge === "wrapper");
  return {
    outcome: end ? String((end.body as { outcome?: unknown } | undefined)?.outcome ?? "unknown") : "live",
    duration: times.length ? Math.max(...times) - Math.min(...times) : null,
    modelCalls: v.blocks.filter((b) => b.kind === "model_call" && b.edge === "model-gateway").length,
    tokensIn: usage?.tokensIn ?? 0,
    tokensOut: usage?.tokensOut ?? 0,
    toolCalls: tools.reduce((n, t) => n + t.calls, 0),
    refused: tools.reduce((n, t) => n + t.refused, 0),
    allowed: answers.filter((a) => a.kind === "allowed").length,
    denied: answers.filter((a) => a.kind === "denied").length,
    unanswered: answers.filter((a) => a.kind === "timeout").length,
    hard: signals.filter((s) => s.severity !== "info").length,
    info: signals.filter((s) => s.severity === "info").length,
  };
}

/** The members of a contract, flattened to "a.b[0].c" paths, signatures left out. */
export function flatten(value: unknown, path = "", out = new Map<string, string>()): Map<string, string> {
  if (Array.isArray(value)) {
    if (value.length === 0) out.set(path, "[]");
    value.forEach((v, i) => flatten(v, `${path}[${i}]`, out));
  } else if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).filter(([k]) => k !== "sig" && k !== "signature");
    if (entries.length === 0) out.set(path, "{}");
    for (const [k, v] of entries) flatten(v, path ? `${path}.${k}` : k, out);
  } else {
    out.set(path, JSON.stringify(value));
  }
  return out;
}

/** Where two contracts differ: each path with its value in each (null: not there). */
export function contractDifferences(a: unknown, b: unknown): { path: string; a: string | null; b: string | null }[] {
  const left = flatten(a);
  const right = flatten(b);
  const paths = [...new Set([...left.keys(), ...right.keys()])].sort();
  return paths.filter((p) => left.get(p) !== right.get(p))
    .map((p) => ({ path: p, a: left.get(p) ?? null, b: right.get(p) ?? null }));
}

/** Rows of a per-name count table: each name with its count in each run, most first. */
export function countRows(a: Record<string, number>, b: Record<string, number>): { name: string; a: number; b: number }[] {
  return [...new Set([...Object.keys(a), ...Object.keys(b)])]
    .map((name) => ({ name, a: a[name] ?? 0, b: b[name] ?? 0 }))
    .sort((x, y) => y.a + y.b - (x.a + x.b) || x.name.localeCompare(y.name));
}

export function toolCounts(blocks: readonly Block[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [tool, n] of Object.entries(usageOf(blocks)?.tools ?? {})) out[tool] = n.calls;
  return out;
}

export function signalCounts(v: Pick<Verified, "report">): Record<string, number> {
  const out: Record<string, number> = {};
  for (const s of (v.report?.signals ?? []) as { signal?: string }[]) {
    if (typeof s.signal === "string") out[s.signal] = (out[s.signal] ?? 0) + 1;
  }
  return out;
}

/** What a step did, for telling where two runs part: its edge, kind, and the
 * tool, model or decision it names. */
export function stepKey(b: Block): string {
  const body = (b.body ?? {}) as Record<string, unknown>;
  const what = [body.tool, body.model, body.decision, body.outcome].filter((v) => typeof v === "string").join(" ");
  return `${b.edge} ${b.kind}${what ? ` ${what}` : ""}`;
}

/** The blocks in the order the edges' clocks put them (heartbeats left out), with digests. */
export function timeOrder(v: Pick<Verified, "blocks" | "digests">): { block: Block; digest: string }[] {
  return v.blocks.map((block, i) => ({ block, digest: v.digests[i] as string }))
    .filter(({ block }) => block.kind !== "heartbeat")
    .sort((x, y) => (x.block.t?.observed_at ?? Infinity) - (y.block.t?.observed_at ?? Infinity)
      || x.block.edge.localeCompare(y.block.edge) || x.block.seq - y.block.seq);
}

/** The first step where the runs part: its place, and each run's step there
 * (null: that run had ended). Null when they did the same thing throughout. */
export function firstDifference(a: Pick<Verified, "blocks" | "digests">, b: Pick<Verified, "blocks" | "digests">):
    { index: number; a: { block: Block; digest: string } | null; b: { block: Block; digest: string } | null } | null {
  const left = timeOrder(a);
  const right = timeOrder(b);
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const x = left[i] ?? null;
    const y = right[i] ?? null;
    if (!x || !y || stepKey(x.block) !== stepKey(y.block)) return { index: i, a: x, b: y };
  }
  return null;
}

/** Whether a contract member is key material: each run's edges and requester
 * have keys of their own, so these differ between any two runs. */
export function isKeyMaterial(path: string): boolean {
  return /^edge_keys(\.|\[)/.test(path) || /^requester\.key(\.|$)/.test(path);
}
