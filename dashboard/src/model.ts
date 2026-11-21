// What the page claims about a run, computed here from the run's blocks and
// contract with the pinned verifier. Nothing the service says is taken on
// trust: a recorded report is only compared with the one computed here.

import { blockDigest, canonicalJson, runReport, type RunReport } from "@agentrust-io/trust-record-verify";

export interface RunData {
  name: string;
  finished: boolean;
  contract: unknown;
  blocks: unknown[];
  /** The report recorded in the bundle, if any; compared, never trusted. */
  report: unknown;
}

export interface Block {
  edge: string;
  seq: number;
  kind: string;
  prev: string | null;
  parents: string[];
  t: { observed_at: number };
  body: Record<string, unknown>;
  provenance?: Record<string, string>;
  sig?: { kid?: string };
}

export interface Signal {
  signal: string;
  severity: "info" | "hard";
  block?: string;
  [member: string]: unknown;
}

export type Status =
  | { state: "failed"; reasons: string[] }
  | { state: "truncated" }
  | { state: "live" }
  | { state: "hard"; count: number }
  | { state: "info"; count: number }
  | { state: "none" };

export interface Coverage {
  tier: string;
  pinned: string[];
  present: string[];
  missing: string[];
  egressObserved: boolean;
}

export interface Node {
  digest: string;
  block: Block;
  lane: number;
  rank: number;
  signals: Signal[];
}

export interface Link {
  from: string;
  to: string;
  /** "chain": the edge's own previous block; "parent": a block of another edge. */
  type: "chain" | "parent";
}

export interface Analysis {
  report: RunReport | null;
  error: string | null;
  recordedMatches: boolean | null;
  status: Status;
  coverage: Coverage;
  lanes: string[];
  nodes: Node[];
  links: Link[];
  /** The run has no run_end block. */
  open: boolean;
}

/** Lane order: the wrapper, then each edge as it appears in the proposal. */
export const LANE_ORDER = ["wrapper", "model-gateway", "cmcp", "egress-proxy", "sandbox", "ca2a"];

export function isBlock(value: unknown): value is Block {
  if (typeof value !== "object" || value === null) return false;
  const b = value as Record<string, unknown>;
  return typeof b.edge === "string" && typeof b.seq === "number" && typeof b.kind === "string";
}

export function statusOf(
  report: RunReport | null,
  error: string | null,
  recordedMatches: boolean | null,
  finished: boolean,
): Status {
  const reasons: string[] = [];
  if (error) reasons.push(error);
  if (report?.verification.classification === "rejected") reasons.push(...report.verification.codes);
  if (recordedMatches === false) reasons.push("the recorded report differs from the one computed here");
  if (reasons.length || !report) return { state: "failed", reasons: reasons.length ? reasons : ["not verified"] };
  if (!finished) return { state: "live" };
  if (report.verification.classification === "truncated") return { state: "truncated" };
  const signals = (report.signals ?? []) as Signal[];
  const hard = signals.filter((s) => s.severity === "hard").length;
  if (hard) return { state: "hard", count: hard };
  if (signals.length) return { state: "info", count: signals.length };
  return { state: "none" };
}

export function coverageOf(contract: unknown, blocks: Block[]): Coverage {
  const c = (typeof contract === "object" && contract !== null ? contract : {}) as Record<string, unknown>;
  const keys = c.edge_keys;
  const pinned = typeof keys === "object" && keys !== null ? Object.keys(keys).sort(laneCompare) : [];
  const present = [...new Set(blocks.map((b) => b.edge))].sort(laneCompare);
  return {
    tier: typeof c.tier === "string" ? c.tier : "unknown",
    pinned,
    present,
    missing: pinned.filter((e) => !present.includes(e)),
    egressObserved: present.includes("egress-proxy"),
  };
}

function laneCompare(a: string, b: string): number {
  const i = LANE_ORDER.indexOf(a);
  const j = LANE_ORDER.indexOf(b);
  return (i < 0 ? LANE_ORDER.length : i) - (j < 0 ? LANE_ORDER.length : j) || a.localeCompare(b);
}

/**
 * Nodes in one lane per edge, ranked by happens-before only (a block comes after
 * its previous block and its parents), never by timestamps. Hidden kinds are
 * left out and their links passed through to what they linked to.
 */
export function layout(
  digests: string[],
  blocks: Block[],
  hide: ReadonlySet<string> = new Set(),
): { lanes: string[]; nodes: Omit<Node, "signals">[]; links: Link[] } {
  const byDigest = new Map<string, Block>();
  digests.forEach((d, i) => {
    if (!byDigest.has(d)) byDigest.set(d, blocks[i] as Block);
  });
  const visible = (d: string) => !hide.has((byDigest.get(d) as Block).kind);
  const outgoing = (d: string): [string, Link["type"]][] => {
    const b = byDigest.get(d) as Block;
    const out: [string, Link["type"]][] = [];
    if (b.prev && b.prev !== d && byDigest.has(b.prev)) out.push([b.prev, "chain"]);
    for (const p of b.parents ?? []) if (byDigest.has(p) && p !== d) out.push([p, "parent"]);
    return out;
  };
  // Order every block so a block comes after all it links to (Kahn's algorithm,
  // iterative: a chain can be 100,000 blocks long).
  const waiting = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const d of byDigest.keys()) {
    const out = outgoing(d);
    waiting.set(d, out.length);
    for (const [to] of out) dependents.set(to, [...(dependents.get(to) ?? []), d]);
  }
  const order: string[] = [];
  const ready = [...byDigest.keys()].filter((d) => waiting.get(d) === 0);
  while (ready.length) {
    const d = ready.pop() as string;
    order.push(d);
    for (const next of dependents.get(d) ?? []) {
      const left = (waiting.get(next) as number) - 1;
      waiting.set(next, left);
      if (left === 0) ready.push(next);
    }
  }
  const placed = new Set(order);
  for (const d of byDigest.keys()) if (!placed.has(d)) order.push(d); // only a malformed run
  // Links between visible blocks, passing through hidden ones.
  const reach = new Map<string, [string, Link["type"]][]>();
  const rank = new Map<string, number>();
  const links: Link[] = [];
  for (const d of order) {
    const targets = new Map<string, Link["type"]>();
    for (const [to, type] of outgoing(d)) {
      const through = visible(to) ? [[to, type] as [string, Link["type"]]] : (reach.get(to) ?? []);
      for (const [t, ty] of through) {
        const kind = type === "parent" || ty === "parent" ? "parent" : "chain";
        if (targets.get(t) !== "chain") targets.set(t, kind);
      }
    }
    const list = [...targets];
    reach.set(d, list);
    if (!visible(d)) continue;
    rank.set(d, Math.max(-1, ...list.map(([t]) => rank.get(t) ?? -1)) + 1);
    for (const [t, type] of list) links.push({ from: t, to: d, type });
  }
  const lanes = [...new Set([...byDigest.values()].map((b) => b.edge))].sort(laneCompare);
  const nodes = order
    .filter((d) => visible(d))
    .map((d) => {
      const block = byDigest.get(d) as Block;
      return { digest: d, block, lane: lanes.indexOf(block.edge), rank: rank.get(d) ?? 0 };
    })
    .sort((a, b) => a.rank - b.rank || a.lane - b.lane);
  return { lanes, nodes, links };
}

export async function analyse(run: RunData, hide: ReadonlySet<string> = new Set()): Promise<Analysis> {
  let report: RunReport | null = null;
  let error: string | null = null;
  try {
    report = await runReport(run.blocks, run.contract);
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  let recordedMatches: boolean | null = null;
  if (report && run.report != null) {
    try {
      recordedMatches = canonicalJson(run.report) === canonicalJson(report);
    } catch {
      recordedMatches = false;
    }
  }
  const blocks: Block[] = [];
  const digests: string[] = [];
  for (const b of run.blocks) {
    if (!isBlock(b)) continue;
    try {
      digests.push(await blockDigest(b));
      blocks.push(b);
    } catch {
      // Not a block at all; the verifier has already reported it.
    }
  }
  const signals = ((report?.signals ?? []) as Signal[]).filter((s) => typeof s.block === "string");
  const { lanes, nodes, links } = layout(digests, blocks, hide);
  return {
    report,
    error,
    recordedMatches,
    status: statusOf(report, error, recordedMatches, run.finished),
    coverage: coverageOf(run.contract, blocks),
    lanes,
    nodes: nodes.map((n) => ({ ...n, signals: signals.filter((s) => s.block === n.digest) })),
    links,
    open: !blocks.some((b) => b.kind === "run_end"),
  };
}

/** One line for a block, in the step list. */
export function describe(block: Block): string {
  const body = block.body ?? {};
  const str = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));
  switch (block.kind) {
    case "run_start":
      return "run started";
    case "run_end":
      return `run ended: ${str(body.outcome)}`;
    case "model_call": {
      const asked = Array.isArray(body.requested_tools)
        ? body.requested_tools.map((t) => str((t as Record<string, unknown>)?.tool))
        : [];
      return `model ${str(body.model)}${asked.length ? `, asks for ${asked.join(", ")}` : ""}`;
    }
    case "tool_call":
      return `${str(body.tool)}: ${str(body.decision)}`;
    case "tool_result":
      return `result: ${str(body.status)}`;
    case "heartbeat":
      return "heartbeat";
    default:
      return block.kind.replaceAll("_", " ");
  }
}

/** Each leaf of the body as (JSON Pointer, value, provenance label or null). */
export function fields(block: Block): [string, unknown, string | null][] {
  const out: [string, unknown, string | null][] = [];
  const walk = (value: unknown, pointer: string) => {
    if (typeof value === "object" && value !== null) {
      const entries = Array.isArray(value) ? value.map((v, i) => [String(i), v] as const) : Object.entries(value);
      if (!entries.length) out.push([pointer, value, block.provenance?.[pointer] ?? null]);
      for (const [k, v] of entries) walk(v, `${pointer}/${k.replaceAll("~", "~0").replaceAll("/", "~1")}`);
    } else {
      out.push([pointer, value, block.provenance?.[pointer] ?? null]);
    }
  };
  walk(block.body, "/body");
  return out;
}
