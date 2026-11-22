// What the page claims about a run, computed here from the run's blocks and
// contract with the pinned verifier. Nothing the service says is taken on
// trust: a recorded report is only compared with the one computed here.

import {
  blockDigest,
  canonicalJson,
  runReport,
  SIGNAL_RULESET,
  type RunReport,
} from "@agentrust-io/trust-record-verify";

export interface RunData {
  name: string;
  finished: boolean;
  contract: unknown;
  blocks: unknown[];
  /** The report recorded in the bundle, if any; compared, never trusted. */
  report: unknown;
  /** The incident list of an exported file, if any; compared, never trusted. */
  incidents?: unknown;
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
  /** Signals and decisions on this block, as in the incident list. */
  reasons: Reason[];
}

export interface Link {
  from: string;
  to: string;
  /** "chain": the edge's own previous block; "parent": a block of another edge. */
  type: "chain" | "parent";
}

export type Severity = "failure" | "hard" | "info";

export interface Reason {
  /** "record": a problem with the record itself; "signal": a signal rule fired;
   * "decision": an action refused, paused or changed. */
  type: "record" | "signal" | "decision";
  name: string;
  severity: Severity;
}

export interface Incident {
  /** The block it concerns, or null for the run as a whole. */
  block: string | null;
  reasons: Reason[];
}

/** The run verified once; views of it are cheap to rebuild. */
export interface Verified {
  report: RunReport | null;
  error: string | null;
  /** Mismatches between what a file claims and what was computed here. */
  mismatches: string[];
  digests: string[];
  blocks: Block[];
  incidents: Incident[];
  status: Status;
  coverage: Coverage;
  /** The run has no run_end block. */
  open: boolean;
}

export interface Analysis extends Verified {
  lanes: string[];
  nodes: Node[];
  links: Link[];
}

/** Lane order: the wrapper, then each edge as it appears in the proposal. */
export const LANE_ORDER = ["wrapper", "model-gateway", "cmcp", "egress-proxy", "sandbox", "ca2a"];

export function isBlock(value: unknown): value is Block {
  if (typeof value !== "object" || value === null) return false;
  const b = value as Record<string, unknown>;
  return typeof b.edge === "string" && typeof b.seq === "number" && typeof b.kind === "string";
}

/** The status box: facts only, the worst first. */
export function statusOf(
  report: RunReport | null,
  error: string | null,
  mismatches: string[],
  finished: boolean,
  incidents: Incident[] = [],
): Status {
  const reasons: string[] = [];
  if (error) reasons.push(error);
  if (report?.verification.classification === "rejected") reasons.push(...report.verification.codes);
  reasons.push(...mismatches);
  if (reasons.length || !report) return { state: "failed", reasons: reasons.length ? reasons : ["not verified"] };
  if (!finished) return { state: "live" };
  if (report.verification.classification === "truncated") return { state: "truncated" };
  const all = incidents.flatMap((i) => i.reasons);
  const hard = all.filter((r) => r.severity === "hard").length;
  if (hard) return { state: "hard", count: hard };
  if (all.length) return { state: "info", count: all.length };
  return { state: "none" };
}

/**
 * What deserves attention, in happens-before order: problems with the record
 * first (they concern the run as a whole), then each block with its signals and
 * any decision other than allow. A policy deny is a hard rule (proposal 2a).
 */
export function incidentsOf(
  report: RunReport | null,
  error: string | null,
  mismatches: string[],
  digests: string[],
  blocks: Block[],
): Incident[] {
  const run: Reason[] = [];
  const record = (name: string) => run.push({ type: "record", name, severity: "failure" });
  if (error) record(error);
  for (const code of report?.verification.codes ?? []) record(code);
  for (const m of mismatches) record(m);
  const byBlock = new Map<string, Reason[]>();
  const add = (digest: string | undefined, reason: Reason) => {
    if (typeof digest !== "string") return void run.push(reason);
    byBlock.set(digest, [...(byBlock.get(digest) ?? []), reason]);
  };
  for (const s of (report?.signals ?? []) as Signal[]) {
    add(s.block, { type: "signal", name: s.signal, severity: s.severity === "hard" ? "hard" : "info" });
  }
  blocks.forEach((b, i) => {
    const decision = b.body?.decision;
    if ((b.kind === "tool_call" || b.kind === "policy_decision") && typeof decision === "string" && decision !== "allow") {
      add(digests[i], { type: "decision", name: decision, severity: decision === "deny" ? "hard" : "info" });
    } else if (b.kind === "approval" && decision === "rejected") {
      add(digests[i], { type: "decision", name: "rejected", severity: "info" });
    }
  });
  // Blocks in link order (the layout's), so the list reads as the run happened.
  const order = new Map(layout(digests, blocks).nodes.map((n, i) => [n.digest, i]));
  const listed = [...byBlock].sort(([a], [b]) => (order.get(a) ?? 0) - (order.get(b) ?? 0));
  return [...(run.length ? [{ block: null, reasons: run }] : []),
          ...listed.map(([block, reasons]) => ({ block, reasons }))];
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
): { lanes: string[]; nodes: Omit<Node, "signals" | "reasons">[]; links: Link[] } {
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
  // Ties (same rank and lane) keep a stable order: by seq, then as given.
  const given = new Map([...byDigest.keys()].map((d, i) => [d, i]));
  const nodes = order
    .filter((d) => visible(d))
    .map((d) => {
      const block = byDigest.get(d) as Block;
      return { digest: d, block, lane: lanes.indexOf(block.edge), rank: rank.get(d) ?? 0 };
    })
    .sort((a, b) => a.rank - b.rank || a.lane - b.lane || a.block.seq - b.block.seq
                    || (given.get(a.digest) as number) - (given.get(b.digest) as number));
  return { lanes, nodes, links };
}

/** Verify a run: once per change to its blocks. */
export async function verify(run: RunData): Promise<Verified> {
  let report: RunReport | null = null;
  let error: string | null = null;
  try {
    report = await runReport(run.blocks, run.contract);
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  const mismatches: string[] = [];
  if (report && run.report != null && !sameJson(run.report, report)) {
    mismatches.push("the recorded report differs from the one computed here");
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
  let incidents = incidentsOf(report, error, mismatches, digests, blocks);
  if (run.incidents !== undefined && !sameJson(run.incidents, incidents)) {
    mismatches.push("the incident list differs from the one computed here");
    incidents = incidentsOf(report, error, mismatches, digests, blocks);
  }
  return {
    report,
    error,
    mismatches,
    digests,
    blocks,
    incidents,
    status: statusOf(report, error, mismatches, run.finished, incidents),
    coverage: coverageOf(run.contract, blocks),
    open: !blocks.some((b) => b.kind === "run_end"),
  };
}

function sameJson(a: unknown, b: unknown): boolean {
  try {
    return canonicalJson(a) === canonicalJson(b);
  } catch {
    return false;
  }
}

/** The graph and step list of a verified run, with some kinds hidden. */
export function view(verified: Verified, hide: ReadonlySet<string> = new Set()): Analysis {
  const { lanes, nodes, links } = layout(verified.digests, verified.blocks, hide);
  const reasons = new Map(verified.incidents.flatMap((i) => (i.block ? [[i.block, i.reasons] as const] : [])));
  const signals = ((verified.report?.signals ?? []) as Signal[]).filter((s) => typeof s.block === "string");
  return {
    ...verified,
    lanes,
    nodes: nodes.map((n) => ({ ...n, signals: signals.filter((s) => s.block === n.digest),
                                reasons: reasons.get(n.digest) ?? [] })),
    links,
  };
}

export async function analyse(run: RunData, hide: ReadonlySet<string> = new Set()): Promise<Analysis> {
  return view(await verify(run), hide);
}

/** The export format: the whole run, so whoever opens it re-verifies it and
 * recomputes the incident list. Nothing in it needs trusting but the blocks'
 * own signatures and the keys the contract pins. */
export const EXPORT_FORMAT = "agentrust-incidents/experimental-v1";

export function exportIncidents(run: RunData, verified: Verified): Record<string, unknown> {
  return {
    export: EXPORT_FORMAT,
    ruleset: SIGNAL_RULESET,
    run: run.name,
    contract: run.contract,
    blocks: run.blocks,
    report: verified.report,
    incidents: verified.incidents,
  };
}

/** A file a person opened: a run bundle, or an incident export. */
export function readFile(name: string, value: unknown): RunData {
  if (typeof value !== "object" || value === null || !Array.isArray((value as { blocks?: unknown }).blocks)) {
    throw new Error("not a run bundle or incident export: it has no blocks list");
  }
  const v = value as Record<string, unknown>;
  const run: RunData = { name, finished: true, contract: v.contract, blocks: v.blocks as unknown[],
                         report: v.report ?? null };
  if (v.export !== undefined) {
    if (v.export !== EXPORT_FORMAT) throw new Error(`unknown export format ${JSON.stringify(v.export)}`);
    run.incidents = v.incidents ?? null;
  }
  return run;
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
