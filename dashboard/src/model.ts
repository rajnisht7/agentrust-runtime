// What the page claims about a run, computed here from the run's blocks and
// contract with the pinned verifier. Nothing the service says is taken on
// trust: a recorded report is only compared with the one computed here.

import { secretWords } from "./asks";
import { batchSummary } from "./machine";
import { TPM_ROOTS } from "./roots";
import {
  blockDigest,
  canonicalJson,
  runReport,
  scanContractedRun,
  verifyAttestation,
  type AttestationResult,
  SIGNAL_RULESET,
  type ContractedScanFinding,
  type RunReport,
} from "@agentrust-io/trust-record-verify";
import { contractFacts, type ContractFacts } from "./contract";

export interface RunData {
  name: string;
  finished: boolean;
  contract: unknown;
  blocks: unknown[];
  /** The report recorded in the bundle, if any; compared, never trusted. */
  report: unknown;
  /** The incident list of an exported file, if any; compared, never trusted. */
  incidents?: unknown;
  /** This machine's TPM quote over the run's contract, if it is enrolled. */
  attestation?: unknown;
}

export interface Block {
  edge: string;
  seq: number;
  kind: string;
  prev: string | null;
  parents: string[];
  t: { observed_at: number; duration_ms?: number };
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
  /** A block the run refers to but does not hold: "prev" (its edge's chain has a
   * gap) or "parent" (another edge's block that is not there). */
  missing?: "prev" | "parent";
  signals: Signal[];
  /** Signals and decisions on this block, as in the incident list. */
  reasons: Reason[];
}

export interface Link {
  from: string;
  to: string;
  /** "chain": the edge's own previous block; "parent": a block of another edge
   * (both signed). "gap": not a link at all, but where the record has a hole:
   * missing blocks, a missed heartbeat, a silence. */
  type: "chain" | "parent" | "gap" | "derived";
  label?: string;
  /** A signed link carried in a block's body rather than its parents (an
   * approval naming what it approves). */
  via?: "body";
  severity?: Severity;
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
  trust: Trust;
  /** The contract's digest and pinned key thumbprints, computed here. */
  contractFacts: ContractFacts;
  /** The run has no run_end block. */
  open: boolean;
  /** The run scanned here (TypeScript): where each failure is; null if it could not be. */
  scan: Scan | null;
  /** The run's TPM quote checked here; null when the run has none. */
  tpm: AttestationResult | null;
}

/** A run's scan: the verdict, and each failure where it is (trace-spec scanContractedRun). */
export interface Scan {
  classification: "verified" | "truncated" | "rejected";
  codes: readonly string[];
  findings: readonly ContractedScanFinding[];
}

export interface Analysis extends Verified {
  lanes: string[];
  nodes: Node[];
  links: Link[];
}

/** Lane order: the wrapper, then each edge as it appears in the proposal. */
export const LANE_ORDER = ["wrapper", "model-gateway", "cmcp", "egress-proxy", "sandbox", "watch", "ca2a"];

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
  // What fired, each thing once: every signal, and a step's own decision (a
  // refusal, a person's denial) only where it says more than the step's signals
  // do (a deny is hard; a denial with its approval_denied signal is one thing).
  const rank = (r: Reason) => (r.severity === "hard" ? 2 : r.severity === "info" ? 1 : 0);
  const all = incidents.flatMap((i) => {
    const said = Math.max(0, ...i.reasons.filter((r) => r.type === "signal").map(rank));
    return i.reasons.filter((r) => r.type !== "decision" || rank(r) > said);
  });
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

/** The lane a block is drawn in: its edge's, except that the wrapper's record of
 * an edge stopping is drawn in that edge's lane, right after its last block. In
 * a group a lane is "<agent> · <edge>", and the agent part is kept. */
export function laneOf(b: Block): string {
  const stopped = b.kind === "edge_stopped" && typeof b.body?.edge === "string" ? b.body.edge : null;
  return stopped && b.edge.endsWith("wrapper") ? b.edge.slice(0, -"wrapper".length) + stopped : b.edge;
}

/** How a process ended, in words: "exit 3" or "killed by SIGTERM". */
export function howEnded(body: Record<string, unknown> | undefined): string | null {
  if (typeof body?.exit_signal === "string") return `killed by ${body.exit_signal}`;
  if (typeof body?.exit_code === "number") return `exit ${body.exit_code}`;
  return null;
}

/** Why a failed run whose agent was a process gives no exit: the agent never
 * ran (an edge stopped while starting, or its command could not start). Only
 * the wrapper that started an agent process (run_start names its command)
 * gives the agent's exit; the blocks are read in the same wrapper's lane. */
function neverRan(end: Block, run: readonly Block[] | undefined): string | null {
  if (!run || end.body?.outcome !== "failed") return null;
  const mine = run.filter((b) => b.edge === end.edge);
  if (!mine.some((b) => b.kind === "run_start" && b.body?.command !== undefined)) return null;
  const stopped = mine.filter((b) => b.kind === "edge_stopped").map((b) => String(b.body?.edge));
  return `the agent never ran${stopped.length ? `: ${stopped.join(", ")} stopped while starting` : ""}`;
}

/** A block that says something failed or ended badly: drawn with a red border. */
export function failedBlock(b: Block): boolean {
  const body = b.body ?? {};
  return (b.kind === "tool_result" && (body.status === "error" || body.status === "unknown"))
    || (b.kind === "model_call" && body.error === true)
    || (b.kind === "delegation" && typeof body.child_run !== "string")
    || b.kind === "edge_stopped"
    || ((b.kind === "run_end" || b.kind === "delegation_result") && body.outcome !== "completed");
}

export function laneCompare(a: string, b: string): number {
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
  keep: ReadonlySet<string> = new Set(),
  compare: (a: string, b: string) => number = laneCompare,
  /** Blocks to place after others (a derived cause before its effect): for the
   * columns only, never drawn as links, and dropped if they would contradict
   * the signed order. */
  after: ReadonlyMap<string, readonly string[]> = new Map(),
): { lanes: string[]; nodes: Omit<Node, "signals" | "reasons">[]; links: Link[] } {
  const byDigest = new Map<string, Block>();
  digests.forEach((d, i) => {
    if (!byDigest.has(d)) byDigest.set(d, blocks[i] as Block);
  });
  // A block the run refers to but does not hold gets a placeholder: in the
  // chain's place for a missing prev (after the edge's last block present
  // before it), beside the block naming it for a missing parent.
  const missing = new Map<string, { block: Block; kind: "prev" | "parent"; after: string | null; label: string }>();
  const bySeq = new Map<string, [number, string][]>();
  for (const [d, b] of byDigest) bySeq.set(b.edge, [...(bySeq.get(b.edge) ?? []), [b.seq, d]]);
  for (const list of bySeq.values()) list.sort((x, y) => x[0] - y[0]);
  for (const [, b] of byDigest) {
    if (b.prev && !byDigest.has(b.prev) && !missing.has(b.prev)) {
      const earlier = (bySeq.get(b.edge) ?? []).filter(([seq]) => seq < b.seq).at(-1);
      const count = b.seq - (earlier ? earlier[0] + 1 : 0);
      missing.set(b.prev, {
        block: { edge: b.edge, seq: b.seq - 0.5, kind: "missing", prev: null, parents: [], t: { observed_at: 0 }, body: {} },
        kind: "prev",
        after: earlier?.[1] ?? null,
        label: count > 0 ? `${count} block${count === 1 ? "" : "s"} missing from ${b.edge}` : "its previous block is not in the run",
      });
    }
    for (const p of b.parents ?? []) {
      if (!byDigest.has(p) && !missing.has(p)) {
        missing.set(p, {
          block: { edge: b.edge, seq: b.seq - 0.5, kind: "missing", prev: null, parents: [], t: { observed_at: 0 }, body: {} },
          kind: "parent", after: null, label: "",
        });
      }
    }
  }
  const all = new Map<string, Block>([...byDigest, ...[...missing].map(([d, m]) => [d, m.block] as const)]);
  const visible = (d: string) => missing.has(d) || keep.has(d) || !hide.has((all.get(d) as Block).kind);
  const outgoing = (d: string): [string, Link["type"]][] => {
    const gap = missing.get(d);
    if (gap) return gap.after ? [[gap.after, "gap"]] : [];
    const b = all.get(d) as Block;
    const out: [string, Link["type"]][] = [];
    if (b.prev && b.prev !== d && all.has(b.prev)) out.push([b.prev, "chain"]);
    for (const p of b.parents ?? []) if (all.has(p) && p !== d) out.push([p, "parent"]);
    return out;
  };
  const soft = (d: string) => (after.get(d) ?? []).filter((t) => all.has(t) && t !== d);
  // Order every block so a block comes after all it links to (Kahn's algorithm,
  // iterative: a chain can be 100,000 blocks long), and after what it is placed
  // after, unless that contradicts the signed links (then without it).
  const sort = (withSoft: boolean) => {
    const waiting = new Map<string, number>();
    const dependents = new Map<string, string[]>();
    for (const d of all.keys()) {
      const out = [...outgoing(d).map(([to]) => to), ...(withSoft ? soft(d) : [])];
      waiting.set(d, out.length);
      for (const to of out) {
        const list = dependents.get(to);
        if (list) list.push(d);
        else dependents.set(to, [d]);
      }
    }
    const sorted: string[] = [];
    const ready = [...all.keys()].filter((d) => waiting.get(d) === 0);
    while (ready.length) {
      const d = ready.pop() as string;
      sorted.push(d);
      for (const next of dependents.get(d) ?? []) {
        const left = (waiting.get(next) as number) - 1;
        waiting.set(next, left);
        if (left === 0) ready.push(next);
      }
    }
    return { sorted, dependents };
  };
  let { sorted: order, dependents } = sort(after.size > 0);
  const useSoft = after.size > 0 && order.length === all.size;
  if (after.size > 0 && !useSoft) ({ sorted: order, dependents } = sort(false));
  const placed = new Set(order);
  for (const d of all.keys()) if (!placed.has(d)) order.push(d); // only a malformed run
  // Links between visible blocks, passing through hidden ones.
  const reach = new Map<string, [string, Link["type"]][]>();
  const rank = new Map<string, number>();
  const links: Link[] = [];
  for (const d of order) {
    const targets = new Map<string, Link["type"]>();
    for (const [to, type] of outgoing(d)) {
      const through = visible(to) ? [[to, type] as [string, Link["type"]]] : (reach.get(to) ?? []);
      for (const [t, ty] of through) {
        const kind = type === "gap" ? "gap" : type === "parent" || ty === "parent" ? "parent" : "chain";
        if (targets.get(t) !== "chain") targets.set(t, kind);
      }
    }
    const list = [...targets];
    reach.set(d, list);
    if (!visible(d)) continue;
    const placedAfter = useSoft ? soft(d).map((t) => rank.get(t) ?? -1) : [];
    rank.set(d, Math.max(-1, ...list.map(([t]) => rank.get(t) ?? -1), ...placedAfter) + 1);
    const gap = missing.get(d);
    for (const [t, type] of list) {
      links.push(type === "gap" ? { from: t, to: d, type, label: gap?.label, severity: "failure" } : { from: t, to: d, type });
    }
  }
  // A missing parent sits just before the first block that names it.
  for (const [d, m] of missing) {
    if (m.kind !== "parent") continue;
    const children = (dependents.get(d) ?? []).map((c) => rank.get(c) ?? 1);
    rank.set(d, Math.max(0, Math.min(...children) - 1));
  }
  const lanes = [...new Set([...byDigest.values()].map(laneOf))].sort(compare);
  // The list order: a topological order of the drawn links, so no step comes
  // before a block it is linked to; among the steps free to come next, the
  // earliest on its edge's clock goes first (then lane, seq, input order). The
  // ranks (the graph's columns) never use a clock.
  const given = new Map([...all.keys()].map((d, i) => [d, i]));
  const placed2 = order.filter((d) => visible(d)).map((d) => {
    const block = all.get(d) as Block;
    const node = { digest: d, block, lane: lanes.indexOf(laneOf(block)), rank: rank.get(d) ?? 0 };
    const m = missing.get(d);
    return m ? { ...node, missing: m.kind } : node;
  });
  const into = new Map<string, number>(placed2.map((n) => [n.digest, 0]));
  const next = new Map<string, string[]>();
  for (const l of links) {
    if (!into.has(l.from) || !into.has(l.to)) continue;
    into.set(l.to, (into.get(l.to) as number) + 1);
    const list = next.get(l.from);
    if (list) list.push(l.to);
    else next.set(l.from, [l.to]);
  }
  const node = new Map(placed2.map((n) => [n.digest, n]));
  // A placeholder has no clock of its own: it sorts just before what names it.
  const at = (d: string): number => {
    const b = (node.get(d) as { block: Block }).block;
    if (b.kind !== "missing") return typeof b.t?.observed_at === "number" ? b.t.observed_at : 0;
    const after = (next.get(d) ?? []).map((c) => (node.get(c) as { block: Block }).block.t?.observed_at ?? 0);
    return (after.length ? Math.min(...after) : 0) - 0.5;
  };
  const key = (d: string) => {
    const n = node.get(d) as { lane: number; block: Block };
    return [at(d), n.lane, n.block.seq, given.get(d) as number];
  };
  const before = (a: string, b: string) => {
    const x = key(a);
    const y = key(b);
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return (x[i] as number) < (y[i] as number);
    return false;
  };
  const heap: string[] = [];
  const push = (d: string) => {
    heap.push(d);
    for (let i = heap.length - 1; i > 0;) {
      const p = (i - 1) >> 1;
      if (!before(heap[i] as string, heap[p] as string)) break;
      [heap[i], heap[p]] = [heap[p] as string, heap[i] as string];
      i = p;
    }
  };
  const pop = (): string => {
    const top = heap[0] as string;
    const last = heap.pop() as string;
    if (heap.length) {
      heap[0] = last;
      for (let i = 0; ;) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < heap.length && before(heap[l] as string, heap[m] as string)) m = l;
        if (r < heap.length && before(heap[r] as string, heap[m] as string)) m = r;
        if (m === i) break;
        [heap[i], heap[m]] = [heap[m] as string, heap[i] as string];
        i = m;
      }
    }
    return top;
  };
  for (const [d, n] of into) if (n === 0) push(d);
  const listed: string[] = [];
  while (heap.length) {
    const d = pop();
    listed.push(d);
    for (const c of next.get(d) ?? []) {
      const left = (into.get(c) as number) - 1;
      into.set(c, left);
      if (left === 0) push(c);
    }
  }
  const done = new Set(listed);
  for (const n of placed2) if (!done.has(n.digest)) listed.push(n.digest); // only a malformed run
  const nodes = listed.map((d) => node.get(d) as (typeof placed2)[number]);
  return { lanes, nodes, links };
}

/**
 * Where the record goes quiet, from the signal facts: a missed heartbeat runs
 * from the edge's block before the gap to the block after it (or, for an edge
 * silent at the end, from its last block to run_end); a silence from the block
 * before to the block after.
 */
export function quietGaps(report: RunReport | null, digests: string[], blocks: Block[]): Link[] {
  const at = new Map(digests.map((d, i) => [d, blocks[i] as Block]));
  const last = new Map<string, [number, string]>();
  for (const [d, b] of at) if (!last.has(b.edge) || b.seq > (last.get(b.edge) as [number, string])[0]) last.set(b.edge, [b.seq, d]);
  const seconds = (ms: unknown) => (typeof ms === "number" ? `${Math.round(ms / 1000)} s` : "a while");
  const gaps: Link[] = [];
  // Edges the wrapper saw stop: their stop marker says why they went quiet.
  const stopped = new Set([...at.values()].filter((b) => b.kind === "edge_stopped" && b.edge === "wrapper")
    .map((b) => String(b.body?.edge)));
  for (const s of (report?.signals ?? []) as Signal[]) {
    const to = s.block;
    const block = typeof to === "string" ? at.get(to) : undefined;
    if (!block || typeof to !== "string") continue;
    if (s.signal === "heartbeat_missed") {
      const edge = typeof s.edge === "string" ? s.edge : block.edge;
      const atEnd = edge !== block.edge;
      if (atEnd && stopped.has(edge)) continue;
      const from = atEnd ? last.get(edge)?.[1] : block.prev;
      if (from && at.has(from)) {
        gaps.push({ from, to, type: "gap", severity: "hard", label: atEnd
          ? `${edge} went silent for ${seconds(s.gap_ms)} before the end: crashed or hung (no last heartbeat)`
          : `no heartbeat from ${edge} for ${seconds(s.gap_ms)}` });
      }
    } else if (s.signal === "silence" && typeof s.after === "string" && at.has(s.after)) {
      gaps.push({ from: s.after, to, type: "gap", severity: "info", label: `silence for ${seconds(s.gap_ms)}` });
    }
  }
  // Where a missed heartbeat and a silence span the same two blocks, the missed
  // heartbeat says more; drawing both would put one label over the other.
  const hard = new Set(gaps.filter((g) => g.severity === "hard").map((g) => `${g.from}>${g.to}`));
  return gaps.filter((g) => g.severity === "hard" || !hard.has(`${g.from}>${g.to}`));
}

/** A tool name as the model and as cMCP spell it, compared. MCP clients prefix
 * a tool with their own name for its server, which the record does not hold
 * ("mcp__cmcp__weather_current" in Claude Code, "cmcp_weather_current" in
 * OpenCode), so with dots read as underscores the requested name must equal
 * cMCP's name or end in "_" followed by it. */
export function sameTool(requested: string, called: string): boolean {
  const plain = (name: string) => name.replaceAll(".", "_");
  const asked = plain(requested);
  const tool = plain(called);
  return asked === tool || asked.endsWith(`_${tool}`);
}

/**
 * Which model call asked for each tool call, derived: the model call's
 * requested arguments and the tool call's arguments have the same keyed
 * commitment (so they are identical) and the tool names correspond. When the
 * same arguments are asked for more than once, the k-th request is paired with
 * the k-th call, each in its own edge's signed chain order.
 */
export function askedBy(digests: string[], blocks: Block[]): Map<string, string> {
  const requests: { digest: string; tool: string; args: string }[] = [];
  const calls: { digest: string; tool: string; args: string }[] = [];
  const order = blocks.map((b, i) => [b, digests[i] as string] as const)
    .sort(([a], [b]) => a.seq - b.seq);
  for (const [b, d] of order) {
    if (b.kind === "model_call" && Array.isArray(b.body?.requested_tools)) {
      for (const t of b.body.requested_tools as { tool?: unknown; args?: unknown }[]) {
        if (typeof t.tool === "string" && typeof t.args === "string") requests.push({ digest: d, tool: t.tool, args: t.args });
      }
    } else if ((b.kind === "tool_call" || b.kind === "policy_decision")
               && typeof b.body?.tool === "string" && typeof b.body?.args === "string") {
      calls.push({ digest: d, tool: b.body.tool, args: b.body.args });
    }
  }
  const pairs = new Map<string, string>();
  const used = new Set<number>();
  for (const call of calls) {
    const i = requests.findIndex((r, j) => !used.has(j) && r.args === call.args && sameTool(r.tool, call.tool));
    if (i >= 0) {
      used.add(i);
      pairs.set(call.digest, (requests[i] as { digest: string }).digest);
    }
  }
  return pairs;
}

/**
 * What flows between blocks beyond each edge's own order, each link saying what
 * it rests on. Derived (dashed) links rest on equal commitments: every edge of a
 * run commits under the run's one key, so equal content gives equal commitments
 * (behavior-trace RFC, "Equal commitments"). Signed ones rest on a block's body.
 */
export function flows(digests: string[], blocks: Block[]): Link[] {
  const out: Link[] = [];
  for (const [call, model] of askedBy(digests, blocks)) {
    out.push({ from: model, to: call, type: "derived", label: "asked for" });
  }
  const results = new Map<string, string[]>();
  const calls = new Map<string, string[]>();
  blocks.forEach((b, i) => {
    const d = digests[i] as string;
    if (b.kind === "tool_result" && typeof b.body?.result === "string") {
      results.set(b.body.result, [...(results.get(b.body.result) ?? []), d]);
    }
    if (b.kind === "tool_call" && typeof b.body?.args === "string") {
      calls.set(b.body.args, [...(calls.get(b.body.args) ?? []), d]);
    }
  });
  blocks.forEach((b, i) => {
    const d = digests[i] as string;
    if (b.kind === "model_call" && Array.isArray(b.body?.returned)) {
      for (const r of new Set(b.body.returned as unknown[])) {
        for (const from of results.get(String(r)) ?? []) {
          out.push({ from, to: d, type: "derived", label: "handed back to the model" });
        }
      }
    }
    if (b.kind === "delegation" && typeof b.body?.args === "string") {
      for (const from of calls.get(b.body.args) ?? []) {
        out.push({ from, to: d, type: "derived", label: "hands to another agent" });
      }
    }
    if (b.kind === "delegation_result" && typeof b.body?.result === "string") {
      for (const to of results.get(b.body.result) ?? []) {
        out.push({ from: d, to, type: "derived", label: "answer returned" });
      }
    }
    // A hand-off with no recorded result whose agent.delegate call came back as
    // an error: the delegating agent got no answer (a host that stopped answering,
    // a child that never ended). The call's result says why, with Details on.
    if (b.kind === "delegation" && typeof b.body?.args === "string" && typeof b.body?.child_run === "string"
        && !blocks.some((r) => r.kind === "delegation_result" && r.body?.child_run === b.body?.child_run)) {
      for (const call of calls.get(b.body.args) ?? []) {
        const failed = blocks.findIndex((r) => r.kind === "tool_result" && r.body?.status === "error"
          && (r.parents ?? []).includes(call));
        if (failed >= 0) out.push({ from: d, to: digests[failed] as string, type: "derived", label: NO_ANSWER });
      }
    }
    if (b.kind === "approval" && typeof b.body?.approves === "string" && digests.includes(b.body.approves)) {
      out.push({ from: b.body.approves, to: d, type: "parent", via: "body", label: String(b.body.decision ?? "approval") });
    }
  });
  return out;
}

/** Derived flows as placement: each effect after its cause. */
export function causes(links: Link[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const l of links) if (l.type === "derived") out.set(l.to, [...(out.get(l.to) ?? []), l.from]);
  return out;
}

/** The line from a hand-off that got no answer to the failed call it served. */
export const NO_ANSWER = "no answer: the hand-off call failed";

/** Signed links say what they are where the kinds they join tell it. */
export function labelled(links: Link[], blockOf: (digest: string) => Block | undefined): Link[] {
  return links.map((l) => {
    if (l.label || (l.type !== "chain" && l.type !== "parent")) return l;
    const [from, to] = [blockOf(l.from)?.kind, blockOf(l.to)?.kind];
    if (from === "tool_call" && to === "tool_result") return { ...l, label: "result" };
    if (from === "delegation" && to === "delegation_result") return { ...l, label: "outcome" };
    if (from === "policy_decision" || to === "policy_decision") return { ...l, label: "decision" };
    if (to === "edge_stopped" && l.type === "parent") return { ...l, label: "stopped here" };
    return l;
  });
}

export interface EdgeTrust {
  edge: string;
  /** What the edge stated about its attestation, in order, without repeats;
   * empty when it stated nothing. */
  attestation: string[];
  devMode: boolean;
}

export interface Trust {
  tier: string;
  edges: EdgeTrust[];
  /** No edge claims more than "none" or "software-only", or one stated nothing. */
  notAttested: boolean;
}

const SOFTWARE = new Set(["none", "software-only"]);

/** What each edge said, in signed blocks, about what protected it: the
 * wrapper in run_start, every other edge in its heartbeats (each labelled
 * "asserted"). Nothing is inferred: an edge that said nothing "did not state". */
export function trustOf(contract: unknown, blocks: Block[]): Trust {
  const edges = new Map<string, EdgeTrust>();
  const pinned = coverageOf(contract, blocks).pinned;
  for (const e of [...pinned, ...blocks.map((b) => b.edge)]) {
    if (!edges.has(e)) edges.set(e, { edge: e, attestation: [], devMode: false });
  }
  for (const b of [...blocks].sort((x, y) => x.seq - y.seq)) {
    if (b.kind !== "heartbeat" && b.kind !== "run_start") continue;
    const ext = (b.body as { ext?: Record<string, unknown> }).ext;
    if (!ext || typeof ext.attestation !== "string") continue;
    const e = edges.get(b.edge) as EdgeTrust;
    if (!e.attestation.includes(ext.attestation)) e.attestation.push(ext.attestation);
    if (ext.dev_mode === true) e.devMode = true;
  }
  const list = [...edges.values()].sort((a, b) => laneCompare(a.edge, b.edge));
  return {
    tier: coverageOf(contract, blocks).tier,
    edges: list,
    notAttested: list.some((e) => e.attestation.length === 0 || e.attestation.some((a) => SOFTWARE.has(a))),
  };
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
    trust: trustOf(run.contract, blocks),
    contractFacts: await contractFacts(run.contract),
    open: !blocks.some((b) => b.kind === "run_end"),
    scan: await scanContractedRun(run.blocks, run.contract).then(
      (s) => s as Scan, () => null),
    tpm: run.attestation == null ? null
      : await verifyAttestation(run.attestation, run.contract as Record<string, unknown>, TPM_ROOTS)
        .catch(() => ({ classification: "rejected", codes: ["schema_invalid"], enrolled_by: null,
                        boot_state_changed: false }) as AttestationResult),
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
  // Blocks with incidents, and the ends of each gap, are drawn even when their
  // kind is hidden: a missed heartbeat is often found on a heartbeat.
  const gaps = quietGaps(verified.report, verified.digests, verified.blocks);
  const keep = new Set([...verified.incidents.flatMap((i) => (i.block ? [i.block] : [])),
                        ...gaps.flatMap((g) => [g.from, g.to])]);
  const flowing = flows(verified.digests, verified.blocks);
  const { lanes, nodes, links } = layout(verified.digests, verified.blocks, hide, keep, laneCompare,
                                         causes(flowing));
  const byDigest = new Map(verified.digests.map((d, i) => [d, verified.blocks[i] as Block]));
  const reasons = new Map(verified.incidents.flatMap((i) => (i.block ? [[i.block, i.reasons] as const] : [])));
  const signals = ((verified.report?.signals ?? []) as Signal[]).filter((s) => typeof s.block === "string");
  return {
    ...verified,
    lanes,
    nodes: nodes.map((n) => ({ ...n, signals: signals.filter((s) => s.block === n.digest),
                                reasons: reasons.get(n.digest) ?? [] })),
    links: [...labelled(links, (d) => byDigest.get(d)), ...gaps, ...flowing],
  };
}

export async function analyse(run: RunData, hide: ReadonlySet<string> = new Set()): Promise<Analysis> {
  return view(await verify(run), hide);
}

/** The export format: the whole run, so whoever opens it re-verifies it and
 * recomputes the incident list. Nothing in it needs trusting but the blocks'
 * own signatures and the keys the contract pins. */
export const EXPORT_FORMAT = "agentrust-incidents/experimental-v1";

export function exportIncidents(run: RunData, verified: Verified,
                                more: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    export: EXPORT_FORMAT,
    ruleset: SIGNAL_RULESET,
    run: run.name,
    contract: run.contract,
    blocks: run.blocks,
    report: verified.report,
    incidents: verified.incidents,
    ...more,
  };
}

/** Where an exported page carries its evidence (evidencePage). */
export const EVIDENCE_ID = "agentrust-evidence";

/** This dashboard's page (*html*, its single self-contained file) with *evidence*
 * (an incident export) inside: opened from disk, it shows that run and verifies
 * it again in the browser that opens it, with no service. */
export function evidencePage(html: string, evidence: Record<string, unknown>, title: string): string {
  const end = html.lastIndexOf("</body>");
  if (end < 0) throw new Error("the page has no body to carry the run");
  // "<" written as \u003c, so nothing in the run can close the script element.
  const data = JSON.stringify(evidence).replace(/</g, "\\u003c");
  const safe = title.replace(/[<>&"]/g, " ");
  const titled = html.replace(/<title>[^<]*<\/title>/, `<title>${safe} · AgenTrust evidence</title>`);
  const at = titled.lastIndexOf("</body>");
  return `${titled.slice(0, at)}<script type="application/json" id="${EVIDENCE_ID}">${data}</script>\n${titled.slice(at)}`;
}

/** The evidence an exported page carries, if this page is one. */
export function embeddedEvidence(doc: Document): { name: string; value: unknown } | null {
  const element = doc.getElementById(EVIDENCE_ID);
  if (!element?.textContent) return null;
  const value = JSON.parse(element.textContent) as { run?: unknown };
  return { name: typeof value.run === "string" ? value.run : "exported run", value };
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

/** One line for a block, in the step list. *run*, the blocks around it, lets
 * a run's end say why it failed when the agent never ran. */
export function describe(block: Block, run?: readonly Block[]): string {
  const body = block.body ?? {};
  const str = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));
  switch (block.kind) {
    case "run_start":
      return (body.parent ? "run started, delegated by another run" : "run started")
        + (body.watch ? ", watched on this machine" : "");
    case "activity":
      return batchSummary(body);
    case "run_end": {
      const how = howEnded(body) ?? neverRan(block, run);
      return `run ended: ${str(body.outcome)}${how ? ` (${how})` : ""}`;
    }
    case "edge_stopped": {
      const how = howEnded(body);
      return `${str(body.edge)} stopped on its own${how ? `: ${how}` : ""}`;
    }
    case "model_call": {
      const asked = Array.isArray(body.requested_tools)
        ? body.requested_tools.map((t) => str((t as Record<string, unknown>)?.tool))
        : [];
      const error = body.error !== true ? ""
        : typeof body.status === "number" && body.status >= 400 ? `: error (HTTP ${body.status})` : ": error in its reply";
      if (typeof body.explores === "string") {
        return `asks model ${str(body.model)} for other ways, after the denial${error}`;
      }
      // The gateway's own call: after a denial, or a chosen way (its links show which).
      const going = typeof body.continues === "string" ? "goes on after the person's answer: " : "";
      return `${going}model ${str(body.model)}${error}${asked.length ? `, asks for ${asked.join(", ")}` : ""}`;
    }
    case "tool_call":
      return `${str(body.tool)}: ${str(body.decision)}`;
    case "tool_result":
      return body.status === "unknown"
        ? "result unknown: the reply was lost, it may have taken effect"
        : `result: ${str(body.status)}`;
    case "policy_decision":
      return `${str(body.tool)}: ${str(body.decision)}`;
    case "approval": {
      if (body.approver === "controls") {
        return `refused by your controls: ${typeof body.tool === "string" ? body.tool : "an action"} (rule ${String(body.rule)})`;
      }
      const who = body.approver === "timeout" ? "no answer in time" : body.approver === "shutdown" ? "run ended first"
        : body.approver === "remembered" ? "allowed again" : "person";
      const what = typeof body.tool === "string" ? body.tool : "an action";
      const said = body.decision === "approved" ? "approved" : body.explore === true ? "denied, exploring other ways"
        : "denied";
      const handed = body.handover === "all" ? ", handing over all of the approvals"
        : body.handover === "selected" ? ", handing over a selection of the approvals"
        : body.handover === "none" ? ", handing over none of the approvals" : "";
      return `${said}: ${what} (${who})${handed}`;
    }
    case "alternatives": {
      const n = Array.isArray(body.paths) ? body.paths.length : 0;
      return `${n} other way${n === 1 ? "" : "s"} proposed`;
    }
    case "path_choice": {
      const who = body.approver === "timeout" ? "no answer in time" : body.approver === "shutdown" ? "run ended first"
        : "person";
      return body.decision === "chosen" ? `way ${str(body.index)} chosen (${who})` : `no way chosen (${who})`;
    }
    case "delegation": {
      const handed = body.handover === "all" ? ", with all of the approvals"
        : body.handover === "selected" ? ", with a selection of the approvals"
        : body.handover === "none" ? ", with none of the approvals" : "";
      const to = typeof body.agent === "string" ? body.agent : "another run";
      return body.child_run ? `handed a task to ${to}${handed}` : "hand-off refused: no run started";
    }
    case "authority":
      return authorityLabel(body);
    case "rule":
      return ruleLabel(body);
    case "input":
      return inputLabel(body);
    case "secret":
      return secretLabel(body);
    case "delegation_result":
      return `delegated run ended: ${str(body.outcome)}`;
    case "heartbeat":
      return "heartbeat";
    case "missing":
      return "a block the run refers to, not in it";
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

/** The dashboard machine's clock when the run list was sent, and when (on
 * the page's own monotonic clock) it arrived. */
export interface ServerClock {
  server: number;
  at: number;
}

/**
 * How long a run with no end has had no block written, when that is longer
 * than a missed heartbeat. Only facts go in: when the files were last written
 * and the server's time, both on the dashboard machine's clock, plus the time
 * since then on the page's monotonic clock. It says nothing was written, never
 * why: a stopped process, a sleeping machine and a stalled disk look the same.
 */
export function quietFor(
  run: { finished: boolean; written_at?: number | null; silent_after?: number | null },
  clock: ServerClock | null,
  now: number,
): { seconds: number; after: number } | null {
  if (run.finished || clock === null || typeof run.written_at !== "number" || typeof run.silent_after !== "number") return null;
  const seconds = clock.server - run.written_at + (now - clock.at) / 1000;
  return seconds > run.silent_after ? { seconds, after: run.silent_after } : null;
}

/** A quiet run, and what the dashboard machine could tell of the process
 * recording it: "gone" (it has exited), "held" (its record is still locked),
 * "unknown" (that cannot be told for certain there). */
export interface Quiet {
  seconds: number;
  after: number;
  process: "gone" | "held" | "unknown" | null;
}

/** What is known about a quiet run, in a few words and in full. */
export function quietWords(q: Quiet): { short: string; title: string; detail: string } {
  const silent = `Nothing was recorded for ${span(q.seconds)} (a heartbeat is missed after ${span(q.after)}).`;
  if (q.process === "gone") {
    return {
      short: "no end, process exited",
      title: "Truncated: no end, and its process has exited",
      detail: `The process recording this run held a lock on its record until it ended. The lock is free and no ` +
        `end was written, so none ever will be. ${silent} Checked on this machine's local disk.`,
    };
  }
  const why = q.process === "held"
    ? "Its record is still locked, as the process recording it does while it runs: it may be paused, waiting or stuck."
    : "Whether the process recording it is still running cannot be told here: its record is not on this " +
      "machine's local disk, or its files were changed after they were written.";
  return { short: `no end, quiet ${span(q.seconds)}`, title: `No end yet: nothing recorded for ${span(q.seconds)}`,
           detail: `${silent} ${why}` };
}

/** A length of time in whole seconds, minutes or hours, rounded down. */
export function span(seconds: number): string {
  if (seconds < 120) return `${Math.floor(seconds)}\u00a0s`;
  if (seconds < 7200) return `${Math.floor(seconds / 60)}\u00a0min`;
  return `${Math.floor(seconds / 3600)}\u00a0h`;
}


/** A change to what the agent may do, as its step reads. */
/** A rule a person added during the run, in a few words. */
/** A person's answer to what a tool asked for during a call (an input block). */
export function inputLabel(body: Record<string, unknown>): string {
  if (body.action === "accept") return "you answered the tool's question";
  if (body.action === "decline") return "you declined the tool's question";
  return body.by === "timeout" ? "no one answered the tool's question in time"
    : "the tool's question was not put to you";
}

export function ruleLabel(body: Record<string, unknown>, text?: string): string {
  const restrict = body.restrict as { kind?: unknown; pattern?: unknown } | undefined;
  if (restrict) {
    const what = typeof restrict.pattern === "string" ? restrict.pattern : text ?? "(its pattern is committed)";
    return `you added a rule: restrict ${String(restrict.kind)} ${what}`;
  }
  return text ? `you told the agent: ${text}` : "you told the agent something (its text is committed)";
}

export function authorityLabel(body: Record<string, unknown>): string {
  const what: Record<string, string> = {
    model: "model", tool: "tool", agent: "hand-offs to", exception: "running without asking:",
    allowance: "an allowance for the run",
  };
  const kind = String(body.kind);
  const named = kind === "allowance" ? (what[kind] ?? kind) : `${what[kind] ?? kind} ${String(body.name)}`;
  const said: Record<string, string> = {
    revoke: "revoked", restore: "restored", allow_once: "allowed once", keep: "kept revoked",
  };
  const who = body.by === "timeout" ? "no answer in time" : body.by === "shutdown" ? "the use was gone"
    : "person";
  return `${said[String(body.change)] ?? String(body.change)}: ${named} (${who})`;
}

/** A secret the model gateway found, in words (the kinds only: never a value). */
export function secretLabel(body: Record<string, unknown>): string {
  const kinds = Array.isArray(body.kinds) ? body.kinds.map(String) : [];
  const where = body.in === "response" ? "the model's reply" : "a request to the model";
  if (typeof body.honeytoken === "string") {
    return `honeytoken ${body.honeytoken} in ${where}: the run was stopped`;
  }
  const what = secretWords(kinds.length ? kinds : ["a secret"]);
  const who = body.approver === "timeout" ? "no answer in time" : body.approver === "shutdown"
    ? "run ended first" : "person";
  return `${what} in ${where}: ${body.decision === "approved" ? "sent" : "blocked"} (${who})`;
}
