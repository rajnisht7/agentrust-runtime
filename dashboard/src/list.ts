// The run as a list, top to bottom: what the list view draws, worked out from
// the same analysis the graph draws. Nothing here is new information: each
// item is a block, a link between blocks, a hole in the record, or something
// waiting for a person, as the graph shows them.

import type { Ask, Ways } from "./asks";
import { batchCalls } from "./machine";
import type { Link, Node, Severity } from "./model";
import { stepRows } from "./RunView";

/** A link into or out of a block, as a line of the graph says it. */
export interface Tie {
  /** The block at the other end. */
  other: string;
  /** The line's words ("result", "asked for", ...), or null for a plain link. */
  label: string | null;
  type: Link["type"];
  via?: Link["via"];
}

export type Item =
  /** Where a part of the run starts: its start, each model call's turn, its end. */
  | { type: "section"; key: string; title: string; agent: string | null }
  | {
      type: "block";
      key: string;
      node: Node;
      /** No signed link orders this block after the one listed before it: they
       * are at the same point in the run, listed by the edges' clocks. */
      parallel: boolean;
      /** Links from earlier blocks into this one, and from it to later ones. */
      into: Tie[];
      out: Tie[];
    }
  /** A hole in the record, just before the block it leads into. */
  | { type: "gap"; key: string; label: string; severity: Severity }
  | { type: "ask"; key: string; ask: Ask }
  | { type: "ways"; key: string; ways: Ways }
  /** What never ran: a denied action, or the ways not chosen. *of* is the block
   * it branches off, chosen when the item is. */
  | { type: "never"; key: string; text: string; title: string; of: string }
  /** A run with no run_end: the record stops here. */
  | { type: "open-end"; key: string };

/** Separates an agent's name from its edge in a group's edge names. */
const AGENT_SEP = " · ";

function agentOf(edge: string): string | null {
  return edge.includes(AGENT_SEP) ? (edge.split(AGENT_SEP)[0] as string) : null;
}

/** A plain link to an edge's previous block, or the faint one from the run's
 * start, says only what the list's order already shows. */
function shown(l: Link, starts: ReadonlySet<string>): boolean {
  if (l.type === "gap") return false;
  if (l.type !== "chain") return true;
  return Boolean(l.label) && !starts.has(l.from);
}

/** The run as list items, in the order of the step list: each block in
 * signed-link order (blocks it leaves unordered by the edges' clocks), each
 * held action after the model call that asked for it, ways to choose from
 * after the ways the model proposed. A turn starts at each model call. */
export function listItems(nodes: readonly Node[], links: readonly Link[], open: boolean,
                          asks: readonly Ask[] = [], ways: readonly Ways[] = []): Item[] {
  const starts = new Set(nodes.filter((n) => n.block.kind === "run_start").map((n) => n.digest));
  const into = new Map<string, Tie[]>();
  const out = new Map<string, Tie[]>();
  const gaps = new Map<string, Link[]>();
  for (const l of links) {
    if (l.type === "gap") {
      gaps.set(l.to, [...(gaps.get(l.to) ?? []), l]);
      continue;
    }
    if (!shown(l, starts)) continue;
    const tie = { label: l.label ?? null, type: l.type, ...(l.via ? { via: l.via } : {}) };
    into.set(l.to, [...(into.get(l.to) ?? []), { other: l.from, ...tie }]);
    out.set(l.from, [...(out.get(l.from) ?? []), { other: l.to, ...tie }]);
  }
  const items: Item[] = [];
  let turn = 0;
  let previous: Node | null = null;
  for (const row of stepRows(nodes, asks, ways)) {
    if ("ask" in row) {
      items.push({ type: "ask", key: `ask:${row.ask.id}`, ask: row.ask });
      continue;
    }
    if ("ways" in row) {
      items.push({ type: "ways", key: `ways:${row.ways.id}`, ways: row.ways });
      continue;
    }
    const n = row.node;
    const kind = n.missing ? null : n.block.kind;
    if (!items.length && kind !== "model_call") {
      items.push({ type: "section", key: "section:start", title: "Start", agent: null });
    }
    if (kind === "model_call") {
      turn += 1;
      items.push({ type: "section", key: `section:${n.digest}`, title: `Turn ${turn}`, agent: agentOf(n.block.edge) });
    } else if (kind === "run_end") {
      items.push({ type: "section", key: `section:${n.digest}`, title: "End", agent: agentOf(n.block.edge) });
    }
    for (const g of gaps.get(n.digest) ?? []) {
      items.push({ type: "gap", key: `gap:${g.from}>${g.to}:${g.label ?? ""}`, label: g.label ?? "a hole in the record",
                   severity: g.severity ?? "info" });
    }
    items.push({
      type: "block", key: n.digest, node: n,
      parallel: previous !== null && previous.rank === n.rank,
      into: into.get(n.digest) ?? [], out: out.get(n.digest) ?? [],
    });
    previous = n;
    const never = neverRun(n, nodes);
    if (never) items.push(never);
  }
  if (open) items.push({ type: "open-end", key: "open-end" });
  return items;
}

/** What never ran from *n*, as the graph draws it: a denied action, from the
 * model call that asked for it; the ways not chosen, once one was chosen. */
function neverRun(n: Node, nodes: readonly Node[]): Item | null {
  if (n.missing) return null;
  const body = n.block.body ?? {};
  if (n.block.kind === "approval" && body.decision === "rejected" && typeof body.approves === "string") {
    const what = `${String(body.tool ?? "an action")} (denied)`;
    return { type: "never", key: `never:${n.digest}`, of: n.digest, text: what,
             title: `Never run: ${what}. The person denied it, so the agent never received it.` };
  }
  if (n.block.kind === "alternatives" && Array.isArray(body.paths)) {
    const choice = nodes.find((m) => !m.missing && m.block.kind === "path_choice" && m.block.body?.alternatives === n.digest);
    if (!choice) return null; // still waiting: listed as the ways to choose from
    const chosen = choice.block.body?.decision === "chosen" ? choice.block.body.index : null;
    const left = (body.paths as { tools?: unknown }[]).map((w, i) => [i, w] as const).filter(([i]) => i !== chosen);
    if (!left.length) return null;
    const tools = left.map(([i, w]) => `way ${i}: ${Array.isArray(w.tools) && w.tools.length ? w.tools.join(", ") : "no tools"}`);
    return { type: "never", key: `never:${n.digest}`, of: n.digest, text: left.map(([i]) => `way ${i}`).join(" · "),
             title: `Never run, not chosen: ${tools.join("; ")}` };
  }
  return null;
}

// ── Turns, filters and time, for the list view ──────────────────────────────

/** What a step is about, for its icon, its colour and the filters. */
export type Category = "model" | "tool" | "approval" | "handoff" | "machine" | "run" | "other";

const CATEGORY: Record<string, Category> = {
  model_call: "model", alternatives: "model", path_choice: "model",
  tool_call: "tool", tool_result: "tool", policy_decision: "tool",
  approval: "approval", authority: "approval", rule: "approval", input: "approval",
  delegation: "handoff", delegation_result: "handoff",
  activity: "machine",
  run_start: "run", run_end: "run", edge_stopped: "run", heartbeat: "run",
};

export function categoryOf(kind: string): Category {
  return CATEGORY[kind] ?? "other";
}

/** A part of the run: its start, one turn from each model call, its end. */
export interface Turn {
  key: string;
  title: string;
  agent: string | null;
  /** The model the turn's call went to, if it names one. */
  model: string | null;
  items: Item[];
  /** The first and last time a block of the turn was observed (ms), if any. */
  start: number | null;
  end: number | null;
  counts: { steps: number; tools: number; denied: number; problems: number; signals: number; waiting: number };
}

/** A step that is a problem: a hard signal or a decision on it, a failure, a
 * hole, a missing block, or a run that stops without its end. An info signal
 * (such as a first use of a tool) is not: it is listed as a signal. */
export function isProblem(item: Item, failed: (n: Node) => boolean): boolean {
  if (item.type === "gap" || item.type === "open-end") return true;
  if (item.type !== "block") return false;
  return Boolean(item.node.missing) || failed(item.node) || item.node.reasons.some((r) => r.severity !== "info");
}

/** A step with any signal or decision on it, as the incident list has it. */
export function isFlagged(item: Item): boolean {
  return item.type === "block" && !item.node.missing && item.node.reasons.length > 0;
}

function denied(n: Node): boolean {
  const b = n.block.body ?? {};
  return (n.block.kind === "approval" && b.decision === "rejected")
    || (n.block.kind === "tool_call" && b.decision === "deny")
    || (n.block.kind === "policy_decision" && b.decision === "deny");
}

/** The list's items as turns, each with what a reader wants first about it. */
export function turnsOf(items: readonly Item[], failed: (n: Node) => boolean): Turn[] {
  const turns: Turn[] = [];
  for (const item of items) {
    if (item.type === "section" || !turns.length) {
      const head = item.type === "section" ? item : { key: "section:start", title: "Start", agent: null };
      turns.push({ key: head.key, title: head.title, agent: head.agent, model: null, items: [], start: null, end: null,
                   counts: { steps: 0, tools: 0, denied: 0, problems: 0, signals: 0, waiting: 0 } });
      if (item.type === "section") continue;
    }
    const turn = turns[turns.length - 1] as Turn;
    turn.items.push(item);
    if (isProblem(item, failed)) turn.counts.problems += 1;
    else if (isFlagged(item)) turn.counts.signals += 1;
    if (item.type === "ask" || item.type === "ways") turn.counts.waiting += 1;
    if (item.type !== "block" || item.node.missing) continue;
    const n = item.node;
    turn.counts.steps += 1;
    if (n.block.kind === "tool_call") turn.counts.tools += 1;
    if (denied(n)) turn.counts.denied += 1;
    if (n.block.kind === "model_call" && turn.model === null && typeof n.block.body?.model === "string") {
      turn.model = n.block.body.model;
    }
    const at = n.block.t?.observed_at;
    if (typeof at === "number") {
      turn.start = turn.start === null ? at : Math.min(turn.start, at);
      turn.end = turn.end === null ? at : Math.max(turn.end, at);
    }
  }
  return turns;
}

/** The filters of the list view. */
export type Filter = "all" | "problems" | "signals" | "waiting" | "model" | "tool" | "approval" | "handoff" | "machine";

/** Whether *item* is shown under *filter* and the search *query* (matched,
 * without case, against *text*: what the row says). */
export function shows(item: Item, filter: Filter, query: string, text: string,
                      failed: (n: Node) => boolean): boolean {
  if (filter === "problems" && !isProblem(item, failed)) return false;
  if (filter === "signals" && !isFlagged(item) && !isProblem(item, failed)) return false;
  if (filter === "waiting" && item.type !== "ask" && item.type !== "ways") return false;
  if (filter !== "all" && filter !== "problems" && filter !== "signals" && filter !== "waiting") {
    if (item.type !== "block" || item.node.missing || categoryOf(item.node.block.kind) !== filter) return false;
  }
  const q = query.trim().toLowerCase();
  return !q || text.toLowerCase().includes(q);
}

/** *ms* after the run started, as a reader says it (a number never parted from
 * its unit: the spaces are no-break): "+0.4 s", "+12 s",
 * "+3 min 12 s", "+1 h 4 min". */
export function sinceStart(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  if (ms < 10_000) return `+${(ms / 1000).toFixed(1)}\u00a0s`;
  const s = Math.round(ms / 1000);
  if (s < 60) return `+${s}\u00a0s`;
  if (s < 3600) return `+${Math.floor(s / 60)}\u00a0min\u00a0${s % 60}\u00a0s`;
  return `+${Math.floor(s / 3600)}\u00a0h\u00a0${Math.floor((s % 3600) / 60)}\u00a0min`;
}

/** How long something took: "120 ms", "2.3 s", "4 min 3 s". */
export function took(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  if (ms < 1000) return `${Math.round(ms)}\u00a0ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}\u00a0s`;
  const s = Math.round(ms / 1000);
  return `${Math.floor(s / 60)}\u00a0min\u00a0${s % 60}\u00a0s`;
}

/** A signed value as a chip says it: "advisory_deny" as "Advisory deny". */
function words(value: string): string {
  const spaced = value.replaceAll("_", " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/** The outcome a step's chip shows, and its tone; null when it has none. */
export function outcomeOf(n: Node): { text: string; tone: "good" | "bad" | "warn" | "info" } | null {
  const b = n.block.body ?? {};
  switch (n.block.kind) {
    case "tool_call":
    case "policy_decision":
      return b.decision === "allow" ? { text: "Allowed", tone: "good" }
        : b.decision === "deny" ? { text: "Denied", tone: "bad" }
        : typeof b.decision === "string" ? { text: words(b.decision), tone: "warn" } : null;
    case "tool_result":
      return b.status === "ok" ? { text: "OK", tone: "good" } : b.status === "error" ? { text: "Error", tone: "bad" }
        : b.status === "unknown" ? { text: "Unknown", tone: "warn" } : null;
    case "approval":
      if (b.approver === "controls") return { text: "Refused by your rules", tone: "bad" };
      return b.decision === "approved" ? { text: "Approved", tone: "good" }
        : b.decision === "rejected" ? { text: b.approver === "timeout" ? "No answer" : "Denied", tone: "bad" } : null;
    case "model_call":
      return b.error === true ? { text: "Error", tone: "bad" } : null;
    case "path_choice":
      return b.decision === "chosen" ? { text: `Way ${String(b.index)}`, tone: "info" } : { text: "None chosen", tone: "warn" };
    case "delegation":
      return b.child_run ? { text: "Handed off", tone: "info" } : { text: "Refused", tone: "bad" };
    case "run_end":
    case "delegation_result":
      return b.outcome === "completed" ? { text: "Completed", tone: "good" }
        : typeof b.outcome === "string" ? { text: words(b.outcome), tone: "bad" } : null;
    case "edge_stopped":
      return { text: "Stopped", tone: "bad" };
    default:
      return null;
  }
}

/** What a turn draws: an item, or a run of the watch's batches folded into
 * one line (two or more in a row, none with a signal on it). */
export type Unit =
  | { type: "item"; item: Item }
  | { type: "machine"; key: string; items: Item[]; calls: number };

export function unitsOf(items: readonly Item[], fold: boolean): Unit[] {
  const units: Unit[] = [];
  let run: Item[] = [];
  const quiet = (i: Item) => i.type === "block" && !i.node.missing && i.node.block.kind === "activity"
    && i.node.reasons.length === 0;
  const flush = () => {
    if (run.length >= 2) {
      units.push({ type: "machine", key: `machine:${run[0]?.key}`, items: run,
                   calls: run.reduce((n, i) => n + (i.type === "block" ? batchCalls(i.node.block.body) : 0), 0) });
    } else {
      for (const i of run) units.push({ type: "item", item: i });
    }
    run = [];
  };
  for (const item of items) {
    if (fold && quiet(item)) {
      run.push(item);
      continue;
    }
    flush();
    units.push({ type: "item", item });
  }
  flush();
  return units;
}

/** The filters a step list offers, with the words for each. */
export const FILTER_WORD: Record<Filter, string> = {
  all: "all steps", problems: "problems", signals: "with signals", waiting: "needs you", model: "model",
  tool: "tools", approval: "approvals", handoff: "hand-offs", machine: "machine",
};

/** A step row of the Steps tab (a block, an action held, or ways to choose) as
 * the list's item, so the two lists show the same steps under a filter. */
export function stepItem(row: { node: Node } | { ask: unknown } | { ways: unknown }): Item {
  if ("node" in row) return { type: "block", key: row.node.digest, node: row.node } as unknown as Item;
  return ("ask" in row ? { type: "ask", key: "ask", ask: row.ask } : { type: "ways", key: "ways", ways: row.ways }) as unknown as Item;
}
