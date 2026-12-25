// The run as a list, top to bottom: what the list view draws, worked out from
// the same analysis the graph draws. Nothing here is new information: each
// item is a block, a link between blocks, a hole in the record, or something
// waiting for a person, as the graph shows them.

import type { Ask, Ways } from "./asks";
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
