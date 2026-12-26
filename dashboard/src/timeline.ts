// A run in time: one row per edge (and one for you, while the run waited for
// your answers), each step drawn where the edges' clocks put it. Only model
// calls sign a duration; the rest is read from the record's own links: a tool
// ran from its call to its result, the run waited for you from the model call
// that asked to your answer, a hand-off from the delegation to its result.

import type { Ask, Ways } from "./asks";
import { inputLabel, type Node } from "./model";

export type SpanKind = "model" | "tool" | "wait" | "choose" | "handoff" | "machine" | "point";

export interface Span {
  /** Unique among the spans. */
  key: string;
  /** The block choosing the span selects (or "ask:<id>" for a question still open). */
  select: string;
  lane: string;
  start: number;
  end: number;
  kind: SpanKind;
  label: string;
  /** A few words for inside the bar: the model, the tool, your answer. */
  short: string;
  /** What came of it, when not the usual: refused or denied, or failed (no answer, an error). */
  tone?: "denied" | "failed";
  /** A question still waiting (its end is now). */
  open?: boolean;
  /** The worst reason on its blocks: a hard rule (or record problem), or only info. */
  flagged: "hard" | "info" | null;
}

export interface Timeline {
  spans: Span[];
  lanes: string[];
  start: number;
  end: number;
}

/** The row for the time the run waited for a person. */
export const YOU = "you";
/** Approvers that are not a person answering: their answers take no time of yours. */
const NOT_A_PERSON = new Set(["remembered", "controls"]);

function at(node: Node): number | null {
  const value = node.block.t?.observed_at;
  return typeof value === "number" && !node.missing ? value : null;
}

function flagOf(...nodes: (Node | undefined)[]): Span["flagged"] {
  const reasons = nodes.flatMap((n) => n?.reasons ?? []);
  if (reasons.some((r) => r.severity !== "info")) return "hard";
  return reasons.length ? "info" : null;
}

export function timelineOf(nodes: readonly Node[], asks: readonly Ask[] = [], ways: readonly Ways[] = [],
                           now: number | null = null): Timeline {
  const byDigest = new Map(nodes.map((n) => [n.digest, n]));
  // Each block's children by its parents: a result names its call, an answer what it answers.
  const childOf = new Map<string, Node[]>();
  for (const n of nodes) {
    for (const p of n.block.parents ?? []) childOf.set(p, [...(childOf.get(p) ?? []), n]);
  }
  const ended = (n: Node, kind: string) => (childOf.get(n.digest) ?? []).find((c) => c.block.kind === kind);
  const spans: Span[] = [];
  const merged = new Set<string>(); // results drawn with their calls
  for (const n of nodes) {
    const t = at(n);
    if (t === null || merged.has(n.digest)) continue;
    const body = (n.block.body ?? {}) as Record<string, unknown>;
    const edge = n.block.edge;
    const base = { key: n.digest, select: n.digest, lane: edge, flagged: flagOf(n) };
    switch (n.block.kind) {
      case "model_call": {
        const took = n.block.t?.duration_ms;
        const model = String(body.model ?? "");
        spans.push({ ...base, start: t - (typeof took === "number" ? took : 0), end: t, kind: "model",
                     label: `model ${model}`, short: model.split("/").pop() ?? model });
        break;
      }
      case "tool_call": {
        const result = ended(n, "tool_result");
        const done = result ? at(result) : null;
        if (result) merged.add(result.digest);
        const tool = String(body.tool ?? "");
        const status = result ? String(result.block.body?.status ?? "") : "";
        spans.push({ ...base, start: t, end: done !== null && done >= t ? done : t, kind: "tool",
                     flagged: flagOf(n, result), short: tool,
                     ...(body.decision === "deny" ? { tone: "denied" as const }
                       : status && status !== "ok" ? { tone: "failed" as const } : {}),
                     label: `${tool}: ${String(body.decision ?? "")}${result ? `, ${status}` : ""}` });
        break;
      }
      case "approval": {
        const asked = byDigest.get(String(body.approves ?? ""));
        const from = asked ? at(asked) : null;
        const approver = String(body.approver ?? "");
        const decided = body.decision === "approved" ? "allowed" : "denied";
        if (from !== null && from <= t && !NOT_A_PERSON.has(approver)) {
          spans.push({ ...base, lane: YOU, start: from, end: t, kind: "wait",
                       short: approver === "timeout" ? "no answer" : decided,
                       ...(approver === "timeout" ? { tone: "failed" as const } : decided === "denied" ? { tone: "denied" as const } : {}),
                       label: approver === "timeout" ? `${String(body.tool ?? "")}: no one answered`
                         : `${String(body.tool ?? "")}: ${decided} by ${approver}` });
        } else {
          spans.push({ ...base, start: t, end: t, kind: "point", short: decided,
                       label: `${String(body.tool ?? "")}: ${decided}` });
        }
        break;
      }
      case "path_choice": {
        const listed = byDigest.get(String(body.alternatives ?? ""));
        const from = listed ? at(listed) : null;
        spans.push({ ...base, lane: from !== null && from <= t ? YOU : edge, start: from !== null && from <= t ? from : t,
                     end: t, kind: "choose", short: body.decision === "chosen" ? `way ${String(body.index)}` : "declined",
                     label: body.decision === "chosen" ? `way ${String(body.index)} chosen` : "ways declined" });
        break;
      }
      case "delegation": {
        const result = ended(n, "delegation_result");
        const done = result ? at(result) : null;
        if (result) merged.add(result.digest);
        spans.push({ ...base, start: t, end: done !== null && done >= t ? done : t, kind: "handoff",
                     flagged: flagOf(n, result), short: String(body.agent ?? "agent"),
                     label: `hand-off to ${String(body.agent ?? "another agent")}` });
        break;
      }
      case "activity":
        spans.push({ ...base, start: t, end: t, kind: "machine", label: "on the machine", short: "machine" });
        break;
      case "input":  // your answer to a tool's question: on your row
        spans.push({ ...base, lane: YOU, start: t, end: t, kind: "point", short: "answer",
                     label: inputLabel(body) });
        break;
      case "rule":  // a rule you added: on your row, where you added it
        spans.push({ ...base, lane: YOU, start: t, end: t, kind: "point", short: "rule",
                     label: "restrict" in body ? `you added a rule: restrict ${String((body.restrict as Record<string, unknown>).kind)}`
                       : "you told the agent something" });
        break;
      default:
        spans.push({ ...base, start: t, end: t, kind: "point", label: n.block.kind.replaceAll("_", " "),
                     short: n.block.kind.replaceAll("_", " ") });
    }
  }
  // A live run's questions: waiting from the call that asked until now.
  if (now !== null) {
    for (const a of asks) {
      const asked = a.call ? byDigest.get(a.call) : undefined;
      const from = asked ? at(asked) : null;
      if (from === null || from > now) continue;
      spans.push({ key: `ask:${a.id}`, select: `ask:${a.id}`, lane: YOU, start: from, end: now, kind: "wait",
                   label: `${a.tool}: waiting for you`, short: "waiting", open: true, flagged: null });
    }
    for (const w of ways) {
      const listed = w.alternatives ? byDigest.get(w.alternatives) : undefined;
      const from = listed ? at(listed) : null;
      if (from === null || from > now) continue;
      spans.push({ key: `ways:${w.id}`, select: `ways:${w.id}`, lane: YOU, start: from, end: now, kind: "choose",
                   label: "ways: waiting for your choice", short: "choose", open: true, flagged: null });
    }
  }
  const order = [...new Set(nodes.filter((n) => !n.missing).map((n) => n.block.edge))];
  if (spans.some((s) => s.lane === YOU)) {
    const after = order.indexOf("model-gateway");
    order.splice(after < 0 ? order.length : after + 1, 0, YOU);
  }
  const lanes = order.filter((lane) => spans.some((s) => s.lane === lane));
  const start = spans.length ? Math.min(...spans.map((s) => s.start)) : 0;
  const end = spans.length ? Math.max(...spans.map((s) => s.end)) : 0;
  return { spans, lanes, start, end };
}

/** Tick spacing for *span* ms across about *pixels*: a round step (ms) giving
 * ticks about 90 px apart. */
export function tickStep(spanMs: number, pixels: number): number {
  const wanted = (spanMs / Math.max(pixels, 1)) * 90;
  const steps = [100, 250, 500, 1000, 2000, 5000, 10_000, 15_000, 30_000, 60_000, 120_000, 300_000,
                 600_000, 900_000, 1_800_000, 3_600_000];
  return steps.find((s) => s >= wanted) ?? steps[steps.length - 1] as number;
}

/** How long the spans cover, overlaps counted once (ms). */
export function covered(spans: readonly Pick<Span, "start" | "end">[]): number {
  const sorted = [...spans].filter((s) => s.end > s.start).sort((a, b) => a.start - b.start);
  let total = 0;
  let from = -Infinity;
  let to = -Infinity;
  for (const s of sorted) {
    if (s.start > to) {
      if (to > from) total += to - from;
      from = s.start;
      to = s.end;
    } else if (s.end > to) {
      to = s.end;
    }
  }
  if (to > from) total += to - from;
  return total;
}

/** Where a timeline's time went: each kind's time (overlaps within a kind
 * counted once), and the time nothing was running. */
export function timeShares(line: Pick<Timeline, "spans" | "start" | "end">): {
  kind: SpanKind; ms: number; count: number;
}[] {
  const kinds: SpanKind[] = ["model", "tool", "wait", "choose", "handoff"];
  return kinds.map((kind) => {
    const of = line.spans.filter((s) => s.kind === kind);
    return { kind, ms: covered(of), count: of.length };
  }).filter((k) => k.count > 0);
}
