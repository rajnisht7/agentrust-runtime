// Your answers across runs: each action you allowed or denied, each one no one
// answered in time, and each choice among the ways the model proposed, read
// from records this page verified (docs/rfcs/behavior-trace.md, approvals).

import type { Block } from "./model";

export type AnswerKind = "allowed" | "denied" | "timeout" | "chose" | "declined";

export interface Answer {
  run: string;
  /** The answer's block. */
  step: string;
  at: number;
  kind: AnswerKind;
  /** Who answered (a person's name for the approver), or "timeout". */
  approver: string;
  /** The action answered, if the block names one. */
  tool: string | null;
  /** On an allow: allowed again for the rest of the run ("action" or "tool"). */
  remember: string | null;
  /** On a denial: the person asked for other ways. */
  explore: boolean;
  /** For a chosen way: its number. */
  way: number | null;
  /** How long the agent waited for the answer (ms), when the record shows it. */
  waited: number | null;
}

/** Approvers that are not a person answering now. */
const NOT_ANSWERED = new Set(["shutdown", "remembered", "controls"]);

export function answersOf(run: string, blocks: readonly Block[], digests: readonly string[]): Answer[] {
  const byDigest = new Map(digests.map((d, i) => [d, blocks[i]]));
  const since = (body: Record<string, unknown>, member: string, at: number): number | null => {
    const asked = byDigest.get(String(body[member]))?.t?.observed_at;
    return typeof asked === "number" && at >= asked ? at - asked : null;
  };
  const out: Answer[] = [];
  blocks.forEach((b, i) => {
    if (b.edge !== "model-gateway" || (b.kind !== "approval" && b.kind !== "path_choice")) return;
    const body = (b.body ?? {}) as Record<string, unknown>;
    const approver = String(body.approver ?? "");
    const at = b.t?.observed_at;
    if (NOT_ANSWERED.has(approver) || typeof at !== "number") return;
    const timeout = approver === "timeout";
    const base = { run, step: digests[i] as string, at, approver, remember: null, explore: false, way: null };
    if (b.kind === "approval") {
      out.push({
        ...base,
        kind: timeout ? "timeout" : body.decision === "approved" ? "allowed" : "denied",
        tool: typeof body.tool === "string" ? body.tool : null,
        remember: typeof body.remember === "string" ? body.remember : null,
        explore: body.explore === true,
        waited: since(body, "approves", at),
      });
    } else {
      out.push({
        ...base,
        kind: body.decision === "chosen" ? "chose" : timeout ? "timeout" : "declined",
        tool: null,
        way: typeof body.index === "number" ? body.index : null,
        waited: since(body, "alternatives", at),
      });
    }
  });
  return out;
}

export type AnswerFilter = "all" | "allowed" | "denied" | "timeout" | "ways";

export function keepsAnswer(a: Answer, filter: AnswerFilter): boolean {
  if (filter === "all") return true;
  if (filter === "ways") return a.kind === "chose" || a.kind === "declined";
  return a.kind === filter;
}

/** The middle wait of *answers* that show one (ms), or null. */
export function medianWait(answers: readonly Answer[]): number | null {
  const waits = answers.map((a) => a.waited).filter((w): w is number => w !== null).sort((x, y) => x - y);
  if (!waits.length) return null;
  const mid = Math.floor(waits.length / 2);
  return waits.length % 2 ? (waits[mid] as number) : ((waits[mid - 1] as number) + (waits[mid] as number)) / 2;
}
