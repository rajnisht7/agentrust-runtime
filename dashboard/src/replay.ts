// Replaying a run: its steps in the order the edges' clocks put them, and how
// long to wait before the next one at a speed.

import type { Analysis } from "./model";

/** A step of the replay: the block's digest and when it was observed (ms), if signed. */
export interface Moment {
  digest: string;
  at: number | null;
}

/** The run's blocks in replay order: by observed time, then by rank (the order
 * the graph draws them), then by edge and seq; missing blocks are left out. */
export function replayOrder(analysis: Pick<Analysis, "nodes">): Moment[] {
  return analysis.nodes
    .filter((n) => !n.missing)
    .map((n) => ({ n, at: typeof n.block.t?.observed_at === "number" ? n.block.t.observed_at : null }))
    .sort((a, b) => (a.at ?? Infinity) - (b.at ?? Infinity) || a.n.rank - b.n.rank
      || a.n.block.edge.localeCompare(b.n.block.edge) || a.n.block.seq - b.n.block.seq)
    .map(({ n, at }) => ({ digest: n.digest, at }));
}

/** How fast a replay plays: by the run's real time divided, or one step at a steady pace. */
export type Speed = 1 | 4 | 16 | "steps";
export const SPEEDS: readonly Speed[] = [1, 4, 16, "steps"];

/** Steady pace, and the longest wait between two steps at any speed. */
export const STEP_MS = 700;
export const LONGEST_MS = 3000;

/** How long to wait after moment *i* before showing the next, at *speed*: the
 * real gap between them divided by the speed, at most LONGEST_MS (a run that
 * waited minutes for a person replays in seconds); STEP_MS step by step, or
 * when either time is not signed. */
export function delayAfter(order: readonly Moment[], i: number, speed: Speed): number {
  const here = order[i]?.at;
  const next = order[i + 1]?.at;
  if (speed === "steps" || here == null || next == null) return STEP_MS;
  return Math.min(Math.max(0, next - here) / speed, LONGEST_MS);
}

/** The digests not yet seen at moment *i* (all after it). */
export function notYet(order: readonly Moment[], i: number): ReadonlySet<string> {
  return new Set(order.slice(i + 1).map((m) => m.digest));
}
