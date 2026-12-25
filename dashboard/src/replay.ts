// Replaying a run: its steps in the order the edges' clocks put them, and how
// long to wait before the next one at a speed.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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

/** A view's replay: the step it is at is the step chosen (*selected*, moved by a
 * click, the bar or a link); playing or not, how fast. *on* says whether it is
 * replaying. A question or a list of ways chosen is no step: it stays put. */
export function useReplay(analysis: Pick<Analysis, "nodes"> | null, selected: string | null,
                          setSelected: (digest: string) => void, on: boolean) {
  const order = useMemo(() => (analysis ? replayOrder(analysis) : []), [analysis]);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<Speed>(4);
  const index = useMemo(() => new Map(order.map((m, i) => [m.digest, i])), [order]);
  const last = useRef(0);
  const chosen = selected !== null ? index.get(selected) : undefined;
  if (chosen !== undefined) last.current = chosen;
  const at = Math.min(chosen ?? last.current, Math.max(0, order.length - 1));
  const to = useCallback((i: number) => {
    const m = order[i];
    if (m) setSelected(m.digest);
  }, [order, setSelected]);
  useEffect(() => {
    if (!on || !playing) return;
    if (at >= order.length - 1) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => to(at + 1), delayAfter(order, at, speed));
    return () => clearTimeout(timer);
  }, [on, playing, at, order, speed, to]);
  const faded = useMemo(() => (on ? notYet(order, at) : NO_FADE), [on, order, at]);
  return { order, at, to, playing, setPlaying, speed, setSpeed, faded };
}

const NO_FADE: ReadonlySet<string> = new Set();
