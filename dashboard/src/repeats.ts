// Repeats folded: a sequence of steps that comes again and again in a row (a
// model call, its approval, the tool call, its result, six times over) shown as
// one line with a count. Items whose signature is null (anything flagged, or a
// question for the person) are never folded.

export type Segment<T> = { one: T } | { repeat: T[][] };

export interface FoldOptions<T = unknown> {
  /** The longest sequence looked for. */
  maxPeriod: number;
  /** How many times in a row it must come to be folded. */
  min: number;
  /** Where a sequence reads best from (a model call, say): a run found to start
   * elsewhere starts there instead, a few items later, if from there it still
   * comes at least `min` times (starting later inside a run, it comes as often,
   * or one time fewer). */
  startsWell?: (item: T) => boolean;
}

const DEFAULTS = { maxPeriod: 8, min: 3 } as const;

/** *items* as single items and runs of a repeated sequence, in order. At each
 * place the run that covers the most items is taken (the shorter sequence on a
 * tie), so six identical items fold as one item six times, not three pairs. */
export function foldRepeats<T>(items: readonly T[], sig: (item: T) => string | null,
                               options: FoldOptions<T> = DEFAULTS): Segment<T>[] {
  const sigs = items.map(sig);
  /** How many times the sequence of *period* items at *at* comes in a row (0: it holds a null). */
  const timesAt = (at: number, period: number) => {
    if (at + period > items.length || sigs.slice(at, at + period).some((s) => s === null)) return 0;
    let times = 1;
    while (at + (times + 1) * period <= items.length
           && sigs.slice(at + times * period, at + (times + 1) * period).every((s, k) => s === sigs[at + k])) {
      times++;
    }
    return times;
  };
  const out: Segment<T>[] = [];
  let i = 0;
  while (i < items.length) {
    let best: { period: number; times: number } | null = null;
    for (let period = 1; period <= options.maxPeriod && i + period * options.min <= items.length; period++) {
      const times = timesAt(i, period);
      if (times >= options.min && (!best || times * period > best.times * best.period)) best = { period, times };
    }
    if (!best) {
      out.push({ one: items[i] as T });
      i++;
      continue;
    }
    // Read from a good start, if one a few items on still repeats enough.
    const well = options.startsWell;
    if (well && !well(items[i] as T)) {
      const { period } = best;
      const shift = Array.from({ length: period - 1 }, (_, k) => k + 1)
        .find((s) => well(items[i + s] as T) && timesAt(i + s, period) >= options.min);
      if (shift !== undefined) {
        for (let k = 0; k < shift; k++) out.push({ one: items[i + k] as T });
        i += shift;
        best = { period, times: timesAt(i, period) };
      }
    }
    const runs: T[][] = [];
    for (let k = 0; k < best.times; k++) runs.push(items.slice(i + k * best.period, i + (k + 1) * best.period));
    out.push({ repeat: runs });
    i += best.times * best.period;
  }
  return out;
}
