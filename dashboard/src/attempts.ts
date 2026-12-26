// A run re-run is its attempts: each a run of its own, whose signed run_start
// names the run it continues. Listed as one entry (its latest attempt), and
// numbered in the order they started: Attempt 1, 2, 3.

/** What the service says of a run's place among attempts, from its run_start. */
export interface Attempted {
  name: string;
  run_id: string | null;
  continues?: string;
}

/** One attempt: its run, its number, and the number of the one it continues
 * (null for the first). */
export interface Attempt {
  name: string;
  number: number;
  from: number | null;
}

/** The first attempt of each run's attempts, by name. */
function firsts<T extends Attempted>(runs: readonly T[]): Map<string, string> {
  const byId = new Map(runs.filter((r) => r.run_id).map((r) => [r.run_id as string, r]));
  const first = new Map<string, string>();
  for (const run of runs) {
    let at: T = run;
    const seen = new Set<string>([at.name]);
    while (at.continues && byId.has(at.continues)) {
      const before = byId.get(at.continues) as T;
      if (seen.has(before.name)) break;  // a loop: stop where it began
      seen.add(before.name);
      at = before;
    }
    first.set(run.name, at.name);
  }
  return first;
}

/** The attempts *name* belongs to, in the order they started (a run's name
 * begins with its start time); one, itself, when it was never re-run. */
export function attemptsOf<T extends Attempted>(runs: readonly T[], name: string): Attempt[] {
  const first = firsts(runs);
  const mine = first.get(name);
  if (mine === undefined) return [];
  const all = runs.filter((r) => first.get(r.name) === mine).sort((a, b) => a.name.localeCompare(b.name));
  const numberOf = new Map(all.map((r, i) => [r.run_id ?? `name:${r.name}`, i + 1]));
  return all.map((r, i) => ({
    name: r.name, number: i + 1,
    from: i === 0 || !r.continues ? null : numberOf.get(r.continues) ?? null,
  }));
}

/** The runs to list, one per attempts (its latest), with how many each has. */
export function latestAttempts<T extends Attempted>(runs: readonly T[]): { run: T; attempts: number }[] {
  const first = firsts(runs);
  const groups = new Map<string, T[]>();
  for (const r of runs) {
    const key = first.get(r.name) as string;
    groups.set(key, [...(groups.get(key) ?? []), r]);
  }
  const latest = new Map<string, number>();
  for (const members of groups.values()) {
    const last = members.reduce((a, b) => (b.name.localeCompare(a.name) > 0 ? b : a));
    latest.set(last.name, members.length);
  }
  return runs.filter((r) => latest.has(r.name)).map((r) => ({ run: r, attempts: latest.get(r.name) as number }));
}
