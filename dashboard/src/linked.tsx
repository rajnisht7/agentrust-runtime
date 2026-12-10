import { useEffect, useState } from "react";
import { verifyRunGroup, type RunGroupResult } from "@agentrust-io/trust-record-verify";
import type { RunData } from "./model";

/** What the service says about a run's place in a group: from its run_start,
 * as written. Only placement; the group check below verifies. */
export interface Placed {
  name: string;
  finished: boolean;
  run_id: string | null;
  parent: { run: string; credential: string } | null;
}

/** A run's place in the list: how deep it is, the listed run that delegated it,
 * and how many runs it delegated that are listed. */
export interface Row<T> {
  run: T;
  depth: number;
  parent: string | null;
  children: number;
}

/** The runs in list order with each child right under the run that delegated it.
 * A run whose parent is not listed stays where it is. */
export function inTreeOrder<T extends Placed>(runs: readonly T[]): Row<T>[] {
  const ids = new Set(runs.map((r) => r.run_id).filter((id): id is string => id !== null));
  const children = new Map<string, T[]>();
  for (const r of runs) {
    if (r.parent && ids.has(r.parent.run)) {
      children.set(r.parent.run, [...(children.get(r.parent.run) ?? []), r]);
    }
  }
  const out: Row<T>[] = [];
  const seen = new Set<string>();
  const visit = (run: T, depth: number, parent: string | null) => {
    if (seen.has(run.name)) return;
    seen.add(run.name);
    // Sub-runs in the order they started (names begin with the start time), as
    // the group view numbers them.
    const mine = (run.run_id ? children.get(run.run_id) ?? [] : []).slice()
      .sort((a, b) => a.name.localeCompare(b.name));
    out.push({ run, depth, parent, children: mine.length });
    for (const child of mine) visit(child, depth + 1, run.name);
  };
  for (const r of runs) {
    if (!(r.parent && ids.has(r.parent.run))) visit(r, 0, null);
  }
  for (const r of runs) visit(r, 0, null); // a parent link in a loop: never hidden
  return out;
}

/** The rows to show: a run's sub-runs only when it is expanded (and so on up),
 * and the selected run's parents always, so it is never hidden. */
export function visibleRows<T extends Placed>(rows: Row<T>[], expanded: ReadonlySet<string>,
                                              selected: string | null): Row<T>[] {
  const parentOf = new Map(rows.map((r) => [r.run.name, r.parent]));
  const opened = new Set(expanded);
  for (let at = selected ? parentOf.get(selected) ?? null : null, steps = 0; at && steps < rows.length; steps++) {
    opened.add(at);
    at = parentOf.get(at) ?? null;
  }
  return rows.filter((row) => {
    for (let at = row.parent, steps = 0; at && steps < rows.length; steps++) {
      if (!opened.has(at)) return false;
      at = parentOf.get(at) ?? null;
    }
    return true;
  });
}

/** The runs linked to *name*: from the top of its tree down, as listed. */
export function groupOf<T extends Placed>(runs: readonly T[], name: string): T[] {
  const byId = new Map(runs.filter((r) => r.run_id).map((r) => [r.run_id as string, r]));
  let top = runs.find((r) => r.name === name);
  const climbed = new Set<string>();
  while (top?.parent && byId.has(top.parent.run) && !climbed.has(top.name)) {
    climbed.add(top.name);
    top = byId.get(top.parent.run);
  }
  if (!top) return [];
  const members: T[] = [];
  const queue = [top];
  while (queue.length) {
    const run = queue.shift() as T;
    if (members.includes(run)) continue;
    members.push(run);
    // Children in the order they started (run names begin with their start time).
    queue.push(...runs.filter((r) => run.run_id && r.parent?.run === run.run_id)
      .sort((a, b) => a.name.localeCompare(b.name)));
  }
  return members;
}

export type GroupCheck = { state: "checking" }
  | { state: "done"; result: RunGroupResult; count: number; runs: RunData[] }
  | { state: "unreadable" };

/** How often a group with a live member is read again. */
const LIVE_REFRESH_MS = 3000;

/** The group of *name*, verified here as a group (trace-spec run-groups): null
 * when the run is on its own. Rechecked when a member starts or ends, and every
 * few seconds while one is live; the last result stays shown until the next one
 * is ready, so a live group does not flicker. */
export function useGroup(runs: readonly Placed[] | null, name: string | null): GroupCheck | null {
  const members = runs && name ? groupOf(runs, name) : [];
  const alone = members.length < 2 && !members[0]?.parent;
  const who = alone ? "" : members.map((m) => m.name).join(",");
  const live = members.some((m) => !m.finished);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!who || !live) return;
    const timer = setInterval(() => setTick((n) => n + 1), LIVE_REFRESH_MS);
    return () => clearInterval(timer);
  }, [who, live]);
  const key = who && `${members.map((m) => `${m.name}:${m.finished}`).join(",")}#${live ? tick : ""}`;
  const [check, setCheck] = useState<{ who: string; value: GroupCheck } | null>(null);
  useEffect(() => {
    if (!key) return;
    let current = true;
    void Promise.all(members.map((m) => fetch(`api/runs/${encodeURIComponent(m.name)}`)
      .then((r) => (r.ok ? (r.json() as Promise<RunData>) : Promise.reject(new Error(`HTTP ${r.status}`))))))
      .then(async (runs) => ({ runs, result: await verifyRunGroup(
        runs.map((d) => ({ contract: d.contract, blocks: d.blocks }))) }))
      .then(({ runs, result }) => current && setCheck(
        { who, value: { state: "done", result, count: members.length, runs } }))
      .catch(() => current && setCheck({ who, value: { state: "unreadable" } }));
    return () => {
      current = false;
    };
    // members and who are derived from key.
  }, [key]);
  if (!who || !name) return null;
  // A group that just gained a run (a child started) keeps showing its last
  // result until the new one is ready.
  return check && check.who.split(",").includes(name) ? check.value : { state: "checking" };
}

export const GROUP_WORD: Record<string, string> = {
  run_rejected: "a run in the group fails verification",
  run_duplicate: "a run appears twice",
  delegation_wrong_edge: "a delegation not written by the ca2a edge",
  child_parent_mismatch: "a delegated run names another parent or credential",
  parent_not_delegating: "a run names a parent that recorded no delegation to it",
  child_delegated_twice: "a run is claimed by two delegations",
  child_scope_exceeds: "a delegated run may use more than its parent gave",
  child_oversight_lower: "a delegated run asks less than the approvals handed to it",
  delegation_result_mismatch: "a recorded result differs from how the delegated run ended",
  run_truncated: "a run has not ended",
  parent_run_absent: "the delegating run is not in this runs directory",
  child_run_absent: "a delegated run is not in this runs directory",
  delegation_unfinished: "a delegation has no recorded result yet",
};

export const GROUP_SIGNAL_WORD: Record<string, string> = {
  delegation_loop: "an agent appears twice on one delegation path",
  oversight_dropped: "a hand-off handed over none of the approvals, as the person chose: that run acts without asking",
};

export function LinkedRuns({ runs, name, check, titleOf, onOpen }: {
  runs: readonly Placed[];
  name: string;
  check: GroupCheck;
  titleOf: (name: string) => string;
  onOpen: (name: string) => void;
}) {
  const me = runs.find((r) => r.name === name);
  const parent = me?.parent ? runs.find((r) => r.run_id === me.parent?.run) : undefined;
  // In the order they started (run names begin with the start time).
  const children = me?.run_id ? runs.filter((r) => r.parent?.run === me.run_id)
    .sort((a, b) => a.name.localeCompare(b.name)) : [];
  const link = (r: Placed) => (
    <button key={r.name} onClick={() => onOpen(r.name)} title={titleOf(r.name)}
            className="inline-block max-w-[16rem] truncate align-bottom underline decoration-dotted"
            data-testid="linked-run">{titleOf(r.name)}</button>
  );
  let verdict: string;
  let style = "text-neutral-500";
  if (check.state === "checking") verdict = "checking the group…";
  else if (check.state === "unreadable") verdict = "the group could not be read";
  else {
    const { result, count } = check;
    const why = [...result.codes, ...result.gaps].map((c) => GROUP_WORD[c] ?? c).join("; ");
    verdict = result.classification === "verified" ? `group verified: ${count} linked runs agree`
      : result.classification === "truncated" ? `group incomplete: ${why}` : `group fails: ${why}`;
    style = result.classification === "verified" ? "text-emerald-700 dark:text-emerald-400"
      : result.classification === "truncated" ? "text-amber-800 dark:text-amber-300" : "text-red-700 dark:text-red-400";
    const noted = [...new Set(result.signals.map((s) => s.signal))].map((s) => GROUP_SIGNAL_WORD[s] ?? s);
    if (noted.length) verdict += `; ${noted.join("; ")}`;
  }
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-neutral-200 px-3 py-1 text-xs dark:border-neutral-800"
         data-testid="linked-runs">
      {me?.parent && (
        <span>Delegated by {parent ? link(parent) : <span className="text-neutral-500">a run not listed here</span>}</span>
      )}
      {children.length > 0 && <span>Delegated to {children.map((c, i) => <span key={c.name}>{i ? ", " : ""}{link(c)}</span>)}</span>}
      <span className={style} data-testid="group-status">{verdict}</span>
    </div>
  );
}
