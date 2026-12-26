// What the home page and the run list say about runs: when, how they went,
// and which a filter or a search keeps. Nothing here reads a record: each is
// worked out from the run's name, its summary and what this page checked.

import type { Status } from "./model";

/** A run's start, from its name (`YYYYMMDDTHHMMSSZ-...`), in ms; null if the
 * name does not say. */
export function startedMs(name: string): number | null {
  // A server's run is named host~run.
  const m = /^(?:[a-z0-9][a-z0-9-]*~)?(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z/.exec(name);
  if (!m) return null;
  const [, y, mo, d, h, mi, s] = m.map(Number) as number[];
  return Date.UTC(y as number, (mo as number) - 1, d, h, mi, s);
}

/** How long ago *at* was, as a reader says it: "just now", "5 min ago",
 * "3 h ago", "2 days ago". */
export function ago(at: number, now: number): string {
  const s = Math.max(0, Math.round((now - at) / 1000));
  if (s < 45) return "just now";
  const min = Math.round(s / 60);
  if (min < 60) return `${min}\u00a0min ago`;
  const h = Math.round(min / 60);
  if (h < 24) return `${h}\u00a0h ago`;
  const d = Math.round(h / 24);
  return d === 1 ? "yesterday" : `${d}\u00a0days ago`;
}

/** The day a run started, for the list's headings: "Today", "Yesterday", or
 * the date ("Mon 22 Dec", with the year if not this one); "Undated" when its
 * name says no time. In the browser's time zone. */
export function dayOf(name: string, now: number): string {
  const at = startedMs(name);
  if (at === null) return "Undated";
  const day = (ms: number) => {
    const d = new Date(ms);
    return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  };
  const days = Math.round((day(now) - day(at)) / 86_400_000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  const d = new Date(at);
  return d.toLocaleDateString(undefined, {
    weekday: "short", day: "numeric", month: "short",
    ...(d.getFullYear() !== new Date(now).getFullYear() ? { year: "numeric" } : {}),
  });
}

/** What a run in the list is, for its pill and the filters. */
export type Standing = "waiting" | "live" | "quiet" | "problem" | "signals" | "verified" | "checking";

export interface RunFacts {
  finished: boolean;
  waiting: number;
  /** What this page found verifying it, once it has. */
  status: Status | null;
  /** A run with no end that has gone quiet, or whose process exited. */
  quiet: { short: string; gone: boolean } | null;
}

export function standingOf(f: RunFacts): Standing {
  if (f.waiting > 0) return "waiting";
  if (!f.finished) return f.quiet ? (f.quiet.gone ? "problem" : "quiet") : "live";
  if (!f.status) return "checking";
  switch (f.status.state) {
    case "failed": case "truncated": case "hard": return "problem";
    case "info": return "signals";
    case "none": return "verified";
    default: return "live";
  }
}

/** The pill a run shows in the list: short, on one line. */
export function pillOf(f: RunFacts): { text: string; tone: "bad" | "warn" | "good" | "live" | "muted" | "ask" } {
  if (f.waiting > 0) return { text: `Needs you ${f.waiting}`, tone: "ask" };
  if (!f.finished) {
    if (f.quiet) return { text: f.quiet.short, tone: f.quiet.gone ? "bad" : "warn" };
    return { text: "Live", tone: "live" };
  }
  if (!f.status) return { text: "Checking…", tone: "muted" };
  const s = f.status;
  const count = "count" in s && typeof s.count === "number" ? ` ${s.count}` : "";
  switch (s.state) {
    case "failed": return { text: "Verification failed", tone: "bad" };
    case "truncated": return { text: "Truncated", tone: "bad" };
    case "hard": return { text: `Hard rule${count}`, tone: "bad" };
    case "info": return { text: `Worth knowing${count}`, tone: "warn" };
    case "none": return { text: "Verified", tone: "good" };
    default: return { text: "Live", tone: "live" };
  }
}

/** The run list's filters. */
export type RunFilter = "all" | "waiting" | "live" | "problems";

/** Whether a run is listed under *filter* and the search *query* (matched,
 * without case, against its title and name). */
export function keeps(f: RunFacts, filter: RunFilter, query: string, title: string, name: string): boolean {
  const standing = standingOf(f);
  if (filter === "waiting" && standing !== "waiting") return false;
  if (filter === "live" && f.finished) return false;
  if (filter === "problems" && standing !== "problem") return false;
  const q = query.trim().toLowerCase();
  return !q || title.toLowerCase().includes(q) || name.toLowerCase().includes(q);
}
