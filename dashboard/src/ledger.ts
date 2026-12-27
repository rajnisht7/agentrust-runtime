// This machine's run ledger, as this page reads it (trace-spec
// docs/rfcs/run-ledger.md): verified here, and held to the head this browser
// kept the last time it verified it, and to the ledger key it saw first. A
// ledger rewritten since, even signed with its own key, no longer holds that
// head. The browser is one witness: one an attacker who can also change this
// browser's data could fool, which the page says.

import { holdsTo, jwkThumbprint, verifyLedger, type LedgerResult } from "@agentrust-io/trust-record-verify";

/** What the service serves (GET api/ledger). */
export interface ServedLedger {
  entries: unknown[];
  keys: unknown[];
  /** The ledger's timestamps from an outside authority, each checked by the
   * dashboard service (a browser cannot check an RFC 3161 token itself). */
  timestamps?: Stamp[];
}

/** One timestamp of the ledger's head, as the service checked it. */
export interface Stamp {
  head: { seq: number; digest: string } | null;
  url: string | null;
  /** The authority's time (ms), when the token verified. */
  time?: number;
  state: "verified" | "rewritten" | "invalid" | "unchecked";
  problem?: string;
}

/** What is wrong with the ledger's timestamps, said plainly; null when nothing is. */
export function stampWords(stamps: readonly Stamp[] | undefined): string | null {
  const s = (stamps ?? []).find((one) => one.state === "rewritten");
  if (s) {
    return `This machine's run ledger was rewritten after ${hostOf(s.url)} timestamped it`
      + ` (entry ${s.head?.seq ?? "?"}${s.time ? `, ${new Date(s.time).toLocaleString()}` : ""})`;
  }
  if ((stamps ?? []).some((s) => s.state === "invalid")) {
    return "A timestamp kept beside this machine's run ledger does not verify";
  }
  return null;
}

/** An authority's host name, from its address. */
export function hostOf(url: string | null): string {
  try {
    return url ? new URL(url).host : "an authority";
  } catch {
    return url ?? "an authority";
  }
}

/** What this browser keeps of the ledger: its key, and the last head it verified. */
export interface Witnessed {
  kid: string;
  head: { seq: number; digest: string } | null;
}

export interface LedgerRun {
  run: string;
  name: string;
  /** When it was entered as started (the writer's clock, ms). */
  at: number;
  ended: boolean;
}

export interface LedgerView {
  /** none: no ledger here; verified; rejected: it fails as a ledger; rewritten: it
   * no longer holds the head this browser kept; key-changed: signed by another
   * key than the one this browser saw first. */
  state: "none" | "verified" | "rejected" | "rewritten" | "key-changed";
  result: LedgerResult | null;
  entries: unknown[];
  /** The runs the ledger has (from a verified ledger only). */
  runs: LedgerRun[];
  /** What this browser kept before, for saying what changed. */
  kept: Witnessed | null;
}

/** The ledger as served, verified and held to what this browser kept; and what
 * the browser should keep now (null: keep what it had). */
export async function examineLedger(served: ServedLedger, kept: Witnessed | null
                                    ): Promise<{ view: LedgerView; keep: Witnessed | null }> {
  const none: LedgerView = { state: "none", result: null, entries: [], runs: [], kept };
  if (!served.entries.length && !served.keys.length) return { view: none, keep: null };
  let kid: string;
  let result: LedgerResult;
  try {
    kid = await jwkThumbprint(served.keys[0]);
    result = await verifyLedger(served.entries, served.keys);
  } catch {
    return { view: { ...none, state: "rejected", entries: served.entries }, keep: null };
  }
  const view = (state: LedgerView["state"]): LedgerView => ({
    state, result, entries: served.entries, runs: state === "verified" ? runsOf(served.entries) : [], kept });
  if (kept && kept.kid !== kid) return { view: view("key-changed"), keep: null };
  if (result.classification !== "verified") return { view: view("rejected"), keep: null };
  if (kept?.head && !(await holdsTo(served.entries, kept.head))) return { view: view("rewritten"), keep: null };
  return { view: view("verified"), keep: { kid, head: result.head ?? kept?.head ?? null } };
}

function runsOf(entries: unknown[]): LedgerRun[] {
  const runs = new Map<string, LedgerRun>();
  for (const e of entries as { event: string; run: string; name: string; at: number }[]) {
    if (e.event === "start") runs.set(e.run, { run: e.run, name: e.name, at: e.at, ended: false });
    else if (e.event === "end") {
      const r = runs.get(e.run);
      if (r) r.ended = true;
    }
  }
  return [...runs.values()];
}

/** The runs the ledger has whose folder is not among *names* (the runs listed here). */
export function goneRuns(view: LedgerView, names: ReadonlySet<string>): LedgerRun[] {
  return view.runs.filter((r) => !names.has(r.name));
}

const STORE = "agentrust.ledger";

export function keptHere(): Witnessed | null {
  try {
    const raw = localStorage.getItem(STORE);
    return raw ? (JSON.parse(raw) as Witnessed) : null;
  } catch {
    return null;
  }
}

export function keepHere(w: Witnessed | null): void {
  try {
    if (w) localStorage.setItem(STORE, JSON.stringify(w));
    else localStorage.removeItem(STORE);
  } catch {
    // for this page only
  }
}

/** A ledger problem, said plainly. */
export function ledgerWords(view: LedgerView): string | null {
  switch (view.state) {
    case "rejected": return "This machine's run ledger fails its own checks: entries were changed, taken out or added.";
    case "rewritten": return "This machine's run ledger was rewritten since this browser last saw it: "
      + "it no longer holds what was in it then (even signed with its own key).";
    case "key-changed": return "This machine's run ledger is signed by another key than the one this browser saw first.";
    default: return null;
  }
}

/** What is wrong with a server's witnessing, said plainly; null when nothing is. */
export function witnessWords(h: { name: string; witness?: { ledger: string | null; yours: string | null } }): string | null {
  const said: string[] = [];
  const theirs = h.witness?.ledger;
  if (theirs === "rewritten") said.push(`${h.name}'s run ledger was rewritten since this machine last saw it`);
  else if (theirs === "key-changed") said.push(`${h.name}'s run ledger is signed by another key than before`);
  else if (theirs === "rejected") said.push(`${h.name}'s run ledger fails its own checks`);
  else if (theirs === "unreadable") said.push("what this machine kept of the servers' ledgers cannot be read");
  if (h.witness?.yours === "rewritten") {
    said.push(`this machine's run ledger no longer holds what ${h.name} witnessed of it: it was rewritten`);
  }
  return said.length ? said.join("; ") : null;
}
