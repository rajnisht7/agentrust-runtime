import { linkTo, linkToPage, pageInLink, runInLink, type Page } from "./link";
import { answersOf, type Answer } from "./answers";
import { Answers } from "./Answers";
import { Find, type Searchable } from "./Find";
import { indexOf, type Committed, type Fact } from "./find";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { waitingTotals, waitingWords, type Ask, type Ways } from "./asks";
import { embeddedEvidence, quietFor, quietWords, readFile, span, verify, type Quiet, type RunData, type ServerClock, type Status, type Verified } from "./model";
import { NO_NAMES, runNames, titleOf, type Names } from "./naming";
import { clock } from "./time";
import { outcomeOf, RunView } from "./RunView";
import { inTreeOrder, LinkedRuns, useGroup, visibleRows } from "./linked";
import { attemptsOf, latestAttempts, type Attempt } from "./attempts";
import { disagree } from "./scan";
import { examineLedger, goneRuns, keepHere, keptHere, ledgerWords, stampWords, witnessWords, type LedgerView, type ServedLedger, type Stamp } from "./ledger";
import { GroupView } from "./group";
import { Home, Pill, type HomeRun } from "./Home";
import { ago, dayOf, keeps, pillOf, startedMs, type RunFacts, type RunFilter } from "./home";
import { ControlsPanel } from "./ControlsPanel";
import { Help } from "./Help";
import { PasskeysPanel } from "./PasskeysPanel";
import { listPasskeys } from "./passkeys";
import { TpmEnroll } from "./TpmEnroll";
import VerifyWorker from "./verify.worker?worker&inline";
import { usageOf, type RunUsage } from "./usage";
import { recordOf, scorecards, type RunRecord } from "./record";
import { TrackRecord } from "./TrackRecord";
import { Compare } from "./Compare";

/** A server this dashboard shows the runs of, as its hub follows it. */
interface HostState {
  name: string;
  destination: string;
  state: "connecting" | "connected" | "disconnected";
  problem: string | null;
  runs: number;
  /** Witnessing: the server's ledger against the head kept of it here, and this
   * machine's ledger against every head the server kept of it (null: not yet). */
  witness?: { ledger: string | null; yours: string | null };
}

const HOST_DOT: Record<HostState["state"], string> = {
  connected: "bg-emerald-500", connecting: "bg-amber-400", disconnected: "bg-red-500",
};

/** The servers, one chip each: its state, and what went wrong on hover. */
function Servers({ hosts }: { hosts: readonly HostState[] }) {
  return (
    <div className="mt-2 flex flex-wrap items-center gap-1 text-[11px]" data-testid="servers" aria-label="Servers">
      <span className="text-neutral-500">Servers</span>
      {hosts.map((h) => {
        const alarm = witnessWords(h);
        return (
          <span key={h.name} data-testid="server" data-state={h.state} data-witness={alarm ? "alarm" : "ok"}
                title={alarm ?? `${h.destination}: ${h.state}${h.problem ? ` (${h.problem})` : ""}; ${h.runs} run${h.runs === 1 ? "" : "s"}`}
                className={`flex items-center gap-1 rounded-full border px-1.5 py-0.5 ${alarm
                  ? "border-red-500 bg-red-50 text-red-900 dark:bg-red-950 dark:text-red-200"
                  : "border-neutral-300 dark:border-neutral-700"}`}>
            <span aria-hidden className={`h-1.5 w-1.5 rounded-full ${HOST_DOT[h.state]}`} />
            <span className="font-mono">{h.name}</span>
            {h.state !== "connected" && <span className="text-neutral-500">{h.state}</span>}
            {alarm && <span className="font-semibold" data-testid="server-witness-alarm">ledger!</span>}
          </span>
        );
      })}
      {hosts.filter((h) => witnessWords(h)).map((h) => (
        <p key={`w-${h.name}`} role="alert" data-testid="server-witness" className="w-full text-red-700 dark:text-red-400">
          {witnessWords(h)}.
          {(h.witness?.ledger === "rewritten" || h.witness?.ledger === "key-changed") && (
            <button type="button" data-testid="server-witness-accept" className="ml-1 underline decoration-dotted"
                    onClick={() => void fetch("api/witness", {
                      method: "POST", headers: { "content-type": "application/json" },
                      body: JSON.stringify({ forget: h.name }) })}>
              Accept {h.name}'s ledger as it is now</button>)}
        </p>
      ))}
    </div>
  );
}

interface Summary {
  name: string;
  finished: boolean;
  /** The service's scan of the run (the Python verifier), as it now is: its verdict. */
  scan?: { classification: string; codes: string[] } | { error: true };
  outcome: string | null;
  edges: string[];
  /** The owner's label, from the run directory; not part of the record. */
  label: string | null;
  /** The run's id and the run its run_start says delegated it: for placing it. */
  run_id: string | null;
  parent: { run: string; credential: string } | null;
  /** The run id this run takes over from: a person restarted it with new rules. */
  continues?: string;
  /** Of what waits, how many are questions (the agent's or a tool's). */
  questions?: number;
  /** A run with no end yet: when a block was last written and after how many
   * seconds without one a heartbeat is missed, on the dashboard machine's clock. */
  written_at?: number | null;
  silent_after?: number | null;
  /** For a quiet run, what this machine could tell of the process recording it. */
  process?: "gone" | "held" | "unknown";
  /** A run that holds actions for a person: how many wait for an answer now. */
  waiting?: number;
  /** Lists of other ways waiting for a person's choice. */
  choosing?: number;
  /** For each action, and each list of ways, relayed from a run this one handed
   * a task to: that run's id. */
  relayed?: string[];
  /** The server the run is on (its name here is host~run), for a server's run. */
  host?: string;
  relayed_ways?: string[];
}

/** Served by `agentrust dashboard`, or opened from disk with no service. */
const SERVED = location.protocol === "http:" || location.protocol === "https:";

/** Whether this browser is signed in to the dashboard (null until known, or
 * opened from disk): only a signed-in browser may answer or change anything. */
function useSignedIn(): boolean | null {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  useEffect(() => {
    if (!SERVED) return;
    fetch("api/session", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((got: { signed_in?: unknown } | null) => {
        if (typeof got?.signed_in === "boolean") setSignedIn(got.signed_in);
      })
      .catch(() => {});
  }, []);
  return signedIn;
}

export function App() {
  const [runs, setRuns] = useState<Summary[] | null>(null);
  // This machine's run ledger: verified here, held to the head this browser kept.
  const [ledger, setLedger] = useState<LedgerView | null>(null);
  const [stamps, setStamps] = useState<Stamp[]>([]);
  const [ledgerAt, setLedgerAt] = useState(0);
  const ledgerRunsKey = (runs ?? []).filter((r) => !r.host).map((r) => `${r.name}:${r.finished}`).join(",");
  useEffect(() => {
    if (!SERVED) return;
    let current = true;
    void fetch("api/ledger", { cache: "no-store" })
      .then((r) => (r.ok ? (r.json() as Promise<ServedLedger>) : null))
      .then(async (served) => {
        if (!served || !current) return;
        const { view, keep } = await examineLedger(served, keptHere());
        if (!current) return;
        if (keep) keepHere(keep);
        setLedger(view);
        setStamps(served.timestamps ?? []);
      })
      .catch(() => undefined);
    return () => {
      current = false;
    };
  }, [ledgerRunsKey, ledgerAt]);
  // The servers whose runs are listed too (agentrust connect), each with its state.
  const [hosts, setHosts] = useState<HostState[]>([]);
  const [serverClock, setServerClock] = useState<ServerClock | null>(null);
  // `#run=NAME` opens a run straight away (`agentrust <agent>` opens the page so).
  const [selected, setSelected] = useState<string | null>(() => (SERVED ? runInLink(location.hash) : null));
  // An exported evidence page opens on the run it carries.
  const [opened, setOpened] = useState<RunData | null>(() => {
    try {
      const found = embeddedEvidence(document);
      return found ? readFile(found.name, found.value) : null;
    } catch {
      return null;
    }
  });
  // Each file opened is a new run: its view starts over at "Verifying", so the
  // last run's status is never shown for it.
  const [openCount, setOpenCount] = useState(0);
  const [problem, setProblem] = useState<string | null>(null);
  const signedIn = useSignedIn();
  const [controlsOpen, setControlsOpen] = useState(false);
  // Your answers across runs, as a page of its own (in place of the home page).
  const [answersOpen, setAnswersOpen] = useState(() => SERVED && pageInLink(location.hash)?.kind === "answers");
  // Each agent's track record (a page of its own too).
  const [agentsOpen, setAgentsOpen] = useState(() => SERVED && pageInLink(location.hash)?.kind === "agents");
  // Searching every run (a page of its own too), from the run list's search.
  const [findOpen, setFindOpen] = useState(() => SERVED && pageInLink(location.hash)?.kind === "find");
  // What the search page searches for: handed over from the run list's box, which
  // then filters the list again (by run name), not left emptied by the search.
  const [findQuery, setFindQuery] = useState(() => {
    const page = SERVED ? pageInLink(location.hash) : null;
    return page?.kind === "find" ? page.query : "";
  });
  // Two runs side by side: the run it was opened from, and the one chosen.
  const [compare, setCompare] = useState<{ a: string; b: string | null } | null>(() => {
    const page = SERVED ? pageInLink(location.hash) : null;
    return page?.kind === "compare" ? { a: page.a, b: page.b } : null;
  });
  const [helpOpen, setHelpOpen] = useState(false);
  // Your passkeys: how many are set up (null: not known), and their panel.
  const [passkeyCount, setPasskeyCount] = useState<number | null>(null);
  const [passkeysOpen, setPasskeysOpen] = useState(false);
  useEffect(() => {
    if (SERVED) void listPasskeys().then((found) => setPasskeyCount(found ? found.length : null));
  }, []);
  // "?" opens the help, unless typing.
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && (e.target.isContentEditable
        || ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName));
      if (e.key === "?" && !typing) setHelpOpen(true);
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  // A run in a group opens on the whole group; "This run" shows it alone.
  const [whole, setWhole] = useState(true);
  const [expanded, setExpanded] = useExpanded();
  const { run: live, asks, ways } = useLiveRun(opened ? null : selected);
  const checked = useCheckedRuns(runs);

  // Each page has its own link: the browser's Back and Forward move between them.
  const show = useCallback((page: Page) => {
    setOpened(null);
    setSelected(page.kind === "run" ? page.run : null);
    setFindOpen(page.kind === "find");
    if (page.kind === "find") setFindQuery(page.query);
    setAnswersOpen(page.kind === "answers");
    setAgentsOpen(page.kind === "agents");
    setCompare(page.kind === "compare" ? { a: page.a, b: page.b } : null);
  }, []);
  /** Go to *page*: a new entry in the browser's history (*replace*: in place of this one). */
  const go = useCallback((page: Page, replace = false) => {
    if (SERVED) {
      const link = linkToPage(page) || location.pathname + location.search;
      const here = page.kind === "run" ? runInLink(location.hash) === page.run : location.hash === linkToPage(page);
      if (!here) (replace ? history.replaceState : history.pushState).call(history, null, "", link);
    }
    show(page);
  }, [show]);
  useEffect(() => {
    if (!SERVED) return;
    const follow = () => {
      const page = pageInLink(location.hash);
      if (page) show(page);
    };
    window.addEventListener("hashchange", follow);
    window.addEventListener("popstate", follow);
    return () => {
      window.removeEventListener("hashchange", follow);
      window.removeEventListener("popstate", follow);
    };
  }, [show]);

  // The link names the run shown, so the address can be shared; the run's view
  // adds the step, the tab and the view. (Going home clears it, on the click:
  // a link that arrives as the page loads is never cleared before it is read.)
  useEffect(() => {
    if (!SERVED || opened || selected === null) return;
    // A run chosen in the page is a new entry in the browser's history.
    if (runInLink(location.hash) !== selected) history.pushState(null, "", `#run=${encodeURIComponent(selected)}`);
  }, [selected, opened]);

  useEffect(() => {
    if (!SERVED) return;
    const source = new EventSource("api/events");
    source.addEventListener("now", (e) =>
      setServerClock({ server: JSON.parse((e as MessageEvent).data), at: performance.now() }));
    source.addEventListener("runs", (e) => setRuns(JSON.parse((e as MessageEvent).data)));
    source.addEventListener("hosts", (e) => setHosts(JSON.parse((e as MessageEvent).data)));
    return () => source.close();
  }, []);
  // While a run has no end, tick, so how long it has been quiet stays current.
  const unfinished = runs?.some((r) => !r.finished) ?? false;
  const [now, setNow] = useState(() => performance.now());
  useEffect(() => {
    if (!unfinished) return;
    const timer = setInterval(() => setNow(performance.now()), 5000);
    return () => clearInterval(timer);
  }, [unfinished]);
  const waitingRuns = (runs ?? []).filter((r) => (r.waiting ?? 0) + (r.choosing ?? 0) > 0);
  const { waiting, choosing, questions } = waitingTotals(waitingRuns, runs ?? []);
  useNotifyOnMore(waiting + choosing);
  const quietOf = (name: string): Quiet | null => {
    const r = runs?.find((s) => s.name === name);
    const q = r ? quietFor(r, serverClock, now) : null;
    return q && { ...q, process: r?.process ?? null };
  };

  async function open(file: File) {
    try {
      setOpened(readFile(file.name, JSON.parse(await file.text())));
      setOpenCount((n) => n + 1);
      setProblem(null);
    } catch (e) {
      setProblem(`${file.name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // Home (nothing chosen) shows no run, whatever was open before.
  const run = opened ?? (selected ? live : null);
  const current: Shown | null = run ? {
    key: opened ? `file:${openCount}` : `run:${run.name}`,
    run,
    served: SERVED && !opened,
    label: opened ? null : runs?.find((r) => r.name === run.name)?.label ?? null,
  } : null;
  const { views, ready } = useSwap(current);
  const shownName = current?.served ? current.run.name : null;
  const group = useGroup(runs, shownName);
  const titleFor = (name: string) => {
    const r = runs?.find((s) => s.name === name);
    return (r && titleOf(checked.get(name)?.names ?? NO_NAMES, r.label)) ?? startedAt(name) ?? name;
  };
  // The run list: shown or hidden (remembered), searched and filtered.
  const [sideOpen, setSideOpenState] = useState(() => {
    try {
      return localStorage.getItem(SIDE_KEY) !== "hidden";
    } catch {
      return true;
    }
  });
  const setSideOpen = (value: boolean) => {
    setSideOpenState(value);
    try {
      localStorage.setItem(SIDE_KEY, value ? "shown" : "hidden");
    } catch {
      // for this page only
    }
  };
  const [query, setQuery] = useState("");
  const [runFilter, setRunFilter] = useState<RunFilter>("all");
  const filtering = runFilter !== "all" || Boolean(query.trim());
  const wall = useWallClock();
  const factsOf = (r: Summary): RunFacts => {
    const q = quietOf(r.name);
    return {
      finished: r.finished, waiting: (r.waiting ?? 0) + (r.choosing ?? 0),
      status: checked.get(r.name)?.status ?? null,
      quiet: q ? { short: quietWords(q).short, gone: q.process === "gone" } : null,
    };
  };
  const childCount = (r: Summary) => (r.run_id ? (runs ?? []).filter((c) => c.parent?.run === r.run_id).length : 0);
  // A run re-run is listed once, as its latest attempt (its others, and the runs
  // they delegated, inside it); each row knows its attempts.
  const folded = useMemo(() => {
    const latest = latestAttempts(runs ?? []);
    const shown = new Set(latest.map((l) => l.run.name));
    const hidden = new Set((runs ?? []).filter((r) => !shown.has(r.name) && r.run_id).map((r) => r.run_id as string));
    const under = (r: Summary): boolean => {
      for (let at: Summary | undefined = r, steps = 0; at?.parent && steps < 64; steps++) {
        if (hidden.has(at.parent.run)) return true;
        at = (runs ?? []).find((x) => x.run_id === at?.parent?.run);
      }
      return false;
    };
    const count = new Map(latest.map((l) => [l.run.name, l.attempts]));
    const list = (runs ?? []).filter((r) => shown.has(r.name) && !under(r));
    return { list, count };
  }, [runs]);
  const attemptNames = (name: string) => attemptsOf(runs ?? [], name).map((a) => a.name);
  // Each row, and the day heading over the first top-level run of each day.
  const listed = (() => {
    if (!runs) return [];
    const rows = filtering
      ? folded.list.filter((r) => attemptNames(r.name).some((n) => {
          const run = runs.find((x) => x.name === n);
          return run !== undefined && keeps(factsOf(run), runFilter, query, titleFor(n), n);
        }))
        .sort((a, b) => (startedMs(b.name) ?? 0) - (startedMs(a.name) ?? 0))
        .map((r) => ({ run: r, depth: 0, children: childCount(r) }))
      : visibleRows(inTreeOrder(folded.list), expanded, opened ? null : selected);
    let last: string | null = null;
    return rows.map((row) => {
      const day = row.depth === 0 ? dayOf(row.run.name, wall) : null;
      const heading = day !== null && day !== last ? day : null;
      if (day !== null) last = day;
      return { ...row, day: heading };
    });
  })();
  const homeRuns: HomeRun[] = folded.list.map((r) => ({
    name: r.name, title: titleFor(r.name), facts: factsOf(r), sub: Boolean(r.parent),
    outcome: checked.get(r.name)?.outcome ?? null, children: childCount(r),
  }));
  const missing = SERVED && selected && runs && !runs.some((r) => r.name === selected) ? selected : null;
  const allAnswers: Answer[] = (runs ?? []).flatMap((r) => checked.get(r.name)?.answers ?? []);
  const allUsage: RunUsage[] = (runs ?? []).flatMap((r) => checked.get(r.name)?.usage ?? []);
  const allRecords: RunRecord[] = (runs ?? []).flatMap((r) => checked.get(r.name)?.record ?? []);
  const searchable: Searchable[] = (runs ?? []).flatMap((r) => {
    const c = checked.get(r.name);
    return c && c.status.state !== "failed"
      ? [{ run: r.name, title: titleFor(r.name), facts: c.facts, committed: c.committed, host: r.host }] : [];
  });
  const attempts = runs && shownName ? attemptsOf(runs, shownName) : [];
  const linked = group && runs && shownName ? (
    <LinkedRuns runs={runs} name={shownName} check={group} titleOf={titleFor}
                onOpen={(name) => {
                  setOpened(null);
                  setSelected(name);
                }} />
  ) : null;
  const links = linked || attempts.length > 1 ? (
    <>
      {attempts.length > 1 && shownName ? (
        <AttemptLinks attempts={attempts} current={shownName} onOpen={(name) => go({ kind: "run", run: name })} />) : null}
      {linked}
    </>
  ) : undefined;
  return (
    <div
      className="flex h-screen"
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault();
        const file = e.dataTransfer.files[0];
        if (file) void open(file);
      }}
    >
      {sideOpen ? (
      <aside className="flex w-72 shrink-0 flex-col border-r border-neutral-200 bg-white dark:border-neutral-800 dark:bg-neutral-950" data-testid="sidebar">
        {ledger && ledgerWords(ledger) && (
          <div className="border-b border-red-300 bg-red-50 px-3 py-2 text-xs text-red-900 dark:border-red-800 dark:bg-red-950 dark:text-red-200"
               role="alert" data-testid="ledger-alarm" data-state={ledger.state}>
            <p className="font-semibold">{ledgerWords(ledger)}</p>
            <p className="mt-1">This browser is one witness: someone who can change its data could fool it too.</p>
            {(ledger.state === "rewritten" || ledger.state === "key-changed") && (
              <button type="button" data-testid="ledger-accept"
                      onClick={() => { keepHere(null); setLedgerAt((n) => n + 1); }}
                      className="mt-1 underline decoration-dotted">Accept the ledger as it is now</button>)}
          </div>)}
        {SERVED && <TpmEnroll />}
        {stampWords(stamps) && (
          <div className="border-b border-red-300 bg-red-50 px-3 py-2 text-xs text-red-900 dark:border-red-800 dark:bg-red-950 dark:text-red-200"
               role="alert" data-testid="stamp-alarm">
            <p className="font-semibold">{stampWords(stamps)}.</p>
            <p className="mt-1">No key on this machine can make a timestamp for an earlier time.</p>
          </div>)}
        <header className="border-b border-neutral-200 p-3 dark:border-neutral-800">
          <div className="flex items-center gap-2">
            <button type="button" data-testid="home-open"
                    onClick={() => go({ kind: "home" })}
                    className="min-w-0 flex-1 truncate text-left text-sm font-semibold hover:text-violet-700 dark:hover:text-violet-300"
                    title="Home: what needs you, what is running, what went wrong">
              <h1 className="inline">AgenTrust runs</h1>
            </button>
            <button type="button" onClick={() => setHelpOpen(true)} data-testid="help-open" aria-label="Help"
                    title="Keys and the words the dashboard uses ( ? )"
                    className="rounded px-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-900">?</button>
            <button type="button" onClick={() => setSideOpen(false)} data-testid="sidebar-hide" aria-label="Hide the run list"
                    title="Hide the run list" className="rounded px-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-900">«</button>
          </div>
          <div className="mt-2 flex gap-1.5">
            <label className="flex-1 cursor-pointer rounded-md border border-neutral-300 px-2 py-1 text-center text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900"
                   title="Open a bundle.json or an incident export from disk; it is verified here">
              Open a file
              <input
                type="file"
                accept=".json,application/json"
                className="hidden"
                data-testid="open-bundle"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void open(file);
                  e.target.value = "";
                }}
              />
            </label>
            {SERVED && (
              <button onClick={() => setControlsOpen(true)} data-testid="controls-open"
                title="Rules for your agents: what they must not do, and what you prefer (controls.md)"
                className="flex-1 rounded-md border border-neutral-300 px-2 py-1 text-center text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
                Controls
              </button>)}
            {SERVED && (
              <button onClick={() => go({ kind: "answers" })} data-testid="answers-open" aria-pressed={answersOpen}
                title="Approval history: every action you allowed or denied, across runs"
                className={`flex-1 rounded-md border px-2 py-1 text-center text-xs hover:bg-neutral-100 dark:hover:bg-neutral-900 ${answersOpen
                  ? "border-violet-500 text-violet-800 dark:text-violet-300" : "border-neutral-300 dark:border-neutral-700"}`}>
                Approvals
              </button>)}
          </div>
          {problem && <p className="mt-2 text-xs text-red-700 dark:text-red-400">{problem}</p>}
          {signedIn === false && (
            <p data-testid="signed-out" className="mt-2 rounded bg-amber-50 p-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-200">
              Read only. To answer or change rules, sign in: run <code>agentrust open</code> in a terminal.
            </p>)}
          {waiting + choosing > 0 && (
            <button data-testid="waiting-all" onClick={() => {
              setOpened(null);
              setSelected(waitingRuns[0]?.name ?? null);
              setWhole(false);
            }} className="mt-2 block w-full rounded-md bg-amber-500 px-2 py-1 text-center text-xs font-semibold text-white hover:bg-amber-600">
              {waitingWords(waiting, choosing, questions)}
            </button>
          )}
          <NotifyToggle />
          {SERVED && passkeyCount !== null && (
            <button type="button" onClick={() => setPasskeysOpen(true)} data-testid="passkeys-open"
                    title="Sign each answer with your passkey: no one else can answer for you"
                    className="mt-1.5 flex w-full items-center gap-2 text-left text-xs text-neutral-600 hover:text-violet-700 dark:text-neutral-400 dark:hover:text-violet-300">
              <span aria-hidden>🔑</span>
              {passkeyCount ? `Answers signed with your passkey (${passkeyCount})` : "Sign your answers with a passkey"}
            </button>
          )}
          {hosts.length > 0 && <Servers hosts={hosts} />}
          {runs && runs.length > 0 && (
            <>
              <div className="mt-2 flex gap-1">
                <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search runs"
                       data-testid="runs-search" aria-label="Search the runs"
                       onKeyDown={(e) => {
                         if (e.key === "Enter" && query.trim().length >= 2) {
                           go({ kind: "find", query: query.trim() });
                           setQuery("");
                         }
                       }}
                       className="min-w-0 flex-1 rounded-md border border-neutral-300 bg-white px-2 py-1 text-xs dark:border-neutral-700 dark:bg-neutral-900" />
                <button type="button" data-testid="find-open-page"
                        title="Search inside every run: tools, signals, answers, commands, files, addresses (Enter)"
                        onClick={() => {
                          go({ kind: "find", query: query.trim() });
                          setQuery("");
                        }}
                        className="shrink-0 rounded-md border border-neutral-300 px-2 text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
                  Inside runs</button>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-1" role="group" aria-label="Show runs">
                {RUN_FILTERS.map(([f, label]) => {
                  const n = runs.filter((r) => keeps(factsOf(r), f, "", "", r.name)).length;
                  return (
                    <button key={f} type="button" onClick={() => setRunFilter(f)} aria-pressed={runFilter === f}
                            data-testid={`runs-filter-${f}`} disabled={f !== "all" && n === 0}
                            className={`whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] disabled:opacity-40 ${runFilter === f
                              ? "border-violet-600 bg-violet-600 text-white"
                              : "border-neutral-300 text-neutral-700 hover:bg-neutral-100 dark:border-neutral-700 dark:text-neutral-300 dark:hover:bg-neutral-800"}`}>
                      {label} <span className="tabular-nums opacity-80">{n}</span>
                    </button>
                  );
                })}
              </div>
            </>
          )}
        </header>
        <nav className="relative flex-1 overflow-y-auto" aria-label="Runs">
          {!SERVED && (
            <p className="p-3 text-xs text-neutral-500">Opened from disk: open or drop a bundle.json or an incident export.</p>
          )}
          {SERVED && runs?.length === 0 && <p className="p-3 text-xs text-neutral-500">No runs yet.</p>}
          {runs && listed.length === 0 && runs.length > 0 && (
            <p className="p-3 text-xs text-neutral-500" data-testid="runs-empty">No run matches.</p>
          )}
          {listed.map(({ run: r, depth, children, day }) => {
            const open = expanded.has(r.name);
            return (
              <div key={r.name}>
                {day && (
                  <div className="sticky top-0 z-[1] border-b border-neutral-100 bg-neutral-50 px-3 py-1 text-[11px] font-semibold uppercase tracking-wide text-neutral-500 dark:border-neutral-900 dark:bg-neutral-900"
                       data-testid="runs-day">{day}</div>
                )}
                <div data-testid="run-row" data-depth={depth}
                     className={`flex border-b border-neutral-100 text-xs dark:border-neutral-900 ${
                       !opened && selected !== null && attemptNames(r.name).includes(selected) ? "bg-violet-50 dark:bg-violet-950/40" : "hover:bg-neutral-50 dark:hover:bg-neutral-900"}`}
                     style={depth ? { paddingLeft: `${depth}rem` } : undefined}>
                  {children > 0 && !filtering ? (
                    <button aria-expanded={open} data-testid="expand"
                            aria-label={`${open ? "Collapse" : "Expand"} ${children} sub-run${children === 1 ? "" : "s"}`}
                            title={`${open ? "Hide" : "Show"} the ${children} run${children === 1 ? "" : "s"} it delegated`}
                            onClick={() => setExpanded(r.name, !open)}
                            className="w-6 shrink-0 self-stretch text-[10px] text-neutral-500 hover:bg-neutral-200 dark:hover:bg-neutral-800">
                      <span className={`inline-block transition-transform ${open ? "rotate-90" : ""}`}>▶</span>
                    </button>
                  ) : <span className="w-6 shrink-0" />}
                  <button
                    onClick={() => {
                      setOpened(null);
                      setSelected(r.name);
                      setWhole(true); // a run chosen in the list opens on its group, if it has one
                    }}
                    className="min-w-0 flex-1 py-2 pr-3 text-left"
                  >
                    {depth > 0 && <div className="text-[10px] text-orange-700 dark:text-orange-400">↳ delegated</div>}
                    <RunSummary summary={r} checked={checked.get(r.name)} quiet={quietOf(r.name)}
                                children={children} expanded={open} now={wall} attempts={folded.count.get(r.name) ?? 1} />
                  </button>
                </div>
              </div>
            );
          })}
        </nav>
      </aside>
      ) : (
        <div className="flex w-10 shrink-0 flex-col items-center gap-2 border-r border-neutral-200 py-3 dark:border-neutral-800" data-testid="sidebar-rail">
          <button type="button" onClick={() => setSideOpen(true)} data-testid="sidebar-show" aria-label="Show the run list"
                  title="Show the run list" className="rounded px-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-900">»</button>
          <button type="button" onClick={() => setHelpOpen(true)} aria-label="Help" title="Keys and the words the dashboard uses ( ? )"
                  className="rounded px-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-900">?</button>
          {waiting + choosing > 0 && (
            <span className="rounded-full bg-amber-500 px-1.5 text-[10px] font-semibold text-white" title={waitingWords(waiting, choosing, questions)}>
              {waiting + choosing}</span>
          )}
        </div>
      )}
      <main className="flex min-w-0 flex-1 flex-col">
        {group && (
          <div className="flex gap-1 border-b border-neutral-200 px-3 py-1 text-xs dark:border-neutral-800" role="tablist">
            {([[true, `Whole group${group.state === "done" ? ` (${group.count} runs)` : ""}`], [false, "This run"]] as const)
              .map(([value, text]) => (
                <button key={text} role="tab" aria-selected={whole === value} onClick={() => setWhole(value)}
                        data-testid={value ? "show-group" : "show-run"}
                        className={`rounded px-2 py-0.5 ${whole === value ? "bg-neutral-800 text-white dark:bg-neutral-200 dark:text-black" : ""}`}>
                  {text}
                </button>
              ))}
          </div>
        )}
        <div className="relative min-h-0 flex-1">
        {group && whole && (
          // Over the run's view rather than instead of it: the run's graph stays
          // laid out (only invisible), so it is drawn at its real size when shown.
          <div className="absolute inset-0 z-10 bg-white dark:bg-neutral-950">
            {group.state === "done"
              ? <GroupView runs={group.runs} check={group} titleOf={titleFor} quietOf={quietOf}
                           onOpenRun={(name) => {
                             setWhole(false);
                             setOpened(null);
                             setSelected(name);
                           }} />
              : <p className="p-6 text-sm text-neutral-500">{group.state === "checking" ? "Reading the group…" : "The group could not be read."}</p>}
          </div>
        )}
        <div className={`absolute inset-0 ${group && whole ? "invisible" : ""}`}
             aria-hidden={group && whole ? true : undefined}>
        {views.length && (opened || selected) ? views.map((v) => (
          <div key={v.key} className={`absolute inset-0 ${v.visible ? "" : "invisible"}`} data-run={v.run.name}
               aria-hidden={v.visible ? undefined : true} data-testid={v.visible ? "run-view" : "run-view-loading"}>
            <RunView run={v.run} served={v.served} label={v.label}
                     asks={v.served && v.key === current?.key ? asks : undefined}
                     ways={v.served && v.key === current?.key ? ways : undefined}
                     related={v.served ? relatedRuns(runs ?? [], v.run.name, titleFor) : undefined}
                     links={v.key === current?.key ? links : undefined}
                     onReady={v.key === current?.key ? ready : undefined}
                     knownNames={v.served ? checked.get(v.run.name)?.names : undefined}
                     quiet={v.served ? quietOf(v.run.name) : null}
                     onCompare={v.served ? () => go({ kind: "compare", a: v.run.name, b: null }) : undefined} />
          </div>
        )) : SERVED && compare ? (
          <Compare runs={(runs ?? []).map((r) => r.name)} a={compare.a} b={compare.b} titleOf={titleFor}
                   onPick={(b) => go({ kind: "compare", a: compare.a, b }, true)}
                   onBack={() => go({ kind: "run", run: compare.a })}
                   onOpen={(run, step) => {
                     history.pushState(null, "", linkTo({ run, step, tab: null, view: null }));
                     show({ kind: "run", run });
                   }} />
        ) : SERVED && findOpen ? (
          <Find runs={searchable} initial={findQuery} onBack={() => go({ kind: "home" })}
                onQuery={(q) => go({ kind: "find", query: q }, true)}
                left={{ checking: (runs ?? []).filter((r) => checked.get(r.name)?.finished !== r.finished).length,
                        failed: (runs ?? []).filter((r) => checked.get(r.name)?.status.state === "failed").length }}
                onOpen={(run, step) => {
                  history.pushState(null, "", linkTo({ run, step, tab: null, view: null }));
                  show({ kind: "run", run });
                }} />
        ) : SERVED && agentsOpen ? (
          <TrackRecord cards={scorecards(allRecords)} now={wall}
                       left={{ checking: (runs ?? []).filter((r) => checked.get(r.name)?.finished !== r.finished).length,
                               failed: (runs ?? []).filter((r) => checked.get(r.name)?.status.state === "failed").length,
                               unnamed: allRecords.filter((r) => r.agent === null).length }}
                       onBack={() => go({ kind: "home" })}
                       onOpen={(run) => go({ kind: "run", run })} />
        ) : SERVED && answersOpen ? (
          <Answers answers={allAnswers} titleOf={titleFor} now={wall}
                   left={{ checking: (runs ?? []).filter((r) => checked.get(r.name)?.finished !== r.finished).length,
                           failed: (runs ?? []).filter((r) => checked.get(r.name)?.status.state === "failed").length }}
                   onBack={() => go({ kind: "home" })}
                   onOpen={(a) => {
                     history.pushState(null, "", linkTo({ run: a.run, step: a.step, tab: null, view: null }));
                     show({ kind: "run", run: a.run });
                   }} />
        ) : SERVED ? (
          <Home runs={homeRuns} signedIn={signedIn} missing={missing} now={wall}
                gone={ledger ? goneRuns(ledger, new Set((runs ?? []).filter((r) => !r.host).map((r) => r.name))) : []}
                given={allAnswers.length} onAnswers={() => go({ kind: "answers" })}
                agents={new Set(allRecords.flatMap((r) => (r.agent ? [r.agent.name] : []))).size}
                onAgents={() => go({ kind: "agents" })}
                usage={allUsage} answers={allAnswers}
                onOpen={(name) => {
                  setOpened(null);
                  setSelected(name);
                  setWhole(true);
                }} />
        ) : (
          <p className="p-6 text-sm text-neutral-500">
            Choose a run, or open a bundle.json. Every run is verified here, in this browser.
          </p>
        )}
        </div>
        </div>
      </main>
      {controlsOpen && <ControlsPanel onClose={() => setControlsOpen(false)} />}
      {helpOpen && <Help onClose={() => setHelpOpen(false)} />}
      {passkeysOpen && <PasskeysPanel onClose={() => setPasskeysOpen(false)} onChange={setPasskeyCount} />}
    </div>
  );
}

const EXPANDED_KEY = "agentrust.expanded";

/** Which runs have their sub-runs shown: collapsed unless opened, remembered in
 * this browser (a convenience: the page works the same without storage). */
function useExpanded(): [ReadonlySet<string>, (name: string, open: boolean) => void] {
  const [expanded, setState] = useState<ReadonlySet<string>>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(EXPANDED_KEY) ?? "[]") as unknown;
      return new Set(Array.isArray(saved) ? saved.filter((n): n is string => typeof n === "string") : []);
    } catch {
      return new Set();
    }
  });
  const set = useCallback((name: string, open: boolean) => setState((old) => {
    const next = new Set(old);
    if (open) next.add(name);
    else next.delete(name);
    try {
      localStorage.setItem(EXPANDED_KEY, JSON.stringify([...next]));
    } catch {
      // storage off: remembered for this page only
    }
    return next;
  }), []);
  return [expanded, set];
}

interface Shown {
  key: string;
  run: RunData;
  served: boolean;
  label: string | null;
}

/** The views to render when switching runs: the run on screen stays there,
 * untouched, while the next one loads, verifies and draws out of sight; then
 * they swap in one frame. Each view is keyed by its run, so the one leaving
 * is the same component and is not rebuilt. */
function useSwap(current: Shown | null): { views: (Shown & { visible: boolean })[]; ready: () => void } {
  const [drawn, setDrawn] = useState<Shown | null>(null);
  const [readyKey, setReadyKey] = useState<string | null>(null);
  const key = current?.key ?? null;
  const ready = useCallback(() => setReadyKey(key), [key]);
  // A view that never reports ready (nothing to draw) is shown after a moment.
  useEffect(() => {
    if (!key) return;
    const timer = setTimeout(() => setReadyKey(key), 1500);
    return () => clearTimeout(timer);
  }, [key]);
  // The view on screen follows its run as it grows.
  useEffect(() => {
    if (current && (readyKey === current.key || drawn === null || drawn.key === current.key)
        && (drawn?.key !== current.key || drawn.run !== current.run || drawn.label !== current.label
            || drawn.served !== current.served)) {
      setDrawn(current);
    }
  });
  if (!current) return { views: drawn ? [{ ...drawn, visible: true }] : [], ready };
  if (!drawn || drawn.key === current.key || readyKey === current.key) {
    return { views: [{ ...current, visible: true }], ready };
  }
  return { views: [{ ...drawn, visible: true }, { ...current, visible: false }], ready };
}

/** A run from the service, kept current: a snapshot, new blocks, then its
 * bundle; and the actions it holds for a person, and the ways waiting for
 * their choice, as they change. */
function useLiveRun(name: string | null): { run: RunData | null; asks: readonly Ask[]; ways: readonly Ways[] } {
  const [run, setRun] = useState<RunData | null>(null);
  const [asks, setAsks] = useState<readonly Ask[]>([]);
  const [ways, setWays] = useState<readonly Ways[]>([]);
  useEffect(() => {
    setRun(null);
    setAsks([]);
    setWays([]);
    if (!name) return;
    const source = new EventSource(`api/runs/${encodeURIComponent(name)}/events`);
    source.addEventListener("asks", (e) => setAsks(JSON.parse((e as MessageEvent).data)));
    source.addEventListener("ways", (e) => setWays(JSON.parse((e as MessageEvent).data)));
    source.addEventListener("run", (e) => setRun(JSON.parse((e as MessageEvent).data)));
    source.addEventListener("blocks", (e) => {
      const blocks = JSON.parse((e as MessageEvent).data) as unknown[];
      setRun((r) => (r ? { ...r, blocks: [...r.blocks, ...blocks] } : r));
    });
    source.addEventListener("finished", (e) => {
      setRun(JSON.parse((e as MessageEvent).data));
      setAsks([]);
      setWays([]);
      source.close();
    });
    return () => source.close();
  }, [name]);
  return { run, asks, ways };
}

const NOTIFY_KEY = "agentrust.notify";
const SIDE_KEY = "agentrust.sidebar";
const RUN_FILTERS: [RunFilter, string][] = [["all", "All"], ["waiting", "Needs you"], ["live", "Live"], ["problems", "Problems"]];

/** The time now, by this browser's clock, kept current each half minute: for
 * "5 min ago" and the day headings. */
function useWallClock(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

/** Whether this browser should notify when an action starts waiting (kept per browser). */
function notifyOn(): boolean {
  try {
    return localStorage.getItem(NOTIFY_KEY) === "on" && "Notification" in window
      && Notification.permission === "granted";
  } catch {
    return false;
  }
}

/** A run's attempts, to switch between: Attempt 1 · 2 · 3, the shown one marked;
 * one that re-ran an earlier attempt than the one before it says so. */
function AttemptLinks({ attempts, current, onOpen }: {
  attempts: readonly Attempt[]; current: string; onOpen: (name: string) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-x-1 gap-y-1 border-b border-neutral-200 bg-sky-50 px-3 py-1 text-xs dark:border-neutral-800 dark:bg-sky-950/30"
         data-testid="attempts" role="group" aria-label="The run's attempts">
      <span className="mr-1 text-neutral-600 dark:text-neutral-400">↻ Re-run:</span>
      {attempts.map((a) => (
        <button key={a.name} type="button" onClick={() => onOpen(a.name)} aria-current={a.name === current || undefined}
                data-testid="attempt" title={`${a.name}${a.from !== null && a.from !== a.number - 1 ? `, re-run from attempt ${a.from}` : ""}`}
                className={`whitespace-nowrap rounded-full border px-2 py-0.5 ${a.name === current
                  ? "border-sky-700 bg-sky-700 text-white" : "border-sky-300 text-sky-900 hover:bg-sky-100 dark:border-sky-800 dark:text-sky-200 dark:hover:bg-sky-900"}`}>
          Attempt{"\u00a0"}{a.number}{a.from !== null && a.from !== a.number - 1 ? ` (from ${a.from})` : ""}</button>
      ))}
    </div>
  );
}

/** The runs linked to *name* by hand-offs, as listed: the run that handed it its
 * task, and the runs it handed tasks to. */
function relatedRuns(runs: readonly Summary[], name: string, titleOf: (name: string) => string) {
  const me = runs.find((r) => r.name === name);
  if (!me) return [];
  const parent = me.parent ? runs.find((r) => r.run_id === me.parent?.run) : undefined;
  const children = me.run_id ? runs.filter((r) => r.parent?.run === me.run_id) : [];
  return [
    ...(parent ? [{ name: parent.name, role: "handed this run its task", label: titleOf(parent.name) }] : []),
    ...children.map((c) => ({ name: c.name, role: "was handed a task by this run", label: titleOf(c.name) })),
  ];
}

/** A browser notification each time more answers wait than before. */
function useNotifyOnMore(waiting: number): void {
  const last = useRef(waiting);
  useEffect(() => {
    if (waiting > last.current && notifyOn()) {
      try {
        new Notification("AgenTrust: a run waits for your answer", {
          body: `${waiting} answer${waiting === 1 ? "" : "s"} wait${waiting === 1 ? "s" : ""}`,
          tag: "agentrust-asks",
        });
      } catch {
        // not allowed here: the list still shows them
      }
    }
    last.current = waiting;
  }, [waiting]);
}

function NotifyToggle() {
  const [on, setOn] = useState(notifyOn);
  if (!SERVED || !("Notification" in window)) return null;
  const toggle = async () => {
    if (on) {
      try {
        localStorage.setItem(NOTIFY_KEY, "off");
      } catch {
        // per browser only
      }
      return setOn(false);
    }
    const granted = Notification.permission === "granted" || (await Notification.requestPermission()) === "granted";
    try {
      localStorage.setItem(NOTIFY_KEY, granted ? "on" : "off");
    } catch {
      // per browser only
    }
    setOn(granted);
  };
  return (
    <button data-testid="notify" role="switch" aria-checked={on} aria-pressed={on} onClick={() => void toggle()}
            title={on ? "This browser notifies you when an action waits. Click to turn off." : "Get a browser notification when an action waits for you"}
            className="mt-2 flex w-full items-center gap-2 text-left text-xs text-neutral-600 dark:text-neutral-400">
      <span aria-hidden className={`relative inline-flex h-4 w-7 shrink-0 rounded-full transition-colors ${on ? "bg-violet-600" : "bg-neutral-300 dark:bg-neutral-700"}`}>
        <span className={`absolute top-0.5 h-3 w-3 rounded-full bg-white shadow transition-transform ${on ? "translate-x-3.5" : "translate-x-0.5"}`} />
      </span>
      Notify me when an action waits
    </button>
  );
}

/** A run's start, read from its name (`YYYYMMDDTHHMMSSZ-...`), in local time. */
export function startedAt(name: string): string | null {
  // A server's run is named host~run.
  const m = /^(?:[a-z0-9][a-z0-9-]*~)?(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z/.exec(name);
  if (!m) return null;
  const [, y, mo, d, h, mi, se] = m.map(Number) as number[];
  return clock(Date.UTC(y as number, (mo as number) - 1, d, h, mi, se), true);
}

interface Checked {
  status: Status;
  outcome: string | null;
  names: Names;
  /** Your answers in the run, from its verified record (none when it did not verify). */
  answers: Answer[];
  /** What searching every run reads of it (empty when it did not verify). */
  facts: Fact[];
  committed: Committed;
  /** What it adds to the home page's charts (null when it did not verify). */
  usage: RunUsage | null;
  /** What it adds to its agent's track record (null when it did not verify). */
  record: RunRecord | null;
  /** Whether the run had ended when it was checked: a live run is checked
   * once for its name, then again when it ends. */
  finished: boolean;
  /** The verdict of this browser's scan (TypeScript), to compare with the service's. */
  verdict: { classification: string; codes: readonly string[] } | null;
}

function RunSummary({ summary, checked, quiet, children, expanded, now, attempts = 1 }: {
  summary: Summary; checked: Checked | undefined; quiet: Quiet | null; children: number; expanded: boolean; now: number;
  attempts?: number;
}) {
  const time = startedAt(summary.name);
  const at = startedMs(summary.name);
  const title = titleOf(checked?.names ?? NO_NAMES, summary.label);
  const pill = pillOf({ finished: summary.finished, waiting: 0, status: checked?.status ?? null,
                        quiet: quiet ? { short: quietWords(quiet).short, gone: quiet.process === "gone" } : null });
  const outcome = checked ? checked.outcome : null;
  const said = summary.finished ? (outcome ? `run ${outcome}` : checked ? "no run_end" : "ended")
    : quiet ? `nothing recorded for ${span(quiet.seconds)}` : "running";
  return (
    <div title={`${title ?? time ?? summary.name}\n${time ? `${time} · ` : ""}${summary.name}\nedges: ${summary.edges.join(", ")}`}>
      <div className="flex items-center gap-2">
        <span className="min-w-0 flex-1 truncate text-[13px] font-medium text-neutral-900 dark:text-neutral-100" data-testid="run-title">
          {title ?? time ?? summary.name}</span>
        {/* The run's own name, for assistive tech and finding it: shown on hover. */}
        <span className="sr-only">{summary.name}</span>
        {summary.host && (
          <span className="shrink-0 rounded border border-sky-300 px-1 font-mono text-[10px] text-sky-800 dark:border-sky-800 dark:text-sky-300"
                data-testid="run-host" title={`On the server ${summary.host}, reached over SSH`}>{summary.host}</span>
        )}
        {disagree(summary, checked) && (
          <span className="shrink-0 whitespace-nowrap rounded-full bg-red-600 px-2 py-0.5 text-[11px] font-semibold text-white"
                data-testid="run-disagree"
                title="This browser's verifier (TypeScript) and the dashboard service's (Python) did not find the same: open the run and scan it">
            Verifiers disagree</span>)}
        <Pill tone={pill.tone} testId="run-status" title={quiet ? quietWords(quiet).detail : undefined}>{pill.text}</Pill>
      </div>
      <div className="mt-0.5 flex items-center gap-1.5 text-neutral-500">
        <span className="truncate">{at !== null ? `${ago(at, now)} · ` : ""}{said}</span>
        {attempts > 1 && (
          <span className="shrink-0 whitespace-nowrap rounded bg-sky-50 px-1 text-[10px] text-sky-800 dark:bg-sky-950/40 dark:text-sky-300"
                data-testid="run-attempts" title="Re-run: this is its latest attempt; the others are inside it">
            {attempts}{"\u00a0"}attempts</span>
        )}
        {children > 0 && (
          <span className="shrink-0 rounded bg-orange-50 px-1 text-[10px] text-orange-700 dark:bg-orange-950/40 dark:text-orange-300"
                title={expanded ? "Its sub-runs are listed under it" : "Its sub-runs are folded under it"}>
            {children} sub-run{children === 1 ? "" : "s"}</span>
        )}
        {(summary.waiting ?? 0) > 0 && (
          <span className="shrink-0 rounded bg-amber-500 px-1 text-[10px] font-semibold text-white" data-testid="run-waiting"
                title="Actions this run holds until you answer them">
            Needs you {summary.waiting}
          </span>
        )}
        {(summary.choosing ?? 0) > 0 && (
          <span className="shrink-0 rounded bg-indigo-600 px-1 text-[10px] font-semibold text-white" data-testid="run-choosing"
                title="Other ways the model proposed, waiting for your choice">
            {summary.choosing} to choose
          </span>
        )}
      </div>
    </div>
  );
}

/** Each run in the list, verified here one at a time in the background, so the
 * list shows what this browser checked rather than what a file says: a live run
 * once as it is (for its name), and again once it has ended. */
function useCheckedRuns(runs: Summary[] | null): Map<string, Checked> {
  const [checked, setChecked] = useState<Map<string, Checked>>(new Map());
  const todo = (runs ?? []).filter((r) => checked.get(r.name)?.finished !== r.finished);
  const next = todo[0]?.name ?? null;
  const nextFinished = todo[0]?.finished ?? false;
  useEffect(() => {
    if (!next) return;
    let current = true;
    let worker: Worker | null = null;
    let names: Promise<Names> = Promise.resolve(NO_NAMES);
    let finished = nextFinished;
    // A run that fails verification gets no name from its record: the record
    // cannot be relied on for one.
    const done = (v: Verified) => {
      const failed = v.status.state === "failed";
      const given = failed ? [] : answersOf(next, v.blocks, v.digests);
      void (failed ? Promise.resolve(NO_NAMES) : names)
      .then((n) => current && setChecked((old) => new Map(old).set(next, {
        status: v.status, outcome: outcomeOf(v.blocks), names: n, finished,
        verdict: v.scan ? { classification: v.scan.classification, codes: v.scan.codes } : null,
        answers: given,
        usage: failed ? null : usageOf(v.blocks),
        record: failed ? null
          : recordOf(next, v.blocks, (v.report?.signals ?? []) as { signal: string; severity: string }[], given),
        ...(v.status.state === "failed" ? { facts: [], committed: new Map() }
          : indexOf(v.blocks, v.digests, (v.report?.signals ?? []) as never)) })));
    };
    void fetch(`api/runs/${encodeURIComponent(next)}`)
      .then((r) => (r.ok ? (r.json() as Promise<RunData>) : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((run) => {
        if (!current) return;
        finished = run.finished;
        names = runNames(run);
        try {
          worker = new VerifyWorker();
          worker.onmessage = (e: MessageEvent<Verified>) => done(e.data);
          worker.onerror = () => void verify(run).then(done);
          worker.postMessage(run);
        } catch {
          void verify(run).then(done); // no workers here
        }
      })
      .catch(() => current && setChecked((old) => new Map(old).set(next, {
        status: { state: "failed", reasons: ["could not be read"] }, outcome: null, names: NO_NAMES,
        finished: nextFinished, answers: [], usage: null, record: null, facts: [], committed: new Map(), verdict: null })));
    return () => {
      current = false;
      worker?.terminate();
    };
  }, [next, nextFinished]);
  return checked;
}
