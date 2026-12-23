import { runInLink } from "./link";
import { useCallback, useEffect, useRef, useState } from "react";
import { waitingTotals, waitingWords, type Ask, type Ways } from "./asks";
import { quietFor, quietWords, readFile, span, verify, type Quiet, type RunData, type ServerClock, type Status, type Verified } from "./model";
import { NO_NAMES, runNames, titleOf, type Names } from "./naming";
import { clock } from "./time";
import { outcomeOf, RunView } from "./RunView";
import { inTreeOrder, LinkedRuns, useGroup, visibleRows } from "./linked";
import { GroupView } from "./group";
import { ControlsPanel } from "./ControlsPanel";
import VerifyWorker from "./verify.worker?worker&inline";

interface Summary {
  name: string;
  finished: boolean;
  outcome: string | null;
  edges: string[];
  /** The owner's label, from the run directory; not part of the record. */
  label: string | null;
  /** The run's id and the run its run_start says delegated it: for placing it. */
  run_id: string | null;
  parent: { run: string; credential: string } | null;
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
  const [serverClock, setServerClock] = useState<ServerClock | null>(null);
  // `#run=NAME` opens a run straight away (`agentrust <agent>` opens the page so).
  const [selected, setSelected] = useState<string | null>(() => (SERVED ? runInLink(location.hash) : null));
  const [opened, setOpened] = useState<RunData | null>(null);
  // Each file opened is a new run: its view starts over at "Verifying", so the
  // last run's status is never shown for it.
  const [openCount, setOpenCount] = useState(0);
  const [problem, setProblem] = useState<string | null>(null);
  const signedIn = useSignedIn();
  const [controlsOpen, setControlsOpen] = useState(false);
  // A run in a group opens on the whole group; "This run" shows it alone.
  const [whole, setWhole] = useState(true);
  const [expanded, setExpanded] = useExpanded();
  const { run: live, asks, ways } = useLiveRun(opened ? null : selected);
  const checked = useCheckedRuns(runs);

  useEffect(() => {
    if (!SERVED) return;
    const follow = () => {
      const name = runInLink(location.hash);
      if (name) {
        setOpened(null);
        setSelected(name);
      }
    };
    window.addEventListener("hashchange", follow);
    return () => window.removeEventListener("hashchange", follow);
  }, []);

  useEffect(() => {
    if (!SERVED) return;
    const source = new EventSource("api/events");
    source.addEventListener("now", (e) =>
      setServerClock({ server: JSON.parse((e as MessageEvent).data), at: performance.now() }));
    source.addEventListener("runs", (e) => setRuns(JSON.parse((e as MessageEvent).data)));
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
  const { waiting, choosing } = waitingTotals(waitingRuns, runs ?? []);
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

  const run = opened ?? live;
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
  const links = group && runs && shownName ? (
    <LinkedRuns runs={runs} name={shownName} check={group} titleOf={titleFor}
                onOpen={(name) => {
                  setOpened(null);
                  setSelected(name);
                }} />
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
      <aside className="flex w-72 shrink-0 flex-col border-r border-neutral-200 dark:border-neutral-800">
        <header className="border-b border-neutral-200 p-3 dark:border-neutral-800">
          <h1 className="text-sm font-semibold">AgenTrust runs</h1>
          <label className="mt-2 block cursor-pointer rounded border border-neutral-300 px-2 py-1 text-center text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
            Open a bundle or incident file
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
            }} className="mt-2 block w-full rounded bg-amber-500 px-2 py-1 text-center text-xs font-semibold text-white hover:bg-amber-600">
              {waitingWords(waiting, choosing)}
            </button>
          )}
          {SERVED && (
            <button onClick={() => setControlsOpen(true)} data-testid="controls-open"
              title="Rules for your agents: what they must not do, and what you prefer (controls.md)"
              className="mt-2 block w-full rounded border border-neutral-300 px-2 py-1 text-center text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
              Controls
            </button>)}
          <NotifyToggle />
        </header>
        <nav className="flex-1 overflow-y-auto" aria-label="Runs">
          {!SERVED && (
            <p className="p-3 text-xs text-neutral-500">Opened from disk: open or drop a bundle.json or an incident export.</p>
          )}
          {SERVED && runs?.length === 0 && <p className="p-3 text-xs text-neutral-500">No runs yet.</p>}
          {runs && visibleRows(inTreeOrder(runs), expanded, opened ? null : selected).map(({ run: r, depth, children }) => {
            const open = expanded.has(r.name);
            return (
              <div key={r.name} data-testid="run-row" data-depth={depth}
                   className={`flex border-b border-neutral-100 text-xs dark:border-neutral-900 ${
                     !opened && selected === r.name ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}
                   style={depth ? { paddingLeft: `${depth}rem` } : undefined}>
                {children > 0 ? (
                  <button aria-expanded={open} data-testid="expand"
                          aria-label={`${open ? "Collapse" : "Expand"} ${children} sub-run${children === 1 ? "" : "s"}`}
                          title={`${open ? "Hide" : "Show"} the ${children} run${children === 1 ? "" : "s"} it delegated`}
                          onClick={() => setExpanded(r.name, !open)}
                          className="w-6 shrink-0 self-stretch text-sm font-semibold text-neutral-700 hover:bg-neutral-200 dark:text-neutral-300 dark:hover:bg-neutral-800">
                    <span className={`inline-block transition-transform ${open ? "rotate-90" : ""}`}>&gt;</span>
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
                  <RunSummary summary={r} checked={checked.get(r.name)} quiet={quietOf(r.name)} />
                  {children > 0 && (
                    <div className="text-[10px] text-orange-700 dark:text-orange-400">
                      {children} sub-run{children === 1 ? "" : "s"}{open ? "" : " (collapsed)"}
                    </div>
                  )}
                </button>
              </div>
            );
          })}
        </nav>
      </aside>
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
        {views.length ? views.map((v) => (
          <div key={v.key} className={`absolute inset-0 ${v.visible ? "" : "invisible"}`}
               aria-hidden={v.visible ? undefined : true} data-testid={v.visible ? "run-view" : "run-view-loading"}>
            <RunView run={v.run} served={v.served} label={v.label}
                     asks={v.served && v.key === current?.key ? asks : undefined}
                     ways={v.served && v.key === current?.key ? ways : undefined}
                     related={v.served ? relatedRuns(runs ?? [], v.run.name, titleFor) : undefined}
                     links={v.key === current?.key ? links : undefined}
                     onReady={v.key === current?.key ? ready : undefined}
                     knownNames={v.served ? checked.get(v.run.name)?.names : undefined}
                     quiet={v.served ? quietOf(v.run.name) : null} />
          </div>
        )) : (
          <p className="p-6 text-sm text-neutral-500">
            Choose a run, or open a bundle.json. Every run is verified here, in this browser.
          </p>
        )}
        </div>
        </div>
      </main>
      {controlsOpen && <ControlsPanel onClose={() => setControlsOpen(false)} />}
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

/** Whether this browser should notify when an action starts waiting (kept per browser). */
function notifyOn(): boolean {
  try {
    return localStorage.getItem(NOTIFY_KEY) === "on" && "Notification" in window
      && Notification.permission === "granted";
  } catch {
    return false;
  }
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
    <button data-testid="notify" aria-pressed={on} onClick={() => void toggle()}
            className="mt-1 block w-full text-center text-[10px] text-neutral-500 hover:underline">
      {on ? "Notifying when an action waits (turn off)" : "Notify me when an action waits"}
    </button>
  );
}

/** A run's start, read from its name (`YYYYMMDDTHHMMSSZ-...`), in local time. */
export function startedAt(name: string): string | null {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z/.exec(name);
  if (!m) return null;
  const [, y, mo, d, h, mi, se] = m.map(Number) as number[];
  return clock(Date.UTC(y as number, (mo as number) - 1, d, h, mi, se), true);
}

interface Checked {
  status: Status;
  outcome: string | null;
  names: Names;
  /** Whether the run had ended when it was checked: a live run is checked
   * once for its name, then again when it ends. */
  finished: boolean;
}

const LIST_STATUS: Record<Status["state"], [string, string]> = {
  failed: ["verification failed", "bg-red-700 text-white"],
  truncated: ["truncated", "border border-red-700 text-red-800 dark:text-red-300"],
  live: ["live", "border border-neutral-400 text-neutral-700 dark:text-neutral-300"],
  hard: ["hard rule fired", "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200"],
  info: ["verified, signals", "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200"],
  none: ["verified", "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"],
};

const QUIET_STYLE = "border border-amber-600 text-amber-800 dark:text-amber-300";

function RunSummary({ summary, checked, quiet }: { summary: Summary; checked: Checked | undefined; quiet: Quiet | null }) {
  const time = startedAt(summary.name);
  const title = titleOf(checked?.names ?? NO_NAMES, summary.label);
  const [label, style] = !summary.finished
    ? (quiet ? [quietWords(quiet).short, quiet.process === "gone" ? LIST_STATUS.truncated[1] : QUIET_STYLE] : LIST_STATUS.live)
    : checked ? LIST_STATUS[checked.status.state] : ["checking…", "text-neutral-500"];
  const count = checked && (checked.status.state === "hard" || checked.status.state === "info")
    ? ` (${checked.status.count})` : "";
  const outcome = checked ? checked.outcome : null;
  return (
    <>
      <div className="flex items-center gap-2">
        <span className="truncate font-semibold" data-testid="run-title">{title ?? time ?? summary.name}</span>
        <span className={`rounded px-1 text-[10px] ${style}`} data-testid="run-status"
              title={quiet ? quietWords(quiet).detail : undefined}>{label}{count}</span>
        {(summary.waiting ?? 0) > 0 && (
          <span className="shrink-0 rounded bg-amber-500 px-1 text-[10px] font-semibold text-white" data-testid="run-waiting"
                title="Actions this run holds until you answer them">
            {summary.waiting} waiting
          </span>
        )}
        {(summary.choosing ?? 0) > 0 && (
          <span className="shrink-0 rounded bg-indigo-600 px-1 text-[10px] font-semibold text-white" data-testid="run-choosing"
                title="Other ways the model proposed, waiting for your choice">
            {summary.choosing} to choose
          </span>
        )}
      </div>
      <div className="text-neutral-500">
        {summary.finished ? (outcome ? `run ${outcome}` : checked ? "no run_end" : "ended")
          : quiet ? `nothing recorded for ${span(quiet.seconds)}` : "running"}
        {" · "}{summary.edges.join(", ")}
      </div>
      {(title || time) && (
        <div className="truncate font-mono text-[10px] text-neutral-400">
          {title && time ? `${time} · ` : ""}{summary.name}
        </div>
      )}
    </>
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
    const done = (v: Verified) => void (v.status.state === "failed" ? Promise.resolve(NO_NAMES) : names)
      .then((n) => current && setChecked((old) => new Map(old).set(next, {
        status: v.status, outcome: outcomeOf(v.blocks), names: n, finished })));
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
        finished: nextFinished })));
    return () => {
      current = false;
      worker?.terminate();
    };
  }, [next, nextFinished]);
  return checked;
}
