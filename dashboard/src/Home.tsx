import { useEffect, useState, type ReactNode } from "react";
import type { LedgerRun } from "./ledger";
import { answerAsk, askHeading, askKind, type Ask, type Ways } from "./asks";
import { StopButton } from "./RunControls";
import { ago, pillOf, standingOf, startedMs, type RunFacts } from "./home";
import type { Answer } from "./answers";
import { UsageSection } from "./Usage";
import type { RunUsage } from "./usage";

/** A run as the home page lists it. */
export interface HomeRun {
  name: string;
  title: string;
  facts: RunFacts;
  outcome: string | null;
  /** How many runs it handed tasks to. */
  children: number;
  /** A run another run handed its task to (listed under that run). */
  sub: boolean;
}

/** The home page: what needs the person first, then what is running, then
 * what went wrong lately, then the latest runs; and how to record an agent. */
export function Home({ runs, onOpen, signedIn, missing, now, given, onAnswers, usage = [], answers: yourAnswers = [],
                      gone = [], agents = 0, onAgents }: {
  runs: readonly HomeRun[];
  /** Runs this machine's ledger has whose folder is gone. */
  gone?: readonly LedgerRun[];
  /** For the charts: each verified run's usage, and your answers. */
  usage?: readonly RunUsage[];
  answers?: readonly Answer[];
  onOpen: (name: string) => void;
  /** How many answers you gave across the runs, and opening the page of them. */
  given: number;
  onAnswers: () => void;
  /** How many agents the verified runs name, and opening their track records. */
  agents?: number;
  onAgents?: () => void;
  /** Whether this browser may answer (null: not known yet). */
  signedIn: boolean | null;
  /** The run a link named that is not here, if any. */
  missing: string | null;
  now: number;
}) {
  const by = (s: ReturnType<typeof standingOf>) => runs.filter((r) => standingOf(r.facts) === s);
  const waiting = by("waiting");
  const live = runs.filter((r) => !r.facts.finished);
  // Counted as the run list's filters count them (a run whose recording died is
  // live and a problem); listed below once (finished problems; the rest are live).
  const problems = by("problem");
  const finishedProblems = problems.filter((r) => r.facts.finished);
  const verified = runs.filter((r) => ["verified", "signals"].includes(standingOf(r.facts)));
  // The latest runs are the top-level ones (a run's sub-runs are listed with
  // it), leaving out those already listed above.
  const above = new Set([...waiting, ...live, ...finishedProblems.slice(0, 6)].map((r) => r.name));
  const newest = runs.filter((r) => !r.sub && !above.has(r.name))
    .sort((a, b) => (startedMs(b.name) ?? 0) - (startedMs(a.name) ?? 0));

  return (
    <div className="relative h-full overflow-y-auto bg-neutral-50 dark:bg-neutral-950" data-testid="home">
      <div className="mx-auto max-w-5xl px-6 py-6">
        {missing && (
          <p className="mb-4 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200"
             data-testid="home-missing">
            The run in the link, <code className="text-xs">{missing}</code>, is not here. Choose a run below or in the list.
          </p>
        )}
        {gone.length > 0 && (
          <div className="mb-4 rounded-lg border border-red-300 bg-red-50 px-4 py-2 text-sm text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200"
               role="alert" data-testid="home-gone">
            <p className="font-semibold">
              {gone.length} run{gone.length === 1 ? "" : "s"} in this machine's ledger {gone.length === 1 ? "is" : "are"} gone: the
              ledger says {gone.length === 1 ? "it was" : "they were"} recorded here, and {gone.length === 1 ? "its folder is" : "their folders are"} not.</p>
            <ul className="mt-1 list-disc pl-5" data-testid="home-gone-runs">
              {gone.map((r) => (
                <li key={r.run}><code className="text-xs">{r.name}</code>, started {new Date(r.at).toLocaleString()}
                  {r.ended ? "" : ", not shown to have ended"}</li>))}
            </ul>
          </div>
        )}
        <h2 className="text-xl font-semibold text-neutral-900 dark:text-neutral-100">Your agents' runs</h2>
        <p className="mt-0.5 text-sm text-neutral-500">Every run is verified here, in this browser, from what its edges signed.</p>
        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7" data-testid="home-counts">
          <Tile label="Needs you" value={waiting.length} tone={waiting.length ? "ask" : "muted"} hint="Runs waiting for your answer" />
          <Tile label="Live" value={live.length} tone={live.length ? "live" : "muted"} hint="Runs still being recorded" />
          <Tile label="Problems" value={problems.length} tone={problems.length ? "bad" : "muted"} hint="Runs where a hard rule fired, verification failed, or the record is truncated" />
          <Tile label="Verified" value={verified.length} tone="good" hint="Finished runs whose record verifies" />
          <Tile label="All runs" value={runs.length} tone="muted" hint="Runs in this dashboard's folder, sub-runs included" />
          <Tile label="Approval history" value={given} tone="muted" onClick={onAnswers} testId="home-answers"
                hint="Everything you allowed or denied, across your runs: open the list" />
          {onAgents && (
            <Tile label="Agents" value={agents} tone="muted" onClick={onAgents} testId="home-agents"
                  hint="Each agent's track record, versions and how it changed: open them" />)}
        </div>

        {waiting.length > 0 && (
          <Section title="Needs you" testId="home-waiting" note="Each answer is signed into the run's record.">
            {waiting.map((r) => <WaitingRun key={r.name} run={r} onOpen={onOpen} signedIn={signedIn} />)}
          </Section>
        )}

        {live.length > 0 && (
          <Section title="Live now" testId="home-live">
            <RunCards runs={live} onOpen={onOpen} now={now} />
          </Section>
        )}

        {finishedProblems.length > 0 && (
          <Section title="Recent problems" testId="home-problems">
            <RunCards runs={finishedProblems.slice(0, 6)} onOpen={onOpen} now={now} />
          </Section>
        )}

        {newest.length > 0 ? (
          <Section title={above.size ? "Other recent runs" : "Latest runs"} testId="home-recent">
            <RunCards runs={newest.slice(0, 8)} onOpen={onOpen} now={now} />
          </Section>
        ) : null}

        <Section title={runs.length ? "Record another agent" : "Record your first agent"} testId="home-start">
          <div className="rounded-xl border border-neutral-200 bg-white p-4 text-sm dark:border-neutral-800 dark:bg-neutral-900">
            <p className="text-neutral-700 dark:text-neutral-300">Run an agent through AgenTrust from a terminal; it appears here as it runs:</p>
            <ul className="mt-2 space-y-1.5">
              {[["agentrust claude", "Claude Code, recorded"], ["agentrust codex", "Codex, recorded"],
                ["agentrust --approvals claude", "every action waits for your answer here"],
                ["agentrust -- <program>", "any other agent"],
                ["agentrust track <agent>", "record it every time you type its name"]].map(([cmd, what]) => (
                <li key={cmd} className="flex flex-wrap items-baseline gap-2">
                  <code className="rounded bg-neutral-100 px-2 py-0.5 text-xs text-neutral-900 dark:bg-neutral-800 dark:text-neutral-100">{cmd}</code>
                  <span className="text-neutral-500">{what}</span>
                </li>
              ))}
            </ul>
          </div>
        </Section>
        <UsageSection runs={usage} answers={yourAnswers} now={now} />
      </div>
    </div>
  );
}

function Tile({ label, value, tone, hint, onClick, testId }: {
  label: string; value: number; tone: Tone; hint: string; onClick?: () => void; testId?: string;
}) {
  const inside = (
    <>
      <div className="text-2xl font-semibold tabular-nums">{value}</div>
      <div className="text-xs text-neutral-500">{label}{onClick ? " →" : ""}</div>
    </>
  );
  const look = `rounded-xl border bg-white px-4 py-3 text-left dark:bg-neutral-900 ${TILE[tone]}`;
  return onClick ? (
    <button type="button" onClick={onClick} title={hint} data-testid={testId}
            className={`${look} hover:border-violet-400 hover:shadow-sm`}>{inside}</button>
  ) : (
    <div className={look} title={hint}>{inside}</div>
  );
}

function Section({ title, testId, note, children }: { title: string; testId: string; note?: string; children: ReactNode }) {
  return (
    <section className="mt-6" data-testid={testId}>
      <div className="mb-2 flex items-baseline gap-2">
        <h3 className="text-sm font-semibold uppercase tracking-wide text-neutral-600 dark:text-neutral-400">{title}</h3>
        {note && <span className="text-xs text-neutral-500">{note}</span>}
      </div>
      {children}
    </section>
  );
}

function RunCards({ runs, onOpen, now }: { runs: readonly HomeRun[]; onOpen: (name: string) => void; now: number }) {
  return (
    <ul className="grid gap-2 sm:grid-cols-2">
      {runs.map((r) => {
        const pill = pillOf(r.facts);
        const at = startedMs(r.name);
        return (
          <li key={r.name}>
            <button type="button" onClick={() => onOpen(r.name)} data-testid="home-run" title={r.name}
                    className="flex w-full items-center gap-3 rounded-xl border border-neutral-200 bg-white px-4 py-3 text-left hover:border-violet-300 hover:shadow-sm dark:border-neutral-800 dark:bg-neutral-900 dark:hover:border-violet-700">
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium text-neutral-900 dark:text-neutral-100">
                  {r.sub && <span className="mr-1 text-xs font-normal text-orange-700 dark:text-orange-400">↳ delegated</span>}{r.title}</span>
                <span className="block truncate text-xs text-neutral-500">
                  {at !== null ? ago(at, now) : ""}{r.outcome ? ` · run ${r.outcome}` : r.facts.finished ? "" : " · running"}
                  {r.children ? ` · ${r.children} sub-run${r.children === 1 ? "" : "s"}` : ""}
                </span>
              </span>
              <Pill tone={pill.tone}>{pill.text}</Pill>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

/** A run holding actions for the person: each one, answerable here. */
function WaitingRun({ run, onOpen, signedIn }: { run: HomeRun; onOpen: (name: string) => void; signedIn: boolean | null }) {
  const [held, setHeld] = useState<{ asks: Ask[]; ways: Ways[] } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => {
    let current = true;
    void fetch(`api/runs/${encodeURIComponent(run.name)}/asks`, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((got: { asks?: Ask[]; ways?: Ways[] } | null) => {
        if (current && got) setHeld({ asks: got.asks ?? [], ways: got.ways ?? [] });
      })
      .catch(() => undefined);
    return () => {
      current = false;
    };
  }, [run.name, run.facts.waiting]);
  const answer = async (a: Ask, allow: boolean) => {
    setBusy(a.id);
    const failed = await answerAsk(run.name, a.id, allow);
    setBusy(null);
    setProblem(failed);
    if (!failed) setHeld((h) => h && { ...h, asks: h.asks.filter((x) => x.id !== a.id) });
  };
  const button = "rounded-md px-3 py-1 text-sm font-medium text-white shadow-sm disabled:opacity-50";
  return (
    <div className="mb-2 rounded-xl border-2 border-amber-300 bg-white p-3 dark:border-amber-700 dark:bg-neutral-900" data-testid="home-waiting-run">
      <div className="flex items-center gap-2">
        <span className="min-w-0 flex-1 truncate text-sm font-semibold text-neutral-900 dark:text-neutral-100">{run.title}</span>
        {signedIn !== false && <StopButton run={run.name} onSaid={(text, good) => setProblem(good ? null : text)} />}
        <button type="button" onClick={() => onOpen(run.name)} className="text-xs text-violet-700 underline decoration-dotted dark:text-violet-300"
                data-testid="home-open-waiting" title="Open the run: re-run it from there">Open the run</button>
      </div>
      {signedIn === false && (
        <p className="mt-1 text-xs text-amber-800 dark:text-amber-300">Read only: run <code>agentrust open</code> in a terminal to answer.</p>
      )}
      {problem && <p className="mt-1 text-xs text-red-700 dark:text-red-400">{problem}</p>}
      <ul className="mt-2 space-y-2">
        {(held?.asks ?? []).map((a) => (
          <li key={a.id} className="rounded-lg bg-amber-50 px-3 py-2 dark:bg-amber-950/40" data-testid="home-ask">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-amber-900 dark:text-amber-200" data-testid="home-ask-word">{askHeading(a).word}</span>
              {askKind(a) === "approval" || askKind(a) === "handover"
                ? <code className="rounded bg-white px-1.5 py-0.5 text-xs dark:bg-neutral-900">{a.tool}</code>
                : <span className="min-w-0 text-sm" data-testid="home-ask-text">{askHeading(a).text}</span>}
              {a.maybe_done && <span className="rounded-full bg-amber-200 px-2 text-[11px] text-amber-900">may have happened already</span>}
              <span className="ml-auto text-xs tabular-nums text-amber-800 dark:text-amber-300">{a.seconds_left}{"\u00a0"}s to answer</span>
            </div>
            {(askKind(a) === "approval" || askKind(a) === "handover") && (
            <pre className="mt-1 max-h-12 overflow-hidden whitespace-pre-wrap break-words font-mono text-xs text-neutral-700 dark:text-neutral-300">
              {typeof a.input === "string" ? a.input : JSON.stringify(a.input)}</pre>)}
            <div className="mt-2 flex flex-wrap gap-2">
              {/* Only a plain approval is answered here; every other kind (a
                  question's form, a hand-off's choice, a held call, a revoked use)
                  and an action that may have happened already, in the run. */}
              {askKind(a) !== "approval" || a.maybe_done ? (
                <button type="button" className={`${button} bg-indigo-600 hover:bg-indigo-700`} onClick={() => onOpen(run.name)}
                        data-testid="home-ask-open">Answer in the run…</button>
              ) : (
                <>
                  <button type="button" className={`${button} bg-emerald-600 hover:bg-emerald-700`} disabled={busy === a.id || signedIn === false}
                          onClick={() => void answer(a, true)} data-testid="home-ask-allow">Allow</button>
                  <button type="button" className={`${button} bg-red-600 hover:bg-red-700`} disabled={busy === a.id || signedIn === false}
                          onClick={() => void answer(a, false)} data-testid="home-ask-deny">Deny</button>
                  <button type="button" className="rounded-md px-2 py-1 text-sm text-amber-900 underline decoration-dotted dark:text-amber-200"
                          onClick={() => onOpen(run.name)}>More options…</button>
                </>
              )}
            </div>
          </li>
        ))}
        {(held?.ways ?? []).map((w) => (
          <li key={w.id} className="rounded-lg bg-indigo-50 px-3 py-2 dark:bg-indigo-950/40" data-testid="home-ways">
            <span className="text-sm font-semibold text-indigo-900 dark:text-indigo-200">Choose a way</span>
            <span className="ml-2 text-xs text-indigo-800 dark:text-indigo-300">{w.paths.length} proposed</span>
            <button type="button" onClick={() => onOpen(run.name)} className="ml-3 text-xs text-indigo-800 underline decoration-dotted dark:text-indigo-300">
              Read them in the run…</button>
          </li>
        ))}
      </ul>
    </div>
  );
}

type Tone = "bad" | "warn" | "good" | "live" | "muted" | "ask";

const TILE: Record<Tone, string> = {
  bad: "border-red-200 text-red-700 dark:border-red-900 dark:text-red-300",
  warn: "border-amber-200 text-amber-700 dark:border-amber-900 dark:text-amber-300",
  good: "border-emerald-200 text-emerald-700 dark:border-emerald-900 dark:text-emerald-300",
  live: "border-sky-200 text-sky-700 dark:border-sky-900 dark:text-sky-300",
  ask: "border-amber-400 text-amber-700 dark:border-amber-600 dark:text-amber-300",
  muted: "border-neutral-200 text-neutral-700 dark:border-neutral-800 dark:text-neutral-300",
};

const PILL: Record<Tone, string> = {
  bad: "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200",
  warn: "bg-amber-100 text-amber-900 dark:bg-amber-900/50 dark:text-amber-200",
  good: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200",
  live: "bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-200",
  ask: "bg-amber-500 text-white",
  muted: "bg-neutral-100 text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300",
};

export function Pill({ tone, children, testId, title }: { tone: Tone; children: ReactNode; testId?: string; title?: string }) {
  return (
    <span className={`shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-semibold ${PILL[tone]}`}
          data-testid={testId} title={title}>{children}</span>
  );
}
