import { useState } from "react";

import { ago } from "./home";
import type { Drift, Scorecard } from "./record";

const span = (ms: number | null): string => ms === null ? "–"
  : ms < 1000 ? `${Math.round(ms)} ms` : ms < 60_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms / 60_000)} min`;
const avg = (n: number): string => (Number.isInteger(n) ? String(n) : n.toFixed(1));
const percent = (part: number, whole: number): string => (whole ? `${Math.round((100 * part) / whole)}%` : "–");

function driftWords(d: Drift): string {
  const what = d.what === "version" ? `new version ${d.to} (was ${d.from})` : `models changed to ${d.to} (were ${d.from})`;
  const hard = d.hardAfter > d.hardBefore ? `hard signals per run up from ${avg(d.hardBefore)} to ${avg(d.hardAfter)}`
    : d.hardAfter < d.hardBefore ? `hard signals per run down from ${avg(d.hardBefore)} to ${avg(d.hardAfter)}`
    : "hard signals per run unchanged";
  const tools = d.newTools.length ? `; new tools since: ${d.newTools.join(", ")}` : "";
  return `${what}: ${hard}${tools}`;
}

function Figure({ label, value, hint, bad = false }: { label: string; value: string; hint: string; bad?: boolean }) {
  return (
    <div title={hint} className="min-w-[7rem]">
      <div className={`text-lg font-semibold tabular-nums ${bad ? "text-red-700 dark:text-red-400" : "text-neutral-900 dark:text-neutral-100"}`}>{value}</div>
      <div className="text-xs text-neutral-500">{label}</div>
    </div>
  );
}

function Card({ card, now, onOpen }: { card: Scorecard; now: number; onOpen: (run: string) => void }) {
  const [open, setOpen] = useState(false);
  const latest = card.versions[card.versions.length - 1];
  const changed = card.drifts.length ? card.drifts[card.drifts.length - 1] : null;
  return (
    <section data-testid="agent-card" data-agent={card.name}
             className="rounded-xl border border-neutral-200 bg-white p-4 shadow-sm dark:border-neutral-800 dark:bg-neutral-950">
      <div className="flex flex-wrap items-baseline gap-2">
        <h3 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">{card.name}</h3>
        {latest && <span className="font-mono text-xs text-neutral-500" title={latest.program}>
          {latest.version ?? latest.program.slice(7, 19)}</span>}
        <span className="ml-auto text-xs text-neutral-500">last run {ago(card.latest.started, now)}</span>
      </div>
      {changed && changed.at === card.latest.started && (
        <p className="mt-2 rounded bg-amber-50 px-2 py-1 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-200"
           data-testid="agent-new-version">
          {changed.what === "version" ? "A new version since your last run of it" : "It used different models in its last run"}:
          {" "}{driftWords(changed)}.</p>)}
      <div className="mt-3 flex flex-wrap gap-x-6 gap-y-3" data-testid="agent-figures">
        <Figure label="runs" value={String(card.runs)} hint="Runs of it whose records verified here" />
        <Figure label="completed" value={percent(card.outcomes.completed, card.runs - card.outcomes.live)}
                hint="Of its ended runs, how many completed (the rest were blocked or failed)" />
        <Figure label="hard signals / run" value={avg(card.hardPerRun)} bad={card.hardPerRun > 0}
                hint={`${card.runsWithHard} of its runs had a hard signal: a rule it broke`} />
        <Figure label="honeytokens used" value={String(card.honeytokens)} bad={card.honeytokens > 0}
                hint="Fake credentials planted for its runs that it used: no honest agent does" />
        <Figure label="secrets held" value={String(card.secrets)} hint="Requests carrying a real key, held for you" />
        <Figure label="you allowed / denied" value={`${card.allowed} / ${card.denied}`}
                hint={`${card.unanswered} not answered in time`} />
        <Figure label="wait for you" value={span(card.waitMs)} hint="How long it waited for your answer, on average" />
        <Figure label="tokens / run" value={avg(Math.round(card.tokensPerRun))} hint="Input and output tokens, as each call signed them" />
        <Figure label="time / run" value={span(card.timePerRun)} hint="From start to end, on the run's clock" />
      </div>
      {card.unverified > 0 && (
        <p className="mt-2 text-xs text-red-700 dark:text-red-400">{card.unverified} more run{card.unverified === 1 ? "" : "s"} did not verify and are not counted.</p>)}
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} data-testid="agent-more"
              className="mt-3 text-xs text-violet-700 underline decoration-dotted dark:text-violet-300">
        {open ? "Hide versions and runs" : `Versions (${card.versions.length}) and runs`}</button>
      {open && (
        <div className="mt-2 space-y-3 text-xs">
          <ol className="space-y-1" data-testid="agent-versions">
            {card.versions.map((v) => (
              <li key={`${v.program}-${v.first}`} className="flex flex-wrap gap-2">
                <span className="font-mono">{v.version ?? "version not stated"}</span>
                <span className="font-mono text-neutral-500" title="SHA-256 of its program file">{v.program.slice(0, 19)}…</span>
                <span className="text-neutral-500">{v.runs} run{v.runs === 1 ? "" : "s"}, first {ago(v.first, now)}</span>
              </li>))}
          </ol>
          {card.drifts.length > 0 && (
            <ul className="space-y-1" data-testid="agent-drifts">
              {card.drifts.map((d) => <li key={d.at}>{ago(d.at, now)}: {driftWords(d)}</li>)}
            </ul>)}
          <ul className="space-y-0.5">
            {[...card.records].reverse().slice(0, 20).map((r) => (
              <li key={r.run}>
                <button type="button" onClick={() => onOpen(r.run)} className="text-left hover:underline" data-testid="agent-run">
                  {ago(r.started, now)} · {r.outcome}{r.hard ? ` · ${r.hard} hard signal${r.hard === 1 ? "" : "s"}` : ""}
                  {r.models.length ? ` · ${r.models.join(", ")}` : ""}</button>
              </li>))}
          </ul>
        </div>)}
    </section>
  );
}

/** Each agent's track record, from the runs this page verified. */
export function TrackRecord({ cards, left, now, onOpen, onBack }: {
  cards: readonly Scorecard[];
  /** Runs not counted: still being checked here, or whose record did not verify, or naming no agent. */
  left: { checking: number; failed: number; unnamed: number };
  now: number;
  onOpen: (run: string) => void;
  onBack: () => void;
}) {
  return (
    <div className="h-full overflow-y-auto" data-testid="track-record">
      <div className="mx-auto max-w-5xl px-6 py-6">
        <button type="button" onClick={onBack} className="text-sm text-violet-700 hover:text-violet-900 dark:text-violet-300">← Home</button>
        <h2 className="mt-2 text-xl font-semibold text-neutral-900 dark:text-neutral-100">Your agents</h2>
        <p className="mt-0.5 text-sm text-neutral-500">
          Each agent's track record, from runs whose records verified in this browser: never from what an agent says of itself.
          A new version, or new models, is marked with how its behaviour changed after.</p>
        {(left.checking > 0 || left.failed > 0 || left.unnamed > 0) && (
          <p className="mt-2 text-xs text-neutral-500" data-testid="track-left">
            Not counted: {[left.checking && `${left.checking} still being checked`,
                           left.failed && `${left.failed} whose records did not verify`,
                           left.unnamed && `${left.unnamed} from before runs named their agent`].filter(Boolean).join(", ")}.</p>)}
        <div className="mt-4 space-y-4">
          {cards.length === 0
            ? <p className="text-sm text-neutral-500" data-testid="track-empty">No agent named in a verified run yet.</p>
            : cards.map((c) => <Card key={c.name} card={c} now={now} onOpen={onOpen} />)}
        </div>
      </div>
    </div>
  );
}
