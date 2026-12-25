// The home page's usage: headline figures and four small charts over the last
// 30 days, from records this page verified. Each chart has hover details and a
// table view; series keep their colour (fixed slot order), named in a legend.

import { useState } from "react";
import type { Answer } from "./answers";
import { took } from "./list";
import { busiestTools, dayOf, daysOf, OUTCOMES, type Day, type RunUsage } from "./usage";

const DAYS = 30;
const SLOT = ["var(--viz-1)", "var(--viz-2)", "var(--viz-3)", "var(--viz-4)"];
const OUTCOME_WORD = { completed: "completed", failed: "failed", blocked: "blocked", live: "live" } as const;

interface Series {
  key: string;
  label: string;
  values: number[];
}

function count(n: number): string {
  return n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : n >= 10_000 ? `${Math.round(n / 1000)}k`
    : n >= 1000 ? `${(n / 1000).toFixed(1)}k` : String(n);
}

function shortDay(day: string): string {
  const [, m, d] = day.split("-");
  return `${Number(d)}/${Number(m)}`;
}

/** A chart's frame: title, legend, a Table switch; the chart or its table. */
function Frame({ title, note, series, testId, table, children }: {
  title: string; note?: string; series: readonly { label: string }[]; testId: string;
  table: () => React.ReactNode; children: React.ReactNode;
}) {
  const [tabled, setTabled] = useState(false);
  return (
    <figure className="viz min-w-0 rounded-lg border border-neutral-200 p-3 dark:border-neutral-800" data-testid={testId}>
      <figcaption className="mb-1 flex items-baseline gap-2">
        <span className="text-sm font-semibold">{title}</span>
        {note && <span className="truncate text-xs text-neutral-500">{note}</span>}
        <button type="button" onClick={() => setTabled((v) => !v)} aria-pressed={tabled}
                data-testid={`${testId}-table-switch`}
                className="ml-auto shrink-0 rounded px-1.5 text-xs text-neutral-600 underline decoration-dotted hover:bg-neutral-100 dark:text-neutral-400 dark:hover:bg-neutral-900">
          {tabled ? "Chart" : "Table"}
        </button>
      </figcaption>
      {series.length > 1 && (
        <ul className="mb-1 flex flex-wrap gap-x-3 text-xs text-neutral-600 dark:text-neutral-400" aria-label="Legend">
          {series.map((s, i) => (
            <li key={s.label} className="flex items-center gap-1">
              <span aria-hidden className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: SLOT[i] }} />{s.label}
            </li>
          ))}
        </ul>
      )}
      {tabled ? <div className="max-h-48 overflow-auto" data-testid={`${testId}-table`}>{table()}</div> : children}
    </figure>
  );
}

/** Stacked columns, one per day, with a hover line of the day's figures. */
function DayColumns({ days, series, format = count }: {
  days: readonly Day[]; series: readonly Series[]; format?: (n: number) => string;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 600, H = 150, LEFT = 34, BOTTOM = 18, TOP = 6;
  const totals = days.map((_, i) => series.reduce((n, s) => n + (s.values[i] ?? 0), 0));
  const max = Math.max(1, ...totals);
  const step = (W - LEFT) / days.length;
  const bar = Math.max(2, step - 4);
  const y = (v: number) => H - BOTTOM - (v / max) * (H - BOTTOM - TOP);
  // Ticks at 0, the middle and the top, each once as written (small totals round alike).
  const ticks = [0, max / 2, max].filter((v, i, all) => all.findIndex((w) => format(Math.round(w)) === format(Math.round(v))) === i);
  if (totals.every((n) => n === 0)) {
    return <p className="py-6 text-center text-xs text-neutral-500" data-testid="usage-none">None in these days.</p>;
  }
  return (
    <div className="relative" onMouseLeave={() => setHover(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} className="viz block w-full" role="img"
           aria-label={`${series.map((s) => s.label).join(", ")} per day, the last ${days.length} days`}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={LEFT} x2={W} y1={y(t)} y2={y(t)} stroke="var(--viz-grid)" strokeWidth={1} />
            <text x={LEFT - 4} y={y(t) + 3} textAnchor="end" fontSize={10} className="fill-neutral-500">{format(Math.round(t))}</text>
          </g>
        ))}
        {days.map((d, i) => {
          let base = 0;
          const x = LEFT + i * step + (step - bar) / 2;
          return (
            <g key={d.day}>
              {series.map((s, k) => {
                const v = s.values[i] ?? 0;
                if (!v) return null;
                const top = y(base + v);
                const height = y(base) - top;
                base += v;
                // A 2px gap of the surface between stacked segments.
                return <rect key={s.key} x={x} y={top} width={bar} height={Math.max(1, height - (base < totals[i]! ? 2 : 0))}
                             rx={Math.min(2, bar / 2)} fill={SLOT[k]} data-testid="usage-bar" />;
              })}
              <rect x={LEFT + i * step} y={TOP} width={step} height={H - BOTTOM - TOP} fill="transparent"
                    onMouseEnter={() => setHover(i)} data-testid="usage-hit" />
              {(i % 7 === days.length % 7 || i === days.length - 1) && (
                <text x={i === days.length - 1 ? W : LEFT + i * step + step / 2} y={H - 4}
                      textAnchor={i === days.length - 1 ? "end" : "middle"} fontSize={10} className="fill-neutral-500">
                  {shortDay(d.day)}</text>)}
            </g>
          );
        })}
        <line x1={LEFT} x2={W} y1={H - BOTTOM} y2={H - BOTTOM} stroke="var(--viz-axis)" strokeWidth={1} />
        {hover !== null && (
          <line x1={LEFT + hover * step + step / 2} x2={LEFT + hover * step + step / 2} y1={TOP} y2={H - BOTTOM}
                stroke="var(--viz-axis)" strokeDasharray="3 3" />)}
      </svg>
      {hover !== null && (
        <div role="tooltip" data-testid="usage-tooltip"
             className="pointer-events-none absolute top-0 z-10 rounded-md border border-neutral-200 bg-white px-2 py-1 text-xs shadow-md dark:border-neutral-700 dark:bg-neutral-900"
             style={hover > days.length / 2 ? { right: `${100 - ((hover + 0.5) / days.length) * 90}%` }
                                            : { left: `${((hover + 0.5) / days.length) * 90 + 6}%` }}>
          <div className="font-semibold">{days[hover]!.day}</div>
          {series.map((s, k) => (
            <div key={s.key} className="flex items-center gap-1.5 whitespace-nowrap">
              <span aria-hidden className="inline-block h-2 w-2 rounded-sm" style={{ background: SLOT[k] }} />
              {s.label}: <span className="tabular-nums">{format(s.values[hover] ?? 0)}</span>
            </div>
          ))}
        </div>)}
    </div>
  );
}

function DayTable({ days, series, format = String }: {
  days: readonly Day[]; series: readonly Series[]; format?: (n: number) => string;
}) {
  return (
    <table className="w-full text-left text-xs tabular-nums">
      <thead><tr><th className="pr-2 font-semibold">day</th>
        {series.map((s) => <th key={s.key} className="pr-2 font-semibold">{s.label}</th>)}</tr></thead>
      <tbody>
        {[...days].reverse().map((d, r) => {
          const i = days.length - 1 - r;
          return (
            <tr key={d.day} className="border-t border-neutral-100 dark:border-neutral-800">
              <td className="pr-2">{d.day}</td>
              {series.map((s) => <td key={s.key} className="pr-2">{format(s.values[i] ?? 0)}</td>)}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Tile({ label, value, title, testId }: { label: string; value: string; title: string; testId: string }) {
  return (
    <div className="rounded-lg border border-neutral-200 px-3 py-2 dark:border-neutral-800" title={title} data-testid={testId}>
      <div className="text-xs text-neutral-500">{label}</div>
      <div className="text-xl font-semibold">{value}</div>
    </div>
  );
}

export function UsageSection({ runs, answers, now }: {
  runs: readonly RunUsage[]; answers: readonly Answer[]; now: number;
}) {
  const days = daysOf(runs, answers, now, DAYS);
  const shown = new Set(days.map((d) => d.day));
  const recent = runs.filter((r) => shown.has(r.day));
  if (recent.length === 0) return null;
  const sum = (f: (d: Day) => number) => days.reduce((n, d) => n + f(d), 0);
  const waits = answers.filter((a) => shown.has(dayOf(a.at)))
    .filter((a) => (a.kind === "allowed" || a.kind === "denied") && a.waited !== null).map((a) => a.waited as number)
    .sort((a, b) => a - b);
  const median = waits.length ? waits[Math.floor((waits.length - 1) / 2)]! : null;
  const outcomes: Series[] = OUTCOMES.map((o) => ({ key: o, label: OUTCOME_WORD[o], values: days.map((d) => d.runs[o]) }));
  const tokens: Series[] = [{ key: "in", label: "input", values: days.map((d) => d.tokensIn) },
                            { key: "out", label: "output", values: days.map((d) => d.tokensOut) }];
  const decided: Series[] = [{ key: "allowed", label: "you allowed", values: days.map((d) => d.allowed) },
                             { key: "denied", label: "you denied", values: days.map((d) => d.denied) },
                             { key: "unanswered", label: "no answer in time", values: days.map((d) => d.unanswered) },
                             { key: "refused", label: "refused by policy", values: days.map((d) => d.refused) }];
  const waited: Series[] = [{ key: "waited", label: "agents waited for you", values: days.map((d) => d.waited) }];
  const tools = busiestTools(recent);
  const most = Math.max(1, ...tools.map((t) => t.calls));
  return (
    <section aria-label="Usage, the last 30 days" data-testid="usage" className="mt-6">
      <h2 className="mb-2 text-sm font-semibold text-neutral-600 dark:text-neutral-400">
        The last {DAYS} days <span className="font-normal">· from the records verified here</span></h2>
      <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
        <Tile label="Runs" value={count(recent.length)} testId="usage-runs" title="Runs started in the last 30 days" />
        <Tile label="Tokens" value={count(sum((d) => d.tokensIn + d.tokensOut))} testId="usage-tokens"
              title="Input and output tokens, as the model gateway signed them" />
        <Tile label="Your answers" value={count(sum((d) => d.allowed + d.denied))} testId="usage-answers"
              title="Actions you allowed or denied" />
        <Tile label="Typical wait for you" value={median === null ? "none" : took(median)} testId="usage-wait"
              title="The median time an agent waited for your answer" />
        <Tile label="Refused by policy" value={count(sum((d) => d.refused))} testId="usage-refused"
              title="Tool calls cMCP's policy refused" />
      </div>
      <div className="grid gap-3 lg:grid-cols-2">
        <Frame title="Runs" note="by how they ended" series={outcomes} testId="usage-chart-runs"
               table={() => <DayTable days={days} series={outcomes} />}>
          <DayColumns days={days} series={outcomes} />
        </Frame>
        <Frame title="Tokens" series={tokens} testId="usage-chart-tokens"
               table={() => <DayTable days={days} series={tokens} />}>
          <DayColumns days={days} series={tokens} />
        </Frame>
        <Frame title="Answers and refusals" series={decided} testId="usage-chart-answers"
               table={() => <DayTable days={days} series={decided} />}>
          <DayColumns days={days} series={decided} />
        </Frame>
        <Frame title="Time agents waited for you" note="per day" series={waited} testId="usage-chart-waited"
               table={() => <DayTable days={days} series={waited} format={(n) => (n ? took(n) : "0")} />}>
          <DayColumns days={days} series={waited} format={(n) => (n ? took(n) : "0")} />
        </Frame>
        <Frame title="Busiest tools" note="calls, and how many were refused" testId="usage-chart-tools"
               series={[{ label: "allowed" }, { label: "refused" }]}
               table={() => (
                 <table className="w-full text-left text-xs tabular-nums">
                   <thead><tr><th className="font-semibold">tool</th><th className="font-semibold">calls</th>
                     <th className="font-semibold">refused</th></tr></thead>
                   <tbody>{tools.map((t) => (
                     <tr key={t.tool} className="border-t border-neutral-100 dark:border-neutral-800">
                       <td className="pr-2 font-mono">{t.tool}</td><td>{t.calls}</td><td>{t.refused}</td></tr>))}</tbody>
                 </table>)}>
          {tools.length === 0 ? <p className="text-xs text-neutral-500">No tool calls in these runs.</p> : (
            <ul className="viz space-y-1 text-xs" data-testid="usage-tools">
              {tools.map((t) => (
                <li key={t.tool} className="flex items-center gap-2" title={`${t.tool}: ${t.calls} calls, ${t.refused} refused`}>
                  <span className="w-36 shrink-0 truncate font-mono">{t.tool}</span>
                  <span className="flex h-3 min-w-0 flex-1 gap-[2px]">
                    {t.calls - t.refused > 0 && (
                      <span className="rounded-sm" style={{ width: `${((t.calls - t.refused) / most) * 100}%`, background: SLOT[0] }} />)}
                    {t.refused > 0 && (
                      <span className="rounded-sm" style={{ width: `${(t.refused / most) * 100}%`, background: SLOT[1] }} />)}
                  </span>
                  <span className="w-28 shrink-0 whitespace-nowrap text-right tabular-nums text-neutral-600 dark:text-neutral-400">
                    {t.calls}{t.refused ? ` · ${t.refused} refused` : ""}</span>
                </li>
              ))}
            </ul>)}
        </Frame>
      </div>
    </section>
  );
}
