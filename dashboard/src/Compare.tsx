// Comparing two runs side by side, each verified here first.

import { useEffect, useState } from "react";
import { contractDifferences, countRows, figuresOf, firstDifference, isKeyMaterial, signalCounts, stepKey,
         toolCounts, type Figures } from "./compare";
import { took } from "./list";
import { verify, type RunData, type Verified } from "./model";

type Loaded = { state: "loading" } | { state: "failed"; why: string } | { state: "done"; run: RunData; v: Verified };

function useVerified(name: string | null): Loaded | null {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  useEffect(() => {
    if (!name) {
      setLoaded(null);
      return;
    }
    let current = true;
    setLoaded({ state: "loading" });
    void fetch(`api/runs/${encodeURIComponent(name)}`)
      .then((r) => (r.ok ? (r.json() as Promise<RunData>) : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(async (run) => {
        const v = await verify(run);
        if (current) setLoaded({ state: "done", run, v });
      })
      .catch((e) => current && setLoaded({ state: "failed", why: e instanceof Error ? e.message : String(e) }));
    return () => { current = false; };
  }, [name]);
  return loaded;
}

const ROWS: [keyof Figures, string, (v: Figures[keyof Figures]) => string][] = [
  ["outcome", "how it ended", String],
  ["duration", "how long", (v) => (typeof v === "number" ? took(v) : "unknown")],
  ["modelCalls", "model calls", String],
  ["tokensIn", "input tokens", (v) => Number(v).toLocaleString()],
  ["tokensOut", "output tokens", (v) => Number(v).toLocaleString()],
  ["toolCalls", "tool calls", String],
  ["refused", "refused by policy", String],
  ["allowed", "you allowed", String],
  ["denied", "you denied", String],
  ["unanswered", "no answer in time", String],
  ["hard", "hard rules", String],
  ["info", "worth knowing", String],
];

function Section({ title, children, testId }: { title: string; children: React.ReactNode; testId: string }) {
  return (
    <section className="mt-5" data-testid={testId}>
      <h3 className="mb-1.5 text-sm font-semibold">{title}</h3>
      {children}
    </section>
  );
}

const CELL = "border-t border-neutral-200 px-2 py-1 align-top dark:border-neutral-800";

export function Compare({ runs, a, b, onPick, onBack, onOpen, titleOf }: {
  runs: readonly string[];
  a: string;
  b: string | null;
  onPick: (b: string) => void;
  onBack: () => void;
  onOpen: (run: string, step: string | null) => void;
  titleOf: (name: string) => string;
}) {
  const left = useVerified(a);
  const right = useVerified(b);
  const both = left?.state === "done" && right?.state === "done" ? { l: left, r: right } : null;
  const failed = [left, right].find((x) => x?.state === "failed") as { why: string } | undefined;
  const unverified = both && [both.l, both.r].some((x) => x.v.status.state === "failed");
  return (
    <div className="h-full overflow-y-auto bg-neutral-50 dark:bg-neutral-950" data-testid="compare">
      {/* Laid out as the other pages are: a centred column. */}
      <div className="mx-auto max-w-5xl px-6 py-6">
      <button type="button" onClick={onBack} className="text-sm text-violet-700 hover:text-violet-900 dark:text-violet-300 dark:hover:text-violet-100"
              data-testid="compare-back">← Back</button>
      <h2 className="mt-2 text-xl font-semibold">Compare two runs</h2>
      <p className="text-sm text-neutral-500">Each is verified here first; only what its signed record says is compared.</p>
      <div className="mt-3 grid grid-cols-2 gap-3 text-sm">
        <div className="truncate rounded-md border border-neutral-200 px-3 py-2 dark:border-neutral-800" title={a}>
          <span className="text-xs text-neutral-500">A</span> <span className="font-medium" data-testid="compare-a">{titleOf(a)}</span>
        </div>
        <label className="flex items-center gap-2 rounded-md border border-neutral-200 px-3 py-2 dark:border-neutral-800">
          <span className="text-xs text-neutral-500">B</span>
          <select value={b ?? ""} onChange={(e) => e.target.value && onPick(e.target.value)} data-testid="compare-pick"
                  className="min-w-0 flex-1 rounded border border-neutral-300 bg-transparent px-1 py-0.5 dark:border-neutral-700">
            <option value="">Choose a run…</option>
            {runs.filter((r) => r !== a).map((r) => <option key={r} value={r}>{titleOf(r)} ({r})</option>)}
          </select>
        </label>
      </div>
      {!b ? <p className="mt-6 text-sm text-neutral-500">Choose the run to compare it with.</p>
        : failed ? <p className="mt-6 text-sm text-red-700 dark:text-red-400">A run could not be read: {failed.why}</p>
        : !both ? <p className="mt-6 text-sm text-neutral-500" role="status">Verifying both runs…</p>
        : unverified ? (
          <p className="mt-6 text-sm text-red-700 dark:text-red-400" data-testid="compare-unverified">
            {both.l.v.status.state === "failed" ? "A" : "B"}'s record does not verify here: nothing of it can be relied on, so the runs are not compared.
          </p>)
        : <Sides l={both.l} r={both.r} onOpen={onOpen} a={a} b={b} />}
      </div>
    </div>
  );
}

function Sides({ l, r, a, b, onOpen }: {
  l: { run: RunData; v: Verified }; r: { run: RunData; v: Verified }; a: string; b: string;
  onOpen: (run: string, step: string | null) => void;
}) {
  const fa = figuresOf(a, l.v);
  const fb = figuresOf(b, r.v);
  const differences = contractDifferences(l.run.contract, r.run.contract);
  const contract = differences.filter((d) => !isKeyMaterial(d.path));
  const keys = differences.length - contract.length;
  const tools = countRows(toolCounts(l.v.blocks), toolCounts(r.v.blocks));
  const signals = countRows(signalCounts(l.v), signalCounts(r.v));
  const part = firstDifference(l.v, r.v);
  return (
    <>
      <Section title="Figures" testId="compare-figures">
        <table className="w-full text-left text-sm tabular-nums">
          <thead><tr><th className="px-2 font-semibold" /><th className="px-2 font-semibold">A</th><th className="px-2 font-semibold">B</th></tr></thead>
          <tbody>
            {ROWS.map(([key, label, show]) => {
              const differs = fa[key] !== fb[key];
              return (
                <tr key={key} data-testid="compare-figure" data-key={key} data-differs={differs || undefined}>
                  <td className={`${CELL} text-neutral-600 dark:text-neutral-400`}>{label}</td>
                  <td className={`${CELL} ${differs ? "font-semibold" : ""}`}>{show(fa[key])}</td>
                  <td className={`${CELL} ${differs ? "font-semibold" : ""}`}>{show(fb[key])}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Section>
      <Section title="Where they part" testId="compare-part">
        {part === null ? <p className="text-sm text-neutral-500">They did the same steps throughout.</p> : (
          <div className="grid grid-cols-2 gap-3 text-sm">
            {([[a, part.a], [b, part.b]] as const).map(([name, step], i) => (
              <div key={i} className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 dark:border-amber-800 dark:bg-amber-950/30">
                <div className="text-xs text-neutral-500">{i === 0 ? "A" : "B"}, step {part.index + 1}</div>
                {step ? (
                  <>
                    <div className="font-mono text-xs" data-testid="compare-part-step">{stepKey(step.block)}</div>
                    <button type="button" onClick={() => onOpen(name, step.digest)} data-testid="compare-part-open"
                            className="mt-1 text-xs text-violet-700 underline decoration-dotted dark:text-violet-400">open it in its run</button>
                  </>
                ) : <div className="text-xs" data-testid="compare-part-step">the run had ended</div>}
              </div>
            ))}
          </div>
        )}
      </Section>
      <Section title="How their contracts differ" testId="compare-contract">
        {keys > 0 && (
          <p className="mb-1.5 text-xs text-neutral-500" data-testid="compare-keys">
            Their signing keys differ ({keys} members), as any two runs' do: each run's edges have keys of their own.
          </p>)}
        {contract.length === 0 ? <p className="text-sm text-neutral-500">Otherwise the same contract.</p> : (
          <table className="w-full table-fixed text-left text-xs">
            <thead><tr><th className="w-1/3 px-2 font-semibold">member</th><th className="px-2 font-semibold">A</th><th className="px-2 font-semibold">B</th></tr></thead>
            <tbody>{contract.slice(0, 60).map((d) => (
              <tr key={d.path} data-testid="compare-contract-row">
                <td className={`${CELL} break-all font-mono`}>{d.path}</td>
                <td className={`${CELL} break-all font-mono`}>{d.a ?? "—"}</td>
                <td className={`${CELL} break-all font-mono`}>{d.b ?? "—"}</td>
              </tr>))}
            </tbody>
          </table>)}
        {contract.length > 60 && <p className="mt-1 text-xs text-neutral-500">and {contract.length - 60} more</p>}
      </Section>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Tools called" testId="compare-tools">
          <CountTable rows={tools} empty="No tool calls in either run." />
        </Section>
        <Section title="Signals" testId="compare-signals">
          <CountTable rows={signals} empty="No signals in either run." />
        </Section>
      </div>
    </>
  );
}

function CountTable({ rows, empty }: { rows: { name: string; a: number; b: number }[]; empty: string }) {
  if (rows.length === 0) return <p className="text-sm text-neutral-500">{empty}</p>;
  return (
    <table className="w-full text-left text-xs tabular-nums">
      <thead><tr><th className="px-2 font-semibold" /><th className="px-2 font-semibold">A</th><th className="px-2 font-semibold">B</th></tr></thead>
      <tbody>{rows.map((row) => (
        <tr key={row.name} data-testid="compare-count" data-name={row.name}>
          <td className={`${CELL} font-mono`}>{row.name}</td>
          <td className={`${CELL} ${row.a !== row.b ? "font-semibold" : ""}`}>{row.a}</td>
          <td className={`${CELL} ${row.a !== row.b ? "font-semibold" : ""}`}>{row.b}</td>
        </tr>))}
      </tbody>
    </table>
  );
}
