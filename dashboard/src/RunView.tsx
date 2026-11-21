import { useEffect, useMemo, useState } from "react";
import { Graph } from "./Graph";
import { analyse, describe, fields, type Analysis, type Coverage, type Node, type RunData, type Status } from "./model";

export function RunView({ run }: { run: RunData }) {
  const [heartbeats, setHeartbeats] = useState(false);
  const [onlySignals, setOnlySignals] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const hide = useMemo(() => new Set(heartbeats ? [] : ["heartbeat"]), [heartbeats]);

  useEffect(() => {
    let current = true;
    // Live runs change often: verify once the blocks settle for a moment.
    const timer = setTimeout(() => {
      void analyse(run, hide).then((a) => current && setAnalysis(a));
    }, run.finished ? 0 : 150);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [run, hide]);

  if (!analysis) return <p className="p-6 text-sm text-neutral-500">Verifying {run.name}…</p>;
  const steps = onlySignals ? analysis.nodes.filter((n) => n.signals.length) : analysis.nodes;
  const node = analysis.nodes.find((n) => n.digest === selected) ?? null;
  return (
    <div className="flex h-full flex-col">
      <header className="flex items-start gap-4 border-b border-neutral-200 p-3 dark:border-neutral-800">
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-mono text-sm">{run.name}</h2>
          <CoverageBar coverage={analysis.coverage} />
        </div>
        <StatusBox status={analysis.status} coverage={analysis.coverage}
                   onClick={() => setOnlySignals((v) => !v)} pressed={onlySignals} />
      </header>
      <div className="min-h-0 flex-1">
        <Graph analysis={analysis} selected={selected} highlightSignals={onlySignals} onSelect={setSelected} />
      </div>
      <div className="flex h-72 shrink-0 border-t border-neutral-200 dark:border-neutral-800">
        <section className="w-1/2 overflow-y-auto border-r border-neutral-200 dark:border-neutral-800" aria-label="Steps">
          <div className="sticky top-0 flex gap-3 bg-white px-3 py-1 text-xs text-neutral-500 dark:bg-neutral-950">
            <span>{steps.length} steps, in happens-before order</span>
            <label className="ml-auto"><input type="checkbox" checked={heartbeats}
              onChange={(e) => setHeartbeats(e.target.checked)} /> heartbeats</label>
            <label><input type="checkbox" checked={onlySignals}
              onChange={(e) => setOnlySignals(e.target.checked)} /> signals only</label>
          </div>
          <ol data-testid="steps">
            {steps.map((n) => (
              <li key={n.digest}>
                <button onClick={() => setSelected(n.digest)}
                  className={`flex w-full gap-2 px-3 py-1 text-left text-xs ${
                    selected === n.digest ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}>
                  <span className="w-24 shrink-0 text-neutral-500">{n.block.edge}</span>
                  <span className="flex-1">{describe(n.block)}</span>
                  {n.signals.map((s, i) => <SignalBadge key={i} severity={s.severity} name={s.signal} />)}
                </button>
              </li>
            ))}
            {analysis.open && run.finished && (
              <li className="px-3 py-1 text-xs text-red-700 dark:text-red-400">no run_end: the record stops here</li>
            )}
          </ol>
        </section>
        <section className="w-1/2 overflow-y-auto p-3 text-xs" aria-label="Block">
          {node ? <Detail node={node} /> : <Findings analysis={analysis} />}
        </section>
      </div>
    </div>
  );
}

const STATUS_STYLE: Record<Status["state"], string> = {
  failed: "border-red-700 bg-red-700 text-white",
  truncated: "border-red-700 text-red-800 dark:text-red-300",
  live: "border-neutral-400 text-neutral-700 dark:text-neutral-300",
  hard: "border-red-600 bg-red-50 text-red-800 dark:bg-red-950 dark:text-red-200",
  info: "border-amber-500 bg-amber-50 text-amber-900 dark:bg-amber-950 dark:text-amber-200",
  none: "border-neutral-300 bg-neutral-100 text-neutral-700 dark:border-neutral-700 dark:bg-neutral-900 dark:text-neutral-300",
};

export function statusText(status: Status, coverage: Coverage): string {
  switch (status.state) {
    case "failed":
      return "Verification failed";
    case "truncated":
      return "Truncated: no run_end, never complete";
    case "live":
      return "Live, unverified";
    case "hard":
      return `Hard rule fired (${status.count})`;
    case "info":
      return `Informational signals fired (${status.count})`;
    case "none":
      return `0 signals · ${coverageLabel(coverage)}`;
  }
}

function coverageLabel(c: Coverage): string {
  return `${c.tier} tier, ${c.present.length} of ${c.pinned.length} edges`;
}

function StatusBox({ status, coverage, onClick, pressed }: {
  status: Status; coverage: Coverage; onClick: () => void; pressed: boolean;
}) {
  return (
    <button onClick={onClick} aria-pressed={pressed} data-testid="status" data-state={status.state}
      title="Show only the blocks with signals"
      className={`max-w-sm shrink-0 rounded border px-3 py-2 text-left text-sm ${STATUS_STYLE[status.state]}`}>
      <div className="font-semibold">{statusText(status, coverage)}</div>
      {status.state === "failed" && (
        <ul className="mt-1 text-xs">{status.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      )}
    </button>
  );
}

function CoverageBar({ coverage }: { coverage: Coverage }) {
  return (
    <div className="mt-1 flex flex-wrap items-center gap-1 text-xs" data-testid="coverage">
      <span className="rounded bg-neutral-200 px-1.5 dark:bg-neutral-800">{coverage.tier} tier</span>
      {coverage.pinned.map((e) => (
        <span key={e} className={`rounded px-1.5 ${coverage.present.includes(e)
          ? "bg-neutral-200 dark:bg-neutral-800" : "border border-dashed border-red-600 text-red-700"}`}>
          {e}{coverage.present.includes(e) ? "" : ": no blocks"}
        </span>
      ))}
      <span className="text-neutral-500">
        {coverage.egressObserved ? "egress observed" : "egress not observed"}
        {coverage.tier === "quick" && "; the agent's own tools (shell, files, web) are not observed in the quick tier"}
      </span>
    </div>
  );
}

function SignalBadge({ severity, name }: { severity: string; name: string }) {
  return (
    <span className={`rounded px-1 ${severity === "hard"
      ? "bg-red-600 text-white" : "bg-amber-200 text-amber-900 dark:bg-amber-800 dark:text-amber-100"}`}>
      {name}
    </span>
  );
}

function Detail({ node }: { node: Node }) {
  const b = node.block;
  return (
    <div data-testid="detail">
      <h3 className="mb-1 font-semibold">{b.kind} · {b.edge} #{b.seq}</h3>
      <dl className="mb-2 grid grid-cols-[auto_1fr] gap-x-3 font-mono text-[11px]">
        <dt className="text-neutral-500">digest</dt><dd className="break-all">{node.digest}</dd>
        <dt className="text-neutral-500">prev</dt><dd className="break-all">{b.prev ?? "none"}</dd>
        <dt className="text-neutral-500">parents</dt><dd className="break-all">{b.parents?.join(" ") || "none"}</dd>
        <dt className="text-neutral-500">observed at</dt>
        <dd>{new Date(b.t?.observed_at).toISOString()} (the edge's clock; only links fix order)</dd>
        <dt className="text-neutral-500">signed by</dt><dd className="break-all">{b.sig?.kid ?? "none"}</dd>
      </dl>
      <table className="w-full font-mono text-[11px]">
        <thead><tr className="text-left text-neutral-500"><th>field</th><th>value</th><th>provenance</th></tr></thead>
        <tbody>
          {fields(b).map(([pointer, value, label]) => (
            <tr key={pointer} className="align-top">
              <td className="pr-2">{pointer}</td>
              <td className="break-all pr-2">{JSON.stringify(value)}</td>
              <td className={label ? "" : "text-neutral-500"}>{label ?? "no label"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {node.signals.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {node.signals.map((s, i) => <SignalBadge key={i} severity={s.severity} name={s.signal} />)}
        </div>
      )}
    </div>
  );
}

function Findings({ analysis }: { analysis: Analysis }) {
  const signals = (analysis.report?.signals ?? []) as { signal: string; severity: string }[];
  return (
    <div data-testid="findings">
      <h3 className="mb-1 font-semibold">Verification</h3>
      <p>
        Classification: {analysis.report?.verification.classification ?? "none"}
        {analysis.recordedMatches === true && "; the recorded report matches the one computed here"}
        {analysis.recordedMatches === false && "; the recorded report differs from the one computed here"}
      </p>
      {analysis.error && <p className="text-red-700 dark:text-red-400">{analysis.error}</p>}
      {(analysis.report?.verification.codes.length ?? 0) > 0 && (
        <ul className="mt-1 list-disc pl-4">{analysis.report?.verification.codes.map((c) => <li key={c}>{c}</li>)}</ul>
      )}
      <h3 className="mb-1 mt-3 font-semibold">Signals</h3>
      {signals.length ? (
        <ul className="flex flex-wrap gap-1">{signals.map((s, i) => <li key={i}><SignalBadge severity={s.severity} name={s.signal} /></li>)}</ul>
      ) : <p>None fired.</p>}
      <p className="mt-3 text-neutral-500">
        Verified means: every block is signed by a key pinned in the contract, each edge's chain is
        complete from its first block to its last, and the run has one end. It does not show that the
        record is complete, that an edge is honest, or why the agent acted.
      </p>
      <p className="mt-1 text-neutral-500">Choose a step to see its block.</p>
    </div>
  );
}
