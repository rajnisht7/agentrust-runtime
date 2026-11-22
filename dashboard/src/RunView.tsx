import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Graph } from "./Graph";
import VerifyWorker from "./verify.worker?worker&inline";
import {
  describe,
  exportIncidents,
  fields,
  verify,
  view,
  type Coverage,
  type Incident,
  type Node,
  type Reason,
  type RunData,
  type Severity,
  type Status,
  type Verified,
} from "./model";

type Tab = "steps" | "incidents";
const ROW = 26;

export function RunView({ run }: { run: RunData }) {
  const [heartbeats, setHeartbeats] = useState(false);
  const [tab, setTab] = useState<Tab>("steps");
  const [selected, setSelected] = useState<string | null>(null);
  const [verified, setVerified] = useState<Verified | null>(null);

  // Verifying is the costly part: only when the blocks change, for a live run
  // once a burst of new blocks settles, and in a worker. A newer version of the
  // run cancels the verification of an older one.
  useEffect(() => {
    let worker: Worker | null = null;
    let current = true;
    const timer = setTimeout(() => {
      try {
        worker = new VerifyWorker();
        worker.onmessage = (e: MessageEvent<Verified>) => current && setVerified(e.data);
        worker.onerror = () => void verify(run).then((v) => current && setVerified(v));
        worker.postMessage(run);
      } catch {
        void verify(run).then((v) => current && setVerified(v)); // no workers here
      }
    }, run.finished ? 0 : 150);
    return () => {
      current = false;
      clearTimeout(timer);
      worker?.terminate();
    };
  }, [run]);
  const hide = useMemo(() => new Set(heartbeats ? [] : ["heartbeat"]), [heartbeats]);
  const analysis = useMemo(() => (verified ? view(verified, hide) : null), [verified, hide]);
  const byDigest = useMemo(() => new Map(analysis?.nodes.map((n) => [n.digest, n])), [analysis]);

  if (!analysis) {
    return (
      <p className="p-6 text-sm text-neutral-500" role="status">
        Verifying {run.name}: {run.blocks.length.toLocaleString()} blocks, checked here in this browser…
      </p>
    );
  }
  const node = selected ? byDigest.get(selected) ?? null : null;
  return (
    <div className="flex h-full flex-col">
      <header className="flex items-start gap-4 border-b border-neutral-200 p-3 dark:border-neutral-800">
        <div className="min-w-0 flex-1">
          <h2 className="truncate font-mono text-sm">{run.name}</h2>
          <CoverageBar coverage={analysis.coverage} />
        </div>
        <StatusBox status={analysis.status} coverage={analysis.coverage} onClick={() => setTab("incidents")} />
      </header>
      <div className="min-h-0 flex-1">
        <Graph analysis={analysis} selected={selected} highlight={tab === "incidents"} onSelect={setSelected}
               fitKey={heartbeats ? "all" : "no-heartbeats"} />
      </div>
      <div className="flex h-72 shrink-0 border-t border-neutral-200 dark:border-neutral-800">
        <section className="flex w-1/2 flex-col border-r border-neutral-200 dark:border-neutral-800">
          <div className="flex items-center gap-1 border-b border-neutral-200 px-2 text-xs dark:border-neutral-800"
               role="tablist">
            <TabButton id="steps" tab={tab} setTab={setTab}>Steps ({analysis.nodes.length})</TabButton>
            <TabButton id="incidents" tab={tab} setTab={setTab}>Incidents ({analysis.incidents.length})</TabButton>
            {tab === "steps" ? (
              <label className="ml-auto py-1 text-neutral-500">
                <input type="checkbox" checked={heartbeats} onChange={(e) => setHeartbeats(e.target.checked)} />{" "}
                heartbeats
              </label>
            ) : (
              <ExportButton run={run} verified={analysis} />
            )}
          </div>
          <div className="min-h-0 flex-1" role="tabpanel">
            {tab === "steps" ? (
              <VirtualList testId="steps" items={analysis.nodes} selected={selected} keyOf={(n) => n.digest}
                render={(n) => <StepRow node={n} selected={selected === n.digest} onSelect={setSelected} />} />
            ) : analysis.incidents.length ? (
              <VirtualList testId="incidents" items={analysis.incidents} selected={selected}
                keyOf={(i) => i.block ?? "run"}
                render={(i) => <IncidentRow incident={i} node={i.block ? byDigest.get(i.block) : undefined}
                                            selected={selected === i.block} onSelect={setSelected} />} />
            ) : (
              <p className="p-3 text-xs text-neutral-500" data-testid="incidents">
                No signals fired, no action was refused, and the record has no problems.
              </p>
            )}
          </div>
          {analysis.open && run.finished && tab === "steps" && (
            <p className="border-t border-neutral-200 px-3 py-1 text-xs text-red-700 dark:border-neutral-800 dark:text-red-400">
              No run_end: the record stops after the last step.
            </p>
          )}
        </section>
        <section className="w-1/2 overflow-y-auto p-3 text-xs" aria-label="Block">
          {node ? <Detail node={node} /> : <Findings run={run} verified={analysis} />}
        </section>
      </div>
    </div>
  );
}

function TabButton({ id, tab, setTab, children }: { id: Tab; tab: Tab; setTab: (t: Tab) => void; children: ReactNode }) {
  return (
    <button role="tab" aria-selected={tab === id} onClick={() => setTab(id)} data-testid={`tab-${id}`}
      className={`border-b-2 px-2 py-1 ${tab === id ? "border-neutral-800 font-semibold dark:border-neutral-200"
                                                    : "border-transparent text-neutral-500"}`}>
      {children}
    </button>
  );
}

/** Renders only the rows in view, so a run of 100,000 blocks scrolls as fast as one of ten. */
function VirtualList<T>({ items, render, keyOf, selected, testId }: {
  items: T[];
  render: (item: T) => ReactNode;
  keyOf: (item: T) => string;
  selected: string | null;
  testId: string;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(300);
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setHeight(el.clientHeight));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  // A block chosen in the graph scrolls into view here.
  useEffect(() => {
    const el = box.current;
    const index = selected ? items.findIndex((i) => keyOf(i) === selected) : -1;
    if (!el || index < 0) return;
    const y = index * ROW;
    if (y < el.scrollTop || y + ROW > el.scrollTop + el.clientHeight) el.scrollTop = y - el.clientHeight / 2;
  }, [selected, items, keyOf]);
  const first = Math.max(0, Math.floor(top / ROW) - 10);
  const last = Math.min(items.length, Math.ceil((top + height) / ROW) + 10);
  return (
    <div ref={box} className="h-full overflow-y-auto" onScroll={(e) => setTop(e.currentTarget.scrollTop)}>
      <ol data-testid={testId} className="relative" style={{ height: items.length * ROW }}>
        {items.slice(first, last).map((item, i) => (
          <li key={keyOf(item)} className="absolute inset-x-0" style={{ top: (first + i) * ROW, height: ROW }}>
            {render(item)}
          </li>
        ))}
      </ol>
    </div>
  );
}

function StepRow({ node, selected, onSelect }: { node: Node; selected: boolean; onSelect: (d: string) => void }) {
  return (
    <button onClick={() => onSelect(node.digest)} aria-current={selected || undefined}
      className={`flex h-full w-full items-center gap-2 px-3 text-left text-xs hover:bg-neutral-50 dark:hover:bg-neutral-900 ${
        selected ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}>
      <span className="w-24 shrink-0 truncate text-neutral-500">{node.block.edge}</span>
      <span className="min-w-0 flex-1 truncate">{describe(node.block)}</span>
      {node.reasons.map((r, i) => <ReasonBadge key={i} reason={r} />)}
    </button>
  );
}

function IncidentRow({ incident, node, selected, onSelect }: {
  incident: Incident; node: Node | undefined; selected: boolean; onSelect: (d: string) => void;
}) {
  const worst = worstOf(incident.reasons);
  const where = incident.block === null ? "The record as a whole"
    : node ? `${node.block.edge}: ${describe(node.block)}` : "A hidden step";
  return (
    <button onClick={() => incident.block && onSelect(incident.block)} disabled={incident.block === null}
      aria-current={selected || undefined}
      className={`flex h-full w-full items-center gap-2 px-3 text-left text-xs hover:bg-neutral-50 dark:hover:bg-neutral-900 ${
        selected ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}>
      <span className={`h-4 w-1 shrink-0 rounded ${SEVERITY_BAR[worst]}`} aria-hidden />
      <span className="w-14 shrink-0 text-neutral-500">{SEVERITY_WORD[worst]}</span>
      <span className="min-w-0 flex-1 truncate">{where}</span>
      {incident.reasons.map((r, i) => <ReasonBadge key={i} reason={r} />)}
    </button>
  );
}

const ORDER: Severity[] = ["failure", "hard", "info"];
const worstOf = (reasons: Reason[]): Severity =>
  ORDER.find((s) => reasons.some((r) => r.severity === s)) ?? "info";
const SEVERITY_WORD: Record<Severity, string> = { failure: "record", hard: "hard", info: "info" };
const SEVERITY_BAR: Record<Severity, string> = { failure: "bg-red-800", hard: "bg-red-600", info: "bg-amber-400" };
const BADGE: Record<Severity, string> = {
  failure: "bg-red-800 text-white",
  hard: "bg-red-600 text-white",
  info: "bg-amber-200 text-amber-900 dark:bg-amber-800 dark:text-amber-100",
};

function ReasonBadge({ reason }: { reason: Reason }) {
  const label = reason.type === "decision" ? `decision: ${reason.name}` : reason.name;
  return <span className={`shrink-0 truncate rounded px-1 ${BADGE[reason.severity]}`} title={label}>{label}</span>;
}

function ExportButton({ run, verified }: { run: RunData; verified: Verified }) {
  const ready = run.finished;
  return (
    <button disabled={!ready} data-testid="export"
      title={ready ? "Save the whole run with this incident list; whoever opens it verifies both again"
                   : "Available once the run has ended"}
      onClick={() => {
        const data = JSON.stringify(exportIncidents(run, verified), null, 1);
        const link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([data], { type: "application/json" }));
        link.download = `${run.name.replace(/\.json$/, "")}-incidents.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 0);
      }}
      className="ml-auto my-0.5 rounded border border-neutral-300 px-2 py-0.5 disabled:opacity-40 dark:border-neutral-700">
      Export
    </button>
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

function StatusBox({ status, coverage, onClick }: { status: Status; coverage: Coverage; onClick: () => void }) {
  return (
    <button onClick={onClick} data-testid="status" data-state={status.state} title="Show the incidents"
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

function Detail({ node }: { node: Node }) {
  const b = node.block;
  if (node.missing) {
    return (
      <div data-testid="detail">
        <h3 className="mb-1 font-semibold text-red-700 dark:text-red-400">A block that is not in the run</h3>
        <p>
          {node.missing === "prev" ? `The next block on ${b.edge} names it as its previous block`
                                   : "A block names it as a parent"}, but the run does not hold it: it was
          lost, removed, or never written. Only its digest is known.
        </p>
        <p className="mt-1 break-all font-mono text-[11px]">{node.digest}</p>
      </div>
    );
  }
  return (
    <div data-testid="detail">
      <h3 className="mb-1 font-semibold">{b.kind} · {b.edge} #{b.seq}</h3>
      {node.reasons.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1">{node.reasons.map((r, i) => <ReasonBadge key={i} reason={r} />)}</div>
      )}
      <dl className="mb-2 grid grid-cols-[auto_1fr] gap-x-3 font-mono text-[11px]">
        <dt className="text-neutral-500">digest</dt><dd className="break-all">{node.digest}</dd>
        <dt className="text-neutral-500">prev</dt><dd className="break-all">{b.prev ?? "none"}</dd>
        <dt className="text-neutral-500">parents</dt><dd className="break-all">{b.parents?.join(" ") || "none"}</dd>
        <dt className="text-neutral-500">observed at</dt>
        <dd>{timeOf(b.t?.observed_at)} (the edge's clock; only links fix order)</dd>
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
    </div>
  );
}

function timeOf(ms: unknown): string {
  const d = new Date(typeof ms === "number" ? ms : NaN);
  return Number.isNaN(d.getTime()) ? "unknown" : d.toISOString();
}

function Findings({ run, verified }: { run: RunData; verified: Verified }) {
  const recorded = run.report != null;
  const reportOk = recorded && !verified.mismatches.some((m) => m.startsWith("the recorded report"));
  return (
    <div data-testid="findings">
      <h3 className="mb-1 font-semibold">Verification</h3>
      <p>
        Classification: {verified.report?.verification.classification ?? "none"}
        {reportOk && "; the recorded report matches the one computed here"}
        {run.incidents !== undefined && !verified.mismatches.some((m) => m.startsWith("the incident list"))
          && "; the exported incident list matches the one computed here"}
      </p>
      {verified.status.state === "failed" && (
        <ul className="mt-1 list-disc pl-4 text-red-700 dark:text-red-400">
          {verified.status.reasons.map((r) => <li key={r}>{r}</li>)}
        </ul>
      )}
      <p className="mt-3 text-neutral-500">
        Verified means: every block is signed by a key pinned in the contract, each edge's chain is
        complete from its first block to its last, and the run has one end. It does not show that the
        record is complete, that an edge is honest, or why the agent acted.
      </p>
      <p className="mt-1 text-neutral-500">Choose a step or an incident to see its block.</p>
    </div>
  );
}
