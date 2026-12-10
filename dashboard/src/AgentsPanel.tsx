// The agents of a run, in one place: this run's agent and the agents it is
// linked to by hand-offs (the run that handed it its task, the runs it handed
// tasks to), each described from its own verified record (agents.ts).

import { useEffect, useState } from "react";
import { agentInfo, type AgentInfo, type AgentInput, type Fact } from "./agents";
import { checkedGuidance } from "./asks";
import { catalogView } from "./catalog";
import { verify, type RunData } from "./model";
import { policyView } from "./policy";

/** A run linked to this one by a hand-off, as the run list shows it. */
export interface Related {
  name: string;
  role: string;
  label: string | null;
}

const BADGE: Record<string, string> = {
  signed: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200",
  kept: "bg-sky-100 text-sky-800 dark:bg-sky-900 dark:text-sky-200",
  derived: "bg-neutral-200 text-neutral-700 dark:bg-neutral-700 dark:text-neutral-200",
};
const WORD: Record<string, string> = {
  signed: "signed", kept: "kept, matches record", derived: "counted here from the record",
};

function Badge({ source }: { source: string }) {
  return <span className={`ml-2 shrink-0 rounded px-1 text-[10px] ${BADGE[source] ?? BADGE.derived}`}
               title={WORD[source] ?? source}>{source}</span>;
}

function Facts({ facts, testId }: { facts: Fact[]; testId?: string }) {
  if (!facts.length) return <p className="text-neutral-500">none</p>;
  return (
    <dl className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-3 gap-y-1" data-testid={testId}>
      {facts.map((f, i) => (
        <div key={`${f.label}${i}`} className="contents">
          <dt className="text-neutral-500">{f.label}</dt>
          <dd className="flex items-start justify-between [overflow-wrap:anywhere]">
            <span className="whitespace-pre-wrap">{f.value}</span><Badge source={f.source} /></dd>
        </div>
      ))}
    </dl>
  );
}

function Section({ title, children, testId }: { title: string; children: React.ReactNode; testId?: string }) {
  return (
    <section className="mb-4" data-testid={testId}>
      <h4 className="mb-1 border-b border-neutral-200 text-xs font-semibold uppercase tracking-wide text-neutral-500 dark:border-neutral-800">
        {title}</h4>
      {children}
    </section>
  );
}

const STATUS_STYLE: Record<string, string> = {
  "asks first": "bg-amber-100 text-amber-900 dark:bg-amber-900 dark:text-amber-100",
  "runs without asking": "bg-red-100 text-red-900 dark:bg-red-900 dark:text-red-100",
  "allowed for the run": "bg-violet-100 text-violet-900 dark:bg-violet-900 dark:text-violet-100",
  "no approvals": "bg-neutral-200 text-neutral-800 dark:bg-neutral-700 dark:text-neutral-100",
};

function Agent({ info }: { info: AgentInfo }) {
  return (
    <div data-testid="agent-detail" data-agent={info.run}>
      <Section title="Who" testId="agent-identity"><Facts facts={info.identity} /></Section>
      <Section title="What protects its run"><Facts facts={info.protection} /></Section>
      <Section title="Models it may use" testId="agent-models">
        {info.modelScope === null && <p className="mb-1 text-neutral-500">its contract names no model list: any model</p>}
        <table className="w-full text-left">
          <thead className="text-neutral-500"><tr><th>model</th><th>in scope</th><th>calls</th><th>tokens in / out</th></tr></thead>
          <tbody>{info.models.map((m) => (
            <tr key={m.name}><td className="font-mono">{m.name}</td>
              <td>{m.inScope === null ? "any allowed" : m.inScope ? "yes" : "no"}</td>
              <td>{m.calls}</td><td>{m.inputTokens} / {m.outputTokens}</td></tr>))}</tbody>
        </table>
      </Section>
      <Section title="Tools it may use" testId="agent-tools">
        {info.toolScope === null && <p className="mb-1 text-neutral-500">its contract names no tool list: what cMCP's catalog and policies allow</p>}
        <ul className="space-y-2">
          {info.tools.map((t) => (
            <li key={t.name} className="rounded border border-neutral-200 p-2 dark:border-neutral-800" data-testid="agent-tool">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold">{t.name}</span>
                <span className={`rounded px-1 text-[11px] ${STATUS_STYLE[t.status]}`} data-testid="agent-tool-status">{t.status}</span>
                <span className="text-neutral-500">
                  {t.inScope === null ? "" : t.inScope ? "in scope" : "not in its scope"}
                  {t.calls ? ` · ${t.calls} call${t.calls === 1 ? "" : "s"}: ${Object.entries(t.decisions).map(([d, n]) => `${n} ${d}`).join(", ")}` : " · not used"}
                </span>
              </div>
              {t.allowedBy && <p className="text-violet-800 dark:text-violet-300">allowed for the run by {t.allowedBy}</p>}
              {t.catalog.length > 0 && <div className="mt-1"><Facts facts={t.catalog} /></div>}
            </li>
          ))}
        </ul>
      </Section>
      <Section title="What it must ask" testId="agent-oversight"><Facts facts={info.oversight} /></Section>
      <Section title="Tasks it handed to other agents" testId="agent-handoffs">
        {info.handOffs.length ? (
          <ul className="space-y-1">{info.handOffs.map((h, i) => (
            <li key={i}>
              run {h.child ? `${h.child.slice(0, 19)}…` : "none started"}: handed over{" "}
              <b>{h.handover ?? "nothing recorded"}</b>
              {h.handed ? ` (${JSON.stringify(h.handed)})` : ""}{h.outcome ? `; it ended ${h.outcome}` : ""}
              <Badge source="signed" />
            </li>))}</ul>
        ) : <p className="text-neutral-500">none</p>}
      </Section>
      <Section title="Limits"><Facts facts={info.limits} /></Section>
      <Section title="What it did" testId="agent-activity"><Facts facts={info.activity} /></Section>
      {info.policies.length > 0 && (
        <Section title="Policies cMCP enforced for it">
          <ul>{info.policies.map((p) => <li key={p.id}><span className="font-mono">{p.id}</span>: {p.effect}<Badge source="kept" /></li>)}</ul>
        </Section>
      )}
    </div>
  );
}

/** Load and verify a linked run, and describe its agent. */
async function describeRun(r: Related): Promise<AgentInfo | null> {
  const got = await fetch(`api/runs/${encodeURIComponent(r.name)}`);
  if (!got.ok) return null;
  const run = (await got.json()) as RunData;
  const verified = await verify(run);
  const inputs = await fetch(`api/runs/${encodeURIComponent(r.name)}/inputs`).then((x) => (x.ok ? x.json() : null));
  return agentInfo({
    run: r.name, role: r.role, label: r.label, verified, contract: run.contract,
    catalog: await catalogView(inputs?.catalog ?? null, verified.blocks),
    policies: await policyView(inputs?.policies ?? {}, verified.blocks),
    guidance: await checkedGuidance(inputs?.approvals ?? null, run.contract),
  });
}

/** Each agent with, in what it must ask, what the run that handed it its task
 * handed over, as that run's signed record says. */
export function handedBy(agents: AgentInfo[]): AgentInfo[] {
  return agents.map((agent) => {
    for (const giver of agents) {
      const given = giver.handOffs.find((h) => h.child !== null && h.child === agent.runId);
      if (!given) continue;
      const what = given.handover === "all" ? "all of its approvals"
        : given.handover === "selected" ? `a selection of its approvals: ${JSON.stringify(given.handed)}`
        : given.handover === "none" ? "none of its approvals: this agent acts without asking"
        : "no choice recorded";
      return { ...agent, oversight: [{ label: `handed by ${giver.name}`, value: what, source: "signed" }, ...agent.oversight] };
    }
    return agent;
  });
}

export function AgentsPanel({ current, related, onClose }: {
  current: AgentInput;
  related: readonly Related[];
  onClose: () => void;
}) {
  const mine = agentInfo(current);
  const [others, setOthers] = useState<(AgentInfo | null)[]>([]);
  const [shown, setShown] = useState(current.run);
  // Loaded once per set of linked runs (the list is rebuilt on each render).
  const names = related.map((r) => r.name).join("\n");
  useEffect(() => {
    let live = true;
    void Promise.all(related.map((r) => describeRun(r).catch(() => null))).then((all) => live && setOthers(all));
    return () => {
      live = false;
    };
  }, [names]); // eslint-disable-line react-hooks/exhaustive-deps -- keyed by the runs' names
  const agents = handedBy([mine, ...others.filter((a): a is AgentInfo => a !== null)]);
  const chosen = agents.find((a) => a.run === shown) ?? mine;
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-[2000] flex items-center justify-center bg-black/40" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="The run's agents" data-testid="agents-panel"
           className="flex h-[85vh] w-[min(1100px,95vw)] flex-col rounded bg-white text-xs shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b border-neutral-200 px-4 py-2 dark:border-neutral-800">
          <h3 className="text-sm font-semibold" data-testid="agents-count">
            {agents.length} agent{agents.length === 1 ? "" : "s"} in this run
            {related.length > agents.length - 1 ? ` (loading ${related.length - (agents.length - 1)} more…)` : ""}</h3>
          <button onClick={onClose} className="rounded px-2 py-1 hover:bg-neutral-100 dark:hover:bg-neutral-800"
                  data-testid="agents-close" aria-label="Close">✕</button>
        </div>
        <div className="flex min-h-0 flex-1">
          <ul className="w-64 shrink-0 overflow-y-auto border-r border-neutral-200 p-2 dark:border-neutral-800">
            {agents.map((a) => (
              <li key={a.run}>
                <button onClick={() => setShown(a.run)} data-testid="agent-card" aria-current={a.run === chosen.run || undefined}
                        className={`mb-1 w-full rounded p-2 text-left ${a.run === chosen.run
                          ? "bg-violet-100 dark:bg-violet-900" : "hover:bg-neutral-100 dark:hover:bg-neutral-800"}`}>
                  <div className="font-semibold">{a.name}</div>
                  <div className="text-neutral-500">{a.role} · {a.status}</div>
                  <div className="text-neutral-500">
                    {a.models.filter((m) => m.calls).map((m) => m.name).join(", ") || "no model calls"} ·{" "}
                    {a.tools.length} tool{a.tools.length === 1 ? "" : "s"}
                  </div>
                </button>
              </li>
            ))}
          </ul>
          <div className="min-w-0 flex-1 overflow-y-auto p-4">
            <h3 className="mb-3 text-sm font-semibold">{chosen.name}
              <span className="ml-2 font-normal text-neutral-500">{chosen.role} · {chosen.status}</span></h3>
            <Agent info={chosen} />
            <p className="mt-4 text-neutral-500">
              <b>signed</b>: the run's record or its signed contract says so. <b>kept</b>: content the run kept, checked
              against what was signed. <b>derived</b>: counted here from signed blocks.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
