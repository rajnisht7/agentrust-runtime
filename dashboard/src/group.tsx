import { useCallback, useEffect, useMemo, useState } from "react";
import { checkKept, mergeKept, NOTHING_KEPT, summary, type Context, type Kept } from "./content";
import { AGENT_SEP, agentColour, Graph } from "./Graph";
import { RunList, ViewSwitch, type View } from "./RunList";
import { Timeline } from "./Timeline";
import { GROUP_WORD, type GroupCheck } from "./linked";
import {
  askedBy, causes, describe, howEnded, labelled, LANE_ORDER, layout, quietWords, verify, view,
  type Analysis, type Block, type Link, type Node, type Quiet, type RunData, type Status, type Verified,
} from "./model";
import { runNames } from "./naming";
import { Detail, DetailsNote, Divider, InfoBox, LayoutButtons, usePanelHeight } from "./RunView";
import { ReplayBar } from "./Replay";
import { useReplay } from "./replay";

/** One run of a group, drawn as one agent's band of lanes. */
export interface Band {
  /** Unique in the group: the agent's name, numbered when it ran more than once. */
  label: string;
  run: RunData;
  runId: string | null;
  status: Status;
}

/** The agent's name, from the signed contract: the part of the run's name
 * before ": " (as `agentrust host` names child runs, and as names are usually
 * written), else the requester's id. */
export function agentOf(contract: unknown): string {
  const c = (contract ?? {}) as { name?: unknown; requester?: { id?: unknown } };
  if (typeof c.name === "string" && c.name.includes(": ")) return c.name.split(": ")[0] as string;
  return typeof c.requester?.id === "string" ? c.requester.id : "agent";
}

/** Labels for each run's agent, numbered when one agent ran more than once. */
export function bandLabels(contracts: unknown[]): string[] {
  const names = contracts.map(agentOf);
  const seen = new Map<string, number>();
  return names.map((n) => {
    if (names.filter((m) => m === n).length < 2) return n;
    const k = (seen.get(n) ?? 0) + 1;
    seen.set(n, k);
    return `${n} #${k}`;
  });
}

/** The group as one graph: each run's lanes under its agent's label, ordered by
 * band then edge, and the signed links between runs drawn: a delegation to the
 * child it names (the child's run_start), and the child's run_end to the result
 * that names it. Each run is verified on its own first. */
export async function groupAnalysis(runs: RunData[], hide: ReadonlySet<string> = new Set()):
    Promise<{ analysis: Analysis; bands: Band[]; signed: Map<string, Block> }> {
  const verified: Verified[] = await Promise.all(runs.map(verify));
  const views = verified.map((v) => view(v, hide));
  const labels = bandLabels(runs.map((r) => r.contract));
  const runIds = verified.map((v) => {
    const i = v.blocks.findIndex((b) => b.kind === "run_start");
    return i < 0 ? null : (v.digests[i] as string);
  });
  const endOf = (r: number) => {
    const v = verified[r] as Verified;
    const i = v.blocks.findIndex((b) => b.kind === "run_end");
    return i < 0 ? null : (v.digests[i] as string);
  };
  const digests: string[] = [];
  const blocks: Block[] = [];
  // Each block as signed: the drawn copy carries the links between runs too.
  const signed = new Map<string, Block>();
  const handover = new Set<string>(); // "from>to" of links between runs
  verified.forEach((v, r) => v.blocks.forEach((b, i) => {
    const parents = [...(b.parents ?? [])];
    const digest = v.digests[i] as string;
    if (b.kind === "run_start" && b.body?.parent) {
      // The delegation in another run that names this run as its child.
      for (const [p, pv] of verified.entries()) {
        if (p === r) continue;
        const j = pv.blocks.findIndex((x) => x.kind === "delegation" && x.body?.child_run === runIds[r]);
        if (j >= 0) {
          parents.push(pv.digests[j] as string);
          handover.add(`${pv.digests[j]}>${digest}`);
        }
      }
    }
    if (b.kind === "delegation_result") {
      const child = runIds.indexOf(String(b.body?.child_run));
      const end = child >= 0 ? endOf(child) : null;
      if (end && end === b.body?.child_end) {
        parents.push(end);
        handover.add(`${end}>${digest}`);
      }
    }
    digests.push(digest);
    signed.set(digest, b);
    blocks.push({ ...b, edge: `${labels[r]}${AGENT_SEP}${b.edge}`, parents });
  }));
  const band = new Map(labels.map((l, r) => [l, r]));
  const place = (lane: string): [number, number] => {
    const [agent, edge] = lane.split(AGENT_SEP) as [string, string];
    const i = LANE_ORDER.indexOf(edge);
    return [band.get(agent) ?? 0, i < 0 ? LANE_ORDER.length : i];
  };
  const keep = new Set(verified.flatMap((v) => v.incidents.flatMap((i) => (i.block ? [i.block] : []))));
  const laid = layout(digests, blocks, hide, keep, (a, b) => {
    const [x, y] = [place(a), place(b)];
    return x[0] - y[0] || x[1] - y[1] || a.localeCompare(b);
  }, causes(views.flatMap((v) => v.links)));
  const fromViews = new Map(views.flatMap((v) => v.nodes.map((n) => [n.digest, n] as const)));
  const nodes: Node[] = laid.nodes.map((n) => ({
    ...n, signals: fromViews.get(n.digest)?.signals ?? [], reasons: fromViews.get(n.digest)?.reasons ?? [],
  }));
  const kind = new Map(digests.map((d, i) => [d, (blocks[i] as Block).kind]));
  const links: Link[] = labelled(laid.links.map((l) => (handover.has(`${l.from}>${l.to}`)
    ? { ...l, label: kind.get(l.from) === "run_end" ? "handed back" : "handed over" }
    : l)), (d) => signed.get(d));
  for (const v of views) {
    links.push(...v.links.filter((l) => l.type === "gap" || l.type === "derived" || l.via === "body"));
  }
  const first = verified[0] as Verified;
  return {
    analysis: { ...first, open: verified.some((v) => v.open), lanes: laid.lanes, nodes, links },
    bands: runs.map((run, r) => ({ label: labels[r] as string, run, runId: runIds[r] ?? null,
                                    status: (verified[r] as Verified).status })),
    signed,
  };
}

const agentOfLane = (edge: string) => edge.split(AGENT_SEP)[0] as string;

const STATUS_WORD: Record<Status["state"], string> = {
  failed: "verification failed", truncated: "truncated", live: "live",
  hard: "hard rule fired", info: "verified, signals", none: "verified",
};

/** Every agent of a group in one view: who did what, and who handed what to whom. */
export function GroupView({ runs, check, onOpenRun, titleOf, quietOf }: {
  runs: RunData[];
  check: GroupCheck;
  onOpenRun: (name: string) => void;
  titleOf: (name: string) => string;
  /** How long a run with no end has written nothing, past a missed heartbeat. */
  quietOf?: (name: string) => Quiet | null;
}) {
  const [heartbeats, setHeartbeats] = useState(false);
  const [drawn, setDrawn] = useState<{ analysis: Analysis; bands: Band[]; signed: Map<string, Block> } | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [replaying, setReplaying] = useState(false);
  // The group as a graph (the default) or as a list, top to bottom.
  const [display, setDisplay] = useState<View>("graph");
  const [panelHeight, setPanelHeight] = usePanelHeight();
  const [details, setDetails] = useState(false);
  const [kept, setKept] = useState<Kept>(NOTHING_KEPT);
  const [hovered, setHovered] = useState<{ digest: string; x: number; y: number } | null>(null);
  // Each run's task text, checked against its signed contract (shown with Details).
  const [tasks, setTasks] = useState<Map<string, string>>(new Map());
  useEffect(() => {
    if (!details) return;
    let current = true;
    void Promise.all(runs.map(async (r) => [r.name, (await runNames(r)).task] as const))
      .then((all) => current && setTasks(new Map(all.flatMap(([n, t]) => (t ? [[n, t] as const] : [])))));
    return () => {
      current = false;
    };
  }, [details, runs]);
  // Details: each run's kept content, every value checked against its signed
  // commitment (each run has its own commitment key, so they merge safely).
  useEffect(() => {
    if (!details) return;
    let current = true;
    void Promise.all(runs.map((r) => fetch(`api/runs/${encodeURIComponent(r.name)}/content`)
      .then((x) => (x.ok ? x.json() : null))
      .then((served) => (served ? checkKept(served) : NOTHING_KEPT))
      .catch(() => NOTHING_KEPT)))
      .then((all) => current && setKept(all.reduce(mergeKept, NOTHING_KEPT)));
    return () => {
      current = false;
    };
  }, [details, runs]);
  useEffect(() => {
    let current = true;
    void groupAnalysis(runs, heartbeats ? new Set() : new Set(["heartbeat"]))
      .then((g) => current && setDrawn(g));
    return () => {
      current = false;
    };
  }, [runs, heartbeats]);
  const context = useMemo((): Context | null => {
    if (!drawn) return null;
    const digests = [...drawn.signed.keys()];
    const blocks = [...drawn.signed.values()];
    return {
      kept: details ? kept : NOTHING_KEPT, available: true, byDigest: drawn.signed,
      askedBy: askedBy(digests, blocks), modelEdge: blocks.some((b) => b.edge === "model-gateway"),
      task: null,
    };
  }, [drawn, kept, details]);
  const bandOf = useMemo(() => {
    const out = new Map<string, Band>();
    for (const b of drawn?.bands ?? []) out.set(b.label, b);
    return out;
  }, [drawn]);
  /** A step in words, naming the agents a hand-over is between. Stable across
   * renders (hovering must not rebuild the graph's boxes). */
  const stepText = useCallback((n: Node): string => {
    if (!drawn) return describe(n.block);
    const byRun = new Map(drawn.bands.filter((b) => b.runId).map((b) => [b.runId as string, b]));
    const taskOf = (band: Band | undefined) => (details && band ? tasks.get(band.run.name) : undefined);
    const block = drawn.signed.get(n.digest) ?? n.block;
    const child = byRun.get(String(block.body?.child_run));
    if (block.kind === "delegation" && child) {
      const task = taskOf(child);
      return `handed a task to ${child.label}${task ? `: ${task}` : ""}`;
    }
    if (block.kind === "delegation_result" && child) {
      // How the child's process ended, from its own signed run_end.
      const end = (child.run.blocks as Block[]).find((b) => b?.kind === "run_end");
      const how = howEnded(end?.body);
      return `${child.label} ended: ${String(block.body?.outcome)}${how && block.body?.outcome !== "completed" ? ` (${how})` : ""}`;
    }
    if (block.kind === "run_start" && block.body?.parent) {
      const parent = byRun.get(String((block.body.parent as { run?: unknown }).run));
      const task = taskOf(bandOf.get(agentOfLane(n.block.edge)));
      return `started, delegated by ${parent?.label ?? "a run not in this group"}${task ? `; asked: ${task}` : ""}`;
    }
    return (details && context && summary(block, context)) || describe(block, [...drawn.signed.values()]);
  }, [drawn, details, tasks, context, bandOf]);
  // Replaying the group, as a run is replayed: the step it is at is the step chosen.
  const replay = useReplay(drawn?.analysis ?? null, selected, setSelected, replaying);
  if (!drawn) return <p className="p-6 text-sm text-neutral-500" data-testid="group-view">Verifying the group…</p>;
  const { analysis, bands } = drawn;
  const node = analysis.nodes.find((n) => n.digest === selected) ?? null;
  const verdict = check.state === "done"
    ? `${check.result.classification === "verified" ? "group verified" : check.result.classification === "truncated"
        ? "group incomplete" : "group fails"}: ${[...check.result.codes, ...check.result.gaps]
          .map((c) => GROUP_WORD[c] ?? c).join("; ") || `${bands.length} linked runs agree`}`
    : check.state === "checking" ? "checking the group…" : "the group could not be read";
  // Each run's own hard rules, so the group's links agreeing does not hide them.
  const hard = bands.filter((b) => b.status.state === "hard").map((b) => b.label);
  const hardWords = hard.length ? `${hard.join(", ")}: hard rule fired` : "";
  return (
    <div className="flex h-full flex-col" data-testid="group-view">
      <header className="border-b border-neutral-200 p-3 dark:border-neutral-800">
        <div className="flex items-center gap-3">
          <h2 className="text-sm font-semibold">{bands.length} agents' runs, as one flow</h2>
          <span className="text-xs" data-testid="group-verdict">{verdict}</span>
          {hardWords && <span className="text-xs font-semibold text-red-700 dark:text-red-400" data-testid="group-hard">{hardWords}</span>}
          {replay.order.length > 1 && (
            <button onClick={() => {
              if (replaying) { setReplaying(false); replay.setPlaying(false); return; }
              setReplaying(true); replay.to(0); replay.setPlaying(true);
            }} data-testid="replay-open" title="Replay the group step by step, as the edges' clocks put them"
              className="ml-auto rounded border border-neutral-300 px-2 py-1 text-xs dark:border-neutral-700">
              {replaying ? "Stop replay" : "▶ Replay"}
            </button>)}
          <button onClick={() => setDetails((v) => !v)} aria-pressed={details} data-testid="details"
            title="Hover over a block to see what it did, from the signed record and the content kept with it"
            className={`${replay.order.length > 1 ? "" : "ml-auto "}rounded border px-2 py-1 text-xs ${details
              ? "border-violet-600 bg-violet-600 text-white" : "border-neutral-300 dark:border-neutral-700"}`}>
            Details {details ? "on" : "off"}
          </button>
          <label className="flex items-center gap-1 text-xs">
            <input type="checkbox" checked={heartbeats} onChange={(e) => setHeartbeats(e.target.checked)} /> heartbeats
          </label>
        </div>
        <ol className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs" data-testid="agents">
          {bands.map((b, i) => (
            <li key={b.label} className="flex items-center gap-1">
              <span className="inline-block h-2 w-2 rounded-full" style={{ background: agentColour(i) }} />
              <span className="font-semibold" style={{ color: agentColour(i) }}>{b.label}</span>
              {(() => {
                const quiet = b.status.state === "live" ? quietOf?.(b.run.name) : null;
                return quiet
                  ? <span className={quiet.process === "gone" ? "text-red-700 dark:text-red-400" : "text-amber-700 dark:text-amber-400"}
                          title={quietWords(quiet).detail}>{quietWords(quiet).short}</span>
                  : <span className={b.status.state === "hard" || b.status.state === "failed" ? "text-red-700 dark:text-red-400" : "text-neutral-500"}>
                      {STATUS_WORD[b.status.state]}</span>;
              })()}
              <button className="underline decoration-dotted" onClick={() => onOpenRun(b.run.name)}
                      title={titleOf(b.run.name)}>open run</button>
            </li>
          ))}
        </ol>
      </header>
      {replaying && replay.order.length > 0 && (
        <ReplayBar order={replay.order} at={replay.at} onAt={replay.to} playing={replay.playing}
                   onPlaying={replay.setPlaying} speed={replay.speed} onSpeed={replay.setSpeed}
                   onClose={() => { setReplaying(false); replay.setPlaying(false); }} />)}
      {details && <DetailsNote kept={kept} available />}
      <div className="min-h-0 flex-1">
        {display === "graph" ? (
        <Graph analysis={analysis} selected={selected} highlight={false} onSelect={setSelected}
               fitKey={heartbeats ? "all" : "no-heartbeats"} opening textOf={stepText} faded={replay.faded}
               onHover={(digest, x, y) => setHovered(details && digest ? { digest, x, y } : null)}
               corner={<ViewSwitch current="graph" onSwitch={setDisplay} />} />
        ) : display === "list" ? (
        <RunList analysis={analysis} selected={selected} highlight={false} onSelect={setSelected} textOf={stepText}
                 faded={replay.faded}
                 onHover={(digest, x, y) => setHovered(details && digest ? { digest, x, y } : null)}
                 corner={<ViewSwitch current="list" onSwitch={setDisplay} />} />
        ) : (
        <Timeline analysis={analysis} selected={selected} onSelect={setSelected} faded={replay.faded}
                  corner={<ViewSwitch current="timeline" onSwitch={setDisplay} />} />
        )}
      </div>
      <div className="flex shrink-0 items-stretch border-t border-neutral-200 bg-neutral-100 dark:border-neutral-800 dark:bg-neutral-900">
        <Divider height={panelHeight} setHeight={setPanelHeight} />
        <LayoutButtons height={panelHeight} setHeight={setPanelHeight} />
      </div>
      <div className="flex shrink-0" style={{ height: panelHeight }} data-testid="panel">
        <ol className="flex-[3] overflow-y-auto border-r border-neutral-200 text-xs dark:border-neutral-800"
            data-testid="group-steps">
          {analysis.nodes.filter((n) => !n.missing).map((n) => {
            const agent = agentOfLane(n.block.edge);
            const i = bands.indexOf(bandOf.get(agent) as Band);
            return (
              <li key={n.digest}>
                <button onClick={() => setSelected(n.digest)}
                        onMouseEnter={(e) => details && setHovered({ digest: n.digest, x: e.clientX, y: e.clientY })}
                        onMouseLeave={() => setHovered(null)}
                        className={`flex w-full gap-2 px-2 py-0.5 text-left ${selected === n.digest ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}>
                  <span className="w-36 shrink-0 truncate" style={{ color: agentColour(i) }}>{agent}</span>
                  <span className="w-28 shrink-0 text-neutral-500">{n.block.edge.split(AGENT_SEP)[1]}</span>
                  <span className="truncate" title={stepText(n)}>{stepText(n)}</span>
                </button>
              </li>
            );
          })}
        </ol>
        <section className="flex-[2] overflow-y-auto p-3 text-xs">
          {node ? <Detail node={{ ...node, block: drawn.signed.get(node.digest) ?? node.block }}
                          context={details ? context : null} />
                : <p className="text-neutral-500">Choose a step to see its block. Each run is verified on its own, and the
                    group as a whole; the lines between agents are signed links (a delegation names its child run, a
                    result names the child's end).</p>}
        </section>
      </div>
      {hovered && context && drawn.signed.get(hovered.digest) && (
        <InfoBox at={hovered} context={context}
                 agent={(analysis.nodes.find((n) => n.digest === hovered.digest)?.block.edge ?? "").split(AGENT_SEP)[0]}
                 node={{ ...(analysis.nodes.find((n) => n.digest === hovered.digest) as Node),
                         block: drawn.signed.get(hovered.digest) as Block }} />
      )}
    </div>
  );
}
