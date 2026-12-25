import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Ask, Ways } from "./asks";
import { AGENT_SEP, agentColour, flowColour, KIND_COLOUR } from "./Graph";
import { listItems, type Item, type Tie } from "./list";
import { describe, failedBlock, type Analysis, type Node } from "./model";

/** The run as a list, top to bottom, turn by turn: everything the graph shows,
 * and everything that can be done there (choosing a block, answering what waits
 * for a person, reading what links to what), read in order instead of in lanes. */
export function RunList({ analysis, selected, highlight, onSelect, onHover, asks = NO_ASKS, busy, onAnswer,
                          ways = NO_WAYS, textOf, follow = false, corner }: {
  analysis: Analysis;
  /** A live run: keep to its latest steps while the reader is there. */
  follow?: boolean;
  selected: string | null;
  /** Bring out the blocks with incidents and fade the rest. */
  highlight: boolean;
  onSelect: (key: string) => void;
  onHover?: (digest: string | null, x: number, y: number) => void;
  asks?: readonly Ask[];
  busy?: ReadonlySet<string>;
  onAnswer?: (ask: Ask, allow: boolean, explore?: boolean) => void;
  ways?: readonly Ways[];
  /** A block's text, when the view says it better than its kind. */
  textOf?: (node: Node) => string;
  /** Shown under the list's legend: the switch back to the graph. */
  corner?: ReactNode;
}) {
  const items = useMemo(() => listItems(analysis.nodes, analysis.links, Boolean(analysis.open), asks, ways),
                        [analysis, asks, ways]);
  const blocks = useMemo(() => analysis.nodes.map((n) => n.block), [analysis]);
  const byDigest = useMemo(() => new Map(analysis.nodes.map((n) => [n.digest, n])), [analysis]);
  const lanes = analysis.lanes;
  const agents = useMemo(() => [...new Set(lanes.filter((l) => l.includes(AGENT_SEP)).map((l) => l.split(AGENT_SEP)[0]))],
                         [lanes]);
  const textFor = (n: Node) => (textOf ? textOf(n) : describe(n.block, blocks));
  const name = (digest: string) => {
    const n = byDigest.get(digest);
    if (!n) return "a block not in the run";
    if (n.missing) return "a missing block";
    return `${n.block.edge} ${n.block.kind}`;
  };

  const box = useRef<HTMLDivElement>(null);
  // A live run: keep to its latest steps while the reader is there.
  const atEnd = useRef(true);
  useLayoutEffect(() => {
    const el = box.current;
    if (el && follow && atEnd.current) el.scrollTop = el.scrollHeight;
  }, [items.length, follow]);
  // Something new that needs the reader comes into view, wherever they are.
  const seen = useRef<ReadonlySet<string>>(new Set());
  useEffect(() => {
    const waiting = items.filter((i) => i.type === "ask" || i.type === "ways").map((i) => i.key);
    const fresh = waiting.find((k) => !seen.current.has(k));
    seen.current = new Set(waiting);
    if (fresh) box.current?.querySelector(`[data-key="${CSS.escape(fresh)}"]`)?.scrollIntoView({ block: "center" });
  }, [items]);
  // A block chosen elsewhere (the step list, the incident list) comes into view.
  useEffect(() => {
    if (!selected) return;
    const row = box.current?.querySelector(`[data-key="${CSS.escape(selected)}"]`);
    row?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  const chips = (ties: Tie[], out: boolean) => ties.map((t, k) => {
    const colour = flowColour({ label: t.label ?? undefined, type: t.type, via: t.via });
    const words = t.label ?? (t.via === "body" ? "approves" : t.type === "derived" ? "same content" : "links");
    return (
      <button key={k} onClick={(e) => { e.stopPropagation(); onSelect(t.other); }} data-testid="list-tie"
              title={`${t.type === "derived" ? "Derived (equal commitments)" : "Signed"}: ${out ? "to" : "from"} ${name(t.other)}`}
              className="rounded border px-1 text-[10px]"
              style={{ color: colour, borderColor: colour, borderStyle: t.type === "derived" ? "dashed" : "solid" }}>
        {out ? `${words} →` : `← ${words}`} {name(t.other)}
      </button>
    );
  });

  const row = (item: Item): ReactNode => {
    switch (item.type) {
      case "section": {
        const colour = item.agent ? agentColour(agents.indexOf(item.agent)) : undefined;
        return (
          <h4 className="sticky top-0 z-[1] border-b border-neutral-200 bg-neutral-50 px-3 py-1 text-xs font-semibold dark:border-neutral-800 dark:bg-neutral-900"
              data-testid="list-section">
            {item.agent && <span style={{ color: colour }}>{item.agent}: </span>}{item.title}
          </h4>
        );
      }
      case "gap":
        return (
          <div className="mx-3 my-1 border-y-2 border-dotted px-2 py-0.5 text-xs" data-testid="list-gap"
               style={{ borderColor: GAP[item.severity], color: GAP[item.severity] }}>
            a hole in the record: {item.label}
          </div>
        );
      case "open-end":
        return (
          <div className="mx-3 my-1 border-2 border-dashed border-red-700 px-2 py-0.5 text-xs text-red-700 dark:text-red-400"
               data-testid="list-open-end">
            no run_end: the record stops after the last step
          </div>
        );
      case "never": {
        const chosen = selected === item.of;
        return (
          <button onClick={() => onSelect(item.of)} title={item.title} data-testid="list-never"
                  className={`ml-8 mr-3 my-0.5 block w-[calc(100%-2.75rem)] truncate rounded border-2 border-dashed border-neutral-400 px-2 py-0.5 text-left text-xs text-neutral-500 ${chosen ? "bg-neutral-100 dark:bg-neutral-900" : ""}`}>
            <span className="font-semibold">never run:</span> {item.text}
          </button>
        );
      }
      case "ask": {
        const a = item.ask;
        const button = "rounded px-1.5 text-white disabled:opacity-50";
        const off = busy?.has(a.id);
        return (
          <div role="button" tabIndex={0} onClick={() => onSelect(item.key)} data-testid="list-ask"
               onKeyDown={(e) => e.key === "Enter" && onSelect(item.key)}
               className={`ml-8 mr-3 my-1 rounded border-2 border-dashed border-amber-500 px-2 py-1 text-xs ${selected === item.key ? "bg-amber-50 dark:bg-amber-950" : ""}`}>
            <span className="font-semibold text-amber-700 dark:text-amber-400">
              {a.handover ? "Hand off?" : "Approve?"}</span>{" "}
            {a.agent ? `${a.agent}'s run asks to run ` : ""}{a.tool}
            {a.maybe_done && <span className="ml-2 text-amber-700 dark:text-amber-400" data-testid="list-ask-maybe-done">
              may have happened already</span>}
            <span className="ml-2 inline-flex gap-1">
              {a.handover ? (
                <>
                  <button className={`${button} bg-emerald-600`} disabled={off} data-testid="list-ask-allow"
                          onClick={(e) => { e.stopPropagation(); onAnswer?.(a, true); }}>Hand over all</button>
                  <button className={`${button} bg-indigo-600`} disabled={off} data-testid="list-ask-handover-choose"
                          onClick={(e) => { e.stopPropagation(); onSelect(item.key); }}>Choose…</button>
                  <button className={`${button} bg-red-600`} disabled={off} data-testid="list-ask-deny"
                          onClick={(e) => { e.stopPropagation(); onAnswer?.(a, false); }}>Deny</button>
                </>
              ) : (
                <>
                  <button className={`${button} bg-emerald-600`} disabled={off} data-testid="list-ask-allow"
                          onClick={(e) => { e.stopPropagation(); onAnswer?.(a, true); }}>Allow</button>
                  <button className={`${button} bg-red-600`} disabled={off} data-testid="list-ask-deny"
                          onClick={(e) => { e.stopPropagation(); onAnswer?.(a, false); }}>Deny</button>
                  <button className={`${button} bg-indigo-600`} disabled={off} data-testid="list-ask-explore"
                          onClick={(e) => { e.stopPropagation(); onAnswer?.(a, false, true); }}>Explore</button>
                </>
              )}
            </span>
          </div>
        );
      }
      case "ways":
        return (
          <button onClick={() => onSelect(item.key)} data-testid="list-ways"
                  className={`ml-8 mr-3 my-1 block w-[calc(100%-2.75rem)] rounded border-2 border-dashed border-indigo-500 px-2 py-1 text-left text-xs ${selected === item.key ? "bg-indigo-50 dark:bg-indigo-950" : ""}`}>
            <span className="font-semibold text-indigo-700 dark:text-indigo-400">Choose a way</span>{" "}
            {item.ways.agent ? `(${item.ways.agent}'s run) ` : ""}{item.ways.paths.length} proposed: choose to read them
          </button>
        );
      case "block": {
        const n = item.node;
        if (n.missing) {
          return (
            <div className="mx-3 my-0.5 rounded border-2 border-dashed border-red-700 px-2 py-0.5 text-xs text-red-700 dark:text-red-400"
                 data-testid="list-missing">
              <span className="font-semibold">missing {n.missing === "parent" ? "parent" : "block"}</span>{" "}
              <span className="font-mono">{n.digest.slice(0, 19)}…</span>
            </div>
          );
        }
        const chosen = selected === n.digest;
        const signalled = n.reasons.length > 0;
        const hard = n.reasons.some((r) => r.severity !== "info");
        const failed = failedBlock(n.block);
        const agent = n.block.edge.includes(AGENT_SEP) ? n.block.edge.split(AGENT_SEP)[0] as string : null;
        const edge = agent ? n.block.edge.split(AGENT_SEP)[1] : n.block.edge;
        const border = hard || failed ? "#dc2626" : signalled ? "#f59e0b" : "transparent";
        return (
          <div role="button" tabIndex={0} aria-current={chosen || undefined} data-testid="list-block"
               onClick={() => onSelect(n.digest)} onKeyDown={(e) => e.key === "Enter" && onSelect(n.digest)}
               onMouseEnter={(e) => onHover?.(n.digest, e.clientX, e.clientY)}
               onMouseMove={(e) => onHover?.(n.digest, e.clientX, e.clientY)}
               onMouseLeave={() => onHover?.(null, 0, 0)}
               className={`mx-3 my-0.5 cursor-pointer rounded border-l-4 px-2 py-1 text-xs ${chosen
                 ? "bg-neutral-100 ring-2 ring-neutral-400 dark:bg-neutral-900" : "hover:bg-neutral-50 dark:hover:bg-neutral-900"}`}
               style={{ borderLeftColor: border, borderLeftStyle: n.block.kind === "edge_stopped" ? "dashed" : "solid",
                        opacity: highlight && !signalled ? 0.35 : 1 }}>
            <div className="flex items-baseline gap-2">
              {item.parallel && (
                <span className="shrink-0 text-neutral-400" data-testid="list-parallel"
                      title="No signed link orders this after the step above: they are at the same point in the run, listed by the edges' clocks">∥</span>
              )}
              <span className="w-28 shrink-0 truncate text-neutral-500" title={n.block.edge}>
                {agent && <span style={{ color: agentColour(agents.indexOf(agent)) }}>{agent} · </span>}{edge}</span>
              <span className="shrink-0 font-semibold" style={{ color: KIND_COLOUR[n.block.kind] ?? "#525252" }}>{n.block.kind}</span>
              <span className={`min-w-0 ${chosen ? "whitespace-normal break-words" : "truncate"}`} data-testid="list-text">{textFor(n)}</span>
            </div>
            {signalled && (
              <div className={hard ? "text-red-600" : "text-amber-600"} data-testid="list-signals">
                {n.reasons.map((r) => (r.type === "decision" ? `decision: ${r.name}` : r.name)).join(", ")}
              </div>
            )}
            {(item.into.length > 0 || (chosen && item.out.length > 0)) && (
              <div className="mt-0.5 flex flex-wrap gap-1">
                {chips(item.into, false)}
                {chosen && chips(item.out, true)}
              </div>
            )}
          </div>
        );
      }
    }
  };

  return (
    <div className="relative h-full" data-testid="list">
      <div className="absolute right-2 top-2 z-10 flex flex-col items-end gap-1">
        <ListLegend />
        {corner}
      </div>
      <div ref={box} className="h-full overflow-y-auto pb-6" data-testid="list-scroll"
           onScroll={(e) => {
             const el = e.currentTarget;
             atEnd.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 40;
           }}>
        {items.map((item) => (
          // Off-screen rows are not laid out or drawn, whatever their height.
          <div key={item.key} data-key={item.key}
               style={{ contentVisibility: "auto", containIntrinsicSize: "auto 28px" }}>
            {row(item)}
          </div>
        ))}
      </div>
    </div>
  );
}

const GAP = { failure: "#b91c1c", hard: "#dc2626", info: "#d97706" } as const;
const NO_ASKS: readonly Ask[] = [];
const NO_WAYS: readonly Ways[] = [];

/** The switch between the graph and the list, under each one's legend. */
export function ViewSwitch({ to, onSwitch }: { to: "graph" | "list"; onSwitch: () => void }) {
  return (
    <button onClick={onSwitch} data-testid={`view-${to}`}
            className="rounded border border-neutral-200 bg-white/95 px-2 py-0.5 text-[10px] dark:border-neutral-800 dark:bg-neutral-950/95"
            title={to === "list" ? "Read the run as a list, top to bottom" : "Back to the graph"}>
      {to === "list" ? "☰ List view" : "⇄ Graph view"}
    </button>
  );
}

/** What the list's marks mean, folded into a button like the graph's legend. */
function ListLegend() {
  const [open, setOpen] = useState(false);
  const tie = (colour: string, words: string, dashed = false) => (
    <span className="rounded border px-1" style={{ color: colour, borderColor: colour, borderStyle: dashed ? "dashed" : "solid" }}>
      {words}</span>
  );
  if (!open) {
    return (
      <button onClick={() => setOpen(true)} data-testid="list-legend-open" aria-expanded="false"
              className="flex items-center gap-1 rounded border border-neutral-200 bg-white/95 px-2 py-0.5 text-[10px] dark:border-neutral-800 dark:bg-neutral-950/95"
              title="What the list's marks mean">
        {tie("#7c3aed", "←", true)}{tie("#2563eb", "←")} marks <span className="text-neutral-500">▾</span>
      </button>
    );
  }
  return (
    <div className="w-64 rounded border border-neutral-200 bg-white/95 px-2 py-1 text-[10px] leading-5 dark:border-neutral-800 dark:bg-neutral-950/95"
         data-testid="list-legend">
      <button onClick={() => setOpen(false)} data-testid="list-legend-close" aria-expanded="true"
              className="mb-1 flex w-full items-center gap-1 border-b border-neutral-200 pb-1 text-left dark:border-neutral-800">
        {tie("#7c3aed", "←", true)}{tie("#2563eb", "←")} marks <span className="ml-auto text-neutral-500">▴</span>
      </button>
      <div>Each row is a signed block, in signed-link order. A tag under it is a line of the graph: {tie("#2563eb", "← result")} comes
        from an earlier block, {tie("#2563eb", "result →")} goes to a later one (shown on the chosen row). Click one to go there.</div>
      <div>{tie("#525252", "solid")} signed {tie("#525252", "dashed", true)} derived (same content)</div>
      <div><span className="text-neutral-400">∥</span> at the same point as the row above: no signed link orders them, listed by the edges' clocks</div>
      <div><span className="text-red-700">dotted red</span>: a hole in the record; <span className="text-neutral-500">dashed grey</span>: never run</div>
      <div><span className="text-amber-600">amber</span> / <span className="text-red-600">red</span> edge: a signal on the block (red: hard or failed)</div>
    </div>
  );
}
