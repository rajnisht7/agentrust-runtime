import { ACTION_TONE, askActions, askHeading, askKind, type Ask, type AskKind, type Ways } from "./asks";
import {
  Background,
  Controls,
  Handle,
  NodeResizeControl,
  Position,
  ReactFlow,
  ReactFlowProvider,
  ResizeControlVariant,
  type Edge,
  type Node as FlowNode,
  type NodeChange,
  type NodeProps,
  useReactFlow,
  useStore,
  useUpdateNodeInternals,
  useViewport,
} from "@xyflow/react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { describe, failedBlock, NO_ANSWER, type Analysis, type Link, type Node } from "./model";
import { plainGroups } from "./signals";
import { useDismiss } from "./dismiss";

const BOX_WIDTH = 170;
const BOX_MIN_HEIGHT = 44;

type BlockData = {
  kind: string;
  colour: string;
  text: string;
  signals: { text: string; hard: boolean } | null;
  /** The size the viewer gave this box, once they have resized it. */
  size: { width: number; height: number } | null;
  /** Resize controls show on the selected box only. */
  chosen: boolean;
  onResize: (id: string, width: number, height: number) => void;
};

/** A step's box. Text is cut to one line until the viewer resizes the box from
 * its right edge, bottom edge or corner, as a window; then it wraps to fit. */
function BlockNode({ id, data }: NodeProps<FlowNode<BlockData>>) {
  const resize = (_: unknown, p: { width: number; height: number }) => data.onResize(id, p.width, p.height);
  const fits = data.size ? "whitespace-normal break-words" : "truncate";
  const controls: [Position, ResizeControlVariant][] = [
    [Position.Right, ResizeControlVariant.Line],
    [Position.Bottom, ResizeControlVariant.Line],
  ];
  return (
    <>
      {data.chosen && (
        <>
          {controls.map(([position, variant]) => (
            <NodeResizeControl key={position} position={position} variant={variant}
              minWidth={BOX_WIDTH} minHeight={BOX_MIN_HEIGHT} onResize={resize} />
          ))}
          {/* The corner works as on a window, but draws nothing. */}
          <NodeResizeControl position="bottom-right" minWidth={BOX_WIDTH} minHeight={BOX_MIN_HEIGHT}
            onResize={resize} style={{ background: "transparent", border: "none" }} />
        </>
      )}
      <Handle type="target" position={Position.Left} isConnectable={false} />
      <div className="h-full overflow-auto text-left text-[11px] leading-tight" data-testid="block-text">
        <div style={{ color: data.colour }} className="font-semibold">{data.kind}</div>
        <div className={fits}>{data.text}</div>
        {data.signals && (
          <div className={`${fits} ${data.signals.hard ? "text-red-600" : "text-amber-600"}`}>{data.signals.text}</div>
        )}
      </div>
      <Handle type="source" position={Position.Right} isConnectable={false} />
    </>
  );
}

const NODE_TYPES = { block: BlockNode };

const GAP_ROOM = 270;
const NO_ASKS: readonly Ask[] = [];
const NO_MARKS: ReadonlySet<string> = new Set();
const NO_FADE: ReadonlySet<string> = new Set();
const NO_WAYS: readonly Ways[] = [];

/** The highest rank (the list is in step order, not rank order). A loop, not
 * Math.max(...), which overflows the call stack on very long runs. */
function lastRank(nodes: readonly { rank: number }[]): number {
  let most = 0;
  for (const n of nodes) if (n.rank > most) most = n.rank;
  return most;
}
const GAP_COLOUR = { failure: "#b91c1c", hard: "#dc2626", info: "#d97706" } as const;

/** A block the run refers to but does not hold. */
function placeholder(digest: string, x: number, y: number, missing: "prev" | "parent"): FlowNode {
  return {
    id: digest,
    position: { x, y },
    sourcePosition: Position.Right,
    targetPosition: Position.Left,
    draggable: false,
    data: {
      label: (
        <div className="text-left text-[11px] leading-tight text-red-700 dark:text-red-400">
          <div className="font-semibold">missing {missing === "parent" ? "parent" : "block"}</div>
          <div className="truncate font-mono">{digest.slice(0, 19)}…</div>
        </div>
      ),
    },
    style: { width: 170, borderStyle: "dashed", borderWidth: 2, borderColor: "#b91c1c" },
  };
}

/** Pans to a block chosen elsewhere (the step or incident list) when it is out of view. */
function Follow({ selected, focus }: { selected: string | null; focus: { id: string }[] }) {
  const flow = useReactFlow();
  const latest = useRef(focus);
  latest.current = focus;
  useEffect(() => {
    const node = selected ? flow.getNode(selected) : undefined;
    const pane = document.querySelector("[data-testid=graph]");
    if (!node || !pane) return;
    const { x, y, zoom } = flow.getViewport();
    const left = node.position.x * zoom + x;
    const top = node.position.y * zoom + y;
    if (left < 0 || top < 0 || left > pane.clientWidth - 60 || top > pane.clientHeight - 40) {
      void flow.fitView({ nodes: latest.current, padding: 0.15, maxZoom: 1, duration: 200 });
    }
  }, [selected, flow]);
  return null;
}

/** The lanes' names, in a column that stays on screen and follows the graph's
 * vertical pan and zoom. */
function LaneLabels({ lanes, tops }: { lanes: string[]; tops: readonly number[] }) {
  const { y, zoom } = useViewport();
  // In a group, a lane is "<agent> · <edge>": the agent above, in its colour.
  const grouped = lanes.some((lane) => lane.includes(AGENT_SEP));
  const agents = [...new Set(lanes.map((lane) => lane.split(AGENT_SEP)[0]))];
  return (
    <div className={`relative ${grouped ? "w-44" : "w-28"} shrink-0 overflow-hidden border-r border-neutral-200 dark:border-neutral-800`}
         aria-label="Lanes">
      {lanes.map((lane, i) => {
        // Zoomed far out, lanes are closer than a label is tall: every n-th only.
        if (i % Math.max(1, Math.ceil((grouped ? 30 : 16) / (Y * zoom))) !== 0) return null;
        const [agent, edge] = lane.includes(AGENT_SEP) ? lane.split(AGENT_SEP) : [null, lane];
        return (
          <div key={lane} className="absolute right-2 text-right text-xs font-semibold" data-testid="lane-label"
               style={{ top: ((tops[i] ?? i * Y) + 26) * zoom + y - (agent ? 16 : 8) }}>
            {agent && (
              <div className="truncate text-[10px] font-normal" style={{ color: agentColour(agents.indexOf(agent)) }}>
                {agent}
              </div>
            )}
            {edge}
          </div>
        );
      })}
    </div>
  );
}

/** Each kind of flow in its colour, so a line says what it is without words. */
const FLOWS: [string, string][] = [
  ["asked for", "#7c3aed"],
  ["result", "#2563eb"],
  ["handed back to the model", "#059669"],
  ["hands to another agent", "#ea580c"],
  ["handed over", "#ea580c"],
  ["handed back", "#0891b2"],
  ["answer returned", "#0891b2"],
  ["outcome", "#c2410c"],
  ["stopped here", "#dc2626"],
  [NO_ANSWER, "#dc2626"],
];
const FLOW_COLOUR = new Map(FLOWS);

export function flowColour(l: Pick<Link, "label" | "via" | "type">): string {
  if (l.label && FLOW_COLOUR.has(l.label)) return FLOW_COLOUR.get(l.label) as string;
  if (l.via === "body") return "#ca8a04"; // an approval
  if (l.type === "derived") return "#7c3aed";
  return l.type === "chain" ? "#a3a3a3" : "#2563eb";
}

/** What each kind of line means, kept in a corner of the graph. */
const LEGEND_KEY = "agentrust.legend";

/** Folded into a small button until opened (it would cover boxes), and
 * remembered in this browser. */
function useLegendOpen(): [boolean, (open: boolean) => void] {
  const [open, setOpen] = useState(() => {
    try {
      return localStorage.getItem(LEGEND_KEY) === "open";
    } catch {
      return false;
    }
  });
  const set = useCallback((value: boolean) => {
    setOpen(value);
    try {
      localStorage.setItem(LEGEND_KEY, value ? "open" : "closed");
    } catch {
      // storage off: for this page only
    }
  }, []);
  return [open, set];
}

function Legend({ allLabels, setAllLabels }: { allLabels: boolean; setAllLabels: (v: boolean) => void }) {
  const [open, setOpen] = useLegendOpen();
  const box = useRef<HTMLDivElement>(null);
  useDismiss(open, useCallback(() => setOpen(false), [setOpen]), box);
  const line = (stroke: string, dash?: string) => (
    <svg width="24" height="8" aria-hidden><line x1="0" y1="4" x2="24" y2="4" stroke={stroke} strokeWidth="2.5"
      strokeDasharray={dash} /></svg>
  );
  const seen = [["asked for", "#7c3aed", true], ["result", "#2563eb", false],
                ["handed back to the model", "#059669", true], ["hand-off to another agent", "#ea580c", false],
                ["answer back from it", "#0891b2", false], ["an edge stopped here", "#dc2626", false],
                ["no answer from a hand-off", "#dc2626", true]] as const;
  if (!open) {
    return (
      <button onClick={() => setOpen(true)} data-testid="legend-open" aria-expanded="false"
              className="flex items-center gap-1 rounded border border-neutral-200 bg-white/95 px-2 py-0.5 text-[10px] dark:border-neutral-800 dark:bg-neutral-950/95"
              title="What each line's colour and dash mean">
        {line("#7c3aed", "6 4")}{line("#2563eb")}{line("#ea580c")} lines <span className="text-neutral-500">▾</span>
      </button>
    );
  }
  return (
    <div className="rounded border border-neutral-200 bg-white/95 px-2 py-1 text-[10px] leading-4 dark:border-neutral-800 dark:bg-neutral-950/95"
         data-testid="legend" ref={box}>
      {/* The same header as the folded button: clicking it again folds it. */}
      <button onClick={() => setOpen(false)} data-testid="legend-close" aria-expanded="true"
              className="mb-1 flex w-full items-center gap-1 border-b border-neutral-200 pb-1 text-left dark:border-neutral-800"
              title="Fold the legend">
        {line("#7c3aed", "6 4")}{line("#2563eb")}{line("#ea580c")} lines <span className="ml-auto text-neutral-500">▴</span>
      </button>
      {seen.map(([text, colour, derived]) => (
        <div key={text} className="flex items-center gap-1">{line(colour, derived ? "6 4" : undefined)} {text}</div>
      ))}
      <div className="mt-1 flex items-center gap-1 border-t border-neutral-200 pt-1 dark:border-neutral-800">
        {line("#525252")} signed {line("#525252", "6 4")} derived (same content)
      </div>
      <div className="flex items-center gap-1">{line("#a3a3a3")} next on the same edge</div>
      <div className="flex items-center gap-1">{line("#b91c1c", "2 5")} a hole in the record</div>
      <label className="mt-1 flex items-center gap-1 border-t border-neutral-200 pt-1 dark:border-neutral-800">
        <input type="checkbox" checked={allLabels} onChange={(e) => setAllLabels(e.target.checked)}
               data-testid="all-labels" />
        every line's words (else: hover or choose a box)
      </label>
    </div>
  );
}

/** Separates an agent's label from its edge in a group's lane names. */
export const AGENT_SEP = " · ";
const AGENT_COLOURS = ["#1d4ed8", "#b45309", "#047857", "#7c3aed", "#be123c", "#0e7490"];
/** The colour each agent of a group is drawn in, by its place in the group. */
export function agentColour(index: number): string {
  return AGENT_COLOURS[index % AGENT_COLOURS.length] as string;
}
/** Above this many blocks the graph shows a window of steps around the selected
 * one, so it costs the same however long the run; the step list moves it. */
export const GRAPH_LIMIT = 600;
const WINDOW = 150;
/** Steps either side of the chosen one that the view opens on, at a readable zoom. */
const FOCUS = 3;
/** The most columns a run is fitted whole in; a wider one opens on its first steps. */
const FIT_COLUMNS = 8;
// Columns wide enough that a line's words fit between two boxes.
const X = 250;
/** A lane's least height; it grows to hold its tallest box and what sits under it. */
const Y = 110;
/** More boxes than this, and only those in view are drawn. */
const BIG = 300;
/** Between a box and one held under it. */
const STACK_GAP = 8;
/** Below a lane's lowest box, before the next lane. */
const LANE_ROOM = 28;
export const KIND_COLOUR: Record<string, string> = {
  run_start: "#737373",
  run_end: "#737373",
  model_call: "#2563eb",
  tool_call: "#7c3aed",
  tool_result: "#9333ea",
  heartbeat: "#a3a3a3",
  policy_decision: "#0d9488",
  delegation: "#c2410c",
  delegation_result: "#c2410c",
  edge_stopped: "#dc2626",
  rule: "#0891b2",
  input: "#0369a1",
};

/** Keeps every box's links drawn. React Flow draws a link only between boxes
 * whose handle positions it knows, and measures them once, when a box first
 * reports its size; a box it later takes as new (its object replaced in the
 * same moment) can be left with a size but no handle positions, and its links
 * stay hidden until something resizes it. Any box in the page without them is
 * measured again here, on the next frame (React Flow's updateNodeInternals). */
function KeepLinksDrawn() {
  const update = useUpdateNodeInternals();
  const missing = useStore((s) => {
    const ids: string[] = [];
    for (const n of s.nodeLookup.values()) if (!n.hidden && n.internals.handleBounds === undefined) ids.push(n.id);
    return ids.join("\n");
  });
  useEffect(() => {
    if (missing) update(missing.split("\n"));
  }, [missing, update]);
  return null;
}

/** Calls *onReady* once the graph is drawn where it belongs: its boxes measured
 * and the first fit done, so nothing moves after it is shown. */
function Ready({ onReady, settled, fit }: {
  onReady?: () => void;
  /** Every box's height is in the layout (its boxes placed where they stay). */
  settled: boolean;
  fit: { nodes: { id: string }[]; padding: number; maxZoom: number };
}) {
  // Every box measured in the page (React Flow sets its handle positions then,
  // and does the first fit in the same update). useNodesInitialized cannot
  // tell: it reads a flag that is updated only when React Flow owns the nodes.
  const measured = useStore((s) => s.nodeLookup.size > 0 &&
    [...s.nodeLookup.values()].every((n) => n.internals.handleBounds !== undefined));
  const fitting = useStore((s) => s.fitViewQueued);
  const flow = useReactFlow();
  // The first fit came as the boxes were first measured; the layout then placed
  // them by their heights, so it is fitted again once, there (never again: new
  // steps of a live run must not move the view).
  const refitted = useRef(false);
  const latest = useRef(fit);
  latest.current = fit;
  useEffect(() => {
    if (!measured || fitting || !settled) return;
    if (!refitted.current) {
      refitted.current = true;
      void flow.fitView(latest.current);
    }
    if (!onReady) return;
    const frame = requestAnimationFrame(() => onReady());
    return () => cancelAnimationFrame(frame);
  }, [onReady, measured, fitting, settled, flow]);
  return null;
}

/** Blocks in one lane per edge, left to right in happens-before order. Signed
 * hash links are solid lines; a derived "asked for" link is dashed, and a hole
 * in the record is a dotted, labelled marker, never a link. */
export function Graph({ analysis, selected, highlight, onSelect, fitKey, onHover, onReady, opening, textOf,
                       asks = NO_ASKS, busy, onAnswer, ways = NO_WAYS, corner, faded = NO_FADE,
                       marked = NO_MARKS }: {
  analysis: Analysis;
  /** What-if: the steps rules being tried would have refused (outlined). */
  marked?: ReadonlySet<string>;
  /** Replaying: the steps that have not happened yet, drawn faint. */
  faded?: ReadonlySet<string>;
  /** Shown under the legend: the switch to the list view. */
  corner?: ReactNode;
  /** Actions held for a person: each drawn under the model call that asked for it. */
  asks?: readonly Ask[];
  busy?: ReadonlySet<string>;
  onAnswer?: (ask: Ask, allow: boolean, explore?: boolean, restore?: boolean) => void;
  /** Other ways waiting for a person's choice: drawn under the ways the model proposed. */
  ways?: readonly Ways[];
  selected: string | null;
  /** Changes when the view should be fitted again (heartbeats shown or hidden).
   * New blocks arriving in a live run must not refit it: that would undo the
   * viewer's own zoom and pan. */
  fitKey: string;
  /** Called with the block under the pointer (and where), or null on leaving. */
  onHover?: (digest: string | null, x: number, y: number) => void;
  /** Bring out the blocks with incidents and fade the rest. */
  highlight: boolean;
  onSelect: (digest: string) => void;
  /** Called once the graph is drawn in place (see Ready). */
  onReady?: () => void;
  /** Open on the first steps at a readable zoom even when all would fit (a
   * group's many lanes make "all" too small to read). */
  opening?: boolean;
  /** A block's text in its box, when the view says it better than its kind. */
  textOf?: (node: Node) => string;
}) {
  // Sizes the viewer set by resizing a box, kept across live updates.
  const [sizes, setSizes] = useState<ReadonlyMap<string, { width: number; height: number }>>(new Map());
  const onResize = useCallback((id: string, width: number, height: number) => {
    setSizes((old) => new Map(old).set(id, { width: Math.round(width), height: Math.round(height) }));
  }, []);
  // Each box's size as React Flow last measured it. The boxes are rebuilt on
  // every resize step and selection; a box handed over without its measured
  // size loses its handle positions until it is measured again, and its links
  // vanish for that frame. Handing the size back keeps them drawn.
  const measured = useRef(new Map<string, { width: number; height: number }>());
  // Each box's height as drawn, for the layout: what sits under a box goes
  // below its real height, and a lane is as tall as what it holds.
  const [heights, setHeights] = useState<ReadonlyMap<string, number>>(new Map());
  const onNodesChange = useCallback((changes: NodeChange[]) => {
    for (const c of changes) {
      if (c.type === "dimensions" && c.dimensions) measured.current.set(c.id, c.dimensions);
    }
    setHeights((old) => {
      let next: Map<string, number> | null = null;
      for (const c of changes) {
        if (c.type !== "dimensions" || !c.dimensions) continue;
        if (Math.abs((old.get(c.id) ?? -1) - c.dimensions.height) > 0.5) {
          next ??= new Map(old);
          next.set(c.id, c.dimensions.height);
        }
      }
      return next ?? old;
    });
  }, []);
  // What the boxes' buttons call, as the page last gave it: read when clicked,
  // so a new function from each render of the page does not rebuild every box
  // (React Flow takes a rebuilt box as new and measures it again).
  const act = useRef({ onAnswer, onSelect });
  useLayoutEffect(() => {
    act.current = { onAnswer, onSelect };
  });
  const { nodes, edges, shown, focus, tops } = useMemo(() => {
    let within = analysis.nodes;
    const all = analysis.nodes.map((n) => n.block);
    let shown: [number, number, number] | null = null;
    const centre = analysis.nodes.find((n) => n.digest === selected)?.rank ?? 0;
    if (within.length > GRAPH_LIMIT) {
      // Windows move in whole chunks, so choosing a nearby step does not redraw.
      const low = Math.max(0, (Math.floor(centre / WINDOW) - 1) * WINDOW);
      within = analysis.nodes.filter((n) => n.rank >= low && n.rank < low + 3 * WINDOW);
      shown = [low, low + 3 * WINDOW - 1, lastRank(analysis.nodes)];
    }
    const inWindow = new Set(within.map((n) => n.digest));
    const offset = shown?.[0] ?? 0; // positions start at the window's first step
    // Room for a gap's label: each step a gap leads into moves right by GAP_ROOM,
    // and so does everything after it.
    const rankOf = new Map(within.map((n) => [n.digest, n.rank]));
    const gapRanks = [...new Set(analysis.links.flatMap((l) => {
      const from = rankOf.get(l.from);
      const to = rankOf.get(l.to);
      return l.type === "gap" && from !== undefined && to !== undefined && to > from ? [to] : [];
    }))].sort((a, b) => a - b);
    const xOf = (rank: number) => {
      let room = 0;
      for (const r of gapRanks) if (r <= rank) room += GAP_ROOM;
      return (rank - offset) * X + room;
    };
    const end = analysis.open
      ? [{
          id: "open-end",
          position: { x: xOf(lastRank(within) + 1), y: 0 },
          data: { label: "no run_end" },
          draggable: false,
          style: { border: "2px dashed #b91c1c", color: "#b91c1c", fontSize: 11, width: 150 },
        }]
      : [];
    const blocks: FlowNode[] = within.map((n) => {
      if (n.missing) return placeholder(n.digest, xOf(n.rank), n.missing === "parent" ? Y / 2 : 0, n.missing);
      const signalled = n.reasons.length > 0;
      const failed = failedBlock(n.block);
      const hard = n.reasons.some((r) => r.severity !== "info");
      const size = sizes.get(n.digest) ?? null;
      const data: BlockData = {
        kind: n.block.kind,
        colour: KIND_COLOUR[n.block.kind] ?? "#525252",
        text: textOf ? textOf(n) : describe(n.block, all),
        signals: signalled
          ? { text: plainGroups(n.reasons).map((g) => g.title).join(", "), hard }
          : null,
        size,
        chosen: n.digest === selected,
        onResize,
      };
      return {
        id: n.digest,
        type: "block",
        // Keeps React Flow's default box style for this node type.
        className: `react-flow__node-default${faded.has(n.digest) ? " replay-later" : ""}`,
        position: { x: xOf(n.rank), y: 0 },  // the lane's top: set below
        ...(size ?? {}),
        // The chosen box above the others, so an enlarged one is not covered.
        zIndex: n.digest === selected ? 1000 : 0,
        data,
        draggable: false,
        style: {
          width: size?.width ?? BOX_WIDTH,
          // Something that failed or ended badly: red, and an edge's stop dashed,
          // drawn where its lane breaks off.
          borderWidth: n.digest === selected ? 3 : (signalled && highlight) || failed ? 2 : 1,
          borderStyle: n.block.kind === "edge_stopped" ? "dashed" : "solid",
          borderColor: hard || failed ? "#dc2626" : signalled ? "#f59e0b" : KIND_COLOUR[n.block.kind] ?? "#a3a3a3",
          opacity: faded.has(n.digest) ? 0.12 : highlight && !signalled ? 0.35 : 1,
          ...(marked.has(n.digest) ? { outline: "2px dashed #7c3aed", outlineOffset: 3 } : {}),
        },
      };
    });
    const startDigests = new Set(analysis.nodes.filter((n) => n.block.kind === "run_start").map((n) => n.digest));
    const edges: Edge[] = analysis.links.filter((l) => inWindow.has(l.from) && inWindow.has(l.to)).map((l) => {
      if (l.type === "gap") {
        // Not a link: a hole in the record, drawn dotted and always labelled so
        // it is never mistaken for one.
        return {
          id: `gap:${l.from}>${l.to}:${l.label}`,
          source: l.from,
          target: l.to,
          label: l.label,
          labelStyle: { fontSize: 11, fill: GAP_COLOUR[l.severity ?? "info"] },
          labelBgStyle: { fillOpacity: 0.95 },
          style: { stroke: GAP_COLOUR[l.severity ?? "info"], strokeWidth: 2, strokeDasharray: "2 5" },
        };
      }
      // A signed link is solid, a derived one (equal commitments) dashed; each
      // kind of flow has its colour, and its words show where the viewer looks.
      const colour = flowColour(l);
      // An edge's first block names the run's start: signed, but it says only
      // "this edge took part", so it is drawn faint, out of the way.
      const fromStart = l.type === "chain" && startDigests.has(l.from);
      return {
        id: `${l.type}:${l.from}>${l.to}:${l.label ?? ""}`,
        source: l.from,
        target: l.to,
        data: { text: l.label ?? null },
        style: { stroke: colour, strokeWidth: l.type === "chain" && !l.label ? 1 : 1.75,
                 ...(fromStart ? { opacity: 0.3 } : {}),
                 ...(l.type === "derived" ? { strokeDasharray: "6 4" } : {}) },
      };
    });
    // A short run is fitted whole; a longer one opens on the chosen step.
    // Few blocks in a few columns: all of it; else (a long or wide run) the
    // first steps, at a readable zoom.
    const near = within.length <= 40 && lastRank(within) <= FIT_COLUMNS && !opening ? within
      : within.filter((n) => Math.abs(n.rank - centre) <= FOCUS);
    // The "no run_end" marker sits after the last step: part of the first view
    // only when the whole run is, or a live run opens zoomed out to its far end.
    const focus = [...near.map((n) => ({ id: n.digest })), ...(near === within ? end.map((n) => ({ id: n.id })) : [])];
    // A held action sits under the model call that asked for it, in that call's
    // column: where the action's own block comes once it is approved.
    const placed = new Map(within.map((n) => [n.digest, n]));
    // One with no model call (a question, a tool's form, a held call, a revoked
    // use) sits under the latest step of the edge that holds it: its own call to
    // the tool when that is drawn, else that edge's last step, else the run's.
    const anchorOf = (a: Ask): Node | undefined => {
      if (a.call) return placed.get(a.call);
      const edge = a.edge === "person" ? "cmcp" : a.edge;
      const shown = within.filter((n) => !n.missing);
      const latest = (pick: (n: Node) => boolean) => [...shown].reverse().find(pick);
      return latest((n) => n.block.edge === edge && n.block.kind === "tool_call"
                           && n.block.body?.tool === (a.record_tool ?? a.tool))
        ?? latest((n) => n.block.edge === edge) ?? shown[shown.length - 1];
    };
    const anchors = new Map(asks.map((a) => [a.id, anchorOf(a)]));
    const held: FlowNode[] = asks.flatMap((a) => {
      const call = anchors.get(a.id);
      if (!call) return [];
      return [{
        id: `ask:${a.id}`,
        position: { x: xOf(call.rank), y: 0 },  // stacked under the call: set below
        draggable: false,
        selectable: true,
        data: {
          label: (
            <div className="text-left text-[11px] leading-tight" data-testid="graph-ask" data-kind={askKind(a)}>
              <div className={`font-semibold ${ASK_WORD[askKind(a)]}`}>{askHeading(a).word}</div>
              <div className="truncate">{askHeading(a).text}</div>
              {a.maybe_done && <div className="text-amber-700 dark:text-amber-400" data-testid="graph-ask-maybe-done">may have happened already</div>}
              {a.unsigned && <div className="font-semibold text-red-700 dark:text-red-400" data-testid="graph-ask-unsigned"
                                  title={a.unsigned === "missing" ? "Your last answer was not taken: not signed with your passkey"
                                                                  : "Your last answer was not taken: its passkey signature did not hold"}>
                last answer not signed</div>}
              <div className="mt-1 flex flex-wrap gap-1">
                {askActions(a).map((action) => (
                  <button key={action.id} title={action.title} disabled={busy?.has(a.id)} data-testid={`graph-ask-${action.id}`}
                          className={`nodrag nopan rounded px-1 text-white disabled:opacity-50 ${ACTION_TONE[action.tone]}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (action.send === "open") act.current.onSelect(`ask:${a.id}`);
                            else act.current.onAnswer?.(a, action.send.allow, action.send.explore, action.send.restore);
                          }}>{action.label}</button>
                ))}
              </div>
            </div>
          ),
        },
        style: { width: BOX_WIDTH, border: `2px dashed ${ASK_BORDER[askKind(a)]}`, zIndex: 1002 },
      }];
    });
    for (const a of asks) {
      const anchor = anchors.get(a.id);
      if (anchor) {
        edges.push({ id: `ask:${a.id}`, source: anchor.digest, target: `ask:${a.id}`,
                     style: { stroke: "#f59e0b", strokeWidth: 1.75, strokeDasharray: "4 3" } });
      }
    }
    // What never ran, branching off where it would have: each denied action,
    // from the model call that asked for it; the ways not chosen, from the ways
    // the model proposed. The chosen way goes on as the run's main line.
    const never: FlowNode[] = [];
    const neverAt = new Map<string, string>();  // each, under the box it branches from
    const ghost = (id: string, from: string, at: Node, label: ReactNode, title: string) => {
      neverAt.set(id, at.digest);
      never.push({
        id, position: { x: xOf(at.rank), y: 0 }, draggable: false, selectable: true,
        // One line; the rest on hover. Stacked under *at*: set below.
        data: { label: <div className="truncate text-left text-[11px] leading-tight text-neutral-500" title={title}
                            data-testid="graph-never">{label}</div> },
        style: { width: BOX_WIDTH, border: "2px dashed #a3a3a3", background: "transparent", zIndex: 1001 },
      });
      if (placed.has(from)) {
        edges.push({ id, source: from, target: id, style: { stroke: "#a3a3a3", strokeWidth: 1.5, strokeDasharray: "4 3" } });
      }
    };
    for (const n of within) {
      if (n.missing) continue;
      const body = n.block.body ?? {};
      if (n.block.kind === "approval" && body.decision === "rejected" && typeof body.approves === "string") {
        const what = `${String(body.tool ?? "an action")} (denied)`;
        ghost(`never:${n.digest}`, body.approves, n, <><span className="font-semibold">never run:</span> {what}</>,
              `Never run: ${what}. The person denied it, so the agent never received it.`);
      }
      if (n.block.kind === "alternatives" && Array.isArray(body.paths)) {
        const choice = within.find((m) => !m.missing && m.block.kind === "path_choice" && m.block.body?.alternatives === n.digest);
        if (!choice) continue;  // still waiting: drawn as the ways to choose from
        const chosen = choice.block.body?.decision === "chosen" ? choice.block.body.index : null;
        const left = (body.paths as { tools?: unknown }[]).map((w, i) => [i, w] as const).filter(([i]) => i !== chosen);
        if (!left.length) continue;
        const ways = left.map(([i]) => `way ${i}`).join(" · ");
        const tools = left.map(([i, w]) => `way ${i}: ${Array.isArray(w.tools) && w.tools.length ? w.tools.join(", ") : "no tools"}`);
        ghost(`never:${n.digest}`, n.digest, n, <><span className="font-semibold">never run:</span> {ways}</>,
              `Never run, not chosen: ${tools.join("; ")}`);
      }
    }
    // Ways waiting for a choice, under the ways the model proposed (the last such block).
    const proposed = [...within].reverse().find((n) => !n.missing && n.block.kind === "alternatives");
    const listed: FlowNode[] = proposed ? ways.map((w, k) => ({
      id: `ways:${w.id}`,
      position: { x: xOf(proposed.rank), y: 0 },  // stacked under the ways: set below
      draggable: false, selectable: true,
      data: { label: (
        <div className="text-left text-[11px] leading-tight" data-testid="graph-ways">
          <div className="font-semibold text-indigo-700 dark:text-indigo-400">Choose a way</div>
          <div className="truncate">{w.paths.length} proposed: choose to read them</div>
        </div>
      ) },
      style: { width: BOX_WIDTH, border: "2px dashed #6366f1", zIndex: 1002 },
    })) : [];
    for (const node of listed) {
      if (proposed) {
        edges.push({ id: node.id, source: proposed.digest, target: node.id,
                     style: { stroke: "#6366f1", strokeWidth: 1.75, strokeDasharray: "4 3" } });
      }
    }
    // Laid out from the boxes' drawn heights: a box held under another (an
    // action waiting, what never ran, the ways to choose from) goes below it and
    // below those before it there, and each lane is as tall as what it holds,
    // so no box covers another. Until a box is drawn, its usual height.
    const laneOfBox = new Map(within.map((n) => [n.digest, n.lane]));
    const under = new Map<string, FlowNode[]>();
    const stack = (anchor: string, node: FlowNode) => under.set(anchor, [...(under.get(anchor) ?? []), node]);
    const heldById = new Map(held.map((h) => [h.id, h]));
    for (const a of asks) {
      const anchor = anchors.get(a.id);
      const node = heldById.get(`ask:${a.id}`);
      if (anchor && node) stack(anchor.digest, node);
    }
    for (const node of never) stack(neverAt.get(node.id) as string, node);
    if (proposed) for (const node of listed) stack(proposed.digest, node);
    const heightOf = (node: FlowNode) => heights.get(node.id)
      ?? (typeof node.height === "number" ? node.height : undefined)
      ?? (node.id.startsWith("ask:") ? 78 : node.id.startsWith("never:") ? 26 : node.id.startsWith("ways:") ? 40
        : BOX_MIN_HEIGHT);
    const within_ = new Map<string, number>();  // a box's offset from its lane's top
    const need = analysis.lanes.map(() => BOX_MIN_HEIGHT);
    for (const node of blocks) {
      const lane = laneOfBox.get(node.id) as number;
      within_.set(node.id, node.position.y);
      need[lane] = Math.max(need[lane] as number, node.position.y + heightOf(node));
    }
    const blockById = new Map(blocks.map((b) => [b.id, b]));
    for (const [anchor, items] of under) {
      const host = blockById.get(anchor);
      const lane = laneOfBox.get(anchor);
      if (!host || lane === undefined) continue;
      let y = (within_.get(anchor) as number) + heightOf(host) + STACK_GAP;
      for (const item of items) {
        within_.set(item.id, y);
        y += heightOf(item) + STACK_GAP;
      }
      need[lane] = Math.max(need[lane] as number, y - STACK_GAP);
    }
    const tops: number[] = [];
    let top = 0;
    for (const height of need) {
      tops.push(top);
      top += Math.max(Y, height + LANE_ROOM);
    }
    const laneOfNode = new Map<string, number>(laneOfBox);
    for (const [anchor, items] of under) for (const item of items) laneOfNode.set(item.id, laneOfBox.get(anchor) as number);
    const nodes = [...blocks, ...never, ...held, ...listed, ...(shown && shown[1] < shown[2] ? [] : end)].map((node) => {
      const lane = laneOfNode.get(node.id);
      const y = lane === undefined ? node.position.y : (tops[lane] as number) + (within_.get(node.id) ?? 0);
      const size = measured.current.get(node.id);
      return { ...node, position: { x: node.position.x, y }, ...(size ? { measured: size } : {}) };
    });
    return { nodes, edges, shown, focus, tops };
  }, [analysis, selected, highlight, sizes, onResize, opening, textOf, asks, busy, ways, faded, heights, marked]);

  const [pointed, setPointed] = useState<string | null>(null);
  const [allLabels, setAllLabels] = useState(false);
  const looking = pointed ?? selected;
  const shownEdges = useMemo(() => edges.map((e) => {
    if (e.id.startsWith("gap:")) return e;
    const text = (e.data as { text: string | null } | undefined)?.text ?? null;
    const touching = looking !== null && (e.source === looking || e.target === looking);
    const faint = e.style?.opacity === 0.3;
    const stroke = (e.style?.stroke as string | undefined) ?? "#a3a3a3";
    return {
      ...e,
      ...(text && (touching || allLabels) ? {
        label: text,
        labelStyle: { fontSize: 11, fontWeight: 600, fill: stroke },
        // The theme's label background (light or dark), nearly opaque.
        labelBgStyle: { fillOpacity: 0.95 },
        labelBgPadding: [4, 2] as [number, number],
        labelBgBorderRadius: 3,
      } : {}),
      // Lines of the box looked at come forward; the rest step back.
      zIndex: touching ? 1001 : 0,
      // A faint line stays faint (an edge's first block naming the run's start).
      style: { ...e.style, strokeWidth: touching && !faint ? 2.75 : e.style?.strokeWidth,
               opacity: faint ? 0.3 : touching ? 1 : looking !== null ? 0.2 : 1 },
    };
  }), [edges, looking, allLabels]);
  return (
    <ReactFlowProvider>
    <div className="flex h-full">
    <LaneLabels lanes={analysis.lanes} tops={tops} />
    <div className="relative h-full min-w-0 flex-1" data-testid="graph">
      {/* The legend in the corner, and under it what the page adds (the switch to the list). */}
      <div className="absolute right-2 top-2 z-10 flex flex-col items-end gap-1">
        <Legend allLabels={allLabels} setAllLabels={setAllLabels} />
        {corner}
      </div>
      {shown && (
        <p className="absolute left-2 top-2 z-20 rounded bg-white/90 px-2 py-1 text-xs text-neutral-600 shadow dark:bg-neutral-900/90 dark:text-neutral-300"
           data-testid="graph-window">
          A long run: drawing steps at positions {shown[0]} to {Math.min(shown[1], shown[2])} of {shown[2]}.
          Choose a step in the list to move here.
        </p>
      )}
      {/* Fitted when the run opens, heartbeats are shown or hidden, or the window moves. */}
      <ReactFlow key={`${fitKey}:${shown?.[0] ?? 0}`} nodes={nodes} edges={shownEdges} nodeTypes={NODE_TYPES}
        colorMode="system" fitViewOptions={{ nodes: focus, padding: 0.2, maxZoom: 1 }}
        fitView minZoom={0.05} nodesConnectable={false} onlyRenderVisibleElements={nodes.length > BIG}
        onNodesChange={onNodesChange}
        onNodeClick={(_e, n) => (n.id.startsWith("ask:") || n.id.startsWith("ways:") ? onSelect(n.id)
          : n.id.startsWith("never:") ? onSelect(n.id.slice("never:".length))
          : n.id.startsWith("sha256:") && !analysis.nodes.find((m) => m.digest === n.id)?.missing && onSelect(n.id))}
        onNodeMouseEnter={(e, n) => {
          setPointed(n.id);
          onHover?.(n.id.startsWith("sha256:") ? n.id : null, e.clientX, e.clientY);
        }}
        onNodeMouseMove={(e, n) => onHover?.(n.id.startsWith("sha256:") ? n.id : null, e.clientX, e.clientY)}
        onNodeMouseLeave={() => {
          setPointed(null);
          onHover?.(null, 0, 0);
        }}
        proOptions={{ hideAttribution: true }}>
        <Background />
        <Controls showInteractive={false} />
        <Follow selected={selected} focus={focus} />
        <KeepLinksDrawn />
        {/* Past BIG boxes only those in view are drawn (and measured): settled as they come. */}
        <Ready onReady={onReady} settled={nodes.length > BIG || nodes.every((n) => heights.has(n.id))}
               fit={{ nodes: focus, padding: 0.2, maxZoom: 1 }} />
      </ReactFlow>
    </div>
    </div>
    </ReactFlowProvider>
  );
}

/** An ask's colour in the graph, by its kind (as in the list view). */
const ASK_WORD: Record<AskKind, string> = {
  question: "text-sky-700 dark:text-sky-400", held: "text-rose-700 dark:text-rose-400",
  authority: "text-rose-700 dark:text-rose-400", secret: "text-rose-700 dark:text-rose-400",
  handover: "text-amber-700 dark:text-amber-400", approval: "text-amber-700 dark:text-amber-400",
};
const ASK_BORDER: Record<AskKind, string> = {
  question: "#0ea5e9", held: "#f43f5e", authority: "#f43f5e", secret: "#f43f5e", handover: "#f59e0b",
  approval: "#f59e0b",
};
