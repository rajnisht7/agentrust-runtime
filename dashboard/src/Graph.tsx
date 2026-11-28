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
  useViewport,
} from "@xyflow/react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { describe, type Analysis, type Node } from "./model";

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
function LaneLabels({ lanes }: { lanes: string[] }) {
  const { y, zoom } = useViewport();
  // In a group, a lane is "<agent> · <edge>": the agent above, in its colour.
  const grouped = lanes.some((lane) => lane.includes(AGENT_SEP));
  const agents = [...new Set(lanes.map((lane) => lane.split(AGENT_SEP)[0]))];
  return (
    <div className={`relative ${grouped ? "w-44" : "w-28"} shrink-0 overflow-hidden border-r border-neutral-200 dark:border-neutral-800`}
         aria-label="Lanes">
      {lanes.map((lane, i) => {
        const [agent, edge] = lane.includes(AGENT_SEP) ? lane.split(AGENT_SEP) : [null, lane];
        return (
          <div key={lane} className="absolute right-2 text-right text-xs font-semibold" data-testid="lane-label"
               style={{ top: (i * Y + 26) * zoom + y - (agent ? 16 : 8) }}>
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

/** What each kind of line means, kept in a corner of the graph. */
function Legend() {
  const line = (stroke: string, dash?: string) => (
    <svg width="28" height="8" aria-hidden><line x1="0" y1="4" x2="28" y2="4" stroke={stroke} strokeWidth="2"
      strokeDasharray={dash} /></svg>
  );
  return (
    <div className="pointer-events-none absolute right-2 top-2 z-10 rounded border border-neutral-200 bg-white/90 px-2 py-1 text-[10px] leading-4 dark:border-neutral-800 dark:bg-neutral-950/90"
         data-testid="legend">
      <div className="flex items-center gap-1">{line("#a3a3a3")} next on the same edge (signed)</div>
      <div className="flex items-center gap-1">{line("#2563eb")} signed: a block names the other</div>
      <div className="flex items-center gap-1">{line("#7c3aed", "6 4")} derived: the same content, committed by both</div>
      <div className="flex items-center gap-1">{line("#b91c1c", "2 5")} a hole in the record, not a link</div>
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
const X = 200;
const Y = 110;
const KIND_COLOUR: Record<string, string> = {
  run_start: "#737373",
  run_end: "#737373",
  model_call: "#2563eb",
  tool_call: "#7c3aed",
  tool_result: "#9333ea",
  heartbeat: "#a3a3a3",
  policy_decision: "#0d9488",
  delegation: "#c2410c",
  delegation_result: "#c2410c",
};

/** Calls *onReady* once the graph is drawn where it belongs: its boxes measured
 * and the first fit done, so nothing moves after it is shown. */
function Ready({ onReady }: { onReady?: () => void }) {
  // Every box measured in the page (React Flow sets its handle positions then,
  // and does the first fit in the same update). useNodesInitialized cannot
  // tell: it reads a flag that is updated only when React Flow owns the nodes.
  const measured = useStore((s) => s.nodeLookup.size > 0 &&
    [...s.nodeLookup.values()].every((n) => n.internals.handleBounds !== undefined));
  const fitting = useStore((s) => s.fitViewQueued);
  useEffect(() => {
    if (!onReady || !measured || fitting) return;
    const frame = requestAnimationFrame(() => onReady());
    return () => cancelAnimationFrame(frame);
  }, [onReady, measured, fitting]);
  return null;
}

/** Blocks in one lane per edge, left to right in happens-before order. Signed
 * hash links are solid lines; a derived "asked for" link is dashed, and a hole
 * in the record is a dotted, labelled marker, never a link. */
export function Graph({ analysis, selected, highlight, onSelect, fitKey, onHover, onReady, opening, textOf }: {
  analysis: Analysis;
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
  const onNodesChange = useCallback((changes: NodeChange[]) => {
    for (const c of changes) {
      if (c.type === "dimensions" && c.dimensions) measured.current.set(c.id, c.dimensions);
    }
  }, []);
  const { nodes, edges, shown, focus } = useMemo(() => {
    let within = analysis.nodes;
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
      if (n.missing) return placeholder(n.digest, xOf(n.rank), n.lane * Y + (n.missing === "parent" ? Y / 2 : 0), n.missing);
      const signalled = n.reasons.length > 0;
      const hard = n.reasons.some((r) => r.severity !== "info");
      const size = sizes.get(n.digest) ?? null;
      const data: BlockData = {
        kind: n.block.kind,
        colour: KIND_COLOUR[n.block.kind] ?? "#525252",
        text: textOf ? textOf(n) : describe(n.block),
        signals: signalled
          ? { text: n.reasons.map((r) => (r.type === "decision" ? `decision: ${r.name}` : r.name)).join(", "), hard }
          : null,
        size,
        chosen: n.digest === selected,
        onResize,
      };
      return {
        id: n.digest,
        type: "block",
        // Keeps React Flow's default box style for this node type.
        className: "react-flow__node-default",
        position: { x: xOf(n.rank), y: n.lane * Y },
        ...(size ?? {}),
        // The chosen box above the others, so an enlarged one is not covered.
        zIndex: n.digest === selected ? 1000 : 0,
        data,
        draggable: false,
        style: {
          width: size?.width ?? BOX_WIDTH,
          borderWidth: n.digest === selected ? 3 : signalled && highlight ? 3 : 1,
          borderColor: hard ? "#dc2626" : signalled ? "#f59e0b" : KIND_COLOUR[n.block.kind] ?? "#a3a3a3",
          opacity: highlight && !signalled ? 0.35 : 1,
        },
      };
    });
    const edges: Edge[] = analysis.links.filter((l) => inWindow.has(l.from) && inWindow.has(l.to)).map((l) =>
      l.type === "derived"
        ? {
            // Derived, not signed: dashed, as the proposal draws derived links.
            id: `derived:${l.from}>${l.to}:${l.label ?? ""}`,
            source: l.from,
            target: l.to,
            label: l.label ?? "derived",
            labelStyle: { fontSize: 10, fill: "#7c3aed" },
            labelBgStyle: { fillOpacity: 0.85 },
            style: { stroke: "#7c3aed", strokeWidth: 1.5, strokeDasharray: "6 4" },
          }
        : l.type === "gap"
        ? {
            // Not a link: a hole in the record, drawn dotted and labelled so it is
            // never mistaken for one.
            id: `gap:${l.from}>${l.to}:${l.label}`,
            source: l.from,
            target: l.to,
            label: l.label,
            labelStyle: { fontSize: 11, fill: GAP_COLOUR[l.severity ?? "info"] },
            labelBgStyle: { fillOpacity: 0.9 },
            style: { stroke: GAP_COLOUR[l.severity ?? "info"], strokeWidth: 2, strokeDasharray: "2 5" },
          }
        : {
            id: `${l.from}>${l.to}`,
            source: l.from,
            target: l.to,
            // A signed link: grey for the next block on the same edge, blue for a
            // link to another edge's block or another run's; labelled when the
            // kinds it joins say what passed along it.
            ...(l.label ? { label: l.label, labelStyle: { fontSize: 10, fill: "#1d4ed8" },
                            labelBgStyle: { fillOpacity: 0.85 } } : {}),
            style: { stroke: l.type === "chain" && !l.label ? "#a3a3a3" : "#2563eb",
                     strokeWidth: l.label ? 1.75 : l.type === "chain" ? 1 : 1.5 },
          });
    // A short run is fitted whole; a longer one opens on the chosen step.
    const near = within.length <= 40 && !opening ? within
      : within.filter((n) => Math.abs(n.rank - centre) <= FOCUS);
    const focus = [...near.map((n) => ({ id: n.digest })), ...end.map((n) => ({ id: n.id }))];
    const nodes = [...blocks, ...(shown && shown[1] < shown[2] ? [] : end)].map((node) => {
      const size = measured.current.get(node.id);
      return size ? { ...node, measured: size } : node;
    });
    return { nodes, edges, shown, focus };
  }, [analysis, selected, highlight, sizes, onResize, opening, textOf]);

  return (
    <ReactFlowProvider>
    <div className="flex h-full">
    <LaneLabels lanes={analysis.lanes} />
    <div className="relative h-full min-w-0 flex-1" data-testid="graph">
      <Legend />
      {shown && (
        <p className="absolute left-2 top-2 z-20 rounded bg-white/90 px-2 py-1 text-xs text-neutral-600 shadow dark:bg-neutral-900/90 dark:text-neutral-300"
           data-testid="graph-window">
          A long run: drawing steps at positions {shown[0]} to {Math.min(shown[1], shown[2])} of {shown[2]}.
          Choose a step in the list to move here.
        </p>
      )}
      {/* Fitted when the run opens, heartbeats are shown or hidden, or the window moves. */}
      <ReactFlow key={`${fitKey}:${shown?.[0] ?? 0}`} nodes={nodes} edges={edges} nodeTypes={NODE_TYPES}
        colorMode="system" fitViewOptions={{ nodes: focus, padding: 0.2, maxZoom: 1 }}
        fitView minZoom={0.05} nodesConnectable={false} onlyRenderVisibleElements={nodes.length > 300}
        onNodesChange={onNodesChange}
        onNodeClick={(_e, n) => n.id.startsWith("sha256:") && !analysis.nodes.find((m) => m.digest === n.id)?.missing && onSelect(n.id)}
        onNodeMouseEnter={(e, n) => onHover?.(n.id.startsWith("sha256:") ? n.id : null, e.clientX, e.clientY)}
        onNodeMouseMove={(e, n) => onHover?.(n.id.startsWith("sha256:") ? n.id : null, e.clientX, e.clientY)}
        onNodeMouseLeave={() => onHover?.(null, 0, 0)}
        proOptions={{ hideAttribution: true }}>
        <Background />
        <Controls showInteractive={false} />
        <Follow selected={selected} focus={focus} />
        <Ready onReady={onReady} />
      </ReactFlow>
    </div>
    </div>
    </ReactFlowProvider>
  );
}
