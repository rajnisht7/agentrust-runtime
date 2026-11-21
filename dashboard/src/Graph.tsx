import {
  Background,
  Controls,
  Position,
  ReactFlow,
  type Edge,
  type Node as FlowNode,
  type NodeProps,
} from "@xyflow/react";
import { useMemo } from "react";
import { describe, type Analysis } from "./model";

/** A lane's name: a label, not a block, so it has nothing to connect. */
function LaneLabel({ data }: NodeProps) {
  return <div className="w-36 text-right text-xs font-semibold">{String(data.label)}</div>;
}

const NODE_TYPES = { lane: LaneLabel };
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
};

/** Blocks in one lane per edge, left to right in happens-before order. Every
 * link drawn here is a signed hash link, so every line is solid. */
export function Graph({ analysis, selected, highlightSignals, onSelect }: {
  analysis: Analysis;
  selected: string | null;
  highlightSignals: boolean;
  onSelect: (digest: string) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    const lanes: FlowNode[] = analysis.lanes.map((lane, i) => ({
      id: `lane:${lane}`,
      type: "lane",
      position: { x: -170, y: i * Y + 18 },
      data: { label: lane },
      draggable: false,
      selectable: false,
    }));
    const end = analysis.open
      ? [{
          id: "open-end",
          position: { x: (Math.max(0, ...analysis.nodes.map((n) => n.rank)) + 1) * X, y: 0 },
          data: { label: "no run_end" },
          draggable: false,
          style: { border: "2px dashed #b91c1c", color: "#b91c1c", fontSize: 11, width: 150 },
        }]
      : [];
    const blocks: FlowNode[] = analysis.nodes.map((n) => {
      const signalled = n.signals.length > 0;
      const hard = n.signals.some((s) => s.severity === "hard");
      return {
        id: n.digest,
        position: { x: n.rank * X, y: n.lane * Y },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left text-[11px] leading-tight">
              <div style={{ color: KIND_COLOUR[n.block.kind] ?? "#525252" }} className="font-semibold">
                {n.block.kind}
              </div>
              <div className="truncate">{describe(n.block)}</div>
              {signalled && <div className={hard ? "text-red-700" : "text-amber-700"}>
                {n.signals.map((s) => s.signal).join(", ")}</div>}
            </div>
          ),
        },
        draggable: false,
        style: {
          width: 170,
          borderWidth: n.digest === selected ? 3 : signalled && highlightSignals ? 3 : 1,
          borderColor: hard ? "#dc2626" : signalled ? "#f59e0b" : KIND_COLOUR[n.block.kind] ?? "#a3a3a3",
          opacity: highlightSignals && !signalled ? 0.35 : 1,
        },
      };
    });
    const edges: Edge[] = analysis.links.map((l) => ({
      id: `${l.from}>${l.to}`,
      source: l.from,
      target: l.to,
      style: { stroke: l.type === "chain" ? "#a3a3a3" : "#2563eb", strokeWidth: l.type === "chain" ? 1 : 1.5 },
    }));
    return { nodes: [...lanes, ...blocks, ...end], edges };
  }, [analysis, selected, highlightSignals]);

  return (
    <div className="h-full" data-testid="graph">
      {/* A new set of blocks (heartbeats shown or hidden) is fitted to the view again. */}
      <ReactFlow key={nodes.length} nodes={nodes} edges={edges} nodeTypes={NODE_TYPES} colorMode="system"
        fitView minZoom={0.05} nodesConnectable={false}
        onNodeClick={(_e, n) => n.id.startsWith("sha256:") && onSelect(n.id)}
        proOptions={{ hideAttribution: false }}>
        <Background />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
