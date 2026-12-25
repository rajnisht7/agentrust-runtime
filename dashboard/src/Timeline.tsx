import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type WheelEvent } from "react";
import type { Ask, Ways } from "./asks";
import { took } from "./list";
import { AGENT_SEP } from "./Graph";
import type { Analysis } from "./model";
import { tickStep, timelineOf, YOU, type Span, type SpanKind } from "./timeline";

const ROW = 36;
const NO_FADE: ReadonlySet<string> = new Set();
const LABELS = 128;
const KIND: Record<SpanKind, { bar: string; word: string }> = {
  model: { bar: "bg-blue-500/80 border-blue-700", word: "model call" },
  tool: { bar: "bg-violet-500/80 border-violet-700", word: "tool run" },
  wait: { bar: "bg-amber-400/80 border-amber-600", word: "waiting for you" },
  choose: { bar: "bg-teal-500/80 border-teal-700", word: "choosing a way" },
  handoff: { bar: "bg-orange-500/80 border-orange-700", word: "hand-off" },
  machine: { bar: "bg-neutral-400 border-neutral-500", word: "on the machine" },
  point: { bar: "bg-neutral-500 border-neutral-600", word: "a moment" },
};
const LANE_WORD: Record<string, string> = { [YOU]: "you", "model-gateway": "model", cmcp: "tools", watch: "machine",
                                            wrapper: "run", ca2a: "hand-offs" };

/** A row's name: its edge in words, after its agent's name in a group ("worker · model"). */
export function laneWord(lane: string): string {
  const at = lane.lastIndexOf(AGENT_SEP);
  const edge = at < 0 ? lane : lane.slice(at + AGENT_SEP.length);
  const word = LANE_WORD[edge] ?? edge;
  return at < 0 ? word : `${lane.slice(0, at)}${AGENT_SEP}${word}`;
}

/** The run on a time axis: each step where the edges' clocks put it. */
export function Timeline({ analysis, selected, onSelect, asks = [], ways = [], follow = false, corner,
                          faded = NO_FADE }: {
  analysis: Analysis;
  /** Replaying: the steps that have not happened yet, drawn faint. */
  faded?: ReadonlySet<string>;
  selected: string | null;
  onSelect: (key: string) => void;
  asks?: readonly Ask[];
  ways?: readonly Ways[];
  /** A live run: questions grow until now, and the view keeps to the end. */
  follow?: boolean;
  corner?: ReactNode;
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!follow) return;
    const tick = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(tick);
  }, [follow]);
  const line = useMemo(() => timelineOf(analysis.nodes, asks, ways, follow ? now : null),
                       [analysis, asks, ways, follow, now]);
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(800);
  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const observe = new ResizeObserver(() => setWidth(el.clientWidth));
    observe.observe(el);
    return () => observe.disconnect();
  }, []);
  const span = Math.max(line.end - line.start, 1);
  const fit = Math.max((width - LABELS - 24) / span, 1e-6);
  // Pixels per ms; null: fitted to the width.
  const [scale, setScale] = useState<number | null>(null);
  const px = scale ?? fit;
  const xOf = (t: number) => LABELS + 8 + (t - line.start) * px;
  const inner = LABELS + 16 + span * px;
  const step = tickStep(span, (inner - LABELS));
  const ticks: number[] = [];
  for (let t = 0; t <= span && ticks.length < 400; t += step) ticks.push(t);
  const zoom = (by: number, anchor?: number) => {
    const el = box.current;
    const next = Math.min(Math.max(px * by, fit / 4), 5);  // up to 5 px per ms
    if (el && anchor !== undefined) {
      const at = (el.scrollLeft + anchor - LABELS - 8) / px;
      requestAnimationFrame(() => { el.scrollLeft = at * next - anchor + LABELS + 8; });
    }
    setScale(next);
  };
  const onWheel = (e: WheelEvent<HTMLDivElement>) => {
    if (!(e.ctrlKey || e.metaKey)) return;
    e.preventDefault();
    zoom(e.deltaY < 0 ? 1.25 : 0.8, e.clientX - (box.current?.getBoundingClientRect().left ?? 0));
  };
  // A live run keeps to its latest steps, while the reader is at the end.
  const atEnd = useRef(true);
  useLayoutEffect(() => {
    const el = box.current;
    if (el && follow && atEnd.current) el.scrollLeft = el.scrollWidth;
  }, [follow, line.end, px]);
  // A step chosen elsewhere comes into view.
  useEffect(() => {
    const el = box.current;
    const chosen = line.spans.find((s) => s.select === selected);
    if (!el || !chosen) return;
    const x = xOf(chosen.start);
    if (x < el.scrollLeft + LABELS || x > el.scrollLeft + el.clientWidth - 40) el.scrollLeft = x - el.clientWidth / 2;
  }, [selected]); // eslint-disable-line react-hooks/exhaustive-deps -- on a new choice only

  return (
    <div className="flex h-full flex-col" data-testid="timeline">
      <div className="flex flex-wrap items-center gap-1.5 border-b border-neutral-200 px-3 py-1.5 text-xs dark:border-neutral-800">
        <span className="font-semibold text-neutral-700 dark:text-neutral-300">Timeline</span>
        <span className="text-neutral-500" data-testid="timeline-length" title="From the first step to the last (or now)">
          {took(span)}</span>
        <button type="button" onClick={() => zoom(0.8)} data-testid="timeline-zoom-out" aria-label="Zoom out"
                className="ml-2 rounded border border-neutral-300 px-1.5 dark:border-neutral-700">−</button>
        <button type="button" onClick={() => zoom(1.25)} data-testid="timeline-zoom-in" aria-label="Zoom in"
                className="rounded border border-neutral-300 px-1.5 dark:border-neutral-700">+</button>
        <button type="button" onClick={() => setScale(null)} data-testid="timeline-fit" aria-pressed={scale === null}
                className="rounded border border-neutral-300 px-1.5 dark:border-neutral-700" title="The whole run in the width">Fit</button>
        <span className="text-neutral-500">Ctrl + wheel zooms</span>
        <span className="ml-auto flex flex-wrap items-center gap-2" data-testid="timeline-key">
          {(Object.keys(KIND) as SpanKind[]).filter((k) => line.spans.some((s) => s.kind === k)).map((k) => (
            <span key={k} className="flex items-center gap-1 text-neutral-600 dark:text-neutral-400">
              <span aria-hidden className={`inline-block h-2.5 w-3 rounded-sm border ${KIND[k].bar}`} />{KIND[k].word}
            </span>
          ))}
          {corner}
        </span>
      </div>
      {line.spans.length === 0 ? (
        <p className="p-6 text-sm text-neutral-500" data-testid="timeline-empty">No step has a time to place it at.</p>
      ) : (
        <div ref={box} className="relative min-h-0 flex-1 overflow-auto bg-white dark:bg-neutral-950" onWheel={onWheel}
             onScroll={(e) => { const el = e.currentTarget; atEnd.current = el.scrollLeft + el.clientWidth >= el.scrollWidth - 30; }}
             data-testid="timeline-scroll">
          <div className="relative" style={{ width: inner, height: 24 + line.lanes.length * ROW }}>
            <div className="sticky top-0 z-10 h-6 border-b border-neutral-200 bg-white/95 dark:border-neutral-800 dark:bg-neutral-950/95"
                 style={{ width: inner }} data-testid="timeline-axis">
              {ticks.map((t) => (
                <span key={t} className="absolute top-1 -translate-x-1/2 text-[10px] tabular-nums text-neutral-500"
                      style={{ left: xOf(line.start + t) }}>{t === 0 ? "0 s" : `+${took(t)}`}</span>
              ))}
            </div>
            {line.lanes.map((lane, i) => (
              <div key={lane} className={`absolute left-0 border-b border-neutral-100 dark:border-neutral-900 ${
                     lane === YOU ? "bg-amber-50/60 dark:bg-amber-950/20" : ""}`}
                   style={{ top: 24 + i * ROW, height: ROW, width: inner }} data-testid="timeline-lane" data-lane={lane}>
                <span className="sticky left-0 z-[5] flex h-full items-center bg-inherit px-3 text-xs font-medium text-neutral-600 dark:text-neutral-400"
                      style={{ width: LABELS }} title={lane}>{laneWord(lane)}</span>
              </div>
            ))}
            {ticks.map((t) => (
              <span key={`g${t}`} aria-hidden className="absolute w-px bg-neutral-100 dark:bg-neutral-900"
                    style={{ left: xOf(line.start + t), top: 24, height: line.lanes.length * ROW }} />
            ))}
            {line.spans.map((s) => (
              <SpanMark key={s.key} span={s} x={xOf(s.start)} w={(s.end - s.start) * px}
                        y={24 + line.lanes.indexOf(s.lane) * ROW} selected={selected === s.select} onSelect={onSelect}
                        later={faded.has(s.select)} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function SpanMark({ span, x, w, y, selected, onSelect, later = false }: {
  span: Span; x: number; w: number; y: number; selected: boolean; onSelect: (key: string) => void; later?: boolean;
}) {
  const point = w < 6;
  const length = span.end - span.start;
  const title = `${span.label}${length > 0 ? ` · ${took(length)}` : ""}${span.open ? " (still waiting)" : ""}`;
  return (
    <button type="button" onClick={() => onSelect(span.select)} title={title} aria-label={title}
            data-testid="timeline-span" data-kind={span.kind} data-select={span.select} data-open={span.open ? "true" : undefined}
            aria-current={selected || undefined} data-later={later || undefined}
            className={`absolute z-[4] border ${later ? "opacity-15" : ""} ${KIND[span.kind].bar} ${point ? "rounded-full" : "rounded"} ${
              span.flagged === "hard" ? "ring-2 ring-red-600" : ""} ${selected ? "outline outline-2 outline-offset-1 outline-violet-600" : ""} ${
              span.open ? "animate-pulse" : ""}`}
            style={point ? { left: x - 5, top: y + ROW / 2 - 5, width: 10, height: 10 }
                         : { left: x, top: y + 8, width: Math.max(w, 6), height: ROW - 16 }}>
      {span.flagged === "info" && !point && (
        <span aria-hidden className="absolute -right-1 -top-1 h-2 w-2 rounded-full bg-amber-500" />)}
    </button>
  );
}
