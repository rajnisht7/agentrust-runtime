import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Ask, Ways } from "./asks";
import { took } from "./list";
import { AGENT_SEP } from "./Graph";
import type { Analysis } from "./model";
import { covered, tickStep, timelineOf, timeShares, YOU, type Span, type SpanKind } from "./timeline";

const ROW = 40;
const NO_FADE: ReadonlySet<string> = new Set();
const LABELS = 150;
const KIND: Record<SpanKind, { bar: string; word: string; many: string }> = {
  model: { bar: "bg-blue-500/80 border-blue-700", word: "model call", many: "model calls" },
  tool: { bar: "bg-violet-500/80 border-violet-700", word: "tool run", many: "tool runs" },
  wait: { bar: "bg-amber-400/80 border-amber-600", word: "waiting for you", many: "waits for you" },
  choose: { bar: "bg-teal-500/80 border-teal-700", word: "choosing a way", many: "choices of a way" },
  handoff: { bar: "bg-orange-500/80 border-orange-700", word: "hand-off", many: "hand-offs" },
  machine: { bar: "bg-neutral-400 border-neutral-500", word: "on the machine", many: "batches on the machine" },
  point: { bar: "bg-neutral-500 border-neutral-600", word: "a moment", many: "moments" },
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
  // Ctrl + wheel zooms the chart, not the page: React listens for the wheel
  // passively, where preventDefault is ignored, so the listener is the element's own.
  const zoomTo = useRef(zoom);
  useLayoutEffect(() => {
    zoomTo.current = zoom;
  });
  const drawn = line.spans.length > 0;
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const onWheel = (e: globalThis.WheelEvent) => {
      if (!(e.ctrlKey || e.metaKey)) return;
      e.preventDefault();
      zoomTo.current(e.deltaY < 0 ? 1.25 : 0.8, e.clientX - el.getBoundingClientRect().left);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [drawn]);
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
  // Drag the empty chart sideways to move along the run.
  const dragging = useRef<{ x: number; left: number } | null>(null);
  const [hover, setHover] = useState<{ span: Span; x: number; y: number } | null>(null);
  const byDigest = useMemo(() => new Map(analysis.nodes.map((n) => [n.digest, n])), [analysis]);
  const shares = useMemo(() => timeShares(line), [line]);
  const busy = useMemo(() => covered(line.spans.filter((s) => s.kind !== "point" && s.kind !== "machine")), [line]);
  const laneTotals = useMemo(() => new Map(line.lanes.map((lane) => {
    const of = line.spans.filter((s) => s.lane === lane);
    return [lane, { count: of.length, ms: covered(of) }];
  })), [line]);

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
        <span className="text-neutral-500">Ctrl + wheel zooms, drag to move</span>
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
        <>
        <div ref={box} className="relative min-h-0 flex-1 cursor-grab overflow-auto bg-white active:cursor-grabbing dark:bg-neutral-950"
             onScroll={(e) => { const el = e.currentTarget; atEnd.current = el.scrollLeft + el.clientWidth >= el.scrollWidth - 30; }}
             onPointerDown={(e) => {
               if ((e.target as HTMLElement).closest("button") || e.button !== 0) return;
               dragging.current = { x: e.clientX, left: e.currentTarget.scrollLeft };
               e.currentTarget.setPointerCapture(e.pointerId);
             }}
             onPointerMove={(e) => {
               if (dragging.current) e.currentTarget.scrollLeft = dragging.current.left - (e.clientX - dragging.current.x);
             }}
             onPointerUp={() => { dragging.current = null; }}
             onPointerCancel={() => { dragging.current = null; }}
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
                <span className="sticky left-0 z-[5] flex h-full flex-col justify-center bg-white px-3 leading-tight dark:bg-neutral-950"
                      style={{ width: LABELS }} title={lane}>
                  <span className="truncate text-xs font-medium text-neutral-700 dark:text-neutral-300">{laneWord(lane)}</span>
                  <span className="truncate text-[10px] text-neutral-500" data-testid="timeline-lane-total">
                    {laneTotal(laneTotals.get(lane))}</span>
                </span>
              </div>
            ))}
            {ticks.map((t) => (
              <span key={`g${t}`} aria-hidden className="absolute w-px bg-neutral-100 dark:bg-neutral-900"
                    style={{ left: xOf(line.start + t), top: 24, height: line.lanes.length * ROW }} />
            ))}
            {line.spans.map((s) => (
              <SpanMark key={s.key} span={s} x={xOf(s.start)} w={(s.end - s.start) * px}
                        y={24 + line.lanes.indexOf(s.lane) * ROW} selected={selected === s.select} onSelect={onSelect}
                        later={faded.has(s.select)}
                        onHover={(e) => setHover(e ? { span: s, x: e.clientX, y: e.clientY } : null)} />
            ))}
          </div>
        </div>
        <TimeSplit shares={shares} total={span} busy={busy} />
        </>
      )}
      {hover && <SpanCard span={hover.span} x={hover.x} y={hover.y} start={line.start}
                          reasons={byDigest.get(hover.span.select)?.reasons.map((r) => r.name) ?? []} />}
    </div>
  );
}

/** A row's total: how many, and their time when they took any ("10 · 4.5 s", "2 steps"). */
function laneTotal(total: { count: number; ms: number } | undefined): string {
  const n = total?.count ?? 0;
  return total && total.ms > 0 ? `${n} · ${took(total.ms)}` : `${n} step${n === 1 ? "" : "s"}`;
}

const TONE_WORD = { denied: "refused or denied", failed: "no answer, or it failed" } as const;

/** Where the run's time went, under the chart: each kind's share of the run. */
function TimeSplit({ shares, total, busy }: {
  shares: readonly { kind: SpanKind; ms: number; count: number }[]; total: number; busy: number;
}) {
  const idle = Math.max(0, total - busy);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-neutral-200 px-3 py-1.5 text-xs dark:border-neutral-800"
         data-testid="timeline-split" aria-label="Where the time went">
      <span className="font-semibold text-neutral-700 dark:text-neutral-300">Where the time went</span>
      {shares.map((s) => (
        <span key={s.kind} className="flex items-center gap-1" data-testid="timeline-share" data-kind={s.kind}
              title={`${s.count} ${s.count === 1 ? KIND[s.kind].word : KIND[s.kind].many}, ${took(s.ms) || "0 ms"} (overlaps counted once)`}>
          <span aria-hidden className={`inline-block h-2.5 w-3 rounded-sm border ${KIND[s.kind].bar}`} />
          {KIND[s.kind].word} <span className="tabular-nums font-medium">{took(s.ms) || "0 ms"}</span>
          <span className="tabular-nums text-neutral-500">({Math.round((s.ms / Math.max(total, 1)) * 100)}%)</span>
        </span>
      ))}
      {idle > 0 && (
        <span className="text-neutral-500" data-testid="timeline-idle" title="No step had a span running: the agent's own work between steps">
          between steps <span className="tabular-nums">{took(idle)}</span></span>)}
    </div>
  );
}

/** What a span is, on hover: its words, when and how long, and any reason on it. */
function SpanCard({ span, x, y, start, reasons }: {
  span: Span; x: number; y: number; start: number; reasons: readonly string[];
}) {
  const length = span.end - span.start;
  const left = Math.min(x + 14, window.innerWidth - 300);
  return (
    <div role="tooltip" data-testid="timeline-card"
         className="pointer-events-none fixed z-50 w-72 rounded-md border border-neutral-200 bg-white px-3 py-2 text-xs shadow-lg dark:border-neutral-700 dark:bg-neutral-900"
         style={{ left, top: y + 16 }}>
      <div className="flex items-center gap-1.5 font-semibold">
        <span aria-hidden className={`inline-block h-2.5 w-3 rounded-sm border ${KIND[span.kind].bar}`} />{KIND[span.kind].word}
      </div>
      <div className="mt-0.5 break-words font-mono text-[11px]">{span.label}</div>
      <div className="mt-1 text-neutral-600 dark:text-neutral-400">
        at +{took(span.start - start) || "0 ms"}{length > 0 ? `, for ${took(length)}` : ""}{span.open ? ", still waiting" : ""}
      </div>
      {span.tone && <div className="text-red-700 dark:text-red-400">{TONE_WORD[span.tone]}</div>}
      {reasons.length > 0 && <div className="mt-1 text-amber-800 dark:text-amber-300">{reasons.join(" · ")}</div>}
      <div className="mt-1 text-neutral-500">Click: its details below</div>
    </div>
  );
}

function SpanMark({ span, x, w, y, selected, onSelect, later = false, onHover }: {
  span: Span; x: number; w: number; y: number; selected: boolean; onSelect: (key: string) => void; later?: boolean;
  onHover?: (e: { clientX: number; clientY: number } | null) => void;
}) {
  const point = w < 6;
  const length = span.end - span.start;
  const title = `${span.label}${length > 0 ? ` · ${took(length)}` : ""}${span.open ? " (still waiting)" : ""}`;
  return (
    <button type="button" onClick={() => onSelect(span.select)} aria-label={title}
            onMouseEnter={(e) => onHover?.(e)} onMouseMove={(e) => onHover?.(e)} onMouseLeave={() => onHover?.(null)}
            data-tone={span.tone}
            data-testid="timeline-span" data-kind={span.kind} data-select={span.select} data-open={span.open ? "true" : undefined}
            aria-current={selected || undefined} data-later={later || undefined}
            className={`absolute z-[4] flex items-center overflow-hidden border ${later ? "opacity-15" : ""} ${KIND[span.kind].bar} ${
              span.tone === "denied" ? "border-2 border-dashed !border-red-600" : span.tone === "failed" ? "border-2 !border-red-600" : ""} ${
              point ? "rounded-full" : "rounded"} ${
              span.flagged === "hard" ? "ring-2 ring-red-600" : ""} ${selected ? "outline outline-2 outline-offset-1 outline-violet-600" : ""} ${
              span.open ? "animate-pulse" : ""}`}
            style={point ? { left: x - 5, top: y + ROW / 2 - 5, width: 10, height: 10 }
                         : { left: x, top: y + 8, width: Math.max(w, 6), height: ROW - 16 }}>
      {w >= 40 && !point && (
        <span className="truncate px-1 text-[10px] font-medium leading-none text-white [text-shadow:0_0_2px_rgb(0_0_0/0.6)]"
              data-testid="timeline-span-name">{span.short}</span>)}
      {span.flagged === "info" && !point && (
        <span aria-hidden className="absolute right-0.5 top-0.5 h-2 w-2 rounded-full bg-amber-500 ring-1 ring-white" />)}
    </button>
  );
}
