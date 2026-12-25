// The player bar of a run's replay: play, pause, step, scrub, and how fast.

import { took } from "./list";
import { SPEEDS, type Moment, type Speed } from "./replay";

const BUTTON = "rounded px-1.5 py-0.5 text-xs hover:bg-neutral-200 disabled:opacity-40 dark:hover:bg-neutral-800";

export function ReplayBar({ order, at, onAt, playing, onPlaying, speed, onSpeed, onClose }: {
  order: readonly Moment[];
  at: number;
  onAt: (i: number) => void;
  playing: boolean;
  onPlaying: (playing: boolean) => void;
  speed: Speed;
  onSpeed: (speed: Speed) => void;
  onClose: () => void;
}) {
  const last = order.length - 1;
  const start = order.find((m) => m.at != null)?.at ?? null;
  const here = order[at]?.at;
  const since = start != null && here != null ? `+${took(here - start)}` : "";
  return (
    <section aria-label="Replay" data-testid="replay"
             className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b border-neutral-200 bg-violet-50 px-3 py-1 text-xs dark:border-neutral-800 dark:bg-violet-950/30">
      <span className="font-semibold text-violet-800 dark:text-violet-300">Replay</span>
      <button type="button" className={BUTTON} onClick={() => { onPlaying(false); onAt(0); }} disabled={at === 0}
              data-testid="replay-start" title="Back to the first step" aria-label="Back to the first step">⏮</button>
      <button type="button" className={BUTTON} onClick={() => { onPlaying(false); onAt(Math.max(0, at - 1)); }}
              disabled={at === 0} data-testid="replay-back" title="One step back" aria-label="One step back">◀</button>
      <button type="button" className={`${BUTTON} min-w-[4.5rem] border border-violet-300 dark:border-violet-800`}
              onClick={() => { if (at >= last) onAt(0); onPlaying(!playing); }} data-testid="replay-play"
              aria-pressed={playing}>{playing ? "⏸ Pause" : at >= last ? "↻ Again" : "▶ Play"}</button>
      <button type="button" className={BUTTON} onClick={() => { onPlaying(false); onAt(Math.min(last, at + 1)); }}
              disabled={at >= last} data-testid="replay-next" title="One step on" aria-label="One step on">▶|</button>
      <input type="range" min={0} max={Math.max(0, last)} value={at} aria-label="Where in the run"
             onChange={(e) => { onPlaying(false); onAt(Number(e.target.value)); }}
             className="min-w-[8rem] flex-1 accent-violet-600" data-testid="replay-scrub" />
      <span className="tabular-nums text-neutral-600 dark:text-neutral-400" data-testid="replay-where">
        step {at + 1} of {order.length}{since ? ` · ${since}` : ""}
      </span>
      <span className="flex items-center gap-0.5" role="group" aria-label="Speed">
        {SPEEDS.map((s) => (
          <button key={String(s)} type="button" aria-pressed={speed === s} onClick={() => onSpeed(s)}
                  data-testid={`replay-speed-${s}`}
                  title={s === "steps" ? "One step at a steady pace" : `The run's own timing, ${s} times as fast (long waits shortened)`}
                  className={`${BUTTON} ${speed === s ? "bg-violet-200 font-semibold dark:bg-violet-900" : ""}`}>
            {s === "steps" ? "steps" : `${s}×`}
          </button>
        ))}
      </span>
      <button type="button" className={BUTTON} onClick={onClose} data-testid="replay-close"
              title="Stop replaying: the whole run again" aria-label="Stop replaying">✕</button>
    </section>
  );
}
