// Stopping a run, and re-running it: the same task and rules as its first
// attempt, or with new rules. A live run is re-run from here (its caller starts
// the agent again); an ended one with `agentrust rerun`, in a terminal. Each
// attempt is a run of its own, whose run_start names the one before.

import { useCallback, useEffect, useRef, useState } from "react";
import { rerunOf, restartWith, shellWord, stopRun, type Rerun } from "./asks";
import { useDismiss } from "./dismiss";

const BUTTON = "flex items-center rounded-md border border-neutral-300 px-2 py-1 text-xs hover:bg-neutral-100 "
  + "dark:border-neutral-700 dark:hover:bg-neutral-900";

/** What a run offers, kept current while it goes on and once it ends. */
export function useRerun(run: string, finished: boolean): { live: boolean; rerun: Rerun | null } {
  const [got, setGot] = useState<{ live: boolean; rerun: Rerun | null }>({ live: false, rerun: null });
  useEffect(() => {
    let current = true;
    void rerunOf(run).then((g) => current && setGot(g));
    return () => {
      current = false;
    };
  }, [run, finished]);
  return got;
}

/** Stop: a click, then a second to be sure. */
export function StopButton({ run, compact = false, onSaid }: {
  run: string; compact?: boolean; onSaid?: (text: string, good: boolean) => void;
}) {
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!sure) return;
    const timer = setTimeout(() => setSure(false), 5000);  // not left armed
    return () => clearTimeout(timer);
  }, [sure]);
  return (
    <button type="button" disabled={busy} data-testid="run-stop"
            title={sure ? "Click again to stop the run now" : "Stop the run: the agent is ended, and nothing it asks for after runs"}
            onClick={(e) => {
              e.stopPropagation();
              if (!sure) { setSure(true); return; }
              setBusy(true);
              void stopRun(run).then((problem) => {
                setBusy(false);
                setSure(false);
                onSaid?.(problem ?? "Stopping the run.", problem === null);
              });
            }}
            className={compact
              ? `rounded-md px-3 py-1 text-sm font-medium text-white shadow-sm disabled:opacity-50 ${sure ? "bg-red-700 hover:bg-red-800" : "bg-neutral-600 hover:bg-neutral-700"}`
              : `${BUTTON} ${sure ? "border-red-600 bg-red-600 text-white hover:bg-red-700" : ""}`}>
      {sure ? "Stop now?" : "Stop run"}
    </button>
  );
}

/** Re-run: a menu of the two ways, as the run allows them. */
export function RerunMenu({ run, finished, open, setOpen }: {
  run: string; finished: boolean; open: boolean; setOpen: (open: boolean) => void;
}) {
  const { live, rerun } = useRerun(run, finished);
  const box = useRef<HTMLSpanElement>(null);
  useDismiss(open, useCallback(() => setOpen(false), [setOpen]), box);
  return (
    <span ref={box} className="relative">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} data-testid="rerun-open"
              title="Run the agent again: the same task and rules, or with new rules" className={BUTTON}>
        ↻ Re-run
      </button>
      {open && (
        <div className="absolute right-0 top-full z-30 mt-1 w-[26rem] rounded-lg border border-neutral-300 bg-white p-3 text-xs shadow-lg dark:border-neutral-700 dark:bg-neutral-950"
             data-testid="rerun-menu">
          <RerunChoices key={`${run}:${finished}:${rerun ? rerun.rules.join("\n") : "-"}:${live}`} run={run} finished={finished} live={live} rerun={rerun} />
        </div>
      )}
    </span>
  );
}

function RerunChoices({ run, finished, live, rerun }: {
  run: string; finished: boolean; live: boolean; rerun: Rerun | null;
}) {
  const [lines, setLines] = useState((rerun?.rules ?? []).join("\n"));
  const [sure, setSure] = useState<"same" | "new" | null>(null);
  const [said, setSaid] = useState<{ text: string; good: boolean } | null>(null);
  const rules = lines.split("\n").map((l) => l.trim()).filter(Boolean);
  const takes = rerun?.takes_rules === true;

  if (!finished && !live) {
    return <p data-testid="rerun-none">This run cannot be re-run from here: only a run that
      <code className="mx-1">agentrust &lt;agent&gt;</code> or <code className="mx-1">agentrust run</code> started is.</p>;
  }
  if (finished && !rerun?.command) {
    return <p data-testid="rerun-none">This run cannot be re-run: it does not say how it was started (only a run
      <code className="mx-1">agentrust &lt;agent&gt;</code> or <code className="mx-1">agentrust run</code> started does).</p>;
  }
  const rulesBox = (
    <>
      <textarea value={lines} onChange={(e) => { setLines(e.target.value); setSure(null); }} rows={3}
                disabled={!takes} data-testid="rerun-rules" aria-label="The new attempt's rules"
                placeholder={"prefer: also give the chance of rain\nrestrict tool admin.*"}
                className="w-full rounded border border-neutral-300 bg-transparent px-1.5 py-1 font-mono disabled:opacity-50 dark:border-neutral-700" />
      {!takes && <p className="text-neutral-500" data-testid="rerun-no-rules">
        This run had no model gateway, which enforces a run's rules: it is re-run with its first attempt's rules only.</p>}
    </>
  );
  if (finished && rerun?.command) {
    // Ended: its caller has exited, so it starts again in a terminal.
    const withRules = `${rerun.command}${rules.map((r) => ` --rule ${shellWord(r)}`).join("")}`;
    return (
      <div data-testid="rerun-ended">
        <p className="mb-2 text-neutral-600 dark:text-neutral-400">
          This run has ended. Re-run it in a terminal, in your own shell (with your keys), as its next attempt:</p>
        <p className="font-semibold">The same task and rules</p>
        <CopyCommand text={rerun.command} testId="rerun-command" />
        <p className="mt-3 font-semibold">With new rules, one per line, as in controls.md</p>
        {rulesBox}
        <CopyCommand text={withRules} testId="rerun-command-rules" disabled={!takes || rules.length === 0} />
      </div>
    );
  }
  const send = (which: "same" | "new") => {
    if (sure !== which) { setSure(which); return; }
    void restartWith(run, which === "same" ? [] : rules).then((problem) => {
      setSure(null);
      setSaid(problem ? { text: problem, good: false }
        : { text: "Re-running: this run stops, and the next attempt opens here.", good: true });
    });
  };
  const button = "mt-1 rounded px-3 py-1 font-semibold text-white disabled:opacity-40";
  return (
    <div data-testid="rerun-live">
      <p className="mb-2 text-neutral-600 dark:text-neutral-400">This run stops, and the agent starts again as its next attempt.</p>
      <button type="button" data-testid="rerun-same" onClick={() => send("same")}
              className={`${button} ${sure === "same" ? "bg-red-700 hover:bg-red-800" : "bg-violet-700 hover:bg-violet-800"}`}>
        {sure === "same" ? "Stop this run and re-run now" : "Re-run: same task and rules"}</button>
      <p className="mt-3 font-semibold">Or with new rules, one per line, as in controls.md</p>
      {rulesBox}
      <button type="button" disabled={!takes || rules.length === 0} data-testid="rerun-new" onClick={() => send("new")}
              className={`${button} ${sure === "new" ? "bg-red-700 hover:bg-red-800" : "bg-neutral-700 hover:bg-neutral-800"}`}>
        {sure === "new" ? "Stop this run and re-run now" : "Re-run with these rules"}</button>
      {said && <p className={`mt-2 ${said.good ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}`}
                  data-testid="rerun-result">{said.text}</p>}
    </div>
  );
}

function CopyCommand({ text, testId, disabled = false }: { text: string; testId: string; disabled?: boolean }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <div className="mt-1 flex items-start gap-2">
      <code className={`min-w-0 flex-1 break-all rounded bg-neutral-100 px-1.5 py-1 dark:bg-neutral-900 ${disabled ? "opacity-50" : ""}`}
            data-testid={testId}>{text}</code>
      <button type="button" disabled={disabled} data-testid={`${testId}-copy`}
              onClick={() => void navigator.clipboard.writeText(text).then(() => setCopied(true), () => undefined)}
              className="shrink-0 rounded border border-neutral-300 px-2 py-1 disabled:opacity-40 dark:border-neutral-700">
        {copied ? "Copied" : "Copy"}</button>
    </div>
  );
}
