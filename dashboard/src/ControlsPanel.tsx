// The rules file (controls.md): read, edited and saved from the dashboard.

import { useEffect, useRef, useState } from "react";

/** One recent run, tried with the rules being edited (the service's /api/whatif). */
interface RecentTry {
  run: string;
  count: number;
  hits: { what: string; words: string }[];
}
import { lineRange, loadControls, saveControls, type ControlsProblem, type ControlsState } from "./controls";

export function ControlsPanel({ onClose }: { onClose: () => void }) {
  const [state, setState] = useState<ControlsState | null>(null);
  const [text, setText] = useState("");
  const [problems, setProblems] = useState<ControlsProblem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  // What if: the rules being edited, tried on recent runs before saving.
  const [tried, setTried] = useState<RecentTry[] | null>(null);
  const [trying, setTrying] = useState(false);
  const tryRecent = async () => {
    setTrying(true);
    setError(null);
    try {
      const r = await fetch("api/whatif", { method: "POST", headers: { "content-type": "application/json" },
                                            body: JSON.stringify({ controls: text, runs: 20 }) });
      const said = await r.json() as { runs?: RecentTry[]; error?: string; problems?: ControlsProblem[] };
      if (!r.ok) {
        setProblems(said.problems ?? []);
        setError(said.error ?? `the dashboard answered ${r.status}`);
        setTried(null);
      } else {
        setTried(said.runs ?? []);
      }
    } catch {
      setError("the dashboard service could not be reached");
    } finally {
      setTrying(false);
    }
  };
  const editor = useRef<HTMLTextAreaElement>(null);

  const take = (s: ControlsState) => {
    setState(s);
    setText(s.text);
    setProblems(s.problems);
  };
  const reload = () => void loadControls().then((r) => {
    setError(r.error);
    if (r.state) take(r.state);
  });
  useEffect(reload, []);
  const changed = state !== null && text !== state.text;
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && !changed && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose, changed]);

  const save = () => {
    if (!state) return;
    setSaving(true);
    setSaved(false);
    void saveControls(text, state.version).then((r) => {
      setSaving(false);
      setError(r.error);
      if (r.error) {
        setProblems(r.problems);
        return;
      }
      if (r.state) take(r.state);
      setSaved(true);
    });
  };
  const show = (line: number) => {
    const area = editor.current;
    if (!area) return;
    const [start, end] = lineRange(text, line);
    area.focus();
    area.setSelectionRange(start, end);
  };
  const close = () => {
    if (!changed || window.confirm("Close without saving your changes?")) onClose();
  };

  return (
    <div className="fixed inset-0 z-[2000] flex items-center justify-center bg-black/40" onClick={close}>
      <div role="dialog" aria-modal="true" aria-label="Controls for your agents" data-testid="controls-panel"
           className="flex h-[85vh] w-[min(1000px,95vw)] flex-col rounded bg-white text-xs shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b border-neutral-200 px-4 py-2 dark:border-neutral-800">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold">Controls for your agents</h3>
            {state && <p className="truncate text-neutral-500" data-testid="controls-path" title={state.path}>
              {state.path}{state.exists ? "" : " (not made yet: saving makes it)"}</p>}
          </div>
          <button onClick={close} className="rounded px-2 py-1 hover:bg-neutral-100 dark:hover:bg-neutral-800"
                  data-testid="controls-close" aria-label="Close">✕</button>
        </div>
        <div className="flex min-h-0 flex-1">
          <div className="flex min-w-0 flex-1 flex-col p-3">
            {!state && error ? (
              // No rules file to edit (a dashboard started without one): say how to get one.
              <div className="m-auto max-w-md rounded-lg border border-neutral-200 p-4 text-sm dark:border-neutral-800" data-testid="controls-none">
                <p className="font-semibold">There is no rules file to edit here</p>
                <p className="mt-2 text-neutral-700 dark:text-neutral-300">
                  Start the dashboard with <code className="rounded bg-neutral-100 px-1 dark:bg-neutral-800">agentrust dashboard</code>:
                  its rules live in <code className="rounded bg-neutral-100 px-1 dark:bg-neutral-800">controls.md</code> in your
                  AgenTrust config folder, made with an example the first time you save. Or give one with{" "}
                  <code className="rounded bg-neutral-100 px-1 dark:bg-neutral-800">--controls FILE</code>.
                </p>
              </div>
            ) : (
            <>
            <textarea ref={editor} value={text} spellCheck={false} data-testid="controls-text"
              aria-label="The rules file"
              // Not before the file is read: what it reads would replace what you typed.
              readOnly={state === null} placeholder={state === null ? "Reading the rules file…" : undefined}
              onChange={(e) => {
                setText(e.target.value);
                setSaved(false);
              }}
              className="min-h-0 flex-1 resize-none rounded border border-neutral-300 p-2 font-mono text-xs leading-5 dark:border-neutral-700 dark:bg-neutral-950" />
            <div className="mt-2 flex items-center gap-2">
              <button onClick={save} disabled={!changed || saving} data-testid="controls-save"
                className="rounded bg-violet-600 px-3 py-1 font-semibold text-white disabled:opacity-40">
                {saving ? "Saving…" : "Save"}</button>
              <button onClick={() => {
                if (!changed || window.confirm("Discard your changes and reload the file?")) reload();
              }} data-testid="controls-reload"
                className="rounded border border-neutral-300 px-3 py-1 dark:border-neutral-700">Reload</button>
              <button onClick={() => void tryRecent()} disabled={trying} data-testid="controls-try"
                title="What if: which steps of your 20 most recent runs these rules would have refused (a simulation, before you save)"
                className="rounded border border-violet-400 px-3 py-1 text-violet-800 disabled:opacity-40 dark:text-violet-300">
                {trying ? "Trying…" : "Try on recent runs"}</button>
              {saved && !changed && <span className="text-emerald-700 dark:text-emerald-400" data-testid="controls-saved">
                Saved. The rules apply from each agent's next run.</span>}
              {changed && <span className="text-neutral-500">Unsaved changes</span>}
            </div>
            {error && <p className="mt-2 text-red-700 dark:text-red-400" data-testid="controls-error">{error}</p>}
            {tried && (
              <div className="mt-2 max-h-40 overflow-y-auto rounded border border-violet-200 p-2 dark:border-violet-900"
                   data-testid="controls-tried">
                <p className="font-semibold">
                  {tried.every((r) => r.count === 0)
                    ? `These rules would have refused nothing in your ${tried.length} most recent runs.`
                    : `Would have refused steps in ${tried.filter((r) => r.count > 0).length} of your ${tried.length} most recent runs:`}</p>
                <ul className="mt-1 space-y-0.5">
                  {tried.filter((r) => r.count > 0).map((r) => (
                    <li key={r.run} data-testid="controls-tried-run">
                      <a href={`#run=${encodeURIComponent(r.run)}`} className="font-mono underline decoration-dotted">{r.run}</a>
                      {": "}{r.count} step{r.count === 1 ? "" : "s"}, such as {r.hits[0]?.what} (by {r.hits[0]?.words})
                    </li>))}
                </ul>
                <p className="mt-1 text-neutral-500">A simulation: it cannot show what the agents would have done instead.</p>
              </div>)}
            {problems.length > 0 && (
              <ul className="mt-1 max-h-32 overflow-y-auto" data-testid="controls-problems">
                {problems.map((p) => (
                  <li key={`${p.line}:${p.message}`}>
                    <button onClick={() => show(p.line)} className="text-left text-red-700 underline dark:text-red-400">
                      line {p.line}</button>: {p.message}
                  </li>))}
              </ul>)}
            </>
            )}
          </div>
          <aside className="w-72 shrink-0 overflow-y-auto border-l border-neutral-200 p-3 dark:border-neutral-800">
            <h4 className="mb-1 font-semibold">How rules work</h4>
            <p className="mb-2"><b>restrict</b>: enforced. The action is refused before it runs and the agent is told
              why, so it can go another way. After {state?.default_limit ?? 3} refusals in a run (or the section's
              {" "}<code>limit</code>), the run stops.</p>
            <p className="mb-2"><b>prefer</b>: advice. It is sent to the model with every call; the model may or may
              not follow it.</p>
            <p className="mb-2">Rules in <code>## {state?.shared ?? "All agents"}</code> apply to every agent; rules in a
              section named for an agent (e.g. <code>## claude</code>) only to that agent. A pattern may use
              {" "}<code>*</code> for any text; quote one with spaces in backticks.</p>
            {state && (
              <>
                <h4 className="mb-1 mt-3 font-semibold">What can be restricted</h4>
                <dl data-testid="controls-kinds">
                  {Object.entries(state.kinds).map(([kind, what]) => (
                    <div key={kind}><dt className="inline font-mono">{kind}</dt>
                      <dd className="inline text-neutral-500">: {what}</dd></div>))}
                </dl>
                <h4 className="mb-1 mt-3 font-semibold">Sections</h4>
                {state.sections.length ? (
                  <ul data-testid="controls-sections">
                    {state.sections.map((s) => (
                      <li key={s.name}><b>{s.name}</b>: {s.restrict} restrict, {s.prefer} prefer
                        {s.limit !== null ? `, limit ${s.limit}` : ""}</li>))}
                  </ul>) : <p className="text-neutral-500">none yet</p>}
              </>)}
          </aside>
        </div>
      </div>
    </div>
  );
}
