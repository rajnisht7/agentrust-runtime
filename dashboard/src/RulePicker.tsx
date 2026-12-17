// "Add to controls": make a rule for controls.md of something a run did.

import { useEffect, useState } from "react";
import { addRule } from "./controls";
import { caught, choices, described, preference, preferLine, restrictLine, type Item } from "./rules";

const SHARED = "All agents";

export function RulePicker({ items, runItems, agent, onClose }: {
  /** What the rule can be made of (a block may hold several). */
  items: readonly Item[];
  /** Everything the run did, for how many a rule would have caught. */
  runItems: readonly Item[];
  /** The agent's section (its program's name), when known. */
  agent: string | null;
  onClose: () => void;
}) {
  const [which, setWhich] = useState(0);
  const item = items[which] ?? items[0];
  const options = item ? choices(item) : [];
  const [how, setHow] = useState<"restrict" | "prefer">(options.length ? "restrict" : "prefer");
  const [chosen, setChosen] = useState(0);
  const [reason, setReason] = useState("");
  const [prefer, setPrefer] = useState(item ? preference(item) : "");
  const [section, setSection] = useState(agent ?? SHARED);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  if (!item) return null;
  const choice = options[chosen] ?? options[0];
  const line = how === "restrict" ? (choice ? restrictLine(choice, reason) : null) : preferLine(prefer);
  const pick = (n: number) => {
    setWhich(n);
    setChosen(0);
    const next = items[n];
    if (next) {
      setPrefer(preference(next));
      if (!choices(next).length) setHow("prefer");
    }
    setResult(null);
  };
  const add = () => {
    if (!line) return;
    setBusy(true);
    void addRule(section, line).then((r) => {
      setBusy(false);
      setResult(r.error ? { ok: false, text: r.error }
        : r.state?.added === false ? { ok: true, text: `Already in ${section}: nothing changed.` }
        : { ok: true, text: `Added to ${section} in controls.md. It applies from the agent's next run.` });
    });
  };
  return (
    <div className="fixed inset-0 z-[2100] flex items-center justify-center bg-black/40" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Add to controls" data-testid="rule-picker"
           className="max-h-[85vh] w-[min(640px,95vw)] overflow-y-auto rounded bg-white p-4 text-xs shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-sm font-semibold">Add to controls</h3>
          <button onClick={onClose} aria-label="Close" data-testid="rule-close"
                  className="rounded px-2 py-1 hover:bg-neutral-100 dark:hover:bg-neutral-800">✕</button>
        </div>
        {items.length > 1 ? (
          <label className="mb-2 block">Of:{" "}
            <select value={which} onChange={(e) => pick(Number(e.target.value))} data-testid="rule-item"
                    className="max-w-full rounded border border-neutral-300 px-1 dark:border-neutral-700 dark:bg-neutral-950">
              {items.map((it, n) => <option key={n} value={n}>{described(it)}</option>)}
            </select>
          </label>
        ) : <p className="mb-2 break-all" data-testid="rule-of">Of: {described(item)}</p>}
        <div className="mb-2 flex gap-3" role="radiogroup" aria-label="Kind of rule">
          <label><input type="radio" checked={how === "restrict"} disabled={!options.length}
                        onChange={() => setHow("restrict")} data-testid="rule-restrict" /> Restrict it</label>
          <label><input type="radio" checked={how === "prefer"} onChange={() => setHow("prefer")}
                        data-testid="rule-prefer" /> Prefer it</label>
        </div>
        {how === "restrict" ? (
          <>
            <p className="mb-1 text-neutral-500">Enforced: refused before it runs, and the agent goes another way.</p>
            <ul className="mb-2" data-testid="rule-choices">
              {options.map((c, n) => {
                const count = caught(c, runItems);
                return (
                  <li key={`${c.kind}:${c.pattern}`}>
                    <label className="flex items-start gap-1">
                      <input type="radio" name="rule-choice" checked={n === chosen} onChange={() => setChosen(n)} />
                      <span><b>{c.label}</b>: <code className="break-all">{c.kind} {c.pattern}</code>
                        <span className="text-neutral-500"> (would have caught {count} in this run)</span></span>
                    </label>
                  </li>);
              })}
            </ul>
            <label className="mb-2 block">Reason (optional, the agent is told it):
              <input value={reason} onChange={(e) => setReason(e.target.value)} data-testid="rule-reason"
                     className="mt-1 block w-full rounded border border-neutral-300 px-1 dark:border-neutral-700 dark:bg-neutral-950" />
            </label>
          </>
        ) : (
          <>
            <p className="mb-1 text-neutral-500">Advice: sent to the model with every call. It may or may not follow it.</p>
            <textarea value={prefer} onChange={(e) => setPrefer(e.target.value)} rows={3} data-testid="rule-text"
                      className="mb-2 block w-full rounded border border-neutral-300 p-1 dark:border-neutral-700 dark:bg-neutral-950" />
          </>
        )}
        <label className="mb-2 block">For:{" "}
          <select value={section} onChange={(e) => setSection(e.target.value)} data-testid="rule-section"
                  className="rounded border border-neutral-300 px-1 dark:border-neutral-700 dark:bg-neutral-950">
            {agent && <option value={agent}>{agent} only</option>}
            <option value={SHARED}>all agents</option>
          </select>
        </label>
        <p className="mb-2 rounded bg-neutral-100 p-2 font-mono dark:bg-neutral-800" data-testid="rule-line">
          {line ? `- ${line}` : how === "prefer" ? "Write what the agent should prefer." : "This cannot be written as a rule (a ` in it)."}
        </p>
        <button onClick={add} disabled={!line || busy} data-testid="rule-add"
                className="rounded bg-violet-600 px-3 py-1 font-semibold text-white disabled:opacity-40">
          {busy ? "Adding…" : "Add to controls.md"}</button>
        {result && <p className={`mt-2 ${result.ok ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}`}
                      data-testid="rule-result">{result.text}</p>}
      </div>
    </div>
  );
}
