import { useRef, useState } from "react";

import { useDismiss } from "./dismiss";

/** One step the rules would have refused, as the service found it. */
export interface WhatIfHit {
  block: string;
  index: number | null;
  rule: number;
  words: string;
  kind: string;
  what: string;
  /** Whether the run refused it too, or let it go on. */
  then: "refused" | "went on";
}

export interface WhatIfResult {
  hits: WhatIfHit[];
  unchecked: { actions: number; machine: number };
  rules: string[];
}

/** Ask the service which steps of *run* *rules* would have refused. */
export async function tryRules(run: string, rules: string): Promise<WhatIfResult | string> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/whatif`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ rules }) });
    const said = await r.json() as WhatIfResult & { error?: string; problems?: { line: number; message: string }[] };
    if (!r.ok) {
      return said.problems?.length ? said.problems.map((p) => `line ${p.line}: ${p.message}`).join("; ")
        : said.error ?? `the dashboard answered ${r.status}`;
    }
    return said;
  } catch {
    return "the dashboard service could not be reached";
  }
}

/** "What if": rules tried against this run, and each step they would have refused. */
export function WhatIf({ run, text, setText, result, setResult, onOpenStep, onClose }: {
  run: string;
  text: string;
  setText: (text: string) => void;
  result: WhatIfResult | null;
  setResult: (result: WhatIfResult | null) => void;
  onOpenStep: (digest: string) => void;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const box = useRef<HTMLDivElement>(null);
  useDismiss(true, onClose, box);
  const go = async () => {
    setBusy(true);
    setProblem(null);
    const found = await tryRules(run, text);
    setBusy(false);
    if (typeof found === "string") {
      setProblem(found);
      setResult(null);
    } else {
      setResult(found);
    }
  };
  const fresh = result?.hits.filter((h) => h.then === "went on").length ?? 0;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/30 p-6" role="dialog" aria-label="What if">
      <div ref={box} data-testid="whatif"
           className="max-h-full w-full max-w-2xl overflow-y-auto rounded-xl bg-white p-5 text-sm shadow-xl dark:bg-neutral-950">
        <div className="flex items-center gap-2">
          <h2 className="text-base font-semibold">What if</h2>
          <span className="text-xs text-neutral-500">a simulation: nothing is changed or signed</span>
          <button type="button" onClick={onClose} className="ml-auto text-neutral-500 hover:text-neutral-900"
                  aria-label="Close">✕</button>
        </div>
        <p className="mt-2 text-neutral-600 dark:text-neutral-400">
          Rules as in controls.md, one per line (or a whole controls.md). Each step of this run they would have refused is
          listed and marked, checked with the code that enforces them in a real run. It cannot show what the agent would
          have done instead.</p>
        <textarea value={text} onChange={(e) => setText(e.target.value)} rows={4} data-testid="whatif-rules"
                  placeholder={"- restrict tool WebSearch: no web search\n- restrict command `git push --force*`\n- restrict path `~/.ssh/*`"}
                  className="mt-2 w-full rounded border border-neutral-300 p-2 font-mono text-xs dark:border-neutral-700 dark:bg-neutral-900" />
        <button type="button" onClick={() => void go()} disabled={busy || !text.trim()} data-testid="whatif-try"
                className="mt-2 rounded bg-violet-600 px-3 py-1 text-white hover:bg-violet-700 disabled:opacity-50">
          {busy ? "Trying…" : "Try on this run"}</button>
        {problem && <p className="mt-2 text-red-700 dark:text-red-400" role="alert" data-testid="whatif-problem">{problem}</p>}
        {result && (
          <div className="mt-4" data-testid="whatif-result">
            <p className="font-semibold" data-testid="whatif-summary">
              {result.hits.length === 0 ? "These rules would have refused nothing in this run."
                : `${result.hits.length} step${result.hits.length === 1 ? "" : "s"} would have been refused`
                  + (fresh < result.hits.length ? ` (${result.hits.length - fresh} the run refused too)` : "") + "."}</p>
            {(result.unchecked.actions > 0 || result.unchecked.machine > 0) && (
              <p className="mt-1 text-xs text-amber-800 dark:text-amber-300" data-testid="whatif-unchecked">
                Not checked: {[result.unchecked.actions && `${result.unchecked.actions} action${result.unchecked.actions === 1 ? "" : "s"}`,
                               result.unchecked.machine && `${result.unchecked.machine} call${result.unchecked.machine === 1 ? "" : "s"} on the machine`]
                  .filter(Boolean).join(" and ")} whose values the run did not keep (only names could be checked).</p>)}
            <ul className="mt-2 space-y-1">
              {result.hits.map((h) => (
                <li key={`${h.block}:${h.index}:${h.rule}`} data-testid="whatif-hit" data-then={h.then}
                    className="flex flex-wrap items-baseline gap-2 rounded border border-neutral-200 px-2 py-1 dark:border-neutral-800">
                  <span className="min-w-0 flex-1 break-all font-mono text-xs">{h.what}</span>
                  <span className="text-xs text-neutral-600 dark:text-neutral-400">by {h.words}</span>
                  <span className={`text-xs ${h.then === "refused" ? "text-neutral-500" : "font-semibold text-violet-700 dark:text-violet-300"}`}>
                    {h.then === "refused" ? "refused then too" : "went on then"}</span>
                  <button type="button" onClick={() => { onOpenStep(h.block); onClose(); }} data-testid="whatif-open"
                          className="text-xs text-violet-700 underline decoration-dotted dark:text-violet-300">Open the step</button>
                </li>))}
            </ul>
          </div>)}
      </div>
    </div>
  );
}
