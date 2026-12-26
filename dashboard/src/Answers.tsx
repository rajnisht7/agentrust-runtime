import { useMemo, useState } from "react";
import { keepsAnswer, medianWait, type Answer, type AnswerFilter, type AnswerKind } from "./answers";
import { ago } from "./home";
import { took } from "./list";

const WORD: Record<AnswerKind, string> = {
  allowed: "Allowed", denied: "Denied", timeout: "Not answered in time", chose: "Chose a way", declined: "Declined the ways",
};
const TONE: Record<AnswerKind, string> = {
  allowed: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
  denied: "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300",
  timeout: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300",
  chose: "bg-violet-100 text-violet-800 dark:bg-violet-950 dark:text-violet-300",
  declined: "bg-neutral-200 text-neutral-700 dark:bg-neutral-800 dark:text-neutral-300",
};
const FILTERS: [AnswerFilter, string][] = [
  ["all", "All"], ["allowed", "Allowed"], ["denied", "Denied"], ["timeout", "Not answered"], ["ways", "Ways"],
];

/** Every answer you gave, across runs, newest first: from records this page verified. */
export function Answers({ answers, titleOf, left, onOpen, onBack, now }: {
  answers: readonly Answer[];
  titleOf: (run: string) => string;
  /** Runs left out: not verified yet, or whose record did not verify. */
  left: { checking: number; failed: number };
  onOpen: (answer: Answer) => void;
  onBack: () => void;
  now: number;
}) {
  const [filter, setFilter] = useState<AnswerFilter>("all");
  const [query, setQuery] = useState("");
  const sorted = useMemo(() => [...answers].sort((a, b) => b.at - a.at), [answers]);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return sorted.filter((a) => keepsAnswer(a, filter)
      && (!q || `${a.tool ?? ""} ${titleOf(a.run)} ${a.run} ${a.approver}`.toLowerCase().includes(q)));
  }, [sorted, filter, query, titleOf]);
  const count = (f: AnswerFilter) => answers.filter((a) => keepsAnswer(a, f)).length;
  const middle = medianWait(answers.filter((a) => a.kind !== "timeout"));
  return (
    <div className="h-full overflow-y-auto bg-neutral-50 dark:bg-neutral-950" data-testid="answers">
      <div className="mx-auto max-w-5xl px-6 py-6">
        <button type="button" onClick={onBack} data-testid="answers-back"
                className="mb-2 text-sm text-violet-700 hover:text-violet-900 dark:text-violet-300 dark:hover:text-violet-100">← Home</button>
        <h2 className="text-xl font-semibold">Approval history</h2>
        <p className="mt-0.5 text-sm text-neutral-500" data-testid="answers-summary">
          {answers.length
            ? `${answers.length} across your runs: ${count("allowed")} allowed, ${count("denied")} denied, `
              + `${count("timeout")} not answered in time`
              + (middle !== null ? `; you answered in ${took(middle)} (median)` : "") + "."
            : "None yet: answers appear here once a run with approvals has asked you."}
          {" "}Read from each run's signed record, verified in this browser.
        </p>
        {(left.checking > 0 || left.failed > 0) && (
          <p className="mt-1 text-xs text-amber-800 dark:text-amber-300" data-testid="answers-left">
            {left.checking > 0 && `${left.checking} run${left.checking === 1 ? "" : "s"} still being checked. `}
            {left.failed > 0 && `${left.failed} run${left.failed === 1 ? "" : "s"} whose record did not verify `
              + "left out: their answers cannot be relied on."}
          </p>
        )}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search by action or run"
                 aria-label="Search approvals" data-testid="answers-search"
                 className="w-64 rounded-md border border-neutral-300 bg-white px-2 py-1 text-sm dark:border-neutral-700 dark:bg-neutral-900" />
          {FILTERS.map(([id, word]) => (
            <button key={id} type="button" aria-pressed={filter === id} onClick={() => setFilter(id)}
                    data-testid={`answers-filter-${id}`}
                    className={`rounded-full border px-2.5 py-0.5 text-xs ${filter === id
                      ? "border-violet-600 bg-violet-600 text-white"
                      : "border-neutral-300 text-neutral-700 hover:bg-neutral-100 dark:border-neutral-700 dark:text-neutral-300 dark:hover:bg-neutral-900"}`}>
              {word} {count(id)}
            </button>
          ))}
        </div>
        {shown.length ? (
          <table className="mt-3 w-full border-collapse overflow-hidden rounded-lg bg-white text-sm shadow-sm dark:bg-neutral-900"
                 data-testid="answers-table">
            <thead>
              <tr className="border-b border-neutral-200 text-left text-xs text-neutral-500 dark:border-neutral-800">
                <th className="px-3 py-2 font-medium">When</th>
                <th className="px-3 py-2 font-medium">Answer</th>
                <th className="px-3 py-2 font-medium">Action</th>
                <th className="px-3 py-2 font-medium">Run</th>
                <th className="px-3 py-2 text-right font-medium">Waited</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((a) => (
                <tr key={`${a.run}/${a.step}`} data-testid="answer-row" data-kind={a.kind}
                    className="cursor-pointer border-b border-neutral-100 last:border-0 hover:bg-violet-50 dark:border-neutral-800 dark:hover:bg-violet-950/30"
                    onClick={() => onOpen(a)}>
                  <td className="whitespace-nowrap px-3 py-2 text-neutral-600 dark:text-neutral-400"
                      title={new Date(a.at).toLocaleString()}>{ago(a.at, now)}</td>
                  <td className="px-3 py-2">
                    <span className={`whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ${TONE[a.kind]}`}>{WORD[a.kind]}</span>
                    {a.remember && <span className="ml-1 text-xs text-neutral-500">and for the rest of the run ({a.remember})</span>}
                    {a.explore && <span className="ml-1 text-xs text-neutral-500">asked for other ways</span>}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{a.tool ?? (a.way !== null ? `way ${a.way}` : "")}</td>
                  <td className="max-w-xs truncate px-3 py-2">
                    <button type="button" className="block w-full truncate text-left hover:underline" data-testid="answer-open"
                            title={titleOf(a.run)}
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpen(a);
                            }}>{titleOf(a.run)}</button>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 text-right tabular-nums text-neutral-600 dark:text-neutral-400">
                    {a.waited !== null ? took(a.waited) : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : answers.length ? (
          <p className="mt-6 text-sm text-neutral-500" data-testid="answers-none">No answer matches.</p>
        ) : null}
      </div>
    </div>
  );
}
