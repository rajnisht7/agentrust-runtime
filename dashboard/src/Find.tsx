import { useEffect, useMemo, useState } from "react";
import { checkedKept, matching, type Committed, type Fact, type FactKind } from "./find";

/** A run as searching knows it: its title, and its verified record's index. */
export interface Searchable {
  run: string;
  title: string;
  facts: Fact[];
  committed: Committed;
  /** On a server (its runs' kept content is not searched here). */
  host?: string;
}

const WORD: Record<FactKind, string> = {
  tool: "tool", model: "model", signal: "signal", answer: "your answer", handoff: "hand-off", outcome: "outcome",
  kept: "kept",
};

interface Found {
  run: string;
  title: string;
  hits: Fact[];
}

/** Every run, searched: what the verified records say, and what was kept of
 * what they commit to, checked before it is shown. */
export function Find({ runs, initial, onOpen, onBack, left, onQuery }: {
  runs: readonly Searchable[];
  initial: string;
  /** The search as typed, once it settles (the page keeps it in its link). */
  onQuery?: (query: string) => void;
  onOpen: (run: string, step: string | null) => void;
  onBack: () => void;
  /** Runs not searched: still being checked, or whose record did not verify. */
  left: { checking: number; failed: number };
}) {
  const [query, setQuery] = useState(initial);
  const [kept, setKept] = useState<Map<string, Fact[]>>(new Map());
  const [searching, setSearching] = useState(false);
  const [dropped, setDropped] = useState(0);
  const wanted = query.trim();
  // Kept content: the service finds candidates on this machine; each is checked here.
  useEffect(() => {
    if (wanted.length < 2) {
      setKept(new Map());
      setDropped(0);
      return;
    }
    let current = true;
    const timer = window.setTimeout(() => {
      onQuery?.(wanted);
      setSearching(true);
      void fetch(`api/search?q=${encodeURIComponent(wanted)}`, { cache: "no-store" })
        .then((r) => (r.ok ? r.json() : { results: [] }))
        .then(async (got: { results?: { run: string; key: string; hits: { commitment: string; data: string }[] }[] }) => {
          const out = new Map<string, Fact[]>();
          let lost = 0;
          for (const result of got.results ?? []) {
            const known = runs.find((r) => r.run === result.run && !r.host);
            if (!known) continue;  // not verified here (yet): nothing of it is shown
            const checked = await checkedKept(result.key, result.hits, known.committed, wanted);
            lost += result.hits.length - checked.length;
            if (checked.length) out.set(result.run, checked);
          }
          if (current) {
            setKept(out);
            setDropped(lost);
          }
        })
        .catch(() => current && setKept(new Map()))
        .finally(() => current && setSearching(false));
    }, 250);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [wanted, runs]);
  const found = useMemo((): Found[] => {
    if (wanted.length < 2) return [];
    return runs.map((r) => ({ run: r.run, title: r.title, hits: [...matching(r.facts, wanted), ...(kept.get(r.run) ?? [])] }))
      .filter((f) => f.hits.length > 0);
  }, [runs, wanted, kept]);
  const total = found.reduce((n, f) => n + f.hits.length, 0);
  return (
    <div className="h-full overflow-y-auto bg-neutral-50 dark:bg-neutral-950" data-testid="find">
      <div className="mx-auto max-w-5xl px-6 py-6">
        <button type="button" onClick={onBack} data-testid="find-back"
                className="mb-2 text-sm text-violet-700 hover:text-violet-900 dark:text-violet-300 dark:hover:text-violet-100">← Home</button>
        <h2 className="text-xl font-semibold">Search inside runs</h2>
        <p className="mt-0.5 text-sm text-neutral-500">
          Tools, models, signals, approvals and outcomes, from each run's verified record; and commands, files,
          addresses and inputs the edges kept, each checked here against the run's signed record before it is shown.
        </p>
        <input autoFocus value={query} onChange={(e) => setQuery(e.target.value)} data-testid="find-input"
               placeholder="git push, ~/.ssh, weather.get, denied, Refused by policy…" aria-label="Search inside runs"
               className="mt-3 w-full rounded-md border border-neutral-300 bg-white px-3 py-2 text-sm dark:border-neutral-700 dark:bg-neutral-900" />
        <p className="mt-1.5 text-xs text-neutral-500" data-testid="find-summary">
          {wanted.length < 2 ? "Type two characters or more."
            : `${total} found in ${found.length} run${found.length === 1 ? "" : "s"}${searching ? ", still searching what was kept…" : ""}`}
          {dropped > 0 && ` ${dropped} kept match${dropped === 1 ? "" : "es"} left out: not what the run's signed record commits to.`}
          {(left.checking > 0 || left.failed > 0) && ` ${left.checking} run(s) still being checked and ${left.failed} that did not verify are not searched.`}
        </p>
        <ol className="mt-4 space-y-3" data-testid="find-results">
          {found.map((f) => (
            <li key={f.run} className="rounded-lg border border-neutral-200 bg-white p-3 shadow-sm dark:border-neutral-800 dark:bg-neutral-900"
                data-testid="find-run" data-run={f.run}>
              <button type="button" onClick={() => onOpen(f.run, null)} className="text-left text-sm font-semibold hover:underline">
                {f.title}</button>
              <ul className="mt-1.5 space-y-1">
                {alike(f.hits).slice(0, 12).map(({ hit: h, times }, i) => (
                  <li key={i} className="flex items-baseline gap-2 text-sm" data-testid="find-hit" data-kind={h.kind}>
                    <span className="w-32 shrink-0 whitespace-nowrap text-xs text-neutral-500">{h.where ?? WORD[h.kind]}</span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={h.text}>
                      <Marked text={h.text} wanted={wanted} /></span>
                    {times > 1 && <span className="shrink-0 rounded bg-violet-100 px-1.5 text-xs font-semibold text-violet-800 dark:bg-violet-950 dark:text-violet-300"
                                        data-testid="find-times" title={`${times} times in this run; the first opens`}>×{times}</span>}
                    {h.step && (
                      <button type="button" onClick={() => onOpen(f.run, h.step)} data-testid="find-open"
                              className="shrink-0 text-xs text-violet-700 hover:underline dark:text-violet-300">open step</button>
                    )}
                  </li>
                ))}
                {alike(f.hits).length > 12 && (
                  <li className="text-xs text-neutral-500">and {alike(f.hits).length - 12} more</li>)}
              </ul>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

/** *hits* with the same kind, place and text once each, counted (the first kept). */
export function alike(hits: readonly Fact[]): { hit: Fact; times: number }[] {
  const out = new Map<string, { hit: Fact; times: number }>();
  for (const hit of hits) {
    const key = `${hit.kind}\u0000${hit.where ?? ""}\u0000${hit.text}`;
    const known = out.get(key);
    if (known) known.times += 1;
    else out.set(key, { hit, times: 1 });
  }
  return [...out.values()];
}

/** *text* with each place it holds *wanted* marked. */
function Marked({ text, wanted }: { text: string; wanted: string }) {
  const at = text.toLowerCase().indexOf(wanted.toLowerCase());
  if (at < 0 || !wanted) return <>{text}</>;
  const start = Math.max(0, at - 40);
  return (
    <>
      {start > 0 ? "…" : ""}{text.slice(start, at)}
      <mark className="rounded bg-amber-200 px-0.5 dark:bg-amber-700/60">{text.slice(at, at + wanted.length)}</mark>
      {text.slice(at + wanted.length)}
    </>
  );
}
