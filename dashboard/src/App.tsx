import { useEffect, useState } from "react";
import type { RunData } from "./model";
import { RunView } from "./RunView";

interface Summary {
  name: string;
  finished: boolean;
  outcome: string | null;
  edges: string[];
}

/** Served by `agentrust dashboard`, or opened from disk with no service. */
const SERVED = location.protocol === "http:" || location.protocol === "https:";

export function App() {
  const [runs, setRuns] = useState<Summary[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [opened, setOpened] = useState<RunData | null>(null);
  // Each file opened is a new run: its view starts over at "Verifying", so the
  // last run's status is never shown for it.
  const [openCount, setOpenCount] = useState(0);
  const [problem, setProblem] = useState<string | null>(null);
  const live = useLiveRun(opened ? null : selected);

  useEffect(() => {
    if (!SERVED) return;
    const source = new EventSource("api/events");
    source.addEventListener("runs", (e) => setRuns(JSON.parse((e as MessageEvent).data)));
    return () => source.close();
  }, []);

  async function open(file: File) {
    try {
      const bundle = JSON.parse(await file.text());
      if (typeof bundle !== "object" || bundle === null || !Array.isArray(bundle.blocks)) {
        throw new Error("not a run bundle: it has no blocks list");
      }
      setOpened({ name: file.name, finished: true, contract: bundle.contract, blocks: bundle.blocks,
                  report: bundle.report ?? null });
      setOpenCount((n) => n + 1);
      setProblem(null);
    } catch (e) {
      setProblem(`${file.name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  const run = opened ?? live;
  return (
    <div
      className="flex h-screen"
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault();
        const file = e.dataTransfer.files[0];
        if (file) void open(file);
      }}
    >
      <aside className="flex w-72 shrink-0 flex-col border-r border-neutral-200 dark:border-neutral-800">
        <header className="border-b border-neutral-200 p-3 dark:border-neutral-800">
          <h1 className="text-sm font-semibold">AgenTrust runs</h1>
          <label className="mt-2 block cursor-pointer rounded border border-neutral-300 px-2 py-1 text-center text-xs hover:bg-neutral-100 dark:border-neutral-700 dark:hover:bg-neutral-900">
            Open a bundle file
            <input
              type="file"
              accept=".json,application/json"
              className="hidden"
              data-testid="open-bundle"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void open(file);
                e.target.value = "";
              }}
            />
          </label>
          {problem && <p className="mt-2 text-xs text-red-700 dark:text-red-400">{problem}</p>}
        </header>
        <nav className="flex-1 overflow-y-auto" aria-label="Runs">
          {!SERVED && <p className="p-3 text-xs text-neutral-500">Opened from disk: open or drop a bundle.json.</p>}
          {SERVED && runs?.length === 0 && <p className="p-3 text-xs text-neutral-500">No runs yet.</p>}
          {runs?.map((r) => (
            <button
              key={r.name}
              onClick={() => {
                setOpened(null);
                setSelected(r.name);
              }}
              className={`block w-full border-b border-neutral-100 px-3 py-2 text-left text-xs dark:border-neutral-900 ${
                !opened && selected === r.name ? "bg-neutral-100 dark:bg-neutral-900" : ""
              }`}
            >
              <div className="font-mono">{r.name}</div>
              <div className="text-neutral-500">
                {r.finished ? `ended: ${r.outcome ?? "no run_end"}` : "live"} · {r.edges.join(", ")}
              </div>
            </button>
          ))}
        </nav>
      </aside>
      <main className="min-w-0 flex-1">
        {run ? (
          <RunView key={opened ? `file:${openCount}` : `run:${selected}`} run={run} />
        ) : (
          <p className="p-6 text-sm text-neutral-500">
            Choose a run, or open a bundle.json. Every run is verified here, in this browser.
          </p>
        )}
      </main>
    </div>
  );
}

/** A run from the service, kept current: a snapshot, new blocks, then its bundle. */
function useLiveRun(name: string | null): RunData | null {
  const [run, setRun] = useState<RunData | null>(null);
  useEffect(() => {
    setRun(null);
    if (!name) return;
    const source = new EventSource(`api/runs/${encodeURIComponent(name)}/events`);
    source.addEventListener("run", (e) => setRun(JSON.parse((e as MessageEvent).data)));
    source.addEventListener("blocks", (e) => {
      const blocks = JSON.parse((e as MessageEvent).data) as unknown[];
      setRun((r) => (r ? { ...r, blocks: [...r.blocks, ...blocks] } : r));
    });
    source.addEventListener("finished", (e) => {
      setRun(JSON.parse((e as MessageEvent).data));
      source.close();
    });
    return () => source.close();
  }, [name]);
  return run;
}
