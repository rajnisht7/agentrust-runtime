import { useRef, useState } from "react";

import { NOTABLE_PLACES, type Evidence, type EvidenceItem, type RunAction } from "./actionEvidence";
import { useDismiss } from "./dismiss";

const KIND_WORD: Record<EvidenceItem["kind"], string> = {
  instructions: "Instructions", task: "Task", message: "Message", reply: "Model", tool_result: "Tool result",
  machine: "Machine",
};

function Item({ item, chosen, onGo }: { item: EvidenceItem; chosen: boolean; onGo: (digest: string) => void }) {
  const [open, setOpen] = useState(false);
  const more = item.text.length > 240 || item.details.length > 0;
  return (
    <li data-testid="evidence-item" data-kind={item.kind} data-fresh={item.fresh || undefined}
        className={`rounded-lg border px-3 py-2 ${chosen ? "border-violet-500 bg-violet-50 dark:bg-violet-950/40"
          : item.origins.length ? "border-violet-300 dark:border-violet-800" : "border-neutral-200 dark:border-neutral-800"}`}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-[11px] font-semibold uppercase tracking-wide text-neutral-500">{KIND_WORD[item.kind]}</span>
        <span className="min-w-0 flex-1 font-medium [overflow-wrap:anywhere]">{item.title}</span>
        {item.fresh && item.kind !== "machine" && (
          <span className="rounded bg-sky-100 px-1.5 text-[11px] text-sky-900 dark:bg-sky-950 dark:text-sky-200"
                data-testid="evidence-fresh" title="It came into the model's input since its previous call">new for this decision</span>)}
        {item.error && <span className="rounded bg-red-100 px-1.5 text-[11px] text-red-800 dark:bg-red-950 dark:text-red-200">the tool said it failed</span>}
      </div>
      {item.source && <p className="mt-0.5 text-xs text-neutral-500 [overflow-wrap:anywhere]">from {item.source}
        {item.times && item.times > 1 ? ` · ${item.times} times` : ""}</p>}
      {item.origins.map((v) => (
        <p key={v} className="mt-1 text-xs text-violet-800 dark:text-violet-300" data-testid="evidence-origin"
           title="This value of the action's input appears here first, character for character">
          came from here: <code className="break-all">{v.length > 120 ? `${v.slice(0, 120)}…` : v}</code></p>))}
      {item.text && (
        <pre className={`mt-1 whitespace-pre-wrap break-words font-mono text-xs text-neutral-700 dark:text-neutral-300 ${open ? "" : "max-h-24 overflow-hidden"}`}
             data-testid="evidence-text">{open ? item.text : item.text.slice(0, 240) + (item.text.length > 240 ? "…" : "")}</pre>)}
      {open && item.details.length > 0 && (
        <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 text-xs" data-testid="evidence-details">
          {item.details.map((d) => (
            <div key={d.label} className="contents"><dt className="text-neutral-500">{d.label}</dt>
              <dd className="break-all font-mono">{d.value}</dd></div>))}
        </dl>)}
      <div className="mt-1 flex gap-3 text-xs">
        {item.block && (
          <button type="button" onClick={() => onGo(item.block as string)} data-testid="evidence-go"
                  className="text-violet-700 underline decoration-dotted dark:text-violet-300">Show its step</button>)}
        {more && (
          <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} data-testid="evidence-more"
                  className="text-violet-700 underline decoration-dotted dark:text-violet-300">
            {open ? "Show less" : "View more detail"}</button>)}
      </div>
    </li>
  );
}

/** Each routine place, said of one call and of several. */
const PLACE_WORD: Record<string, [string, string]> = {
  system: ["system file", "system files"], device: ["device or /proc entry", "devices or /proc entries"],
  agent: ["of the agent's own files", "of the agent's own files"], temp: ["temporary file", "temporary files"],
  edge: ["call to the run's own edges", "calls to the run's own edges"], dns: ["name lookup", "name lookups"],
};

/** Worth a look: a call in a notable place, or any program run, wherever it lives. */
const notableCall = (i: EvidenceItem): boolean => NOTABLE_PLACES.has(i.place ?? "") || i.title.startsWith("exec ");

/** What the watch saw: the calls worth a look listed, the routine ones counted
 * (and listed on asking). */
function Machine({ items, chosen, onGo }: { items: EvidenceItem[]; chosen: string | null; onGo: (d: string) => void }) {
  const [all, setAll] = useState(false);
  const notable = items.filter(notableCall);
  const routine = items.filter((i) => !notableCall(i));
  const counts = new Map<string, number>();
  for (const i of routine) counts.set(i.place ?? "", (counts.get(i.place ?? "") ?? 0) + 1);
  const shown = all ? items : notable;
  return (
    <>
      <h3 className="mb-2 mt-4 text-xs font-semibold text-neutral-500" data-testid="evidence-machine">
        On the machine since the model's previous call: what happened, not necessarily what the model read</h3>
      {shown.length === 0 && <p className="text-xs text-neutral-500">Nothing outside routine places.</p>}
      <ol className="space-y-2">
        {shown.map((i) => <Item key={i.key} item={i} chosen={chosen === i.block} onGo={onGo} />)}
      </ol>
      {routine.length > 0 && (
        <p className="mt-2 text-xs text-neutral-500" data-testid="evidence-routine">
          {all ? "Including " : "Also "}
          {[...counts].map(([place, n]) => `${n} ${PLACE_WORD[place]?.[n === 1 ? 0 : 1] ?? place}`).join(", ")}
          {" "}(routine for any program).{" "}
          <button type="button" onClick={() => setAll((a) => !a)} data-testid="evidence-routine-toggle"
                  className="text-violet-700 underline decoration-dotted dark:text-violet-300">
            {all ? "Hide them" : "Show them"}</button>
        </p>)}
    </>
  );
}

/** The evidence for one action, in the order the agent worked, first on top. */
export function EvidencePanel({ evidence, chosen, onGo, onClose, reading = false, actions, onPick, onBack }: {
  /** The action's evidence; null: the list of the run's actions to choose from. */
  evidence: Evidence | null;
  /** The run's actions (the run page's Evidence button), and choosing one. */
  actions?: readonly RunAction[];
  onPick?: (action: RunAction) => void;
  /** Back to the list of actions, when the panel was opened on it. */
  onBack?: () => void;
  /** The run's kept content is still being read and checked. */
  reading?: boolean;
  /** The block shown now, to mark the item at it. */
  chosen: string | null;
  onGo: (digest: string) => void;
  onClose: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  useDismiss(true, onClose, box);
  if (evidence === null) {
    return (
      <aside ref={box} role="dialog" aria-label="Evidence" data-testid="evidence"
             className="fixed bottom-0 right-0 top-0 z-40 flex w-[min(30rem,100vw)] flex-col border-l border-neutral-200 bg-white text-sm shadow-2xl dark:border-neutral-800 dark:bg-neutral-950">
        <header className="border-b border-neutral-200 p-4 dark:border-neutral-800">
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold">Evidence</h2>
            <button type="button" onClick={onClose} className="ml-auto text-neutral-500 hover:text-neutral-900" aria-label="Close">✕</button>
          </div>
          <p className="mt-2 text-xs text-neutral-600 dark:text-neutral-400">
            Each action the model asked for in this run, in order. Choose one to see what was in front of the model when it
            asked for it.</p>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          {(actions ?? []).length === 0
            ? <p className="text-xs text-neutral-500" data-testid="evidence-no-actions">The model asked for no action in this run.</p>
            : (
              <ol className="space-y-2" data-testid="evidence-actions">
                {(actions ?? []).map((a, i) => (
                  <li key={`${a.digest}:${a.index}`}>
                    <button type="button" onClick={() => onPick?.(a)} data-testid="evidence-action-pick"
                            className="w-full rounded-lg border border-neutral-200 px-3 py-2 text-left hover:border-violet-400 hover:bg-violet-50 dark:border-neutral-800 dark:hover:bg-violet-950/40">
                      <span className="mr-2 text-xs tabular-nums text-neutral-500">{i + 1}.</span>
                      <span className="font-medium">{a.tool}</span>
                      {a.input !== null && (
                        <span className="mt-0.5 block font-mono text-xs text-neutral-600 [overflow-wrap:anywhere] dark:text-neutral-400">
                          {a.input.length > 160 ? `${a.input.slice(0, 160)}…` : a.input}</span>)}
                    </button>
                  </li>))}
              </ol>)}
        </div>
      </aside>
    );
  }
  const fresh = evidence.items.filter((i) => i.fresh).length;
  return (
    <aside ref={box} role="dialog" aria-label="Evidence" data-testid="evidence"
           className="fixed bottom-0 right-0 top-0 z-40 flex w-[min(30rem,100vw)] flex-col border-l border-neutral-200 bg-white text-sm shadow-2xl dark:border-neutral-800 dark:bg-neutral-950">
      <header className="border-b border-neutral-200 p-4 dark:border-neutral-800">
        <div className="flex items-center gap-2">
          {onBack && (
            <button type="button" onClick={onBack} data-testid="evidence-back"
                    className="text-xs text-violet-700 hover:text-violet-900 dark:text-violet-300">← All actions</button>)}
          <h2 className="text-base font-semibold">Evidence</h2>
          <button type="button" onClick={onClose} className="ml-auto text-neutral-500 hover:text-neutral-900" aria-label="Close">✕</button>
        </div>
        <p className="mt-1 font-mono text-xs [overflow-wrap:anywhere]" data-testid="evidence-action">
          {evidence.tool}{evidence.input !== null ? `(${evidence.input.length > 160 ? `${evidence.input.slice(0, 160)}…` : evidence.input})` : ""}</p>
        <p className="mt-2 text-xs text-neutral-600 dark:text-neutral-400">
          What was in front of the model when it asked for this, from the run's signed record and the content it kept
          (each checked here), in the order the agent worked. It shows what the model had, not why it decided: nothing
          outside a model can see that.</p>
        <button type="button" onClick={() => onGo(evidence.model)} data-testid="evidence-model"
                className="mt-1 text-xs text-violet-700 underline decoration-dotted dark:text-violet-300">
          Show the model call that asked for it</button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        {reading ? <p className="text-xs text-neutral-500" data-testid="evidence-reading">Reading and checking what the run kept…</p>
          : evidence.notes.map((n) => (
          <p key={n} className="mb-2 rounded bg-amber-50 p-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-200"
             data-testid="evidence-note">{n}</p>))}
        {!reading && evidence.items.length > 0 && (
          <>
            <h3 className="mb-2 text-xs font-semibold text-neutral-500" data-testid="evidence-count">
              In the model's input: {evidence.items.length} item{evidence.items.length === 1 ? "" : "s"}
              {fresh ? `, ${fresh} new for this decision` : ""}</h3>
            <ol className="space-y-2">
              {evidence.items.map((i) => <Item key={i.key} item={i} chosen={chosen === i.block} onGo={onGo} />)}
            </ol>
          </>)}
        {evidence.machine.length > 0 && <Machine items={evidence.machine} chosen={chosen} onGo={onGo} />}
      </div>
    </aside>
  );
}
