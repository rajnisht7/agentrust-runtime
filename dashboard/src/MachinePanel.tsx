// What a watched agent did on this machine, in one place: the programs it ran
// (a tree, with their arguments), the files it used (by place), and where it
// connected (machine.ts). A target's text shows when kept content matched its
// signed commitment; otherwise the commitment itself.

import { createContext, useContext, useEffect, useState } from "react";
import { FOLDED, type Entry, type Group, type MachineView, type Process } from "./machine";
import { hostOfTarget, type Item } from "./rules";

// "Add to controls" for an entry, when the page may change the rules.
const MakeRule = createContext<((items: readonly Item[]) => void) | null>(null);

/** An entry as what a rule could be made of: a program, a host, or a file. */
export function entryItem(entry: Entry, command: string | null = null): Item | null {
  if (entry.text === null) return null;
  if (entry.op === "exec") return { kind: "program", path: entry.text, command };
  if (entry.op === "connect" || entry.op === "send") {
    const host = hostOfTarget(entry.text);
    return host ? { kind: "host", host } : null;
  }
  return { kind: "file", path: entry.text };
}

/** What the watch did with a held call. */
export function heldWords(held: Entry["held"]): string | null {
  if (!held) return null;
  const who = held.by === "timeout" ? "no answer in time" : held.by === "controls" ? "by the watch itself"
    : held.by === "local-user" ? "by you" : `by ${held.by}`;
  const rule = held.rule !== undefined ? `, rule ${held.rule}` : "";
  return `${held.decision === "allowed" ? "allowed" : "refused (it did not happen)"}: ${who}${rule}`;
}

function Held({ held }: { held: Entry["held"] }) {
  const said = heldWords(held);
  if (!said) return null;
  return <span data-testid="machine-held"
               className={`ml-1 whitespace-nowrap rounded px-1 text-[10px] ${held?.decision === "allowed"
                 ? "bg-amber-100 text-amber-900 dark:bg-amber-900 dark:text-amber-100"
                 : "bg-rose-100 text-rose-900 dark:bg-rose-900 dark:text-rose-100"}`}>{said}</span>;
}

function RuleButton({ item }: { item: Item | null }) {
  const make = useContext(MakeRule);
  if (!make || !item) return null;
  return (
    <button onClick={() => make([item])} data-testid="machine-rule"
      title="Make a rule of this for the agent's next runs (controls.md)"
      className="ml-1 shrink-0 rounded border border-neutral-300 px-1 text-[10px] dark:border-neutral-700">
      + rule</button>);
}

const PLACE_WORD: Record<string, string> = {
  work: "the work folder", agent: "the agent's own files", private: "private places",
  home: "elsewhere in the home", temp: "temporary places", system: "the system",
  device: "devices and /proc", other: "elsewhere", internet: "the internet",
  controls: "the run's controls (its rules, the requester's key, its answers)",
  local: "this machine", dns: "name servers", edge: "the run's own edges",
};
const FLAG_WORD: Record<string, string> = {
  private_read: "private read", outside_change: "change outside the work folder",
  network_out: "on the internet",
  controls_tampered: "a change to the run's controls",
  protected_refused: "a protected place (a key, a browser profile), refused",
  honeytoken_used: "a honeytoken's decoy file read",
  leak_suspected: "sent to the internet after a private read",
  restriction_allowed: "broke a rule, and was allowed",
  unapproved_program: "no approved action asked for this",
  program_unlinked: "no action's command matches (one could not be read)",
};

function Name({ text, commitment }: { text: string | null; commitment: string }) {
  return text !== null
    ? <span className="break-all font-mono" title="kept, matches record">{text}</span>
    : <span className="break-all font-mono text-neutral-400" title="not kept: the commitment">
        {commitment.slice(0, 24)}…</span>;
}

function Flags({ flags }: { flags: string[] }) {
  return <>{flags.map((f) => (
    <span key={f} data-testid="machine-flag"
          className="ml-2 rounded bg-amber-100 px-1 text-[10px] text-amber-800 dark:bg-amber-900 dark:text-amber-200">
      {FLAG_WORD[f] ?? f}</span>))}</>;
}

function Row({ entry }: { entry: Entry }) {
  return (
    <li className="flex items-baseline gap-2 py-0.5" data-testid="machine-entry">
      <span className="w-14 shrink-0 text-neutral-500">{entry.op}</span>
      <span className="min-w-0 flex-1">
        <Name text={entry.text} commitment={entry.target} />
        {entry.op === "rename" && entry.to !== undefined && (
          <> → <Name text={entry.toText ?? null} commitment={entry.to} />
            <span className="text-neutral-500"> ({PLACE_WORD[entry.toPlace ?? ""] ?? entry.toPlace})</span></>)}
        <Flags flags={entry.flags} />
        <Held held={entry.held} />
      </span>
      {entry.count > 1 && <span className="shrink-0 text-neutral-500">×{entry.count}</span>}
      <RuleButton item={entryItem(entry)} />
    </li>
  );
}

function Places({ groups, testId }: { groups: Group[]; testId: string }) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  if (!groups.length) return <p className="text-neutral-500" data-testid={testId}>none</p>;
  return (
    <div data-testid={testId}>
      {groups.map((g) => {
        const folded = FOLDED.has(g.place) && !open.has(g.place);
        return (
          <section key={g.place} className="mb-2" data-testid="machine-place" data-place={g.place}>
            <button className="font-semibold" onClick={() => setOpen((o) => {
              const next = new Set(o);
              if (next.has(g.place)) next.delete(g.place); else next.add(g.place);
              return next;
            })}>
              {FOLDED.has(g.place) ? (folded ? "▸ " : "▾ ") : ""}{PLACE_WORD[g.place] ?? g.place}
              <span className="font-normal text-neutral-500"> · {g.entries.length} target{g.entries.length === 1 ? "" : "s"}, {g.calls} call{g.calls === 1 ? "" : "s"}</span>
            </button>
            {!folded && <ul className="ml-3">{g.entries.map((e, i) => <Row key={i} entry={e} />)}</ul>}
          </section>
        );
      })}
    </div>
  );
}

/** A program's arguments: a line of them, the rest on a click. */
function Args({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const long = text.length > ARGS_SHOWN;
  return (
    <span className="break-all font-mono text-neutral-500" title={long ? text : undefined}
          data-testid="machine-args">
      {" "}{open || !long ? text : `${text.slice(0, ARGS_SHOWN)}…`}
      {long && (
        <button className="ml-1 text-sky-700 dark:text-sky-400" onClick={() => setOpen(!open)}>
          {open ? "less" : `all ${text.length} characters`}</button>)}
    </span>
  );
}

/** How much of a program's arguments shows before a click. */
const ARGS_SHOWN = 160;

function Tree({ view, number }: { view: MachineView; number: number }) {
  const p = view.processes.find((q) => q.number === number) as Process;
  return (
    <li data-testid="machine-process">
      <span className="text-neutral-500">#{p.number}</span>{" "}
      {p.runs.length
        ? p.runs.map((r, i) => (
            <span key={i} className="mr-2">
              <Name text={r.text} commitment={r.target} />
              <Held held={r.held} />
              {r.argv && r.argv.length > 1 && <Args text={r.argv.slice(1).join(" ")} />}
              <RuleButton item={entryItem(r, p.ranFor.find((f) => f.text !== null)?.text ?? null)} />
            </span>))
        : <span className="text-neutral-500">(started by a fork; ran nothing new)</span>}
      {p.toolRun && (
        <span className="ml-1 rounded bg-sky-100 px-1 text-[10px] text-sky-800 dark:bg-sky-900 dark:text-sky-200"
              data-testid="machine-tool-run">tool run</span>)}
      {p.ranFor.map((r) => (
        <span key={r.tool} className="ml-2 text-neutral-500" data-testid="machine-ran-for">
          ran for {r.tool}{r.text !== null && <>: <span className="font-mono">{r.text}</span></>}</span>))}
      <Flags flags={p.flags} />
      {p.children.length > 0 && (
        <ul className="ml-4 border-l border-neutral-200 pl-2 dark:border-neutral-800">
          {p.children.map((c) => <Tree key={c} view={view} number={c} />)}
        </ul>)}
    </li>
  );
}

export function MachinePanel({ view, onClose, onRule }: {
  view: MachineView; onClose: () => void;
  /** Open "Add to controls" with these items; none: the page may not change the rules. */
  onRule?: (items: readonly Item[]) => void;
}) {
  const [tab, setTab] = useState<"programs" | "files" | "network">("programs");
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  const programs = view.processes.filter((p) => p.runs.length).length;
  const tabs = [["programs", `Programs (${programs})`],
                ["files", `Files (${view.files.reduce((n, g) => n + g.entries.length, 0)})`],
                ["network", `Network (${view.network.reduce((n, g) => n + g.entries.length, 0)})`]] as const;
  return (
    <MakeRule.Provider value={onRule ?? null}>
    <div className="fixed inset-0 z-[2000] flex items-center justify-center bg-black/40" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="What the agent did on this machine"
           data-testid="machine-panel"
           className="flex h-[85vh] w-[min(1100px,95vw)] flex-col rounded bg-white text-xs shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between border-b border-neutral-200 px-4 py-2 dark:border-neutral-800">
          <div>
            <h3 className="text-sm font-semibold">On this machine</h3>
            <p className="text-neutral-500" data-testid="machine-watched">
              {view.watched
                ? <>watched ({view.watched.mechanism}) from{" "}
                    <Name text={view.watched.areaText} commitment={view.watched.area} />: {view.calls} calls recorded</>
                : "activity recorded, though run_start does not name a watch"}
            </p>
          </div>
          <button onClick={onClose} className="rounded px-2 py-1 hover:bg-neutral-100 dark:hover:bg-neutral-800"
                  data-testid="machine-close" aria-label="Close">✕</button>
        </div>
        <div className="flex gap-1 border-b border-neutral-200 px-4 pt-2 dark:border-neutral-800">
          {tabs.map(([name, label]) => (
            <button key={name} onClick={() => setTab(name)} data-testid={`machine-tab-${name}`}
                    aria-current={tab === name || undefined}
                    className={`rounded-t px-2 py-1 ${tab === name ? "bg-neutral-100 font-semibold dark:bg-neutral-800" : ""}`}>
              {label}</button>))}
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          {tab === "programs" && (view.roots.length
            ? <ul data-testid="machine-programs">{view.roots.map((r) => <Tree key={r} view={view} number={r} />)}</ul>
            : <p className="text-neutral-500">none</p>)}
          {tab === "files" && <Places groups={view.files} testId="machine-files" />}
          {tab === "network" && <Places groups={view.network} testId="machine-network" />}
        </div>
      </div>
    </div>
    </MakeRule.Provider>
  );
}
