import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { ACTION_TONE, askActions, askHeading, askKind, type Ask, type AskKind, type Ways } from "./asks";
import { AGENT_SEP, agentColour } from "./Graph";
import {
  categoryOf, isProblem, listItems, outcomeOf, shows, sinceStart, took, turnsOf, unitsOf,
  type Category, type Filter, type Item, type Tie, type Turn,
} from "./list";
import { describe, failedBlock, type Analysis, type Node } from "./model";
import { plainGroups } from "./signals";
import { foldRepeats } from "./repeats";
import { useDismiss } from "./dismiss";

const NO_ASKS: readonly Ask[] = [];
/** A step that failed or ended badly, as the graph marks it. */
const failedNode = (n: Node) => failedBlock(n.block);
const NO_WAYS: readonly Ways[] = [];
const NO_FADE: ReadonlySet<string> = new Set();
/** Above this many turns, the list opens with the older quiet ones folded. */
const FOLD_ABOVE = 12;

/** The run as a list, top to bottom, turn by turn: everything the graph shows,
 * and everything that can be done there (choosing a step, answering what waits
 * for a person, following what links to what), read in order instead of lanes. */
export function RunList({ analysis, selected, highlight, onSelect, onHover, asks = NO_ASKS, busy, onAnswer,
                          ways = NO_WAYS, textOf, follow = false, corner, faded = NO_FADE, runActions,
                          marked = NO_FADE }: {
  analysis: Analysis;
  /** What-if: the steps rules being tried would have refused. */
  marked?: ReadonlySet<string>;
  /** Replaying: the steps that have not happened yet, drawn faint. */
  faded?: ReadonlySet<string>;
  selected: string | null;
  /** Bring out the steps with incidents and fade the rest. */
  highlight: boolean;
  onSelect: (key: string) => void;
  onHover?: (digest: string | null, x: number, y: number) => void;
  asks?: readonly Ask[];
  busy?: ReadonlySet<string>;
  onAnswer?: (ask: Ask, allow: boolean, explore?: boolean, restore?: boolean) => void;
  /** Shown under each waiting card: what ends or re-runs the whole run. */
  runActions?: ReactNode;
  ways?: readonly Ways[];
  /** A step's words, when the view says it better than its kind. */
  textOf?: (node: Node) => string;
  /** A live run: keep to its latest steps while the reader is there. */
  follow?: boolean;
  /** Shown beside the list's key: the switch back to the graph. */
  corner?: ReactNode;
}) {
  // A live run has no run_end yet: that is not a problem, it is still running.
  const items = useMemo(() => listItems(analysis.nodes, analysis.links, Boolean(analysis.open) && !follow, asks, ways),
                        [analysis, asks, ways, follow]);
  const turns = useMemo(() => turnsOf(items, failedNode), [items]);
  const blocks = useMemo(() => analysis.nodes.map((n) => n.block), [analysis]);
  const byDigest = useMemo(() => new Map(analysis.nodes.map((n) => [n.digest, n])), [analysis]);
  const agents = useMemo(() => [...new Set(analysis.lanes.filter((l) => l.includes(AGENT_SEP))
    .map((l) => l.split(AGENT_SEP)[0] as string))], [analysis]);
  const runStart = useMemo(() => {
    let first = Infinity;
    for (const n of analysis.nodes) {
      const at = n.block.t?.observed_at;
      if (!n.missing && typeof at === "number" && at < first) first = at;
    }
    return Number.isFinite(first) ? first : null;
  }, [analysis]);
  const textFor = useCallback((n: Node) => (textOf ? textOf(n) : describe(n.block, blocks)), [textOf, blocks]);
  const nameOf = useCallback((digest: string) => stepName(byDigest.get(digest)), [byDigest]);

  // ── What is shown ─────────────────────────────────────────────────────────
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const rowText = useCallback((item: Item): string => {
    switch (item.type) {
      case "block": {
        const n = item.node;
        if (n.missing) return "missing block";
        const tool = typeof n.block.body?.tool === "string" ? n.block.body.tool : "";
        return `${n.block.edge} ${n.block.kind.replaceAll("_", " ")} ${tool} ${textFor(n)} ${outcomeOf(n)?.text ?? ""} `
          + n.reasons.map((r) => r.name).join(" ");
      }
      case "ask": return `approve ${item.ask.tool} ${item.ask.agent ?? ""}`;
      case "ways": return `choose a way ${item.ways.paths.map((p) => p.title).join(" ")}`;
      case "never": return `never run ${item.text}`;
      case "gap": return `hole ${item.label}`;
      case "open-end": return "no run_end";
      default: return "";
    }
  }, [textFor]);
  const visible = useMemo(() => turns.map((t) => ({
    turn: t,
    items: t.items.filter((i) => shows(i, filter, query, rowText(i), failedNode)),
  })).filter((v) => v.items.length > 0 || (filter === "all" && !query.trim())), [turns, filter, query, rowText]);
  const counts = useMemo(() => {
    const c: Record<Filter, number> = { all: 0, problems: 0, signals: 0, waiting: 0, model: 0, tool: 0, approval: 0, handoff: 0, machine: 0 };
    for (const i of items) {
      for (const f of Object.keys(c) as Filter[]) if (f !== "all" && shows(i, f, "", "", failedNode)) c[f] += 1;
      if (i.type === "block" && !i.node.missing) c.all += 1;
    }
    return c;
  }, [items]);

  // ── Folding ───────────────────────────────────────────────────────────────
  const [folded, setFolded] = useState<ReadonlySet<string>>(() => {
    if (turns.length <= FOLD_ABOVE) return new Set();
    const keep = new Set(turns.slice(-3).map((t) => t.key));
    return new Set(turns.filter((t) => !keep.has(t.key) && !t.counts.problems && !t.counts.waiting).map((t) => t.key));
  });
  const turnOf = useMemo(() => {
    const m = new Map<string, string>();
    for (const t of turns) for (const i of t.items) m.set(i.type === "never" ? i.of : i.key, t.key);
    return m;
  }, [turns]);
  const unfold = useCallback((key: string) => {
    const turn = turnOf.get(key);
    if (turn) setFolded((f) => (f.has(turn) ? new Set([...f].filter((k) => k !== turn)) : f));
  }, [turnOf]);
  const toggle = (key: string) => setFolded((f) => {
    const next = new Set(f);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });
  const searching = filter !== "all" || Boolean(query.trim());
  // The watch's batches, folded into one line per run of them, open on a click.
  const [opened, setOpened] = useState<ReadonlySet<string>>(new Set());
  // Turns that come again and again alike (three times or more in a row), as one
  // card until opened; never while searching or while the run is live, never a
  // turn with anything to look at.
  const turnSig = useCallback((v: { turn: Turn; items: Item[] }): string | null => {
    const c = v.turn.counts;
    if (c.problems || c.signals || c.waiting || !v.items.length) return null;
    const parts: string[] = [];
    for (const i of v.items) {
      if (i.type !== "block" || i.node.missing) return null;
      parts.push(`${i.node.block.edge}\u0000${textFor(i.node)}`);
    }
    return parts.join("\u0001");
  }, [textFor]);
  const segments = useMemo(() => (searching || analysis.open ? visible.map((one) => ({ one }))
    : foldRepeats(visible, turnSig, { maxPeriod: 4, min: 3 })), [visible, searching, turnSig, analysis.open]);
  const [alike, setAlike] = useState<ReadonlySet<string>>(new Set());

  // ── Moving around ─────────────────────────────────────────────────────────
  const box = useRef<HTMLDivElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const [flash, setFlash] = useState<string | null>(null);
  const [pointedAt, setPointedAt] = useState<string | null>(null);
  const reveal = useCallback((key: string, where: ScrollLogicalPosition = "nearest") => {
    unfold(key);
    requestAnimationFrame(() => box.current?.querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"]`)
      ?.scrollIntoView({ block: where }));
  }, [unfold]);
  const jump = useCallback((key: string) => {
    onSelect(key);
    reveal(key, "center");
    setFlash(key);
    window.setTimeout(() => setFlash((f) => (f === key ? null : f)), 1200);
  }, [onSelect, reveal]);
  // The steps a reader moves through with the keys, in order, as shown.
  const order = useMemo(() => segments
    .flatMap((s) => ("one" in s ? [s.one] : alike.has(s.repeat[0]?.[0]?.turn.key ?? "") ? s.repeat.flat() : []))
    .flatMap((v) => (folded.has(v.turn.key) && !searching ? [] : v.items))
    .flatMap((i) => (i.type === "block" && !i.node.missing) || i.type === "ask" || i.type === "ways" ? [i.key] : []),
  [segments, alike, folded, searching]);
  const problems = useMemo(() => items.filter((i) => isProblem(i, failedNode)).map((i) => i.key), [items]);
  const nextProblem = () => {
    if (!problems.length) return;
    const at = selected ? items.findIndex((i) => i.key === selected) : -1;
    const next = items.findIndex((i, k) => k > at && problems.includes(i.key));
    const key = next >= 0 ? (items[next] as Item).key : (problems[0] as string);
    if (key.startsWith("sha256:")) jump(key);
    else {
      reveal(key, "center");
      setFlash(key);
    }
  };
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.target instanceof HTMLInputElement) return;
    const at = selected ? order.indexOf(selected) : -1;
    const go = (k: number) => {
      const key = order[Math.max(0, Math.min(order.length - 1, k))];
      if (key) {
        e.preventDefault();
        onSelect(key);
        reveal(key);
      }
    };
    if (e.key === "ArrowDown" || e.key === "j") go(at + 1);
    else if (e.key === "ArrowUp" || e.key === "k") go(at < 0 ? 0 : at - 1);
    else if (e.key === "n") {
      e.preventDefault();
      nextProblem();
    } else if (e.key === "/") {
      e.preventDefault();
      search.current?.focus();
    } else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && selected) {
      const turn = turnOf.get(selected);
      if (!turn) return;
      e.preventDefault();
      // Folding takes away the focused step: the list keeps the keys.
      box.current?.focus({ preventScroll: true });
      setFolded((f) => {
        const next = new Set(f);
        if (e.key === "ArrowLeft") next.add(turn); else next.delete(turn);
        return next;
      });
    }
  };

  const turnCard = ({ turn, items: shown }: { turn: Turn; items: Item[] }) => (
      <TurnCard key={turn.key} turn={turn} runStart={runStart} folded={folded.has(turn.key) && !searching}
                onToggle={() => toggle(turn.key)}
                colour={turn.agent ? agentColour(agents.indexOf(turn.agent)) : undefined}>
        {unitsOf(shown, !searching).map((unit) => {
          if (unit.type === "item") return cell(unit.item);
          const open = opened.has(unit.key) || unit.items.some((i) => i.key === selected || i.key === flash);
          return (
            <li key={unit.key} data-key={unit.key}>
              <Rail category="machine">
                <button type="button" data-testid="list-machine" aria-expanded={open}
                        onClick={() => setOpened((o) => {
                          const next = new Set(o);
                          if (next.has(unit.key)) next.delete(unit.key); else next.add(unit.key);
                          return next;
                        })}
                        className="flex w-full items-center gap-2 rounded-md px-3 py-2 text-left hover:bg-neutral-50 dark:hover:bg-neutral-900">
                  <span className="text-xs font-semibold uppercase tracking-wide text-neutral-500">On the machine</span>
                  <span className="text-sm text-neutral-800 dark:text-neutral-200">
                    {unit.items.length} batches · {unit.calls.toLocaleString()} calls</span>
                  <span className="ml-auto text-xs text-neutral-500">{open ? "hide ▴" : "show ▾"}</span>
                </button>
              </Rail>
              {open && <ol className="ml-6 border-l border-dashed border-neutral-300 dark:border-neutral-700">
                {unit.items.map(cell)}</ol>}
            </li>
          );
        })}
      </TurnCard>
  );

  // ── A live run ────────────────────────────────────────────────────────────
  const atEnd = useRef(true);
  const shownSteps = useRef(counts.all);
  const [behind, setBehind] = useState(0);
  const toEnd = () => {
    const el = box.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    atEnd.current = true;
    setBehind(0);
  };
  useLayoutEffect(() => {
    const added = counts.all - shownSteps.current;
    shownSteps.current = counts.all;
    if (!follow) return;
    if (atEnd.current) toEnd();
    else if (added > 0) setBehind((b) => b + added);
  }, [counts.all, follow]);
  // Something new that needs the reader comes into view, wherever they are.
  const seen = useRef<ReadonlySet<string>>(new Set());
  useEffect(() => {
    const waiting = items.filter((i) => i.type === "ask" || i.type === "ways").map((i) => i.key);
    const fresh = waiting.find((k) => !seen.current.has(k));
    seen.current = new Set(waiting);
    if (fresh) reveal(fresh, "center");
  }, [items, reveal]);
  // A step chosen elsewhere (the step list, the incidents) comes into view.
  useEffect(() => {
    if (selected) reveal(selected);
  }, [selected]); // eslint-disable-line react-hooks/exhaustive-deps -- on a new choice only

  // ── Drawing ───────────────────────────────────────────────────────────────
  const ties = (list: Tie[], out: boolean) => list.map((t, k) => (
    <button key={k} type="button" data-testid="list-tie"
            onClick={(e) => { e.stopPropagation(); jump(t.other); }}
            onMouseEnter={() => setPointedAt(t.other)} onMouseLeave={() => setPointedAt(null)}
            title={`${t.type === "derived" ? "Derived (equal commitments)" : "Signed link"}: ${out ? "leads to" : "from"} ${nameOf(t.other)}. Click to go there.`}
            className="flex max-w-full items-center gap-1 text-left text-xs text-neutral-500 hover:text-neutral-900 dark:hover:text-neutral-100">
      <span aria-hidden className={t.type === "derived" ? "border-b border-dashed border-current" : ""}>{out ? "→" : "↳"}</span>
      <span className="truncate"><span className="font-medium">{tieWords(t, out)}</span> {nameOf(t.other)}</span>
    </button>
  ));

  const stepRow = (item: Extract<Item, { type: "block" }>) => {
    const n = item.node;
    if (n.missing) {
      return (
        <Rail category="other" tone="bad">
          <div className="rounded-md border border-dashed border-red-400 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300"
               data-testid="list-missing">
            <span className="font-semibold">Missing {n.missing === "parent" ? "parent" : "block"}</span>: the record refers
            to <span className="font-mono text-xs">{n.digest.slice(0, 19)}…</span> but does not hold it.
          </div>
        </Rail>
      );
    }
    const chosen = selected === n.digest;
    const signalled = n.reasons.length > 0;
    const hard = n.reasons.some((r) => r.severity !== "info") || failedBlock(n.block);
    const outcome = outcomeOf(n);
    const tool = typeof n.block.body?.tool === "string" ? n.block.body.tool : null;
    const agent = n.block.edge.includes(AGENT_SEP) ? n.block.edge.split(AGENT_SEP)[0] as string : null;
    const edge = agent ? n.block.edge.split(AGENT_SEP)[1] : n.block.edge;
    const at = n.block.t?.observed_at;
    const lit = flash === n.digest || pointedAt === n.digest;
    return (
      <Rail category={categoryOf(n.block.kind)} tone={hard ? "bad" : outcome?.tone}>
        <div role="button" tabIndex={-1} aria-current={chosen || undefined} data-testid="list-block"
             onClick={() => onSelect(n.digest)}
             onMouseEnter={(e) => onHover?.(n.digest, e.clientX, e.clientY)}
             onMouseMove={(e) => onHover?.(n.digest, e.clientX, e.clientY)}
             onMouseLeave={() => onHover?.(null, 0, 0)}
             data-later={faded.has(n.digest) || undefined}
             style={{ opacity: faded.has(n.digest) ? 0.15 : highlight && !signalled ? 0.35 : 1 }}
             className={`cursor-pointer rounded-md border px-3 py-2 transition-colors ${chosen
               ? "border-violet-500 bg-violet-50 shadow-sm dark:bg-violet-950/40"
               : hard ? "border-red-300 bg-red-50/60 hover:bg-red-50 dark:border-red-900 dark:bg-red-950/20"
               : "border-transparent hover:border-neutral-200 hover:bg-neutral-50 dark:hover:border-neutral-800 dark:hover:bg-neutral-900"
             } ${lit ? "ring-2 ring-violet-400" : ""}`}>
          <div className="flex items-start gap-2">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="text-xs font-semibold uppercase tracking-wide text-neutral-500">
                  {KIND_WORD[n.block.kind] ?? n.block.kind.replaceAll("_", " ")}</span>
                {tool && <code className="rounded bg-neutral-100 px-1.5 py-0.5 text-xs text-neutral-800 dark:bg-neutral-800 dark:text-neutral-200">{tool}</code>}
                {marked.has(n.digest) && (
                  <span className="rounded border border-dashed border-violet-500 px-1.5 text-[11px] text-violet-800 dark:text-violet-300"
                        data-testid="list-whatif" title="What if: the rules you are trying would have refused this step">
                    would be refused</span>)}
                {item.parallel && (
                  <span className="rounded bg-neutral-100 px-1.5 text-[11px] text-neutral-500 dark:bg-neutral-800" data-testid="list-parallel"
                        title="No signed link orders this after the step above: they happened at the same point, listed by the edges' clocks">
                    ∥ same point</span>
                )}
              </div>
              <p className={`mt-0.5 text-sm leading-snug text-neutral-900 dark:text-neutral-100 ${chosen ? "whitespace-pre-wrap break-words" : "line-clamp-2 break-words"}`}
                 data-testid="list-text">{textFor(n)}</p>
              {signalled && (
                <div className="mt-1 flex flex-wrap gap-1" data-testid="list-signals">
                  {plainGroups(n.reasons).map((g) => (
                    <span key={g.title} title={`${g.means} (${g.weight}) · ${g.codes.join(", ")}`}
                          className={`whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium ${g.severity !== "info"
                      ? "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200"
                      : "bg-amber-50 text-amber-800 ring-1 ring-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:ring-amber-900"}`}>
                      {g.title}</span>
                  ))}
                </div>
              )}
              {item.into.length > 0 && <div className="mt-1 flex flex-col gap-0.5">{ties(item.into, false)}</div>}
            </div>
            <div className="flex shrink-0 flex-col items-end gap-1 text-right">
              {outcome && <Chip tone={outcome.tone}>{outcome.text}</Chip>}
              <span className="text-xs text-neutral-500">
                {agent && <span style={{ color: agentColour(agents.indexOf(agent)) }}>{agent} · </span>}{edge}
              </span>
              {typeof at === "number" && runStart !== null && (
                <span className="text-xs tabular-nums text-neutral-500" title={new Date(at).toLocaleString()}>{sinceStart(at - runStart)}</span>
              )}
            </div>
          </div>
          {chosen && <Drawer node={n} out={item.out.length ? ties(item.out, true) : null} />}
        </div>
      </Rail>
    );
  };

  const row = (item: Item): ReactNode => {
    switch (item.type) {
      case "block":
        return stepRow(item);
      case "gap":
        return (
          <Rail category="other" tone="bad">
            <div className="rounded-md border-2 border-dotted px-3 py-1.5 text-sm" data-testid="list-gap"
                 style={{ borderColor: GAP[item.severity], color: GAP[item.severity] }}>
              <span className="font-semibold">A hole in the record:</span> {item.label}
            </div>
          </Rail>
        );
      case "open-end":
        return (
          <Rail category="run" tone="bad">
            <div className="rounded-md border-2 border-dashed border-red-500 bg-red-50 px-3 py-1.5 text-sm text-red-800 dark:bg-red-950/40 dark:text-red-300"
                 data-testid="list-open-end">
              <span className="font-semibold">No run_end:</span> the record stops after the last step.
            </div>
          </Rail>
        );
      case "never":
        return (
          <Rail category="other" tone="muted" branch>
            <button type="button" onClick={() => jump(item.of)} title={item.title} data-testid="list-never"
                    className={`w-full rounded-md border border-dashed border-neutral-300 px-3 py-1.5 text-left text-sm text-neutral-500 hover:bg-neutral-50 dark:border-neutral-700 dark:hover:bg-neutral-900 ${selected === item.of ? "bg-neutral-50 dark:bg-neutral-900" : ""}`}>
              <span className="font-semibold">Never run:</span> {item.text}
            </button>
          </Rail>
        );
      case "ask": {
        const a = item.ask;
        const off = busy?.has(a.id);
        const kind = askKind(a);
        const head = askHeading(a);
        const look = ASK_CARD[kind];
        const button = "rounded-md px-3 py-1 text-sm font-medium text-white shadow-sm disabled:opacity-50";
        return (
          <Rail category="approval" tone="warn">
            <div role="button" tabIndex={-1} onClick={() => onSelect(item.key)} data-testid="list-ask" data-kind={kind}
                 className={`rounded-lg border-2 px-3 py-2 ${look.box} ${selected === item.key ? `ring-2 ${look.ring}` : ""} ${flash === item.key ? "ring-2 ring-violet-400" : ""}`}>
              <div className="flex flex-wrap items-center gap-2">
                <span className={`text-sm font-semibold ${look.word}`} data-testid="list-ask-word">{head.word}</span>
                {kind === "question" ? (
                  <span className="min-w-0 text-sm" data-testid="list-ask-question">{head.text}</span>
                ) : kind === "held" || kind === "authority" || kind === "secret" ? (
                  <span className="min-w-0 text-sm">{head.text}</span>
                ) : (
                  <code className="rounded bg-white px-1.5 py-0.5 text-xs dark:bg-neutral-900">{a.tool}</code>
                )}
                {a.agent && <span className="text-xs text-amber-800 dark:text-amber-300">asked by {a.agent}'s run</span>}
                {a.maybe_done && <span className="rounded-full bg-amber-200 px-2 py-0.5 text-[11px] font-medium text-amber-900"
                                       data-testid="list-ask-maybe-done">may have happened already</span>}
                <span className={`ml-auto whitespace-nowrap text-xs tabular-nums ${look.word}`}>{a.seconds_left}{"\u00a0"}s to answer</span>
              </div>
              {(kind === "approval" || kind === "handover") && (
                <pre className="mt-1 max-h-16 overflow-hidden whitespace-pre-wrap break-words font-mono text-xs text-neutral-700 dark:text-neutral-300">
                  {typeof a.input === "string" ? a.input : JSON.stringify(a.input)}</pre>
              )}
              <div className="mt-2 flex flex-wrap gap-2">
                {askActions(a).map((action) => (
                  <button key={action.id} type="button" title={action.title} disabled={off}
                          className={`${button} ${ACTION_TONE[action.tone]}`} data-testid={`list-ask-${action.id}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            if (action.send === "open") onSelect(item.key);
                            else onAnswer?.(a, action.send.allow, action.send.explore, action.send.restore);
                          }}>
                    {action.id === "explore" ? "Explore other ways" : action.label}</button>
                ))}
                {kind === "approval" && (
                  <button type="button" className="rounded-md px-2 py-1 text-sm text-amber-900 underline decoration-dotted dark:text-amber-200"
                          data-testid="list-ask-more" onClick={(e) => { e.stopPropagation(); onSelect(item.key); }}>More options…</button>
                )}
              </div>
              {runActions && <div className="mt-2 flex flex-wrap items-center gap-2 border-t border-black/10 pt-2 dark:border-white/10"
                                  data-testid="list-ask-run">{runActions}</div>}
            </div>
          </Rail>
        );
      }
      case "ways":
        return (
          <Rail category="model" tone="info">
            <button type="button" onClick={() => onSelect(item.key)} data-testid="list-ways"
                    className={`w-full rounded-lg border-2 border-indigo-400 bg-indigo-50 px-3 py-2 text-left dark:border-indigo-700 dark:bg-indigo-950/40 ${selected === item.key ? "ring-2 ring-indigo-400" : ""}`}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold text-indigo-900 dark:text-indigo-200">Choose a way</span>
                <span className="text-xs text-indigo-800 dark:text-indigo-300">
                  {item.ways.agent ? `${item.ways.agent}'s run · ` : ""}{item.ways.paths.length} proposed</span>
                <span className="ml-auto text-xs tabular-nums text-indigo-800 dark:text-indigo-300">{item.ways.seconds_left} s to choose</span>
              </div>
              <ol className="mt-1 list-decimal pl-5 text-sm text-neutral-800 dark:text-neutral-200">
                {item.ways.paths.map((p, k) => <li key={k}>{p.title}</li>)}
              </ol>
              <span className="mt-1 inline-block text-xs text-indigo-800 underline decoration-dotted dark:text-indigo-300">Read the plans and choose…</span>
            </button>
          </Rail>
        );
      default:
        return null;
    }
  };

  // One item as an entry of the list. Off-screen entries are not laid out or
  // drawn, whatever their height.
  const cell = (item: Item) => (
    <li key={item.key} data-key={item.key} style={{ contentVisibility: "auto", containIntrinsicSize: "auto 64px" }}>
      {row(item)}
    </li>
  );

  return (
    <div className="flex h-full flex-col" data-testid="list">
      <div className="flex flex-wrap items-center gap-2 border-b border-neutral-200 bg-white px-3 py-2 dark:border-neutral-800 dark:bg-neutral-950">
        <input ref={search} type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search steps  ( / )"
               data-testid="list-search" aria-label="Search the steps"
               className="w-52 rounded-md border border-neutral-300 bg-white px-2 py-1 text-sm dark:border-neutral-700 dark:bg-neutral-900" />
        <div className="flex flex-wrap gap-1" role="group" aria-label="Show">
          {FILTERS.map(([f, label]) => (
            <button key={f} type="button" onClick={() => setFilter(f)} aria-pressed={filter === f} data-testid={`list-filter-${f}`}
                    disabled={f !== "all" && counts[f] === 0}
                    className={`rounded-full border px-2.5 py-0.5 text-xs disabled:opacity-40 ${filter === f
                      ? "border-violet-600 bg-violet-600 text-white"
                      : f === "problems" && counts.problems ? "border-red-300 text-red-700 dark:border-red-800 dark:text-red-300"
                      : f === "waiting" && counts.waiting ? "border-amber-400 text-amber-800 dark:text-amber-300"
                      : "border-neutral-300 text-neutral-700 hover:bg-neutral-100 dark:border-neutral-700 dark:text-neutral-300 dark:hover:bg-neutral-800"}`}>
              {label} <span className="tabular-nums opacity-80">{counts[f]}</span>
            </button>
          ))}
        </div>
        <div className="ml-auto flex items-center gap-1">
          <button type="button" onClick={nextProblem} disabled={!problems.length} data-testid="list-next-problem"
                  className="rounded-md border border-neutral-300 px-2 py-0.5 text-xs disabled:opacity-40 dark:border-neutral-700"
                  title="Go to the next problem ( n )">Next problem ↓</button>
          <button type="button" data-testid="list-expand-all" onClick={() => {
            setFolded(new Set());
            setAlike(new Set(segments.flatMap((s) => ("repeat" in s ? [s.repeat[0]?.[0]?.turn.key ?? ""] : []))));
          }}
                  className="rounded-md border border-neutral-300 px-2 py-0.5 text-xs dark:border-neutral-700">Expand all</button>
          <button type="button" data-testid="list-collapse-all" onClick={() => {
            setFolded(new Set(turns.map((t) => t.key)));
            setAlike(new Set());
          }}
                  className="rounded-md border border-neutral-300 px-2 py-0.5 text-xs dark:border-neutral-700">Collapse all</button>
          <ListLegend />
          {corner}
        </div>
      </div>
      <div className="relative min-h-0 flex-1">
        <div ref={box} tabIndex={0} onKeyDown={onKey} data-testid="list-scroll" aria-label="The run's steps"
             className="h-full overflow-y-auto bg-neutral-50 px-4 py-3 outline-none dark:bg-neutral-950"
             onScroll={(e) => {
               const el = e.currentTarget;
               atEnd.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 40;
               if (atEnd.current) setBehind(0);
             }}>
          {visible.length === 0 && (
            <p className="py-8 text-center text-sm text-neutral-500" data-testid="list-empty">No step matches.</p>
          )}
          <ol className="mx-auto flex max-w-4xl flex-col gap-3" data-testid="list-turns">
            {segments.flatMap((segment) => {
              if ("one" in segment) return [turnCard(segment.one)];
              const first = segment.repeat[0]?.[0] as { turn: Turn; items: Item[] };
              const inside = segment.repeat.flat();
              const open = alike.has(first.turn.key)
                || inside.some((v) => v.items.some((i) => i.key === selected || i.key === flash));
              const steps = inside.reduce((sum, v) => sum + v.turn.counts.steps, 0);
              const what = (segment.repeat[0] ?? []).flatMap((v) => v.items)
                .map((i) => (i.type === "block" ? textFor(i.node) : "")).join(" → ");
              return [
                <li key={`alike:${first.turn.key}`} data-testid="list-repeat">
                  <button type="button" aria-expanded={open} data-testid="list-repeat-toggle"
                          title={`${segment.repeat.length} times in a row: ${what}`}
                          onClick={() => setAlike((a) => {
                            const next = new Set(a);
                            if (next.has(first.turn.key)) next.delete(first.turn.key); else next.add(first.turn.key);
                            return next;
                          })}
                          className="flex w-full items-center gap-3 rounded-lg border border-dashed border-violet-300 bg-white px-4 py-2.5 text-left shadow-sm hover:bg-violet-50 dark:border-violet-800 dark:bg-neutral-900 dark:hover:bg-violet-950/40">
                    <span className="rounded bg-violet-100 px-2 py-0.5 text-sm font-semibold text-violet-800 dark:bg-violet-950 dark:text-violet-300"
                          data-testid="list-repeat-count">×{segment.repeat.length}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium text-neutral-900 dark:text-neutral-100">
                        {segment.repeat.length} turns alike, in a row</span>
                      <span className="block truncate text-xs text-neutral-600 dark:text-neutral-400">{what}</span>
                    </span>
                    <span className="shrink-0 text-xs text-neutral-500">{steps} steps · {open ? "hide ▴" : "show ▾"}</span>
                  </button>
                </li>,
                ...(open ? inside.map(turnCard) : []),
              ];
            })}
          </ol>
          {follow && analysis.open && (
            <p className="mx-auto mt-3 flex max-w-4xl items-center gap-2 px-1 text-sm text-neutral-500" data-testid="list-running">
              <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-500" aria-hidden />
              Running: more steps may come.
            </p>
          )}
        </div>
        {behind > 0 && (
          <button type="button" onClick={toEnd} data-testid="list-latest"
                  className="absolute bottom-3 left-1/2 -translate-x-1/2 rounded-full bg-violet-600 px-3 py-1 text-xs font-medium text-white shadow-lg">
            ↓ {behind} new step{behind === 1 ? "" : "s"}
          </button>
        )}
      </div>
    </div>
  );
}

const FILTERS: [Filter, string][] = [
  ["all", "All"], ["problems", "Problems"], ["signals", "Signals"], ["waiting", "Needs you"], ["model", "Model"], ["tool", "Tools"],
  ["approval", "Approvals"], ["handoff", "Hand-offs"], ["machine", "Machine"],
];

const KIND_WORD: Record<string, string> = {
  run_start: "Run started", run_end: "Run ended", model_call: "Model call", tool_call: "Tool call",
  tool_result: "Tool result", policy_decision: "Policy decision", approval: "Approval", authority: "Authority",
  alternatives: "Other ways", path_choice: "Way chosen", delegation: "Hand-off", delegation_result: "Hand-off ended",
  activity: "On the machine", edge_stopped: "Edge stopped", heartbeat: "Heartbeat",
};

/** A step as a reader names it: "the cmcp tool call weather.get". */
function stepName(n: Node | undefined): string {
  if (!n) return "a step not in the run";
  if (n.missing) return "a missing step";
  const tool = typeof n.block.body?.tool === "string" ? ` ${n.block.body.tool}` : "";
  return `${n.block.edge} ${(KIND_WORD[n.block.kind] ?? n.block.kind.replaceAll("_", " ")).toLowerCase()}${tool}`;
}

/** What a link says, read from this step: "result, from …", "leads to …". */
function tieWords(t: Tie, out: boolean): string {
  if (t.label) return out ? `${t.label}:` : `${t.label}, from`;
  if (t.via === "body") return out ? "approved by" : "approves";
  if (t.type === "derived") return "same content as";
  return out ? "leads to" : "follows";
}

const GAP = { failure: "#b91c1c", hard: "#dc2626", info: "#d97706" } as const;

type Tone = "good" | "bad" | "warn" | "info" | "muted";

function Chip({ tone, children }: { tone: Tone; children: ReactNode }) {
  const look: Record<Tone, string> = {
    good: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200",
    bad: "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200",
    warn: "bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-200",
    info: "bg-indigo-100 text-indigo-800 dark:bg-indigo-900/50 dark:text-indigo-200",
    muted: "bg-neutral-100 text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300",
  };
  return <span className={`whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-semibold ${look[tone]}`} data-testid="list-outcome">{children}</span>;
}

const RAIL: Record<Category, string> = {
  model: "#2563eb", tool: "#7c3aed", approval: "#d97706", handoff: "#ea580c", machine: "#64748b", run: "#737373", other: "#a3a3a3",
};
const TONE_DOT: Record<Tone, string> = {
  good: "#059669", bad: "#dc2626", warn: "#d97706", info: "#4f46e5", muted: "#a3a3a3",
};

/** A step on the turn's rail: its icon on the line, then the step. */
function Rail({ category, tone, branch = false, children }: {
  category: Category; tone?: Tone; branch?: boolean; children: ReactNode;
}) {
  const colour = tone === "bad" || tone === "warn" ? TONE_DOT[tone] : tone === "muted" ? TONE_DOT.muted : RAIL[category];
  return (
    <div className={`relative flex gap-3 ${branch ? "pl-6" : ""}`}>
      <div className="relative flex w-7 shrink-0 justify-center">
        <span aria-hidden className="absolute bottom-0 top-0 w-px bg-neutral-200 dark:bg-neutral-800" />
        <span className="relative mt-2 flex h-7 w-7 items-center justify-center rounded-full border-2 bg-white dark:bg-neutral-950"
              style={{ borderColor: colour, color: colour }}>
          <Icon category={category} />
        </span>
      </div>
      <div className="min-w-0 flex-1 py-1">{children}</div>
    </div>
  );
}

/** A small line icon for each kind of step. */
function Icon({ category }: { category: Category }) {
  const path: Record<Category, ReactNode> = {
    model: <><path d="M4 4h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H9l-4 3v-3H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z" /><path d="M7 9h.01M10 9h.01M13 9h.01" /></>,
    tool: <path d="M13 3a4 4 0 0 0-3.8 5.2L3 14.4V17h2.6l6.2-6.2A4 4 0 1 0 13 3z" />,
    approval: <><path d="M10 2l6 2.5V9c0 4-2.6 7-6 9-3.4-2-6-5-6-9V4.5z" /><path d="M7.5 9.5l2 2 3.5-4" /></>,
    handoff: <><path d="M3 10h11" /><path d="M10 5l5 5-5 5" /><path d="M17 4v12" /></>,
    machine: <><rect x="2.5" y="3.5" width="15" height="10" rx="1.5" /><path d="M7 17h6M10 13.5V17" /></>,
    run: <><path d="M5 18V3" /><path d="M5 3.5h10l-2 3.5 2 3.5H5" /></>,
    other: <circle cx="10" cy="10" r="3" />,
  };
  return (
    <svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8"
         strokeLinecap="round" strokeLinejoin="round" aria-hidden>{path[category]}</svg>
  );
}

/** A turn: a card with what a reader wants first, folding to its header. */
function TurnCard({ turn, runStart, folded, onToggle, colour, children }: {
  turn: Turn; runStart: number | null; folded: boolean; onToggle: () => void; colour?: string; children: ReactNode;
}) {
  const c = turn.counts;
  const facts = [`${c.steps} step${c.steps === 1 ? "" : "s"}`,
                 c.tools ? `${c.tools} tool call${c.tools === 1 ? "" : "s"}` : null].filter(Boolean).join(" · ");
  return (
    <li className="overflow-hidden rounded-xl border border-neutral-200 bg-white shadow-sm dark:border-neutral-800 dark:bg-neutral-900/40"
        data-testid="list-turn" data-folded={folded}>
      <button type="button" onClick={onToggle} aria-expanded={!folded} data-testid="list-turn-toggle"
              className="flex w-full items-center gap-2 border-b border-neutral-100 bg-white px-3 py-2 text-left hover:bg-neutral-50 dark:border-neutral-800 dark:bg-neutral-900 dark:hover:bg-neutral-800">
        <span aria-hidden className={`text-[10px] text-neutral-400 transition-transform ${folded ? "" : "rotate-90"}`}>▶</span>
        {turn.agent && <span className="text-sm font-semibold" style={{ color: colour }}>{turn.agent}</span>}
        <span className="text-sm font-semibold text-neutral-900 dark:text-neutral-100" data-testid="list-section">{turn.title}</span>
        {turn.model && <span className="truncate text-xs text-neutral-500">{turn.model}</span>}
        <span className="shrink-0 text-xs text-neutral-500">{facts}</span>
        <span className="ml-auto flex shrink-0 items-center gap-1.5">
          {c.waiting > 0 && <Chip tone="warn">{c.waiting} waiting</Chip>}
          {c.denied > 0 && <Chip tone="bad">{c.denied} denied</Chip>}
          {c.problems > 0 && <Chip tone="bad">{c.problems} problem{c.problems === 1 ? "" : "s"}</Chip>}
          {c.signals > 0 && <Chip tone="muted">{c.signals} signal{c.signals === 1 ? "" : "s"}</Chip>}
          {turn.start !== null && runStart !== null && (
            <span className="text-xs tabular-nums text-neutral-500">{sinceStart(turn.start - runStart)}</span>
          )}
          {turn.start !== null && turn.end !== null && turn.end > turn.start && (
            <span className="text-xs tabular-nums text-neutral-500">· {took(turn.end - turn.start)}</span>
          )}
        </span>
      </button>
      {!folded && <ol className="px-2 py-1">{children}</ol>}
    </li>
  );
}

/** The chosen step's facts, under it. */
function Drawer({ node, out }: { node: Node; out: ReactNode }) {
  const b = node.block;
  const [copied, setCopied] = useState(false);
  const facts: [string, ReactNode][] = [
    ["when", typeof b.t?.observed_at === "number" ? new Date(b.t.observed_at).toLocaleString() : "not stated"],
    ...(typeof b.t?.duration_ms === "number" ? [["took", took(b.t.duration_ms)] as [string, ReactNode]] : []),
    ["edge", `${b.edge} #${b.seq}`],
    ["signed by", b.sig?.kid ? <span className="font-mono">{b.sig.kid.slice(0, 16)}…</span> : "not signed"],
    ["digest", (
      <span className="flex items-center gap-2">
        <span className="font-mono">{node.digest.slice(0, 23)}…</span>
        <button type="button" className="text-violet-700 underline decoration-dotted dark:text-violet-300"
                onClick={(e) => {
                  e.stopPropagation();
                  void navigator.clipboard?.writeText(node.digest).then(() => setCopied(true), () => undefined);
                }}>{copied ? "copied" : "copy"}</button>
      </span>
    )],
  ];
  return (
    <div className="mt-2 border-t border-violet-200 pt-2 text-xs dark:border-violet-900" data-testid="list-drawer"
         onClick={(e) => e.stopPropagation()}>
      <dl className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-2 gap-y-0.5">
        {facts.map(([k, v]) => (
          <div key={k} className="contents"><dt className="text-neutral-500">{k}</dt><dd className="text-neutral-800 dark:text-neutral-200">{v}</dd></div>
        ))}
      </dl>
      {out && <div className="mt-1.5 flex flex-col gap-0.5"><span className="text-neutral-500">leads to</span>{out}</div>}
      <p className="mt-1.5 text-neutral-500">Everything it signed is in the panel below.</p>
    </div>
  );
}

/** The switch between the graph and the list. */
export type View = "graph" | "list" | "timeline";
const VIEWS: [View, string, string][] = [
  ["graph", "⇄ Graph view", "The run as a graph: each edge a lane, linked as the record links them"],
  ["list", "☰ List view", "Read the run as a list, top to bottom"],
  ["timeline", "⏱ Timeline", "The run in time: what ran when, and how long the run waited for you"],
];

/** The other views, one button each. */
export function ViewSwitch({ current, onSwitch }: { current: View; onSwitch: (view: View) => void }) {
  return (
    <span className="flex gap-1" data-testid="view-switch">
      {VIEWS.filter(([v]) => v !== current).map(([v, word, title]) => (
        <button key={v} type="button" onClick={() => onSwitch(v)} data-testid={`view-${v}`} title={title}
                className="rounded border border-neutral-200 bg-white/95 px-2 py-0.5 text-[10px] dark:border-neutral-800 dark:bg-neutral-950/95">
          {word}
        </button>
      ))}
    </span>
  );
}

/** What the list's marks mean, folded into a button. */
function ListLegend() {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useDismiss(open, useCallback(() => setOpen(false), []), box);
  return (
    <div className="relative" ref={box}>
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open}
              data-testid={open ? "list-legend-close" : "list-legend-open"}
              className="rounded border border-neutral-200 bg-white/95 px-2 py-0.5 text-[10px] dark:border-neutral-800 dark:bg-neutral-950/95"
              title="What the list's marks mean">Key {open ? "▴" : "▾"}</button>
      {open && (
        <div className="absolute right-0 top-7 z-20 w-80 rounded-lg border border-neutral-200 bg-white p-3 text-xs leading-5 shadow-lg dark:border-neutral-800 dark:bg-neutral-950"
             data-testid="list-legend">
          <p className="mb-1">Each card is a turn: the model call that starts it, then everything until the next.
            Each step is a signed block, in signed-link order.</p>
          <p><span className="font-medium">↳ result, from …</span>: a line of the graph into this step; the chosen step
            shows where it leads (→). Click one to go there. A dashed mark: derived (same content), else signed.</p>
          <p><span className="rounded bg-neutral-100 px-1 dark:bg-neutral-800">∥ same point</span>: no signed link orders it after
            the step above; listed by the edges' clocks.</p>
          <p>Icon on the line: <span style={{ color: RAIL.model }}>model</span>, <span style={{ color: RAIL.tool }}>tool</span>,{" "}
            <span style={{ color: RAIL.approval }}>approval</span>, <span style={{ color: RAIL.handoff }}>hand-off</span>,{" "}
            <span style={{ color: RAIL.machine }}>machine</span>; red or amber when something went wrong.</p>
          <p><span className="text-red-700">Dotted red</span>: a hole in the record. <span className="text-neutral-500">Dashed grey</span>: never run.</p>
          <p className="mt-1 text-neutral-500">Keys: ↑ ↓ (j k) move · ← → fold · n next problem · / search</p>
        </div>
      )}
    </div>
  );
}

/** How each kind of ask looks in the list: a question is the agent's (sky),
 * a held call or revoked use a refusal to weigh (rose), the rest approvals. */
const ASK_CARD: Record<AskKind, { box: string; ring: string; word: string }> = {
  question: { box: "border-sky-400 bg-sky-50 dark:border-sky-700 dark:bg-sky-950/40", ring: "ring-sky-400",
              word: "text-sky-900 dark:text-sky-200" },
  held: { box: "border-rose-400 bg-rose-50 dark:border-rose-700 dark:bg-rose-950/40", ring: "ring-rose-400",
          word: "text-rose-900 dark:text-rose-200" },
  authority: { box: "border-rose-400 bg-rose-50 dark:border-rose-700 dark:bg-rose-950/40", ring: "ring-rose-400",
               word: "text-rose-900 dark:text-rose-200" },
  secret: { box: "border-rose-400 bg-rose-50 dark:border-rose-700 dark:bg-rose-950/40", ring: "ring-rose-400",
            word: "text-rose-900 dark:text-rose-200" },
  handover: { box: "border-amber-400 bg-amber-50 dark:border-amber-600 dark:bg-amber-950/40", ring: "ring-amber-400",
              word: "text-amber-900 dark:text-amber-200" },
  approval: { box: "border-amber-400 bg-amber-50 dark:border-amber-600 dark:bg-amber-950/40", ring: "ring-amber-400",
              word: "text-amber-900 dark:text-amber-200" },
};
