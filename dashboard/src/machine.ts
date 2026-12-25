// What a watched agent did on the machine, from the watch edge's activity
// blocks (docs/rfcs/behavior-trace.md, "What the agent did"): the programs it
// ran as a tree, the files it used by place, and where it connected. Each
// target is a commitment; its text shows only when kept content matched it.

export interface Block {
  edge: string;
  kind: string;
  body?: Record<string, any>;
}

export interface Fact {
  signal?: string;
  target?: string;
  op?: string;
  process?: number;
}

export interface Entry {
  op: string;
  place: string;
  target: string;
  text: string | null;
  count: number;
  at: number;
  process: number;
  /** A program's arguments, when kept. */
  argv?: string[] | null;
  /** The command line a shell ran (commitment), and whether it was a tool run. */
  command?: string;
  toolRun?: boolean;
  parent?: number;
  to?: string;
  toText?: string | null;
  toPlace?: string;
  /** The facts the record's signals state about this entry. */
  flags: string[];
  /** The watch held the call: refused (it did not happen) or allowed, by whom, and the rule. */
  held?: { decision: string; by: string; rule?: number };
}

export interface Process {
  number: number;
  parent?: number;
  /** The programs it ran, in order (a process may exec more than once). */
  runs: Entry[];
  children: number[];
  /** It ran a tool, in a form the watch knows for the agent. */
  toolRun: boolean;
  /** The actions whose command one of its programs ran: tool and command text. */
  ranFor: { tool: string; text: string | null }[];
  /** The facts the record's signals state about this process. */
  flags: string[];
}

export interface Group {
  place: string;
  entries: Entry[];
  calls: number;
}

export interface MachineView {
  watched: { mechanism: string; area: string; areaText: string | null } | null;
  processes: Process[];
  /** Processes no other started (as the watch saw it): the roots of the tree. */
  roots: number[];
  files: Group[];
  network: Group[];
  calls: number;
}

/** Path places, in the order shown; system and device reads are many and dull. */
export const FILE_PLACES = ["controls", "private", "work", "home", "other", "agent", "temp", "system", "device"];
export const NET_PLACES = ["internet", "local", "dns", "edge"];
/** Places shown folded, as counts, until opened. */
export const FOLDED = new Set(["system", "device", "agent", "edge"]);
const SIGNALS = new Set(["private_read", "outside_change", "network_out"]);
const PROCESS_SIGNALS = new Set(["unapproved_program", "program_unlinked"]);

const decoder = new TextDecoder("utf-8", { fatal: false });

function textOf(kept: ReadonlyMap<string, Uint8Array>, commitment: unknown): string | null {
  const bytes = typeof commitment === "string" ? kept.get(commitment) : undefined;
  return bytes ? decoder.decode(bytes) : null;
}

function argvOf(kept: ReadonlyMap<string, Uint8Array>, commitment: unknown): string[] | null {
  const text = textOf(kept, commitment);
  if (text === null) return null;
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) && value.every((a) => typeof a === "string") ? value : null;
  } catch {
    return null;
  }
}

export function machineView(blocks: readonly Block[], facts: readonly Fact[],
                            kept: ReadonlyMap<string, Uint8Array>): MachineView | null {
  const start = blocks.find((b) => b.kind === "run_start" && b.edge === "wrapper");
  const watch = start?.body?.watch;
  const batches = blocks.filter((b) => b.edge === "watch" && b.kind === "activity");
  if (!watch && !batches.length) return null;
  const flagged = new Map<string, string[]>();
  for (const f of facts) {
    if (f.signal && SIGNALS.has(f.signal) && typeof f.target === "string") {
      flagged.set(f.target, [...new Set([...(flagged.get(f.target) ?? []), f.signal])]);
    }
  }
  const byProcess = new Map<number, string[]>();
  for (const f of facts) {
    if (f.signal && PROCESS_SIGNALS.has(f.signal) && typeof f.process === "number") {
      byProcess.set(f.process, [...new Set([...(byProcess.get(f.process) ?? []), f.signal])]);
    }
  }
  // An action's commands, by commitment: equal commitments, the same command.
  const asked = new Map<string, Set<string>>();
  for (const b of blocks) {
    if (b.edge !== "model-gateway" || b.kind !== "model_call") continue;
    for (const action of (b.body?.requested_tools ?? []) as Record<string, any>[]) {
      for (const command of (action.commands ?? []) as unknown[]) {
        if (typeof command !== "string") continue;
        asked.set(command, new Set([...(asked.get(command) ?? []), String(action.tool)]));
      }
    }
  }
  // Batches repeat an entry for calls after the first batch: one entry each.
  const merged = new Map<string, Entry>();
  let calls = 0;
  for (const b of batches) {
    for (const e of (b.body?.entries ?? []) as Record<string, any>[]) {
      const count = typeof e.count === "number" ? e.count : 1;
      calls += count;
      const key = JSON.stringify([e.op, e.target, e.argv ?? null, e.to ?? null, e.process,
                                  e.command ?? null, e.tool_run === true, e.held ?? null]);
      const known = merged.get(key);
      if (known) {
        known.count += count;
        continue;
      }
      merged.set(key, {
        op: String(e.op), place: String(e.place), target: String(e.target),
        text: textOf(kept, e.target), count, at: typeof e.at === "number" ? e.at : 0,
        process: Number(e.process),
        ...(e.op === "exec" ? { argv: argvOf(kept, e.argv) } : {}),
        ...(typeof e.command === "string" ? { command: e.command } : {}),
        ...(e.tool_run === true ? { toolRun: true } : {}),
        ...(typeof e.parent === "number" ? { parent: e.parent } : {}),
        ...(e.op === "rename" ? { to: String(e.to), toText: textOf(kept, e.to), toPlace: String(e.to_place) } : {}),
        ...(e.held && typeof e.held === "object" ? { held: e.held } : {}),
        flags: [...(flagged.get(String(e.target)) ?? [])],
      });
    }
  }
  const entries = [...merged.values()];
  const processes = new Map<number, Process>();
  const processOf = (n: number): Process => {
    let p = processes.get(n);
    if (!p) {
      p = { number: n, runs: [], children: [], toolRun: false, ranFor: [], flags: byProcess.get(n) ?? [] };
      processes.set(n, p);
    }
    return p;
  };
  for (const e of entries) {
    const p = processOf(e.process);
    if (e.op === "exec") {
      p.runs.push(e);
      p.toolRun ||= e.toolRun === true;
      for (const tool of e.command !== undefined ? asked.get(e.command) ?? [] : []) {
        if (!p.ranFor.some((r) => r.tool === tool)) p.ranFor.push({ tool, text: textOf(kept, e.command) });
      }
      if (e.parent !== undefined && p.parent === undefined && e.parent !== e.process) {
        p.parent = e.parent;
        processOf(e.parent).children.push(e.process);
      }
    }
  }
  const group = (places: string[], pick: (e: Entry) => boolean): Group[] =>
    places.map((place) => {
      const of = entries.filter((e) => pick(e) && e.place === place).sort((a, b) => a.at - b.at);
      return { place, entries: of, calls: of.reduce((n, e) => n + e.count, 0) };
    }).filter((g) => g.entries.length);
  const sorted = [...processes.values()].sort((a, b) => a.number - b.number);
  return {
    watched: watch ? { mechanism: String(watch.mechanism), area: String(watch.area),
                       areaText: textOf(kept, watch.area) } : null,
    processes: sorted,
    roots: sorted.filter((p) => p.parent === undefined || !processes.has(p.parent)).map((p) => p.number),
    files: group(FILE_PLACES, (e) => e.op !== "exec"),  // a connection's places are its own
    network: group(NET_PLACES, () => true),
    calls,
  };
}

/** One step's words for an activity batch. */
/** How many calls a batch of the watch records. */
export function batchCalls(body: Record<string, any> | undefined): number {
  const entries = (body?.entries ?? []) as Record<string, any>[];
  return entries.reduce((n, e) => n + (typeof e.count === "number" ? e.count : 1), 0);
}

export function batchSummary(body: Record<string, any> | undefined): string {
  const entries = (body?.entries ?? []) as Record<string, any>[];
  const calls = batchCalls(body);
  const count = (pick: (e: Record<string, any>) => boolean) => entries.filter(pick).length;
  const programs = count((e) => e.op === "exec");
  const changed = count((e) => ["write", "create", "delete", "rename", "mkdir"].includes(e.op));
  const net = count((e) => e.op === "connect" || e.op === "send");
  const parts = [
    programs && `${programs} program${programs === 1 ? "" : "s"} run`,
    changed && `${changed} file change${changed === 1 ? "" : "s"}`,
    net && `${net} connection${net === 1 ? "" : "s"}`,
  ].filter(Boolean);
  return `on the machine: ${calls} call${calls === 1 ? "" : "s"}${parts.length ? ` (${parts.join(", ")})` : ""}`;
}
