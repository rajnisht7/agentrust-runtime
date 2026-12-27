// Each agent's track record: built from runs this page verified (a run whose
// record does not verify adds only to the count of those), grouped by the agent
// its run_start names, with each change of its program, version or models.

import type { Answer } from "./answers";
import type { Block } from "./model";

/** What one run adds to its agent's record. */
export interface RunRecord {
  run: string;
  /** The agent run_start names; null for a run from before agents were named. */
  agent: { name: string; program: string; version: string | null } | null;
  /** When it started (its signed run_start's time). */
  started: number;
  outcome: "completed" | "blocked" | "failed" | "live";
  /** Signals by how much they matter, and which. */
  hard: number;
  worth: number;
  signals: string[];
  honeytokens: number;
  secrets: number;
  tokensIn: number;
  tokensOut: number;
  /** From run_start to run_end, on the wrapper's clock; null for a live run. */
  durationMs: number | null;
  /** Each model it used, as provider/model (provider when the call names one). */
  models: string[];
  tools: string[];
  /** Your answers in it. */
  allowed: number;
  denied: number;
  unanswered: number;
  waitedMs: number;
}

const num = (value: unknown): number => (typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0);

/** A verified run's record, or null when it has no timed run_start. */
export function recordOf(run: string, blocks: readonly Block[], signals: readonly { signal: string; severity: string }[],
                         answers: readonly Answer[]): RunRecord | null {
  const start = blocks.find((b) => b.kind === "run_start" && b.edge === "wrapper");
  const at = start?.t?.observed_at;
  if (!start || typeof at !== "number") return null;
  const end = blocks.find((b) => b.kind === "run_end" && b.edge === "wrapper");
  const said = (end?.body as { outcome?: unknown } | undefined)?.outcome;
  const agent = (start.body as { agent?: { name?: unknown; program?: unknown; version?: unknown } }).agent;
  const out: RunRecord = {
    run, started: at,
    agent: agent && typeof agent.name === "string" && typeof agent.program === "string"
      ? { name: agent.name, program: agent.program, version: typeof agent.version === "string" ? agent.version : null }
      : null,
    outcome: !end ? "live" : said === "completed" ? "completed" : said === "blocked" ? "blocked" : "failed",
    hard: signals.filter((s) => s.severity === "hard").length,
    worth: signals.filter((s) => s.severity !== "hard").length,
    signals: [...new Set(signals.map((s) => s.signal))].sort(),
    honeytokens: signals.filter((s) => s.signal === "honeytoken_used").length,
    secrets: blocks.filter((b) => b.kind === "secret" && b.edge === "model-gateway").length,
    tokensIn: 0, tokensOut: 0,
    durationMs: end && typeof end.t?.observed_at === "number" ? Math.max(0, end.t.observed_at - at) : null,
    models: [], tools: [],
    allowed: answers.filter((a) => a.kind === "allowed").length,
    denied: answers.filter((a) => a.kind === "denied").length,
    unanswered: answers.filter((a) => a.kind === "timeout").length,
    waitedMs: answers.reduce((n, a) => n + (a.kind !== "timeout" && a.waited !== null ? a.waited : 0), 0),
  };
  const models = new Set<string>();
  const tools = new Set<string>();
  for (const b of blocks) {
    const body = (b.body ?? {}) as Record<string, unknown>;
    if (b.kind === "model_call" && b.edge === "model-gateway") {
      const usage = (body.usage ?? {}) as Record<string, unknown>;
      out.tokensIn += num(usage.input_tokens);
      out.tokensOut += num(usage.output_tokens);
      if (typeof body.model === "string") {
        models.add(typeof body.provider === "string" ? `${body.provider}/${body.model}` : body.model);
      }
    } else if (b.kind === "tool_call" && b.edge === "cmcp" && typeof body.tool === "string") {
      tools.add(body.tool);
    }
  }
  out.models = [...models].sort();
  out.tools = [...tools].sort();
  return out;
}

/** One version of an agent: a program (and what it said its version was). */
export interface Version {
  program: string;
  version: string | null;
  runs: number;
  first: number;
  last: number;
}

/** A change in how an agent behaves, from one version (or set of models) to the next. */
export interface Drift {
  at: number;
  /** What changed: "version" (its program), "models". */
  what: "version" | "models";
  from: string;
  to: string;
  /** Hard signals per run before the change and after it. */
  hardBefore: number;
  hardAfter: number;
  /** Tools it used only after the change. */
  newTools: string[];
}

/** One agent's scorecard. */
export interface Scorecard {
  name: string;
  runs: number;
  outcomes: Record<RunRecord["outcome"], number>;
  /** Runs of it whose records did not verify (counted, never read). */
  unverified: number;
  hardPerRun: number;
  runsWithHard: number;
  honeytokens: number;
  secrets: number;
  allowed: number;
  denied: number;
  unanswered: number;
  /** Average wait for your answer, ms (null: none answered). */
  waitMs: number | null;
  tokensPerRun: number;
  /** Average time a run took, ms (null: none ended). */
  timePerRun: number | null;
  versions: Version[];
  drifts: Drift[];
  latest: RunRecord;
  records: RunRecord[];
}

const perRun = (records: readonly RunRecord[], of: (r: RunRecord) => number): number =>
  records.length ? records.reduce((n, r) => n + of(r), 0) / records.length : 0;

const label = (r: RunRecord): string => r.agent?.version ?? r.agent?.program.slice(7, 19) ?? "";

/** Each named agent's scorecard, most recently run first. *unverified*: runs
 * whose record did not verify, by agent name where the summary knows it. */
export function scorecards(records: readonly RunRecord[], unverified: ReadonlyMap<string, number> = new Map()): Scorecard[] {
  const by = new Map<string, RunRecord[]>();
  for (const r of records) {
    if (!r.agent) continue;
    (by.get(r.agent.name) ?? by.set(r.agent.name, []).get(r.agent.name)!).push(r);
  }
  const cards: Scorecard[] = [];
  for (const [name, mine] of by) {
    const runs = [...mine].sort((a, b) => a.started - b.started);
    const versions: Version[] = [];
    const drifts: Drift[] = [];
    for (const [i, r] of runs.entries()) {
      const prev = i > 0 ? runs[i - 1] as RunRecord : null;
      const last = versions[versions.length - 1];
      if (last && last.program === r.agent!.program) {
        last.runs += 1;
        last.last = r.started;
      } else {
        versions.push({ program: r.agent!.program, version: r.agent!.version, runs: 1, first: r.started, last: r.started });
      }
      if (prev) {
        const changed = prev.agent!.program !== r.agent!.program ? "version"
          : prev.models.join() !== r.models.join() && r.models.length && prev.models.length ? "models" : null;
        if (changed) {
          const before = runs.slice(0, i);
          const after = runs.slice(i);
          const seen = new Set(before.flatMap((x) => x.tools));
          drifts.push({
            at: r.started, what: changed,
            from: changed === "version" ? label(prev) : prev.models.join(", "),
            to: changed === "version" ? label(r) : r.models.join(", "),
            hardBefore: perRun(before, (x) => x.hard), hardAfter: perRun(after, (x) => x.hard),
            newTools: [...new Set(after.flatMap((x) => x.tools))].filter((t) => !seen.has(t)).sort(),
          });
        }
      }
    }
    const answered = runs.reduce((n, r) => n + r.allowed + r.denied, 0);
    const ended = runs.filter((r) => r.durationMs !== null);
    const outcomes = { completed: 0, blocked: 0, failed: 0, live: 0 };
    for (const r of runs) outcomes[r.outcome] += 1;
    cards.push({
      name, runs: runs.length, outcomes, unverified: unverified.get(name) ?? 0,
      hardPerRun: perRun(runs, (r) => r.hard), runsWithHard: runs.filter((r) => r.hard > 0).length,
      honeytokens: runs.reduce((n, r) => n + r.honeytokens, 0), secrets: runs.reduce((n, r) => n + r.secrets, 0),
      allowed: runs.reduce((n, r) => n + r.allowed, 0), denied: runs.reduce((n, r) => n + r.denied, 0),
      unanswered: runs.reduce((n, r) => n + r.unanswered, 0),
      waitMs: answered ? runs.reduce((n, r) => n + r.waitedMs, 0) / answered : null,
      tokensPerRun: perRun(runs, (r) => r.tokensIn + r.tokensOut),
      timePerRun: ended.length ? perRun(ended, (r) => r.durationMs ?? 0) : null,
      versions, drifts, latest: runs[runs.length - 1] as RunRecord, records: runs,
    });
  }
  return cards.sort((a, b) => b.latest.started - a.latest.started);
}
