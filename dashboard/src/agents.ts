// Everything about the agent of one run, from its verified record: who it is,
// what it may do (models, tools, hand-offs, limits), what it must ask, what
// was allowed or handed during the run, and what it did. Each value says how
// it is known: "signed" (the record or the signed contract), "kept" (content
// the run kept, checked against what was signed), "derived" (computed here
// from signed values). Nothing is taken from what the agent says.

import type { CatalogView } from "./catalog";
import type { Source } from "./content";
import type { ManifestView } from "./manifest";
import { sameTool as verifierSameTool } from "@agentrust-io/trust-record-verify";
import type { Block, Verified } from "./model";
import type { PolicyView } from "./policy";
import type { ControlsView } from "./rules";

export interface Fact {
  label: string;
  value: string;
  source: Source;
}

export interface ToolInfo {
  /** As cMCP carries it, else as the model asked for it. */
  name: string;
  /** In the contract's scope: true, false, or null when the contract names no tool list. */
  inScope: boolean | null;
  catalog: Fact[];
  /** How a call of it is decided now, by the contract and the run's answers. */
  status: "asks first" | "runs without asking" | "allowed for the run" | "no approvals";
  /** Who allowed it for the run, and when (an approval's time), when they did. */
  allowedBy: string | null;
  /** The contract's `except` entry that lets it run without asking, if any. */
  exception: string | null;
  /** Each person's approval allowing it for the run (digests), in order. */
  allowances: string[];
  calls: number;
  decisions: Record<string, number>;
}

export interface ModelInfo {
  name: string;
  inScope: boolean | null;
  calls: number;
  inputTokens: number;
  outputTokens: number;
}

export interface HandOffInfo {
  child: string | null;
  handover: string | null;
  handed: Record<string, unknown> | null;
  outcome: string | null;
}

export interface AgentInfo {
  name: string;
  role: string;
  run: string;
  runId: string | null;
  status: string;
  identity: Fact[];
  protection: Fact[];
  models: ModelInfo[];
  modelScope: string[] | null;
  tools: ToolInfo[];
  toolScope: string[] | null;
  handOffs: HandOffInfo[];
  oversight: Fact[];
  limits: Fact[];
  activity: Fact[];
  policies: { id: string; effect: string }[];
  /** The rules the person keeps for it (the contract's controls). */
  rules: Fact[];
}

export interface AgentInput {
  run: string;
  role: string;
  label?: string | null;
  verified: Verified;
  contract: unknown;
  catalog?: CatalogView | null;
  policies?: PolicyView | null;
  manifest?: ManifestView | null;
  /** Guidance commitment -> its text, each checked against the contract. */
  guidance?: ReadonlyMap<string, string> | null;
  /** The command the run started, kept and checked (run_start's command). */
  command?: string | null;
  /** The contract's controls, with what was kept for them checked (rules.ts). */
  controls?: ControlsView | null;
}

const NO_ONE = new Set(["timeout", "shutdown", "remembered"]);

/** Whether a tool the model names is the tool cMCP carries: the verifier's rule
 * (trace-spec deviation-signals.md), so this page and verification agree. */
function sameTool(asked: string, carried: string, aliases: Record<string, string>): boolean {
  try {
    return verifierSameTool(asked, carried, aliases);
  } catch {
    return false;
  }
}
const str = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));
const signed = (label: string, value: string): Fact => ({ label, value, source: "signed" });

/** The agent of a verified run, as its record shows it. */
export function agentInfo(input: AgentInput): AgentInfo {
  const { verified } = input;
  const blocks = verified.blocks;
  const contract = (input.contract ?? {}) as Record<string, any>;
  const of = (kind: string, edge?: string) => blocks.filter((b) => b.kind === kind && (!edge || b.edge === edge));
  const start = of("run_start", "wrapper")[0];
  const end = of("run_end", "wrapper")[0];
  const scope = (contract.scope ?? {}) as { tools?: string[]; models?: string[] };
  const toolScope = Array.isArray(scope.tools) ? scope.tools : null;
  const modelScope = Array.isArray(scope.models) ? scope.models : null;
  const approvals = contract.approvals as Record<string, any> | undefined;
  const aliases: Record<string, string> = approvals?.aliases ?? {};
  const except: string[] = approvals?.except ?? [];

  // Who.
  const requester = contract.requester ?? {};
  const identity: Fact[] = [signed("requester", str(requester.id ?? "not named"))];
  const thumbs = verified.contractFacts.keys;
  if (contract.name) identity.unshift(signed("name", str(contract.name)));
  if (verified.contractFacts.digest) identity.push(signed("contract", verified.contractFacts.digest));
  const read = input.manifest?.matches ? input.manifest.read : null;
  if (contract.manifest) {
    identity.push(signed("Agent Manifest", str(contract.manifest)));
    if (read) identity.push({ label: "manifest says", value: manifestWords(read.manifest), source: "kept" });
  }
  if (input.command) identity.push({ label: "command", value: input.command, source: "kept" });
  const parent = start?.body?.parent as { run?: string; credential?: string } | undefined;
  if (parent?.run) {
    identity.push(signed("handed this task by", `run ${parent.run}`));
    identity.push(signed("with credential", str(parent.credential)));
  }

  // What protects the run.
  const protection: Fact[] = [signed("tier", str(contract.tier ?? "quick"))];
  for (const edge of Object.keys(thumbs).sort()) {
    const beat = [...blocks].reverse().find((b) => b.edge === edge && b.kind === "heartbeat");
    const ext = (edge === "wrapper" ? start?.body?.ext : beat?.body?.ext) as Record<string, unknown> | undefined;
    const attested = ext?.attestation ?? ext?.["agentrust:attestation"];
    protection.push(signed(`edge ${edge}`, `key ${thumbs[edge]?.[0]?.slice(0, 16) ?? "?"}…` +
      (typeof attested === "string" ? `, attestation: ${attested}` : "")));
  }

  // Models: allowed, and used.
  const models = new Map<string, ModelInfo>();
  for (const b of of("model_call", "model-gateway")) {
    const name = str(b.body?.model);
    const m = models.get(name) ?? { name, inScope: modelScope ? modelScope.includes(name) : null,
                                    calls: 0, inputTokens: 0, outputTokens: 0 };
    const usage = (b.body?.usage ?? {}) as { input_tokens?: number; output_tokens?: number };
    m.calls += 1;
    m.inputTokens += usage.input_tokens ?? 0;
    m.outputTokens += usage.output_tokens ?? 0;
    models.set(name, m);
  }
  for (const name of modelScope ?? []) {
    if (!models.has(name)) models.set(name, { name, inScope: true, calls: 0, inputTokens: 0, outputTokens: 0 });
  }

  // Tools: the scope, the approved catalog, and every tool used or asked for.
  const answers = of("approval", "model-gateway");
  const digestOf = new Map(input.verified.blocks.map((b, i) => [b, input.verified.digests[i] ?? ""]));
  const allowedForRun = new Map<string, Block>();
  const allowing: [string, string][] = []; // [tool asked for, the approval's digest]
  for (const a of answers) {
    if (a.body?.decision === "approved" && a.body?.remember === "tool" && !NO_ONE.has(str(a.body?.approver))
        && typeof a.body?.tool === "string") {
      allowing.push([a.body.tool, digestOf.get(a) ?? ""]);
      if (!allowedForRun.has(a.body.tool)) allowedForRun.set(a.body.tool, a);
    }
  }
  const names = new Set<string>([...(toolScope ?? [])]);
  const entries = input.catalog?.matches ? input.catalog.entries : [];
  for (const e of entries) if (typeof e.tool_name === "string") names.add(e.tool_name);
  for (const b of of("tool_call", "cmcp")) names.add(str(b.body?.tool));
  // A tool the model asked for under another name counts as cMCP's.
  for (const b of of("model_call", "model-gateway")) {
    for (const t of (b.body?.requested_tools ?? []) as { tool?: string }[]) {
      const asked = str(t.tool);
      if (![...names].some((n) => sameTool(asked, n, aliases))) names.add(asked);
    }
  }
  const tools: ToolInfo[] = [...names].sort().map((name) => {
    const calls = of("tool_call", "cmcp").filter((b) => b.body?.tool === name);
    const decisions: Record<string, number> = {};
    for (const c of calls) decisions[str(c.body?.decision)] = (decisions[str(c.body?.decision)] ?? 0) + 1;
    const entry = entries.find((e) => e.tool_name === name);
    const catalog: Fact[] = entry ? [
      { label: "server", value: `${str(entry.server?.display_name)} (${str(entry.server?.transport)})`, source: "kept" },
      { label: "sensitivity", value: `${str(entry.sensitivity_level)}, ${str(entry.compliance_domain)}`, source: "kept" },
      { label: "approved", value: `by ${str(entry.approved_by)} at ${str(entry.added_at)}`, source: "kept" },
      { label: "does", value: str(entry.approved_definition?.description ?? ""), source: "kept" },
    ] : [];
    const allowed = [...allowedForRun.entries()].find(([asked]) => sameTool(asked, name, aliases));
    const exception = except.find((e) => sameTool(e, name, aliases)) ?? null;
    const free = exception !== null;
    const status: ToolInfo["status"] = !approvals ? "no approvals" : free ? "runs without asking"
      : allowed ? "allowed for the run" : "asks first";
    return {
      name, inScope: toolScope ? toolScope.includes(name) : null, catalog, status,
      allowedBy: allowed ? `${str(allowed[1].body?.approver)}, at ${new Date(allowed[1].t.observed_at).toISOString()}` : null,
      exception, allowances: allowing.filter(([asked]) => sameTool(asked, name, aliases)).map(([, d]) => d),
      calls: calls.length, decisions,
    };
  });

  // Hand-offs it made.
  const results = of("delegation_result", "ca2a");
  const handOffs: HandOffInfo[] = of("delegation", "ca2a").map((d) => {
    const child = typeof d.body?.child_run === "string" ? d.body.child_run : null;
    const back = results.find((r) => r.body?.child_run === child);
    return { child, handover: typeof d.body?.handover === "string" ? d.body.handover : null,
             handed: (d.body?.approvals as Record<string, unknown>) ?? null,
             outcome: back ? str(back.body?.outcome) : null };
  });

  // What it must ask.
  const oversight: Fact[] = [];
  if (!approvals) {
    oversight.push(signed("approvals", "off: its actions are not held for a person"));
  } else {
    const denied = answers.filter((a) => a.body?.decision === "rejected" && a.body?.approver !== "shutdown").length;
    oversight.push(signed("approvals", `on: each action waits up to ${approvals.timeout_seconds} s for a person`));
    if (approvals.deny_limit !== undefined) {
      oversight.push(signed("deny limit", `${approvals.deny_limit} (${denied} denied so far)`));
    }
    oversight.push(signed("explores every denial", approvals.explore_all === true ? "yes" : "no: only when a person asks"));
    if (except.length) oversight.push(signed("runs without asking", except.join(", ")));
    if (Object.keys(aliases).length) {
      oversight.push(signed("tool names", Object.entries(aliases).map(([k, v]) => `${k} = ${v}`).join(", ")));
    }
    for (const [tool, commitment] of Object.entries((approvals.guidance ?? {}) as Record<string, string>)) {
      const text = input.guidance?.get(commitment);
      oversight.push(text ? { label: `guidance for ${tool}`, value: text, source: "kept" }
        : signed(`guidance for ${tool}`, `committed (${commitment.slice(0, 19)}…), text not kept here`));
    }
  }

  // Limits and thresholds the contract sets.
  const limits: Fact[] = [];
  for (const [key, value] of Object.entries((contract.limits ?? {}) as Record<string, unknown>)) {
    limits.push(signed(key.replaceAll("_", " "), str(value)));
  }
  for (const [key, value] of Object.entries((contract.signals ?? {}) as Record<string, unknown>)) {
    limits.push(signed(`signal ${key.replaceAll("_", " ")}`, str(value)));
  }
  for (const [key, value] of Object.entries((contract.heartbeat ?? {}) as Record<string, unknown>)) {
    limits.push(signed(`heartbeat ${key.replaceAll("_", " ")}`, str(value)));
  }

  // What it did.
  const count = (kind: string) => of(kind).length;
  const approved = answers.filter((a) => a.body?.decision === "approved").length;
  const activity: Fact[] = [
    { label: "model calls", value: String(count("model_call")), source: "derived" },
    { label: "tool calls", value: String(count("tool_call")), source: "derived" },
    { label: "answers", value: `${approved} allowed, ${answers.length - approved} denied`, source: "derived" },
    { label: "hand-offs", value: String(handOffs.length), source: "derived" },
    { label: "incidents", value: `${verified.incidents.length}`, source: "derived" },
  ];
  const explored = of("alternatives").length;
  if (explored) activity.splice(3, 0, { label: "explored", value: `${explored} times`, source: "derived" });

  const policies = input.policies?.matches
    ? input.policies.policies.map((p) => ({ id: p.id ?? p.position, effect: p.effect }))
    : [];
  const outcome = end ? `ended: ${str(end.body?.outcome)}` : "running";
  return {
    name: input.label || str(contract.name ?? requester.id ?? input.run), role: input.role, run: input.run,
    runId: start ? verified.digests[blocks.indexOf(start)] ?? null : null, status: outcome, identity, protection,
    models: [...models.values()], modelScope, tools, toolScope, handOffs, oversight, limits, activity, policies,
    rules: rulesOf(input.controls ?? null, blocks),
  };
}

/** The rules the person keeps for the agent, as the contract signs them. */
export function rulesOf(controls: ControlsView | null, blocks: readonly Block[]): Fact[] {
  if (!controls) return [];
  const out: Fact[] = controls.rules.map((r, n) => ({
    label: `restrict ${r.kind} (rule ${n}${r.run ? ", this run only" : ""})`,
    value: r.pattern === null ? "its pattern is a commitment; the pattern is not kept with this run"
      : `${r.pattern}${r.reason ? ` (${r.reason}, as kept; not signed)` : ""}`,
    source: r.source ?? "signed",
  }));
  out.push({ label: "refusals before the run stops", value: String(controls.limit), source: "signed" });
  if (controls.explore) out.push({ label: "a refusal", value: "is explored: the model proposes other ways, you choose", source: "signed" });
  for (const p of controls.runPrefer) out.push({ label: "prefer (this run only)", value: p, source: "kept" });
  if (controls.instructed) {
    out.push(controls.instructions !== null
      ? { label: "told the model", value: controls.instructions, source: "kept" }
      : { label: "told the model", value: "a text the contract commits to (not kept with this run)", source: "signed" });
  }
  const refused = blocks.filter((b) => b.kind === "approval" && b.body?.approver === "controls").length;
  out.push({ label: "refused in this run", value: String(refused), source: "derived" });
  return out;
}

function manifestWords(read: unknown): string {
  const r = (read ?? {}) as Record<string, unknown>;
  return ["name", "version", "publisher"].filter((k) => typeof r[k] === "string").map((k) => `${k} ${str(r[k])}`).join(", ")
    || "read, no name stated";
}
