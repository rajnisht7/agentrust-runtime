// The task contract, as the run was signed for: every member read from the
// signed contract, with what verification established about it and what it
// did not (docs/rfcs/task-contract.md, sections 2 to 4).

import { contractDigest, jwkThumbprint } from "@agentrust-io/trust-record-verify";
import type { Line } from "./content";
import type { Block, Verified } from "./model";

export interface Section {
  title: string;
  lines: Line[];
}

/** Facts computed once, with the run's verification (they need WebCrypto). */
export interface ContractFacts {
  digest: string | null;
  /** edge -> the thumbprints of the keys the contract pins for it. */
  keys: Record<string, string[]>;
}

export async function contractFacts(contract: unknown): Promise<ContractFacts> {
  let digest: string | null = null;
  const keys: Record<string, string[]> = {};
  try {
    digest = await contractDigest(contract);
  } catch {
    // Not a contract with a canonical form: verification reports it.
  }
  const pinned = (contract as { edge_keys?: unknown } | null)?.edge_keys;
  if (pinned && typeof pinned === "object") {
    for (const [edge, list] of Object.entries(pinned)) {
      keys[edge] = [];
      for (const jwk of Array.isArray(list) ? list : []) {
        try {
          keys[edge].push(await jwkThumbprint(jwk));
        } catch {
          keys[edge].push("not a valid key");
        }
      }
    }
  }
  return { digest, keys };
}

const CONTRACT_FAILURES = ["contract_schema_invalid", "contract_signature_invalid", "requester_not_trusted"];

const list = (value: unknown) => (Array.isArray(value) ? value.map(String) : []);

/** The contract's sections; *v* is the run as verified here, *taskText* the
 * task text the wrapper kept, already checked against the contract's commitment. */
export function contractSections(contract: unknown, v: Verified, facts: ContractFacts,
                                 taskText: string | null = null): Section[] {
  const c = (contract && typeof contract === "object" ? contract : {}) as Record<string, any>;
  const codes = v.report?.verification.codes ?? [];
  const failed = codes.filter((x) => CONTRACT_FAILURES.includes(x));
  const signed = (label: string, value: string): Line => ({ label, value, source: "signed" });
  const derived = (label: string, value: string): Line => ({ label, value, source: "derived" });
  const absent = (label: string, value: string): Line => ({ label, value, source: null });

  const sections: Section[] = [];
  sections.push({
    title: "The contract",
    lines: [
      failed.length
        ? derived("signature", `does not verify: ${failed.join(", ")}; nothing below is established`)
        : derived("signature", "signed by the requester key it names; checked here"),
      derived("digest", facts.digest ?? "has no canonical form"),
      codes.includes("contract_not_bound")
        ? derived("bound to the run", "no: run_start names another contract")
        : derived("bound to the run", failed.length ? "not checked" : "yes: run_start names this digest"),
      typeof c.name === "string" ? signed("name", c.name) : absent("name", "none given"),
      signed("version", String(c.v)),
      signed("tier", String(c.tier)),
    ],
  });

  const requester = (c.requester ?? {}) as Record<string, unknown>;
  sections.push({
    title: "Who asked",
    lines: [
      signed("requester", String(requester.id)),
      signed("key", `thumbprint ${String((c.sig as { kid?: unknown } | undefined)?.kid)}`),
      derived("holder", "who holds this key is not checked here; that needs trusted requester keys"),
    ],
  });

  const task = (c.task ?? {}) as Record<string, unknown>;
  const scope = c.scope as Record<string, unknown> | undefined;
  const used = usedIn(v.blocks);
  const allowed = (name: string, what: "tools" | "models", seen: string[]): Line[] => {
    if (!scope || !(what in scope)) return [absent(name, "not restricted (no list in the contract)")];
    const permitted = list(scope[what]);
    const out = permitted.length ? permitted.join(", ") : "none (an empty list allows nothing)";
    const outside = seen.filter((s) => !permitted.includes(s));
    return [
      signed(name, out),
      derived(`${name}: used`, seen.length ? seen.join(", ") +
              (outside.length ? `; outside the list: ${outside.join(", ")}` : "; all within the list") : "none"),
    ];
  };
  sections.push({
    title: "The task",
    lines: [
      signed("statement", String(task.statement_commitment)),
      taskText !== null
        ? { label: "its text", value: taskText, source: "kept" }
        : derived("its text", "not in the record: a salted digest, readable only when the requester discloses the statement and salt"),
      ...allowed("tools allowed", "tools", used.tools),
      ...allowed("models allowed", "models", used.models),
      Array.isArray(c.plan) && c.plan.length
        ? signed("plan", c.plan.map((s: { tool?: unknown }) => String(s.tool)).join(" → "))
        : absent("plan", "none given"),
      ...(c.manifest ? [signed("agent manifest", String(c.manifest))] : [absent("agent manifest", "none named")]),
      ...(c.intent_ref ? [signed("intent", String(c.intent_ref))] : []),
    ],
  });

  // What the run used, always; beside each limit when the contract sets one.
  const limits = (c.limits ?? {}) as Record<string, unknown>;
  const limitLines: Line[] = [];
  const pair = (key: string, label: string, usedLabel: string, actual: number | null) => {
    if (typeof limits[key] === "number") limitLines.push(signed(label, String(limits[key])));
    limitLines.push(derived(usedLabel, actual === null ? "not known (no run_start)" : String(actual)));
  };
  if (!["max_steps", "max_seconds", "max_input_tokens", "max_output_tokens"].some((k) => typeof limits[k] === "number")) {
    limitLines.push(absent("limits", "none given"));
  }
  pair("max_steps", "max steps (tool calls)", "tool calls used", used.steps);
  pair("max_seconds", "max seconds (edges' clocks)", "seconds used (edges' clocks)", used.seconds);
  pair("max_input_tokens", "max input tokens", "input tokens used", used.inputTokens);
  pair("max_output_tokens", "max output tokens", "output tokens used", used.outputTokens);
  sections.push({ title: "Limits and use", lines: limitLines });

  // Your rules: those kept for every run and the agent, then this run's own.
  const controls = c.controls as Record<string, any> | undefined;
  if (controls && Array.isArray(controls.restrict)) {
    const lines: Line[] = (controls.restrict as Record<string, unknown>[]).map((r, n) => signed(
      `restrict ${String(r.kind)} (rule ${n})${r.layer === "run" ? ", this run only" : ""}`,
      typeof r.pattern === "string" ? r.pattern : "its pattern is a commitment (the run keeps the pattern)"));
    lines.push(signed("refusals before the run stops", String(controls.limit)));
    if (controls.explore === true) lines.push(signed("a refusal", "is explored: the model proposes other ways"));
    lines.push(typeof controls.prefer === "string"
      ? signed("preferences sent to the model", `a text this commits to: ${String(controls.prefer).slice(0, 19)}…`)
      : absent("preferences sent to the model", "none"));
    sections.push({ title: "Your rules", lines });
  }

  const beat = (c.heartbeat ?? {}) as Record<string, unknown>;
  const setting = (key: string, label: string, fallback: number) =>
    typeof beat[key] === "number" ? signed(label, String(beat[key])) : absent(label, `${fallback} (the default; not in the contract)`);
  const signalsSet = (c.signals ?? {}) as Record<string, unknown>;
  const threshold = (key: string, label: string, fallback: string) =>
    key in signalsSet ? signed(label, JSON.stringify(signalsSet[key])) : absent(label, `${fallback} (the default)`);
  const baseline = (c.baseline?.max_calls_per_tool_per_min ?? null) as Record<string, number> | null;
  sections.push({
    title: "Heartbeats and signals",
    lines: [
      setting("every_seconds", "heartbeat every seconds", 10),
      setting("every_blocks", "heartbeat every blocks", 10),
      setting("missed_after", "missed after (beats)", 3),
      threshold("loop_repeats", "loop after repeats", "3"),
      threshold("failure_streak", "failure streak", "3"),
      threshold("budget_percents", "budget percents", "[50, 80, 100]"),
      baseline
        ? signed("baseline calls/min", Object.entries(baseline).map(([t, n]) => `${t}: ${n}`).join(", "))
        : absent("baseline calls/min", "none given"),
    ],
  });

  sections.push({
    title: "Pinned edge keys",
    lines: Object.entries(facts.keys).flatMap(([edge, prints]) =>
      prints.map((print) => {
        const count = v.blocks.filter((b) => b.edge === edge && b.sig?.kid === print).length;
        return derived(edge, `${print}: signed ${count} block${count === 1 ? "" : "s"} of this run`);
      })),
  });
  return sections;
}

/** What the run used, counted exactly as the budget signal counts it
 * (trust-record-verify signals.ts): steps are cMCP's tool_call blocks, tokens
 * the sum over the model gateway's model_call blocks, seconds the furthest any
 * block got past run_start, by the edges' clocks. */
export function usedIn(blocks: Block[]): {
  tools: string[]; models: string[]; steps: number; seconds: number | null;
  inputTokens: number; outputTokens: number;
} {
  const tools = new Set<string>();
  const models = new Set<string>();
  let inputTokens = 0;
  let outputTokens = 0;
  let steps = 0;
  for (const b of blocks) {
    if (b.edge === "cmcp" && b.kind === "tool_call") {
      steps++;
      if (typeof b.body?.tool === "string") tools.add(b.body.tool);
    }
    if (b.edge === "model-gateway" && b.kind === "model_call") {
      if (typeof b.body?.model === "string") models.add(b.body.model);
      const usage = (b.body?.usage ?? {}) as Record<string, unknown>;
      if (typeof usage.input_tokens === "number") inputTokens += usage.input_tokens;
      if (typeof usage.output_tokens === "number") outputTokens += usage.output_tokens;
    }
  }
  const start = blocks.find((b) => b.kind === "run_start")?.t?.observed_at;
  let furthest: number | null = null;
  if (typeof start === "number") {
    for (const b of blocks) {
      const at = b.t?.observed_at;
      if (typeof at === "number" && (furthest === null || at - start > furthest)) furthest = at - start;
    }
  }
  return { tools: [...tools].sort(), models: [...models].sort(), steps,
           seconds: furthest === null ? null : furthest / 1000, inputTokens, outputTokens };
}
