// The evidence for one action: what was in front of the model when it asked
// for it, in the order the agent worked, read from the run's verified record
// and the content kept beside it that this page checked against its
// commitments. Each item is linked to its block where a signed link or an
// exact match proves it, never by a guess. It says what the model had in its
// input, not why it decided: nothing outside a model sees that.

import type { Block, Node } from "./model";

/** One message part of a model's input, whatever the provider's format. */
export interface ContextItem {
  role: "instructions" | "user" | "assistant" | "tool";
  text: string;
  /** An assistant turn's tool calls (their ids, names and inputs as JSON text). */
  calls?: { id: string; name: string; input: string }[];
  /** A tool result: the call it answers, and whether the tool said it failed. */
  answers?: string;
  error?: boolean;
  /** Parts that are not text (an image, a document), counted. */
  other?: number;
}

const decoder = new TextDecoder("utf-8", { fatal: false });

function parsed(bytes: Uint8Array | undefined): any {
  if (!bytes) return undefined;
  try {
    return JSON.parse(decoder.decode(bytes));
  } catch {
    return undefined;
  }
}

/** The text of a content value: a string, or the text parts of a list of parts. */
function textOf(content: unknown): { text: string; other: number } {
  if (typeof content === "string") return { text: content, other: 0 };
  if (!Array.isArray(content)) return { text: "", other: 0 };
  const texts: string[] = [];
  let other = 0;
  for (const part of content) {
    const kind = (part as { type?: unknown })?.type;
    const t = (part as { text?: unknown })?.text;
    if ((kind === "text" || kind === "input_text" || kind === "output_text") && typeof t === "string") texts.push(t);
    else if (kind !== "tool_use" && kind !== "tool_result") other++;
  }
  return { text: texts.join("\n"), other };
}

const json = (value: unknown): string => (typeof value === "string" ? value : JSON.stringify(value ?? {}));

/** A request to a model as its parts, in order: Anthropic Messages, OpenAI Chat
 * Completions, or OpenAI Responses. Empty when it is none of these. */
export function contextOf(request: Uint8Array | undefined): { items: ContextItem[]; elsewhere: boolean } {
  const body = parsed(request);
  const items: ContextItem[] = [];
  if (!body || typeof body !== "object") return { items, elsewhere: false };
  const push = (role: ContextItem["role"], content: unknown, more: Partial<ContextItem> = {}) => {
    const { text, other } = textOf(content);
    if (text || other || more.calls?.length || more.answers !== undefined) {
      items.push({ role, text, ...(other ? { other } : {}), ...more });
    }
  };
  // Responses: instructions, then the input items.
  if (body.input !== undefined && body.messages === undefined) {
    if (typeof body.instructions === "string") push("instructions", body.instructions);
    const input = typeof body.input === "string" ? [{ type: "message", role: "user", content: body.input }] : body.input;
    for (const it of Array.isArray(input) ? input : []) {
      if (it?.type === "function_call" || it?.type === "custom_tool_call") {
        // A custom (free-form) tool's input is text; a function's, JSON arguments.
        const input = it.type === "custom_tool_call" ? String(it.input ?? "") : json(it.arguments);
        items.push({ role: "assistant", text: "", calls: [{ id: String(it.call_id ?? it.id ?? ""), name: String(it.name ?? ""),
                                                           input }] });
      } else if (it?.type === "function_call_output" || it?.type === "custom_tool_call_output") {
        // An output is text, or a list of parts.
        push("tool", Array.isArray(it.output) ? it.output : typeof it.output === "string" ? it.output : json(it.output),
             { answers: String(it.call_id ?? "") });
      } else if (it?.type === "reasoning" || it?.type === "additional_tools") {
        // The model's own reasoning (encrypted, not readable here) and tool definitions: not evidence.
        continue;
      } else if (it?.type === "message" || it?.role) {
        const role = it.role === "assistant" ? "assistant" : it.role === "system" || it.role === "developer"
          ? "instructions" : "user";
        push(role, it.content);
      }
    }
    // A conversation the provider keeps: the earlier turns are not in this request.
    return { items, elsewhere: typeof body.previous_response_id === "string" };
  }
  // Anthropic: system, then messages whose content may hold tool_use and tool_result parts.
  if (body.system !== undefined) push("instructions", body.system);
  for (const m of Array.isArray(body.messages) ? body.messages : []) {
    if (m?.role === "system" || m?.role === "developer") {
      push("instructions", m.content);
    } else if (m?.role === "tool") {  // OpenAI Chat: a tool result of its own
      push("tool", m.content, { answers: String(m.tool_call_id ?? "") });
    } else if (m?.role === "assistant") {
      const calls: ContextItem["calls"] = [];
      for (const c of Array.isArray(m.tool_calls) ? m.tool_calls : []) {  // OpenAI Chat
        calls.push({ id: String(c?.id ?? ""), name: String(c?.function?.name ?? ""), input: json(c?.function?.arguments) });
      }
      for (const part of Array.isArray(m.content) ? m.content : []) {  // Anthropic
        if (part?.type === "tool_use") calls.push({ id: String(part.id ?? ""), name: String(part.name ?? ""), input: json(part.input) });
      }
      push("assistant", m.content, calls.length ? { calls } : {});
    } else {
      // A user turn: its text, then each tool result in it (Anthropic).
      const parts = Array.isArray(m?.content) ? m.content : null;
      if (parts) {
        const rest = parts.filter((p: any) => p?.type !== "tool_result");
        if (rest.length) push("user", rest);
        for (const p of parts.filter((x: any) => x?.type === "tool_result")) {
          push("tool", p.content, { answers: String(p.tool_use_id ?? ""), ...(p.is_error === true ? { error: true } : {}) });
        }
      } else {
        push("user", m?.content);
      }
    }
  }
  return { items, elsewhere: false };
}

export type EvidenceKind = "instructions" | "task" | "message" | "reply" | "tool_result" | "machine";

export interface EvidenceItem {
  key: string;
  kind: EvidenceKind;
  title: string;
  /** All of it, for View more detail. */
  text: string;
  /** New since the model's previous call. */
  fresh: boolean;
  /** The block to show it at, when a signed link or an exact match proves one. */
  block: string | null;
  /** Where it came from, in words. */
  source: string | null;
  /** Values of the action's input that first appear here (exact matches). */
  origins: string[];
  error?: boolean;
  /** More about it, for View more detail. */
  details: { label: string; value: string }[];
  /** Machine: where it was, as the watch classed it, and how many such calls. */
  place?: string;
  times?: number;
}

/** Places on the machine where a call is worth a look; the rest (system
 * libraries, devices, the agent's own files, temporary files, the run's own
 * edges, name lookups) are routine for any program. */
export const NOTABLE_PLACES = new Set(["work", "home", "private", "internet", "other", "controls", "local"]);

export interface Evidence {
  /** The model call that asked for the action, and the action's position in it. */
  model: string;
  index: number;
  tool: string;
  input: string | null;
  items: EvidenceItem[];
  machine: EvidenceItem[];
  /** Why there is less than all of it, when there is. */
  notes: string[];
}

type Kept = ReadonlyMap<string, Uint8Array>;

const keptText = (kept: Kept, c: unknown): string | null => {
  const b = typeof c === "string" ? kept.get(c) : undefined;
  return b ? decoder.decode(b) : null;
};

/** The model call and action position an action block is, or comes from:
 * a requested tool (given), an approval (its approves and index), or a call
 * cMCP carried (the latest model call before it asking for equal arguments). */
export function actionOf(nodes: readonly Node[], digest: string, index: number | null)
  : { model: Node; index: number } | null {
  const node = nodes.find((n) => n.digest === digest);
  if (!node) return null;
  const body = node.block.body as Record<string, unknown>;
  if (node.block.kind === "model_call") {
    const asked = Array.isArray(body.requested_tools) ? body.requested_tools : [];
    return index !== null && index >= 0 && index < asked.length ? { model: node, index } : null;
  }
  if (node.block.kind === "approval" && typeof body.approves === "string" && typeof body.index === "number") {
    const model = nodes.find((n) => n.digest === body.approves);
    return model ? { model, index: body.index } : null;
  }
  if (node.block.kind === "tool_call" && typeof body.args === "string") {
    const before = (n: Node) => (n.block.t?.observed_at ?? 0) <= (node.block.t?.observed_at ?? 0);
    for (const n of [...nodes].reverse()) {
      if (n.block.kind !== "model_call" || !before(n)) continue;
      const asked = (n.block.body as { requested_tools?: { args?: unknown }[] }).requested_tools ?? [];
      const i = asked.findIndex((t) => t.args === body.args);
      if (i >= 0) return { model: n, index: i };
    }
  }
  return null;
}

/** Each string of at least 8 characters in a JSON value: what is traced to where it first appears. */
function valuesIn(value: unknown, out: Set<string> = new Set()): Set<string> {
  if (typeof value === "string") {
    if (value.length >= 8) out.add(value);
  } else if (Array.isArray(value)) {
    for (const v of value) valuesIn(v, out);
  } else if (value && typeof value === "object") {
    for (const v of Object.values(value)) valuesIn(v, out);
  }
  return out;
}

const clip = (s: string, n = 200): string => (s.length > n ? `${s.slice(0, n)}…` : s);

/** The evidence for action *index* of model call *model*. *task*: the run's task
 * as kept and checked, if any. */
export function evidenceFor(nodes: readonly Node[], kept: Kept, model: Node, index: number,
                            task: string | null = null): Evidence {
  const body = model.block.body as { request?: unknown; requested_tools?: { tool?: unknown; args?: unknown }[] };
  const action = body.requested_tools?.[index] ?? {};
  const inputText = keptText(kept, action.args);
  const notes: string[] = [];
  const request = typeof body.request === "string" ? kept.get(body.request) : undefined;
  if (!request) notes.push("The run did not keep this model call's request, so only the signed record is shown: its input cannot be read.");
  const { items: context, elsewhere } = contextOf(request);
  if (elsewhere) notes.push("The provider keeps the earlier turns of this conversation: only what this request sent is here.");

  const at = (n: Node) => n.block.t?.observed_at ?? 0;
  const models = nodes.filter((n) => n.block.kind === "model_call" && n.block.edge === "model-gateway"
                                     && at(n) < at(model));
  const results = nodes.filter((n) => n.block.kind === "tool_result" && n.block.edge === "cmcp");
  const responses = models.map((n) => ({ node: n,
    raw: keptText(kept, (n.block.body as { response?: unknown }).response) ?? "" }));
  const callFor = (id: string): Node | null =>
    id ? responses.find((r) => r.raw.includes(id))?.node ?? null : null;
  const lastAssistant = context.map((c) => c.role).lastIndexOf("assistant");
  const names = new Map<string, { name: string; input: string }>();
  for (const c of context) for (const call of c.calls ?? []) names.set(call.id, call);

  const items: EvidenceItem[] = context.map((c, i) => {
    const fresh = i > lastAssistant;
    const base = { key: `c${i}`, fresh, text: c.text, origins: [] as string[], details: [] as { label: string; value: string }[] };
    if (c.other) base.details.push({ label: "also", value: `${c.other} part${c.other === 1 ? "" : "s"} that are not text (an image, a document)` });
    if (c.role === "instructions") {
      return { ...base, kind: "instructions", title: "Instructions to the model", block: null,
               source: "the agent's system prompt" };
    }
    if (c.role === "user") {
      const isTask = task !== null && c.text.includes(task);
      return { ...base, kind: isTask ? "task" : "message", title: isTask ? "The task" : "A message to the model",
               block: isTask ? nodes.find((n) => n.block.kind === "run_start")?.digest ?? null : null,
               source: isTask ? "the run's task, as its contract commits to it" : "the agent's message" };
    }
    if (c.role === "assistant") {
      const linked = c.calls?.map((x) => callFor(x.id)).find(Boolean)
        ?? (c.text.length >= 20 ? responses.find((r) => r.raw.includes(c.text))?.node : null) ?? null;
      const asked = (c.calls ?? []).map((x) => `${x.name}(${clip(x.input, 120)})`).join(", ");
      return { ...base, kind: "reply", title: asked ? `The model asked for ${asked}` : "The model's reply",
               text: c.text || asked, block: linked?.digest ?? null,
               source: linked ? "an earlier model call of this run"
                 : "an earlier reply, not matched to one of this run's model calls" };
    }
    // A tool result: through cMCP when its text is a result cMCP signed, else the agent's own tool.
    const cmcp = results.find((r) => keptText(kept, (r.block.body as { result?: unknown }).result) === c.text);
    const called = c.answers ? names.get(c.answers) : undefined;
    const tool = cmcp ? String((cmcp.block.body as { tool?: unknown }).tool) : called?.name ?? "a tool";
    if (called) base.details.push({ label: "asked with", value: called.input });
    if (cmcp) base.details.push({ label: "signed by", value: "cMCP, in a tool_result block whose result commits to exactly this text" });
    return { ...base, kind: "tool_result", title: `Result of ${tool}`, error: c.error,
             block: cmcp?.digest ?? (c.answers ? callFor(c.answers)?.digest ?? null : null),
             source: cmcp ? `cMCP carried ${tool}` : `the agent's own tool ${tool} (not through cMCP)` };
  });

  // Where the action's values first appear (exact, character for character).
  let parsedInput: unknown = inputText;
  try {
    parsedInput = inputText === null ? null : JSON.parse(inputText);
  } catch {
    // a value that is not JSON is traced as it is
  }
  for (const value of valuesIn(parsedInput)) {
    const first = items.find((it) => it.text.includes(value));
    if (first) first.origins.push(value);
  }

  // What the watch saw since the model's previous call, up to this one.
  const since = models.length ? Math.max(...models.map(at)) : -Infinity;
  const machine: EvidenceItem[] = [];
  const seen = new Map<string, EvidenceItem>();
  for (const n of nodes) {
    if (n.block.kind !== "activity" || n.block.edge !== "watch" || at(n) <= since || at(n) > at(model)) continue;
    const entries = (n.block.body as { entries?: Record<string, unknown>[] }).entries ?? [];
    entries.forEach((e, i) => {
      const target = keptText(kept, e.target);
      const count = typeof e.count === "number" ? e.count : 1;
      const same = `${String(e.op)}\u0000${target ?? String(e.target)}`;
      const known = seen.get(same);
      if (known) {  // the same call again: one line, counted
        known.times = (known.times ?? 1) + count;
        return;
      }
      const item: EvidenceItem = {
        key: `${n.digest}:${i}`, kind: "machine", fresh: true, origins: [], block: n.digest, place: String(e.place),
        times: count, title: `${String(e.op)} ${target ?? "(not kept)"}`, text: "",  // the title says it all
        source: `the watch, ${String(e.place)}`,
        details: [{ label: "place", value: String(e.place) }, { label: "process", value: String(e.process) },
                  ...(e.held ? [{ label: "held", value: JSON.stringify(e.held) }] : [])],
      };
      seen.set(same, item);
      machine.push(item);
    });
  }
  return { model: model.digest, index, tool: String(action.tool ?? ""), input: inputText, items, machine, notes };
}

/** One action of a run, for choosing which one's evidence to see. */
export interface RunAction {
  digest: string;
  index: number;
  tool: string;
  input: string | null;
  at: number;
}

/** Every action the model asked for in a run, in the order asked. */
export function actionsOf(nodes: readonly Node[], kept: Kept): RunAction[] {
  const out: RunAction[] = [];
  for (const n of nodes) {
    if (n.block.kind !== "model_call" || n.block.edge !== "model-gateway") continue;
    const asked = (n.block.body as { requested_tools?: { tool?: unknown; args?: unknown }[] }).requested_tools ?? [];
    asked.forEach((a, index) => out.push({ digest: n.digest, index, tool: String(a.tool ?? ""),
                                           input: keptText(kept, a.args), at: n.block.t?.observed_at ?? 0 }));
  }
  return out.sort((a, b) => a.at - b.at || a.index - b.index);
}
