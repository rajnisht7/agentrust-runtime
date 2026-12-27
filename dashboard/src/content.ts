// What a run's blocks stand for, for its owner: the content the edges kept,
// checked here against the signed commitments, and read into plain lines.
//
// Every line says where it comes from:
//   "signed"  read from a signed block;
//   "kept"    content whose keyed commitment this page recomputed and found
//             equal to the one in the signed block;
//   "derived" computed from signed facts by the rule its text states.
// Nothing is guessed: content that was not kept, or does not match, is shown
// as not kept.

import { secretWords } from "./asks";
import { approverWords } from "./asks";
import { ruleWords, type RuleView } from "./rules";
import { howEnded, inputLabel, ruleLabel, type Block } from "./model";
import { clock } from "./time";

export type Source = "signed" | "kept" | "derived" | "claim" | "local";

export interface Line {
  label: string;
  value: string;
  source: Source | null; // null: nothing to show ("not kept")
}

/** Kept content, only the values that matched their commitment. */
export interface Kept {
  values: Map<string, Uint8Array>;
  /** Items whose data did not match their commitment (not shown). */
  rejected: number;
  /** Whether the run kept content at all. */
  any: boolean;
}

export const NOTHING_KEPT: Kept = { values: new Map(), rejected: 0, any: false };

export function fromBase64url(text: string): Uint8Array {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const raw = atob(b64);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

function hex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Check each kept item against its commitment under the run's key. */
export async function checkKept(served: { key: string | null; items: unknown[] }): Promise<Kept> {
  if (!served.key || !Array.isArray(served.items) || served.items.length === 0) return NOTHING_KEPT;
  const key = await crypto.subtle.importKey("raw", fromBase64url(served.key) as BufferSource,
                                            { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const values = new Map<string, Uint8Array>();
  let rejected = 0;
  for (const item of served.items) {
    const { commitment, data } = (item ?? {}) as { commitment?: unknown; data?: unknown };
    if (typeof commitment !== "string" || typeof data !== "string") {
      rejected++;
      continue;
    }
    let bytes: Uint8Array;
    try {
      bytes = fromBase64url(data);
    } catch {
      rejected++;
      continue;
    }
    const mac = "hmac-sha256:" + hex(await crypto.subtle.sign("HMAC", key, bytes as BufferSource));
    if (mac === commitment) values.set(commitment, bytes);
    else rejected++;
  }
  return { values, rejected, any: true };
}

/** *more* (values checked since) added to *old*. */
export function mergeKept(old: Kept, more: Kept): Kept {
  if (!more.any) return old;
  return { values: new Map([...old.values, ...more.values]), rejected: old.rejected + more.rejected, any: true };
}

// ── Reading kept bytes ───────────────────────────────────────────────────────

const decoder = new TextDecoder("utf-8", { fatal: false });
const text = (bytes: Uint8Array) => decoder.decode(bytes);

function parse(bytes: Uint8Array): any {
  try {
    return JSON.parse(text(bytes));
  } catch {
    return undefined;
  }
}

/** A JSON value as a short, exact, readable line. */
export function compact(value: unknown): string {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return Object.entries(value).map(([k, v]) => `${k}: ${JSON.stringify(v)}`).join(", ");
  }
  return JSON.stringify(value);
}

function blockText(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((c: any) => (c?.type === "text" ? String(c.text ?? "") : ""))
    .filter(Boolean)
    .join("\n");
}

const REMINDER = /^\s*<system-reminder>[\s\S]*<\/system-reminder>\s*$/;

/** The request's last turn: what was asked, the tool results handed back, and
 * any text parts the agent wrapped whole in <system-reminder> tags (Claude Code
 * adds its own context to the user's turn that way), kept apart from the ask. */
export function readRequest(bytes: Uint8Array): { asked?: string; returned?: string[]; context?: string[] } {
  const body = parse(bytes);
  // System messages (Claude Code ends with one) are instructions, not the turn.
  const messages = (Array.isArray(body?.messages) ? body.messages : [])
    .filter((m: any) => m?.role !== "system" && m?.role !== "developer");
  const last = messages.at(-1);
  if (!last) return {};
  // OpenAI: tool results are messages of their own, after the assistant's.
  if (last.role === "tool") {
    const trailing = [];
    for (let i = messages.length - 1; i >= 0 && messages[i]?.role === "tool"; i--) {
      trailing.unshift(blockText(messages[i].content));
    }
    return { returned: trailing };
  }
  if (last.role !== "user") return {};
  if (Array.isArray(last.content)) {
    const returned = last.content
      .filter((c: any) => c?.type === "tool_result")
      .map((c: any) => blockText(c.content) || (typeof c.content === "string" ? c.content : ""));
    const parts = last.content.filter((c: any) => c?.type === "text").map((c: any) => String(c.text ?? ""));
    const context = parts.filter((t: string) => REMINDER.test(t));
    const asked = parts.filter((t: string) => !REMINDER.test(t)).filter(Boolean).join("\n");
    return { ...(asked ? { asked } : {}), ...(returned.length ? { returned } : {}),
             ...(context.length ? { context } : {}) };
  }
  return { asked: blockText(last.content) };
}

export interface Answer {
  text: string;
  tools: { name: string; input: string }[];
  /** Input tokens served from the provider's cache, as its reply reports them. */
  cached?: number;
  /** The provider's error, when it answered with one (a rate limit, an overload). */
  error?: string;
}

/** The message of a provider's error object: Anthropic's {"type": "error",
 * "error": {...}} and OpenAI's {"error": {...}} both carry it in "error". */
function errorOf(e: any): string | undefined {
  const error = e?.error;
  if (!error) return undefined;
  if (typeof error === "string") return error;
  return String(error.message ?? error.type ?? "unknown error");
}

function cachedOf(usage: any): number | undefined {
  const n = usage?.cache_read_input_tokens ?? usage?.prompt_tokens_details?.cached_tokens;
  return typeof n === "number" ? n : undefined;
}

/** The model's reply, from a response body or a stream, Anthropic or OpenAI. */
export function readResponse(bytes: Uint8Array): Answer | null {
  const raw = text(bytes);
  if (/^(event|data):/m.test(raw.slice(0, 200))) return readStream(raw);
  const body = parse(bytes);
  const error = errorOf(body);
  if (error !== undefined) return { text: "", tools: [], error };
  if (body?.type === "message" && Array.isArray(body.content)) {
    return {
      cached: cachedOf(body.usage),
      text: blockText(body.content),
      tools: body.content.filter((c: any) => c?.type === "tool_use")
        .map((c: any) => ({ name: String(c.name), input: compact(c.input) })),
    };
  }
  const message = body?.choices?.[0]?.message;
  if (message) {
    return {
      cached: cachedOf(body.usage),
      text: typeof message.content === "string" ? message.content : "",
      tools: (message.tool_calls ?? []).map((c: any) => ({
        name: String(c?.function?.name), input: argumentsOf(c?.function?.arguments) })),
    };
  }
  return null;
}

function argumentsOf(raw: unknown): string {
  if (typeof raw !== "string") return compact(raw ?? {});
  try {
    return compact(JSON.parse(raw));
  } catch {
    return raw;
  }
}

function readStream(raw: string): Answer | null {
  let words = "";
  let cached: number | undefined;
  let error: string | undefined;
  const anthropic = new Map<number, { name: string; json: string }>();
  const openai = new Map<number, { name: string; json: string }>();
  let any = false;
  for (const event of raw.split(/\r\n\r\n|\n\n|\r\r/)) {
    const data = event.split(/\r\n|\r|\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("\n");
    if (!data || data === "[DONE]") continue;
    let e: any;
    try {
      e = JSON.parse(data);
    } catch {
      continue;
    }
    any = true;
    error = errorOf(e) ?? error;
    cached = cachedOf(e.message?.usage ?? e.usage) ?? cached;
    if (e.type === "content_block_start" && e.content_block?.type === "tool_use") {
      anthropic.set(e.index, { name: String(e.content_block.name), json: "" });
    } else if (e.type === "content_block_delta" && e.delta?.type === "text_delta") {
      words += e.delta.text ?? "";
    } else if (e.type === "content_block_delta" && e.delta?.type === "input_json_delta") {
      const call = anthropic.get(e.index);
      if (call) call.json += e.delta.partial_json ?? "";
    }
    for (const choice of e.choices ?? []) {
      if (typeof choice?.delta?.content === "string") words += choice.delta.content;
      for (const c of choice?.delta?.tool_calls ?? []) {
        const call = openai.get(c.index ?? 0) ?? { name: "", json: "" };
        if (c.function?.name) call.name = c.function.name;
        if (typeof c.function?.arguments === "string") call.json += c.function.arguments;
        openai.set(c.index ?? 0, call);
      }
    }
  }
  if (!any) return null;
  const tools = [...anthropic.values(), ...openai.values()]
    .map((c) => ({ name: c.name, input: argumentsOf(c.json || "{}") }));
  return { text: words, tools, ...(cached === undefined ? {} : { cached }), ...(error === undefined ? {} : { error }) };
}

// ── The lines for one block ──────────────────────────────────────────────────

export interface Context {
  kept: Kept;
  /** Whether content could be loaded at all (no service: opened from a file). */
  available: boolean;
  /** Blocks by digest, for a block's call or the run's start. */
  byDigest: Map<string, Block>;
  /** tool_call digest -> the model_call digest that asked for it (derived). */
  askedBy: Map<string, string>;
  /** Whether the run has a model-gateway edge at all. */
  modelEdge: boolean;
  /** The task text the wrapper kept, already checked against the contract. */
  task?: string | null;
  /** Names a block holds only as "sha256:" of their text (a rule or tool name
   * that is not an identifier), with the text cMCP's verified audit chain gives
   * for them: the hash of that text is the signed value. */
  named?: ReadonlyMap<string, string>;
  /** The end of each stopped edge's own log, as the wrapper kept it in the run
   * directory: what the process said before it stopped. Not signed. */
  logs?: ReadonlyMap<string, string>;
  /** Approvals' guidance texts, by the contract's commitment, already checked. */
  guidance?: ReadonlyMap<string, string>;
  /** The contract's restrictions, by position, patterns kept checked (rules.ts). */
  rules?: readonly RuleView[];
  /** Rules a person added during the run: each block's text (a preference, or a
   * command's pattern), kept and checked against its commitment (added.ts). */
  added?: ReadonlyMap<string, string>;
}

function seconds(ms: number): string {
  return ms < 1000 ? `${ms}\u00a0ms` : `${(ms / 1000).toFixed(3)}\u00a0s`;
}

/** An argument as a shell would need it written, so a command reads as typed. */
function shellWord(arg: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(arg) ? arg : `'${arg.replaceAll("'", `'\\''`)}'`;
}

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}…` : s);

/** Every line about the block *digest*; *full* keeps long values whole. */
export function lines(digest: string, block: Block, ctx: Context, full = false): Line[] {
  const body = block.body ?? {};
  const out: Line[] = [];
  const max = full ? Infinity : 280;
  const signed = (label: string, value: string) => out.push({ label, value, source: "signed" });
  const derived = (label: string, value: string) => out.push({ label, value, source: "derived" });
  // A name signed only as its hash, named by cMCP's verified audit chain.
  const namedBy = (value: unknown) => {
    const text = typeof value === "string" ? ctx.named?.get(value) : undefined;
    if (text) derived("policy says", `${text} (cMCP's audit chain names it; its SHA-256 is the signed value)`);
  };
  const kept = (label: string, commitment: unknown, show: (b: Uint8Array) => string | null) => {
    const bytes = typeof commitment === "string" ? ctx.kept.values.get(commitment) : undefined;
    if (!bytes) {
      out.push({ label, value: ctx.available ? "not kept" : "not available: opened from a file", source: null });
      return;
    }
    const value = show(bytes);
    out.push(value === null ? { label, value: "kept, but not in a form this page reads", source: null }
                            : { label, value: clip(value, max), source: "kept" });
  };

  signed("time", `${clock(block.t?.observed_at)} (${block.edge}'s clock)`);
  switch (block.kind) {
    case "run_start":
      signed("what", "the run started");
      if (ctx.task) out.push({ label: "task", value: clip(ctx.task, max), source: "kept" });
      if (typeof body.command === "string") {
        kept("command", body.command, (b) => {
          const argv = parse(b);
          return Array.isArray(argv) && argv.every((a) => typeof a === "string") ? argv.map(shellWord).join(" ") : null;
        });
      }
      break;
    case "delegation": {
      const child = typeof body.child_run === "string" ? body.child_run : null;
      if (typeof body.agent === "string") signed("agent", body.agent);
      signed("hands to", child ? `run ${child.slice(0, 19)}…` : "no run: the hand-off was refused or never started one");
      signed("credential", String(body.credential));
      const scope = body.scope as { tools?: unknown[]; models?: unknown[] } | undefined;
      if (scope) signed("scope given", [scope.tools && `tools: ${scope.tools.join(", ") || "none"}`,
                                       scope.models && `models: ${scope.models.join(", ") || "none"}`].filter(Boolean).join("; "));
      if (typeof body.handover === "string") {
        signed("handed over", body.handover === "none"
          ? "none of the approvals: the other run acts without asking (the person's choice)"
          : `${body.handover === "all" ? "all" : "a selection"} of the approvals`);
      }
      const handed = body.approvals as Record<string, unknown> | undefined;
      if (handed) {
        signed("it must ask", `each action, waiting up to ${String(handed.timeout_seconds)} s` +
          (handed.deny_limit !== undefined ? `; stop after ${String(handed.deny_limit)} denials` : "") +
          (handed.explore_all === true ? "; explore every denial" : ""));
        const free = Array.isArray(handed.except) ? handed.except : [];
        signed("it may without asking", free.length ? free.join(", ") : "nothing");
      }
      const blocks = [...ctx.byDigest.entries()];
      const asked = blocks.find(([, b]) => b.kind === "tool_call" && typeof body.args === "string" && b.body?.args === body.args);
      if (asked) derived("asked for by", `${String(asked[1].body?.tool)} (cmcp #${asked[1].seq}): the same arguments`);
      if (child) {
        const result = blocks.find(([, b]) => b.kind === "delegation_result" && b.body?.child_run === child);
        derived("answer", result ? `came back: the run ended ${String(result[1].body?.outcome)}`
          : "none recorded: the delegating call failed or the run never ended (see the call's result)");
      }
      break;
    }
    case "delegation_result": {
      signed("outcome", String(body.outcome));
      signed("child's end", typeof body.child_end === "string" ? `${body.child_end.slice(0, 19)}…` : "not recorded");
      break;
    }
    case "edge_stopped": {
      signed("edge", String(body.edge));
      signed("how it ended", howEnded(body) ?? "not recorded");
      signed("what", "its process ended before the wrapper stopped it; nothing it would have observed after this is in the record");
      const last = (block.parents ?? []).map((p) => ctx.byDigest.get(p)).find(Boolean);
      derived("where", last ? `after its last block (${last.kind} #${last.seq})` : "before it wrote any block");
      const log = ctx.logs?.get(String(body.edge));
      if (log) out.push({ label: "its log, last lines", value: full ? log : clip(log.trim().split("\n").slice(-6).join("\n"), max), source: "local" });
      break;
    }
    case "run_end": {
      signed("outcome", String(body.outcome));
      const how = howEnded(body);
      if (how) signed("agent's process", how);
      const start = [...ctx.byDigest.values()].find((b) => b.kind === "run_start");
      if (start && typeof start.t?.observed_at === "number" && typeof block.t?.observed_at === "number") {
        derived("run length", `${seconds(block.t.observed_at - start.t.observed_at)} from run_start (wrapper's clock)`);
      }
      break;
    }
    case "model_call": {
      signed("model", String(body.model));
      if (typeof body.explores === "string") {
        signed("made by", "the model gateway itself, to ask the model for other ways after a person denied what it asked for");
        signed("explores", body.explores);
      } else if (typeof body.continues === "string") {
        signed("made by", "the model gateway itself, so the model goes on after a person's answer");
        signed("goes on from", body.continues);
      }
      if (typeof body.status === "number") {
        signed("provider answered", body.error === true
          ? `with an error (HTTP ${body.status}${body.status < 400 ? ", the error came in the stream or the stream broke off" : ""}): the agent got no answer from this call`
          : `HTTP ${body.status}`);
      }
      if (typeof block.t?.duration_ms === "number") signed("took", seconds(block.t.duration_ms));
      const usage = body.usage as Record<string, unknown> | undefined;
      if (usage) {
        signed("tokens", `input ${usage.input_tokens ?? "not recorded"}, output ` +
               `${usage.output_tokens ?? "not recorded"}, as the provider reported them`);
      }
      const reply = typeof body.response === "string" ? ctx.kept.values.get(body.response) : undefined;
      const cached = reply ? readResponse(reply)?.cached : undefined;
      if (cached !== undefined) {
        out.push({ label: "cached input", value: `${cached} tokens read from the provider's cache`, source: "kept" });
      }
      kept("sent", body.request, (b) => {
        const r = readRequest(b);
        const added = r.context?.length
          ? ` (plus ${r.context.length} context part${r.context.length === 1 ? "" : "s"} the agent added in <system-reminder> tags)`
          : "";
        if (r.returned?.length) return `tool result handed back: ${r.returned.join(" | ")}${added}`;
        return r.asked === undefined ? null : `${r.asked}${added}`;
      });
      if (full) {
        kept("agent context", body.request, (b) => {
          const context = readRequest(b).context;
          return context?.length ? context.join("\n\n") : "none";
        });
      }
      const asked = Array.isArray(body.requested_tools) ? body.requested_tools : [];
      for (const t of asked as { tool?: unknown; args?: unknown }[]) {
        kept(`asked for ${String(t.tool)}`, t.args, (b) => {
          const value = parse(b);
          return value === undefined ? text(b) : compact(value);
        });
      }
      kept("answered", body.response, (b) => {
        const a = readResponse(b);
        if (!a) return null;
        if (a.error !== undefined) return `no answer: the provider returned an error: ${a.error}`;
        return a.text || (a.tools.length ? "(no text: it asked for a tool)" : "(no text)");
      });
      break;
    }
    case "approval": {
      signed("decision", body.decision === "approved" ? "approved: the action reached the agent"
        : "denied: the action never reached the agent");
      if (typeof body.tool === "string") signed("action", `${body.tool} (position ${String(body.index)} of what the model asked for)`);
      signed("answered by", approverWords(body.approver));
      if (typeof body.rule === "number") {
        const rule = ctx.rules?.[body.rule];
        out.push({ label: "by the rule", source: rule?.source ?? "signed",
                   value: `${body.rule}: ${ruleWords(rule)}${rule?.reason ? ` (${rule.reason})` : ""}` });
      }
      if (typeof body.approves === "string") signed("answers", body.approves);
      if (body.args !== undefined) {
        kept("its input", body.args, (b) => {
          const value = parse(b);
          return value === undefined ? text(b) : compact(value);
        });
      }
      if (typeof body.guidance === "string") {
        const said = ctx.guidance?.get(body.guidance);
        if (said) out.push({ label: "sent back instead", value: clip(said, max), source: "kept" });
        else signed("sent back instead", `guidance the contract commits to (${body.guidance})`);
      }
      if (body.explore === true) signed("then", "the person asked the model for other ways");
      if (body.remember === "action" || body.remember === "tool") {
        signed("and", `allowed this ${body.remember} for the rest of the run`);
      }
      if (typeof body.handover === "string") {
        signed("hands over", body.handover === "all" ? "all of the run's approvals to the other agent's run"
          : body.handover === "selected" ? "a selection of the run's approvals (see the hand-off)"
          : "none of the run's approvals: the other agent's run acts without asking");
      }
      break;
    }
    case "alternatives": {
      signed("proposed in", String(body.explored));
      const paths = Array.isArray(body.paths) ? (body.paths as { title?: unknown; plan?: unknown; tools?: unknown }[]) : [];
      paths.forEach((way, i) => {
        kept(`way ${i}`, way.title, text);
        kept(`way ${i}, plan`, way.plan, text);
        signed(`way ${i}, tools`, Array.isArray(way.tools) && way.tools.length ? way.tools.join(", ") : "none");
      });
      break;
    }
    case "rule": {
      const restrict = body.restrict as Record<string, unknown> | undefined;
      const text = ctx.added?.get(digest);
      if (restrict) {
        signed("restricts", `${String(restrict.kind)} ${typeof restrict.pattern === "string" ? restrict.pattern : "(committed)"}`);
        if (typeof restrict.commitment === "string") {
          if (text) out.push({ label: "pattern", value: clip(text, max), source: "kept" });
          else signed("pattern", "a commitment; the run keeps its pattern");
        }
        signed("number", "after the contract's rules, in the order added; enforced from here on");
      } else if (text) {
        out.push({ label: "told the agent", value: clip(text, max), source: "kept" });
      } else {
        signed("told the agent", "a preference this commits to; the run keeps its text");
      }
      signed("by", approverWords(body.by));
      if (body.signed) signed("signed", "with the person's passkey");
      break;
    }
    case "authority": {
      const said: Record<string, string> = {
        revoke: "revoked: its next use waits for a person", restore: "restored for the rest of the run",
        allow_once: "allowed for one use", keep: "kept revoked: the use was refused",
      };
      signed("change", said[String(body.change)] ?? String(body.change));
      signed("of", body.kind === "allowance" ? `the allowance given by ${String(body.approval)}`
        : `${String(body.kind)} ${String(body.name)}`);
      signed("by", body.by === "shutdown" ? "no one: the use that waited ended first" : approverWords(body.by));
      break;
    }
    case "path_choice": {
      signed("decision", body.decision === "chosen"
        ? `way ${String(body.index)}: the model went on with it`
        : "none: the turn ended with the denial");
      signed("answered by", approverWords(body.approver));
      signed("answers", String(body.alternatives));
      break;
    }
    case "tool_call": {
      signed("tool", String(body.tool));
      signed("decision", String(body.decision));
      signed("policy", typeof body.rule === "string" ? body.rule
        : body.decision === "deny" ? "none recorded: no policy matched (Cedar's default deny)" : "none recorded");
      namedBy(body.rule);
      kept("arguments", body.args, (b) => {
        const value = parse(b);
        return value === undefined ? text(b) : compact(value);
      });
      const model = ctx.askedBy.get(digest);
      if (model) {
        const asker = ctx.byDigest.get(model);
        derived("asked for by", `the model call at ${clock(asker?.t?.observed_at)}: its requested arguments ` +
                "have the same commitment, so they are identical");
      } else if (ctx.modelEdge) {
        // Never claim more than the record shows: a model call with the same
        // arguments under a name that does not correspond is named, not denied.
        const same = [...ctx.byDigest.values()].flatMap((b) =>
          b.kind === "model_call" && Array.isArray(b.body?.requested_tools)
            ? (b.body.requested_tools as { tool?: unknown; args?: unknown }[])
                .filter((r) => r.args === body.args).map((r) => [b, String(r.tool)] as const)
            : []);
        if (same.length) {
          const [asker, name] = same[0] as readonly [Block, string];
          derived("asked for by", `the model call at ${clock(asker.t?.observed_at)} asked for "${name}" ` +
                  "with these exact arguments; its tool name does not correspond to this one, so they are not linked");
        } else {
          derived("asked for by", "no recorded model call asked for these exact arguments");
        }
      }
      break;
    }
    case "input": {
      signed("what", inputLabel(body));
      kept("question", body.question, (b) => {
        const q = parse(b) as { message?: unknown } | null;
        return typeof q?.message === "string" ? q.message : null;
      });
      if (body.action === "accept") kept("your answer", body.answer, (b) => text(b));
      signed("the tool was told", String(body.action));
      if (typeof body.signed === "object") signed("signed", "with your passkey (checked with the run's signals)");
      break;
    }
    case "secret": {
      // What the model gateway found: the kinds only; the values were never written down.
      signed("in", body.in === "response" ? "the model's reply" : "a request to the model");
      signed("what", secretWords(Array.isArray(body.kinds) ? body.kinds.map(String) : []));
      if (typeof body.honeytoken === "string") {
        signed("honeytoken", `${body.honeytoken}: planted for this run; the run was stopped`);
      } else {
        signed("decision", body.decision === "approved" ? "sent" : "blocked");
        signed("by", String(body.approver));
      }
      if (typeof body.signed === "object") signed("signed", "with your passkey (checked with the run's signals)");
      break;
    }
    case "tool_result": {
      signed("tool", String(body.tool));
      signed("status", String(body.status));
      kept("result", body.result, (b) => text(b));
      const call = (block.parents ?? []).map((p) => ctx.byDigest.get(p)).find((b) => b?.kind === "tool_call");
      if (call && typeof call.t?.observed_at === "number" && typeof block.t?.observed_at === "number") {
        derived("came", `${seconds(block.t.observed_at - call.t.observed_at)} after its call (${block.edge}'s clock)`);
      }
      break;
    }
    case "policy_decision": {
      signed("tool", String(body.tool));
      signed("decision", String(body.decision));
      signed("policy", typeof body.rule === "string" ? body.rule : "none recorded");
      namedBy(body.rule);
      if (typeof body.args === "string") {
        kept("arguments", body.args, (b) => {
          const value = parse(b);
          return value === undefined ? text(b) : compact(value);
        });
      }
      const after = (block.parents ?? []).map((p) => ctx.byDigest.get(p)).find(Boolean);
      if (after) derived("taken after", `the ${after.kind.replaceAll("_", " ")} at ${clock(after.t?.observed_at)}`);
      break;
    }
    case "heartbeat":
      signed("what", `heartbeat; it names the latest block of ${Object.keys((body.peers as object) ?? {}).length} other edge(s)`);
      break;
    default:
      if (typeof body.decision === "string") signed("decision", body.decision);
  }
  return out;
}

/** One line for the step list, from the content when it is kept. */
export function summary(block: Block, ctx: Context): string | null {
  const body = block.body ?? {};
  const value = (c: unknown) => (typeof c === "string" ? ctx.kept.values.get(c) : undefined);
  if (block.kind === "tool_call") {
    const args = value(body.args);
    if (args) return `${String(body.tool)}(${compact(parse(args) ?? text(args))}): ${String(body.decision)}`;
  }
  if (block.kind === "approval" && typeof body.tool === "string") {
    const args = value(body.args);
    const verb = body.approver === "controls" ? "refused by your controls"
      : body.decision === "approved" ? "approved" : body.explore === true ? "denied, exploring other ways"
      : "denied";
    if (args) return `${verb}: ${body.tool}(${compact(parse(args) ?? text(args))})`;
  }
  if (block.kind === "rule") {
    const digest = [...ctx.byDigest].find(([, b]) => b === block)?.[0];
    const text = digest ? ctx.added?.get(digest) : undefined;
    if (text) return ruleLabel(body, text);
  }
  if (block.kind === "tool_result") {
    const result = value(body.result);
    if (result) return `${String(body.status)}: ${clip(text(result).replace(/\s+/g, " "), 160)}`;
  }
  // The ways the model proposed, by the titles kept for them (checked).
  const titles = (ways: Block | undefined) =>
    (Array.isArray(ways?.body?.paths) ? (ways.body.paths as { title?: unknown }[]) : [])
      .map((w) => value(w.title)).map((b) => (b ? clip(text(b), 80) : null));
  if (block.kind === "alternatives") {
    const named = titles(block);
    if (named.length && named.every((n) => n !== null)) {
      return `${named.length} other way${named.length === 1 ? "" : "s"} proposed: ${named.join(" · ")}`;
    }
  }
  if (block.kind === "path_choice" && body.decision === "chosen" && typeof body.alternatives === "string") {
    const title = titles(ctx.byDigest.get(body.alternatives))[Number(body.index)];
    if (title) return `way ${String(body.index)} chosen: ${title}`;
  }
  if (block.kind === "model_call" && typeof body.explores === "string") {
    return `asks ${String(body.model)} for other ways, after the denial`;
  }
  if (block.kind === "model_call") {
    const going = typeof body.continues === "string" ? "goes on after the person's answer: " : "";
    const asked = (Array.isArray(body.requested_tools) ? body.requested_tools : []) as { tool?: unknown; args?: unknown }[];
    const first = asked[0];
    const args = first ? value(first.args) : undefined;
    if (first && args) return `${going}${String(body.model)} asks for ${String(first.tool)}(${compact(parse(args) ?? text(args))})`;
    const response = value(body.response);
    const answer = response ? readResponse(response) : null;
    if (answer?.error !== undefined) return `${going}${String(body.model)} returned an error: ${clip(answer.error, 160)}`;
    if (answer?.text) return `${going}${String(body.model)} answers: ${clip(answer.text.replace(/\s+/g, " "), 160)}`;
  }
  return null;
}
