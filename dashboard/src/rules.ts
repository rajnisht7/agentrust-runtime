// From something a run did to a rule for controls.md: the rules an item can
// become, the rule line as the file writes it, and how many of a run's items
// a rule would have caught. Matching mirrors the model gateway's
// (model_gateway/restrict.py): names by the verifier's own glob and sameTool.

import { glob, restricts } from "@agentrust-io/trust-record-verify";

/** Something a run did, as the page can read it. */
export type Item =
  | { kind: "action"; tool: string; args: unknown; commands: string[] }
  | { kind: "program"; path: string; command: string | null }
  | { kind: "file"; path: string }
  | { kind: "host"; host: string }
  | { kind: "model"; name: string }
  | { kind: "agent"; name: string }
  | { kind: "way"; title: string; plan: string; tools: string[] }
  | { kind: "run"; task: string | null; tools: string[] };

/** A restriction one could make of an item. */
export interface Choice {
  kind: "tool" | "command" | "path" | "host" | "model" | "agent" | "program";
  pattern: string;
  /** What it restricts, in words. */
  label: string;
}

// A tool, model or agent is named in the clear in the contract, as a name is.
const NAME = /^[A-Za-z0-9._:/@+*-]{1,256}$/;
const PATH_KEYS = ["file_path", "path", "notebook_path"];

function base(path: string): string {
  return path.replace(/\/+$/, "").split("/").pop() || path;
}

function folder(path: string): string | null {
  const at = path.replace(/\/+$/, "").lastIndexOf("/");
  return at > 0 ? path.slice(0, at) : null;
}

function argsOf(args: unknown): Record<string, unknown> {
  return args && typeof args === "object" && !Array.isArray(args) ? (args as Record<string, unknown>) : {};
}

function hostOf(url: string): string | null {
  try {
    return new URL(url.includes("//") ? url : `https://${url}`).hostname.toLowerCase() || null;
  } catch {
    return null;
  }
}

function hostsOf(args: unknown): string[] {
  const url = argsOf(args).url;
  const host = typeof url === "string" ? hostOf(url) : null;
  return host ? [host] : [];
}

function pathsOf(args: unknown): string[] {
  const given = argsOf(args);
  return PATH_KEYS.map((k) => given[k]).filter((v): v is string => typeof v === "string" && v.length > 0);
}

function withDomain(host: string): string | null {
  const parts = host.split(".");
  return parts.length > 2 ? `*.${parts.slice(-2).join(".")}` : null;
}

/** The restrictions one could make of *item*, the narrowest first. */
export function choices(item: Item): Choice[] {
  const out: Choice[] = [];
  const add = (kind: Choice["kind"], pattern: string | null, label: string) => {
    if (!pattern || out.some((c) => c.kind === kind && c.pattern === pattern)) return;
    if ((kind === "tool" || kind === "model" || kind === "agent") && !NAME.test(pattern)) return;
    out.push({ kind, pattern, label });
  };
  switch (item.kind) {
    case "action":
      for (const command of item.commands) {
        add("command", command, "this exact command");
        const first = command.trim().split(/\s+/)[0];
        if (first && first !== command.trim()) add("command", `${first} *`, `any ${first} command`);
      }
      for (const path of pathsOf(item.args)) {
        add("path", path, "this file");
        const dir = folder(path);
        if (dir) add("path", `${dir}/*`, "anything in its folder");
      }
      for (const host of hostsOf(item.args)) {
        add("host", host, "this host");
        add("host", withDomain(host), "any host in its domain");
      }
      add("tool", item.tool, "this tool, whatever it is asked to do");
      break;
    case "program":
      if (item.command) add("command", item.command, "this exact command");
      add("program", base(item.path), "this program, by name");
      add("program", item.path, "this program, at this path");
      break;
    case "file": {
      add("path", item.path, "this file");
      const dir = folder(item.path);
      if (dir) add("path", `${dir}/*`, "anything in its folder");
      break;
    }
    case "host":
      add("host", item.host, "this host");
      add("host", withDomain(item.host), "any host in its domain");
      break;
    case "model": {
      add("model", item.name, "this model");
      const family = item.name.replace(/[-.][0-9][^-]*(?:-[0-9][^-]*)*$/, "");
      if (family && family !== item.name) add("model", `${family}*`, "this model and its versions");
      break;
    }
    case "agent":
      add("agent", item.name, "handing tasks to this agent");
      break;
    case "way":
      for (const tool of item.tools) add("tool", tool, `the tool ${tool}, which this way uses`);
      break;
    case "run":
      for (const tool of item.tools) add("tool", tool, `the tool ${tool}, which this run asked for`);
      break;
  }
  return out;
}

/** What a preference about *item* could say, to start from. */
export function preference(item: Item): string {
  switch (item.kind) {
    case "action":
      return item.commands.length
        ? `When it fits the task, run \`${item.commands[0]}\`.`
        : `When it fits the task, use the tool ${item.tool}.`;
    case "program":
      return `When it fits the task, use ${base(item.path)}.`;
    case "file":
      return `Look at ${item.path} first when it fits the task.`;
    case "host":
      return `Prefer ${item.host} as a source.`;
    case "model":
      return "";
    case "agent":
      return `Hand tasks of this kind to ${item.name}.`;
    case "way":
      return `When it fits the task, take this way: ${item.title}. ${item.plan}`.replace(/\s+/g, " ").trim();
    case "run":
      return item.task
        ? `For tasks like "${item.task}", work as before: use ${item.tools.join(", ") || "the same tools"}.`
        : `Work as in this run: use ${item.tools.join(", ") || "the same tools"}.`;
  }
}

/** A pattern as a rule line writes it: in backticks when it has a space, a
 * colon or starts oddly; null when it cannot be written (a backtick in it). */
export function quoted(pattern: string): string | null {
  if (pattern.includes("`") || pattern.includes("\n") || pattern.includes("\r")) return null;
  return /^[^\s:]+$/.test(pattern) ? pattern : `\`${pattern}\``;
}

/** The rule line (without "- ") restricting *choice*, with an optional reason. */
export function restrictLine(choice: Choice, reason: string): string | null {
  const pattern = quoted(choice.pattern);
  if (pattern === null) return null;
  const why = reason.replace(/\s+/g, " ").trim();
  return `restrict ${choice.kind} ${pattern}${why ? `: ${why}` : ""}`;
}

/** The rule line (without "- ") for a preference. */
export function preferLine(text: string): string | null {
  const said = text.replace(/\s+/g, " ").trim();
  return said ? `prefer: ${said}` : null;
}

/** Whether *choice* would have caught *item*, as the gateway (or, for a
 * program, the watch) matches. Paths are compared whole, as written: a ~ or
 * relative pattern (the gateway resolves it against home or the work folder,
 * which the page does not know) matches no full path here. */
export function catches(choice: Choice, item: Item): boolean {
  const p = choice.pattern;
  switch (choice.kind) {
    case "tool":
      return item.kind === "action" && restricts({ kind: "tool", pattern: p }, "tool", item.tool, {});
    case "command":
      return (item.kind === "action" && item.commands.some((c) => glob(p, c))) ||
        (item.kind === "program" && item.command !== null && glob(p, item.command));
    case "path":
      return (item.kind === "file" && glob(p, item.path)) ||
        (item.kind === "action" && pathsOf(item.args).some((x) => glob(p, x)));
    case "host":
      return (item.kind === "host" && glob(p.toLowerCase(), item.host.toLowerCase())) ||
        (item.kind === "action" && hostsOf(item.args).some((h) => glob(p.toLowerCase(), h)));
    case "model":
      return item.kind === "model" && glob(p, item.name);
    case "agent":
      return item.kind === "agent" && glob(p, item.name);
    case "program":
      return item.kind === "program" && (glob(p, item.path) || glob(p, base(item.path)));
  }
}

/** How many of *items* the rule would have caught. */
export function caught(choice: Choice, items: readonly Item[]): number {
  return items.filter((item) => catches(choice, item)).length;
}

/** A run's block, as the page has it. */
interface Block {
  kind: string;
  edge: string;
  body?: Record<string, any>;
}

const TEXT = new TextDecoder("utf-8", { fatal: false });

function text(values: ReadonlyMap<string, Uint8Array>, commitment: unknown): string | null {
  const bytes = typeof commitment === "string" ? values.get(commitment) : undefined;
  return bytes ? TEXT.decode(bytes) : null;
}

function json(values: ReadonlyMap<string, Uint8Array>, commitment: unknown): unknown {
  const said = text(values, commitment);
  if (said === null) return null;
  try {
    return JSON.parse(said);
  } catch {
    return said;
  }
}

function action(values: ReadonlyMap<string, Uint8Array>, asked: Record<string, any>): Item {
  return {
    kind: "action", tool: String(asked.tool), args: json(values, asked.args),
    commands: ((asked.commands ?? []) as unknown[]).map((c) => text(values, c))
      .filter((c): c is string => c !== null),
  };
}

/** What one block did, as items one could make a rule of: a model call's model
 * and actions, an answer's action, a hand-off's agent, the ways proposed.
 * *values* is the run's kept content (checked); without it, only names. */
export function blockItems(block: Block, byDigest: ReadonlyMap<string, Block>,
                           values: ReadonlyMap<string, Uint8Array>): Item[] {
  const body = block.body ?? {};
  switch (block.kind) {
    case "model_call": {
      const out: Item[] = ((body.requested_tools ?? []) as Record<string, any>[])
        .filter((t) => t.tool !== "agentrust_propose_paths")
        .map((t) => action(values, t));
      if (typeof body.model === "string" && !body.explores) out.push({ kind: "model", name: body.model });
      return out;
    }
    case "approval": {
      const call = byDigest.get(body.approves);
      const asked = call?.body?.requested_tools?.[body.index];
      return asked ? [action(values, asked)] : [];
    }
    case "tool_call":
      return typeof body.tool === "string"
        ? [{ kind: "action", tool: body.tool, args: json(values, body.args), commands: [] }] : [];
    case "delegation":
      return typeof body.agent === "string" ? [{ kind: "agent", name: body.agent }] : [];
    case "alternatives":
      return ((body.paths ?? []) as Record<string, any>[]).map((p) => ({
        kind: "way", title: text(values, p.title) ?? "a proposed way", plan: text(values, p.plan) ?? "",
        tools: ((p.tools ?? []) as unknown[]).filter((t): t is string => typeof t === "string"),
      }));
    case "activity":
      return ((body.entries ?? []) as Record<string, any>[]).flatMap((e) => entryItems(e, values));
    default:
      return [];
  }
}

/** One entry of the watch's activity, as items. */
export function entryItems(entry: Record<string, any>, values: ReadonlyMap<string, Uint8Array>): Item[] {
  const target = text(values, entry.target);
  if (target === null) return [];
  if (entry.op === "exec") return [{ kind: "program", path: target, command: text(values, entry.command) }];
  if (entry.op === "connect" || entry.op === "send") {
    const host = hostOfTarget(target);
    return host ? [{ kind: "host", host }] : [];
  }
  return [{ kind: "file", path: target }];
}

/** Everything a run did that a rule could catch, for "would have caught". */
export function runItems(blocks: readonly Block[], byDigest: ReadonlyMap<string, Block>,
                         values: ReadonlyMap<string, Uint8Array>): Item[] {
  return blocks.filter((b) => b.kind !== "approval").flatMap((b) => blockItems(b, byDigest, values));
}

/** The section of controls.md for the agent a run's command names: its program's name. */
export function agentSection(command: string | null): string | null {
  const first = command?.trim().match(/^(?:'([^']*)'|"([^"]*)"|(\S+))/);
  const word = first ? (first[1] ?? first[2] ?? first[3] ?? "") : "";
  const name = word.split("/").pop() ?? "";
  return name && !name.startsWith("#") ? name : null;
}

/** An item in a few words, for the picker's title. */
export function described(item: Item): string {
  switch (item.kind) {
    case "action":
      return item.commands.length ? `${item.tool}: ${item.commands[0]}` : `the tool ${item.tool}`;
    case "program":
      return item.command ? `${base(item.path)}: ${item.command}` : `the program ${item.path}`;
    case "file":
      return `the file ${item.path}`;
    case "host":
      return `the host ${item.host}`;
    case "model":
      return `the model ${item.name}`;
    case "agent":
      return `handing tasks to ${item.name}`;
    case "way":
      return `the way "${item.title}"`;
    case "run":
      return item.task ? `this run ("${item.task}")` : "this run";
  }
}

/** A whole run as an item: its task (when kept) and the tools it used. */
export function runItem(items: readonly Item[], task: string | null): Item {
  const tools = [...new Set(items.flatMap((i) => (i.kind === "action" ? [i.tool] : [])))];
  return { kind: "run", task, tools };
}

/** The host of a network target the watch names (host:port, [v6]:port), lower-case. */
export function hostOfTarget(target: string): string {
  return target.replace(/^\[?([^\]]*?)\]?(?::\d+)?$/, "$1").toLowerCase();
}

/** One restriction of a run's contract, as the page can show it. */
export interface RuleView {
  kind: string;
  /** The pattern: signed in the clear, or kept and matching its signed commitment; else null. */
  pattern: string | null;
  source: "signed" | "kept" | null;
  /** Why, as kept with the run: not signed, so not checked. */
  reason: string | null;
  /** A rule given for this run alone (signed layer "run"), on top of the file's. */
  run: boolean;
}

export interface ControlsView {
  rules: RuleView[];
  limit: number;
  explore: boolean;
  /** The text the gateway added to each model call: kept, matching the signed
   * commitment; null when there is none or it does not match. */
  instructions: string | null;
  /** Whether the contract commits to such a text. */
  instructed: boolean;
  /** This run's own preferences, as kept (part of the instructions text above). */
  runPrefer: string[];
}

/** A run's controls: the contract's, with what was kept checked against it
 * (*check* as naming.ts checkedTask: the text if salt and text give the commitment). */
export async function controlsView(
  contract: unknown, kept: unknown,
  check: (kept: unknown, commitment: unknown) => Promise<string | null>,
): Promise<ControlsView | null> {
  const signed = (contract as { controls?: Record<string, any> } | null)?.controls;
  if (!signed || !Array.isArray(signed.restrict)) return null;
  const given = (kept ?? {}) as { salt?: unknown; restrict?: unknown; instructions?: unknown };
  const written = Array.isArray(given.restrict) ? (given.restrict as Record<string, unknown>[]) : [];
  const rules: RuleView[] = [];
  for (const [n, r] of (signed.restrict as Record<string, unknown>[]).entries()) {
    const mine = written[n];
    const reason = typeof mine?.reason === "string" ? mine.reason : null;
    if (typeof r.pattern === "string") {
      rules.push({ kind: String(r.kind), pattern: r.pattern, source: "signed",
                   reason: mine?.pattern === r.pattern ? reason : null, run: r.layer === "run" });
      continue;
    }
    const pattern = await check({ statement: mine?.pattern, salt: given.salt }, r.commitment);
    rules.push({ kind: String(r.kind), pattern, source: pattern === null ? null : "kept",
                 reason: pattern === null ? null : reason, run: r.layer === "run" });
  }
  const instructions = typeof signed.prefer === "string"
    ? await check({ statement: given.instructions, salt: given.salt }, signed.prefer) : null;
  // The run's own preferences count only as part of a kept text that matches.
  const own = (given as { run_prefer?: unknown }).run_prefer;
  const runPrefer = instructions !== null && Array.isArray(own)
    ? own.filter((x): x is string => typeof x === "string" && instructions.includes(`For this run: ${x}`)) : [];
  return { rules, limit: Number(signed.limit), explore: signed.explore === true, instructions,
           instructed: typeof signed.prefer === "string", runPrefer };
}

/** A restriction in a few words: "tool WebSearch", or its kind when its pattern is not known. */
export function ruleWords(rule: RuleView | undefined): string {
  if (!rule) return "a rule the contract does not hold";
  return rule.pattern === null ? `a ${rule.kind} rule (its pattern is not kept)` : `${rule.kind} ${rule.pattern}`;
}
