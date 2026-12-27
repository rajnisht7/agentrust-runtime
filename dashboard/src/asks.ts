// Actions a run holds for a person to answer (`agentrust run --approvals`).
//
// The service streams what waits (an "asks" event on the run's stream) and
// takes an answer by POST, from this page only. Each ask names the model call
// that asked for the action and its position there, so it is shown right after
// that call: where the action's own block appears once it is approved.

import { checkedTask } from "./naming";
import { encodeBase64url, inputCommitment } from "@agentrust-io/trust-record-verify";
import { signAnswer, type Approver, type PasskeySignature } from "./passkeys";
import { freshSalt, ruleMembers } from "./added";

/** One field of the answer a question needs (agentrust_runtime/ask/tool.py). */
export interface QuestionField {
  name: string;
  type: "text" | "number" | "yes_no" | "choice";
  label?: string;
  options?: string[];
  /** May be left empty (a tool's form names the fields it requires). */
  optional?: boolean;
  /** A whole number only. */
  integer?: boolean;
  /** What the field is for, as the tool describes it. */
  hint?: string;
}

/** The form a question asks you to fill: the agent's fields (person.ask), or a
 * tool's MCP form schema (a flat object of strings, numbers, integers,
 * booleans, a string one of an enum). Null for a form this page cannot show. */
export function questionFields(ask: Ask): QuestionField[] | null {
  if (ask.fields) return ask.fields;
  const schema = ask.schema;
  const properties = schema?.properties;
  if (!properties || typeof properties !== "object") return null;
  const required = Array.isArray(schema.required) ? schema.required : [];
  const out: QuestionField[] = [];
  for (const [name, raw] of Object.entries(properties as Record<string, Record<string, unknown>>)) {
    const enumerated = Array.isArray(raw.enum) && raw.enum.every((e) => typeof e === "string")
      ? (raw.enum as string[]) : null;
    const type = raw.type === "boolean" ? "yes_no" as const
      : raw.type === "number" || raw.type === "integer" ? "number" as const
      : raw.type === "string" ? (enumerated ? "choice" as const : "text" as const) : null;
    if (!type) return null;
    out.push({
      name, type,
      ...(typeof raw.title === "string" ? { label: raw.title } : {}),
      ...(typeof raw.description === "string" ? { hint: raw.description } : {}),
      ...(enumerated ? { options: enumerated } : {}),
      ...(raw.type === "integer" ? { integer: true } : {}),
      ...(required.includes(name) ? {} : { optional: true }),
    });
  }
  return out.length ? out : null;
}

export interface Ask {
  id: string;
  /** The model_call block that asked for the action, and the action's position in it. */
  call: string | null;
  index: number | null;
  tool: string;
  /** What the model asked for, as it asked: kept by the run for the person deciding. */
  input: unknown;
  /** As the service counted them when it sent the list. */
  seconds_left: number;
  /** A hand-off to another agent: what handing over all of the run's approvals gives. */
  handover?: { all: Handed };
  /** Asked by another agent's run this run handed a task to (relayed here). */
  agent?: string;
  child_run?: string;
  /** A use of what a person revoked, held by the edge that enforces it. */
  authority?: { kind: string; name: string };
  edge?: string;
  /** A call the watch holds because it breaks a rule of the run's controls. */
  held?: { rule: number; words: string; op: string; target: string };
  /** For a call the watch held, in a run that pins passkeys: the commitment the
   * record makes to its target, which the answer signs. */
  commitment?: string;
  /** The same action ran before and its reply was lost (cMCP's tool_call block):
   * it may have taken effect already. */
  maybe_done?: string;
  /** The gateway did not take an answer to it: not signed by your passkey. */
  unsigned?: "missing" | "invalid";
  /** The tool's name as the approval records it (a hash for a name that is no
   * identifier): what an answer is signed over. */
  record_tool?: string;
  /** A question the agent asked you (the person.ask tool), and the fields of
   * the answer it needs. */
  question?: string;
  fields?: QuestionField[];
  /** A tool's question through cMCP: its MCP form schema. */
  schema?: { properties?: unknown; required?: unknown };
  /** A request to the model the gateway holds: it carries a real secret of
   * these kinds (never the value); content, the commitment an answer signs. */
  secret?: { in: string; kinds: string[]; content: string };
}

/** Each kind of secret the model gateway finds, in words. */
export const SECRET_WORDS: Record<string, string> = {
  honeytoken: "a planted honeytoken", aws_access_key: "an AWS access key", private_key: "a private key",
  github_token: "a GitHub token", openai_key: "an OpenAI key", anthropic_key: "an Anthropic key",
  slack_token: "a Slack token", google_api_key: "a Google API key", stripe_key: "a Stripe key",
};

/** The kinds of a secret, in words: "an AWS access key and a private key". */
export function secretWords(kinds: readonly string[]): string {
  const said = kinds.map((k) => SECRET_WORDS[k] ?? k.replace(/_/g, " "));
  return said.length > 1 ? `${said.slice(0, -1).join(", ")} and ${said[said.length - 1]}` : (said[0] ?? "");
}

/** What a person may revoke during a run (agentrust_runtime.asks.AUTHORITY). */
export type AuthorityKind = "model" | "allowance" | "exception" | "tool" | "agent";

/** What is revoked in a run now, by the edge that signed it, and the agents it
 * may hand tasks to. */
export interface AuthorityState {
  revoked: Record<string, { kind: AuthorityKind; name?: string; approval?: string }[]>;
  agents: string[];
  live: boolean;
}

/** Whether *kind* *key* is revoked by any edge (an exception may be revoked by two). */
export function isRevoked(state: AuthorityState | null, kind: AuthorityKind, key: string): boolean {
  return Object.values(state?.revoked ?? {}).some((held) =>
    held.some((r) => r.kind === kind && (r.name ?? r.approval) === key));
}

export async function authorityState(run: string): Promise<AuthorityState | null> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/authority`);
    return r.ok ? ((await r.json()) as AuthorityState) : null;
  } catch {
    return null;
  }
}

/** Revoke or restore what the agent may do: *key* names it (for an allowance,
 * the approval digest that allowed it for the run). Null, or what went wrong.
 * Once a passkey is set up, signed as the edges record it. */
export async function changeAuthority(run: string, how: "revoke" | "restore", kind: AuthorityKind,
                                      key: string): Promise<string | null> {
  const nonce = freshNonce();
  const passkey = await signed(run, async () => ["authority", await authorityMembers(how, kind, key, nonce)]);
  if (typeof passkey === "string") return passkey;
  return post(run, { authority: how, kind, ...(kind === "allowance" ? { approval: key } : { name: key }),
                     ...(passkey ? { nonce, passkey } : {}) });
}

/** What became of a rule a person added during the run, as the gateway wrote it. */
export interface RuleResult {
  line: string | null;
  nonce: string | null;
  added: string | null;
  why: string | null;
}

/** The results the run has for rules added so far (the service's view of them). */
export async function ruleResults(run: string): Promise<RuleResult[]> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/asks`);
    return r.ok ? (((await r.json()) as { rules?: RuleResult[] }).rules ?? []) : [];
  } catch {
    return [];
  }
}

/** Add *line* (a controls.md rule) to *run* while it goes on: signed with your
 * passkey when the run pins one, over what the gateway will record (its
 * commitments made with a salt chosen here). Null, or what went wrong. */
export async function addRule(run: string, line: string): Promise<string | null> {
  const salt = freshSalt();
  const members = await ruleMembers(line, salt.bytes);
  if (members === null) return "a rule is a restriction (tool, model, agent, command) or a preference";
  const nonce = freshNonce();
  const passkey = await signed(run, () => ["rule", { ...members, nonce }]);
  if (typeof passkey === "string") return passkey;
  return post(run, { rule: line, salt: salt.text, ...(passkey ? { nonce, passkey } : {}) });
}

/** Restart *run*'s agent with *rules* (controls.md lines) added as the new
 * run's own: the run stops, the launcher starts the next. Null, or what went wrong. */
export async function restartWith(run: string, rules: string[]): Promise<string | null> {
  // Signed (when the run pins passkeys) over the next attempt's rules, committed with a salt.
  const salt = freshSalt();
  const nonce = freshNonce();
  const committed = await rulesCommitment(rules.map((r) => r.trim()), salt.bytes);
  const passkey = await signed(run, () => ["rerun", { rules: committed, nonce }]);
  if (typeof passkey === "string") return passkey;
  return post(run, { restart: rules, salt: salt.text, ...(passkey ? { nonce, passkey } : {}) });
}

/** Stop *run* now: the wrapper ends the agent, and cMCP refuses every call after. */
export async function stopRun(run: string): Promise<string | null> {
  const nonce = freshNonce();
  const passkey = await signed(run, () => ["stop", { nonce }]);
  if (typeof passkey === "string") return passkey;
  return post(run, { stop: "person", ...(passkey ? { nonce, passkey } : {}) });
}

/** What a re-run's signature binds of the next attempt's *rules*: "sha256:" and
 * the hex SHA-256 of *salt*, then the RFC 8785 bytes of the list of rule lines
 * (for a list of strings, its JSON as JavaScript writes it). */
export async function rulesCommitment(rules: readonly string[], salt: Uint8Array): Promise<string> {
  const text = new TextEncoder().encode(JSON.stringify(rules));
  const joined = new Uint8Array(salt.length + text.length);
  joined.set(salt);
  joined.set(text, salt.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  return `sha256:${[...digest].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** How a run is re-run (the service's answer), or null when it cannot be. */
export interface Rerun {
  /** The rules the run's attempt was started with: prefilled for the next. */
  rules: string[];
  /** It had the model gateway that enforces a run's rules. */
  takes_rules: boolean;
  /** Ended: the command that re-runs it, to run in a terminal. */
  command?: string;
}

/** What a run offers: re-run from here (live), and how it is re-run. */
export async function rerunOf(run: string): Promise<{ live: boolean; rerun: Rerun | null }> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/asks`, { cache: "no-store" });
    const got = r.ok ? (await r.json()) as { restartable?: boolean; rerun?: Rerun } : null;
    return { live: got?.restartable === true, rerun: got?.rerun ?? null };
  } catch {
    return { live: false, rerun: null };
  }
}

/** *text* as one word for a POSIX shell. */
export function shellWord(text: string): string {
  return /^[A-Za-z0-9_./:=@%+-]+$/.test(text) ? text : `'${text.replaceAll("'", "'\\''")}'`;
}

/** A value fresh for each change a person signs (docs/rfcs/signed-answers.md). */
export function freshNonce(): string {
  return encodeBase64url(crypto.getRandomValues(new Uint8Array(18)));
}

/** What an edge's authority block records of a person's change, as they sign it
 * (the name as the edge records it: itself, or the hash of one that is not a
 * block identifier). */
export async function authorityMembers(change: string, kind: string, key: string, nonce: string
                                       ): Promise<Record<string, unknown>> {
  return { change, kind, nonce, ...(kind === "allowance" ? { approval: key } : { name: await recordedName(key) }) };
}

const IDENTIFIER = /^[A-Za-z0-9._:/@+-]{1,256}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

/** *name* as a block records it (agentrust_trace.edge.identifier). */
export async function recordedName(name: string): Promise<string> {
  if (IDENTIFIER.test(name) && !DIGEST.test(name)) return name;
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(name)));
  return `sha256:${[...hash].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** What an ask is, decided once here for every place that shows it (the steps,
 * the graph, the list view, the home page): each kind is answered differently. */
export type AskKind = "question" | "held" | "authority" | "secret" | "handover" | "approval";

export function askKind(a: Ask): AskKind {
  if (a.question !== undefined) return "question";  // answered with a form, not allowed
  if (a.held) return "held";                         // a call the watch holds
  if (a.authority) return "authority";               // a use of what was revoked
  if (a.secret) return "secret";                     // a request carrying a real secret
  if (a.handover) return "handover";                 // a hand-off to another agent
  return "approval";                                 // an action the model asked for
}

/** How an ask is headed, and what it is about, in words. */
export function askHeading(a: Ask): { word: string; text: string } {
  switch (askKind(a)) {
    case "question": return { word: a.schema ? `${a.tool} asks:` : "The agent asks:", text: a.question ?? "" };
    case "held": return { word: "Held:", text: `${a.held?.op ?? ""} ${a.held?.target ?? ""}`.trim() };
    case "authority": return { word: "Revoked:", text: `needs ${revokedWords(a.authority as { kind: string; name: string })}` };
    case "secret": return { word: "Secret:", text: `a request to the model carries ${secretWords(a.secret?.kinds ?? [])}` };
    case "handover": return { word: "Hand off?", text: a.tool };
    case "approval": return { word: "Approve?", text: a.tool };
  }
}

/** One way to answer an ask: the answer it sends, or "open" (its form or full
 * choice is in the side panel). Its id names its test id (`<place>-<id>`). */
export interface AskAction {
  id: "answer" | "allow" | "allow-once" | "restore" | "keep" | "handover-choose" | "deny" | "explore";
  label: string;
  title: string;
  tone: "answer" | "allow" | "strong" | "deny" | "explore";
  send: { allow: boolean; explore?: boolean; restore?: boolean } | "open";
}

/** The ways to answer *a*, in the order they are shown, the same everywhere. */
export function askActions(a: Ask): AskAction[] {
  switch (askKind(a)) {
    case "question":
      return [{ id: "answer", label: "Answer", title: "Open its form to answer, or decline it", tone: "answer", send: "open" }];
    case "held":
      return [
        { id: "allow", label: "Allow", title: "Let this call go on, this once", tone: "allow", send: { allow: true } },
        { id: "deny", label: "Deny", title: "Refuse it: the agent gets permission denied", tone: "deny", send: { allow: false } },
      ];
    case "authority":
      return [
        { id: "allow-once", label: "Allow once", title: "Let this one use through; it stays revoked", tone: "allow", send: { allow: true } },
        { id: "restore", label: "Restore", title: "Give it back for the rest of the run", tone: "strong", send: { allow: true, restore: true } },
        { id: "keep", label: "Keep revoked", title: "Refuse this use; it stays revoked", tone: "deny", send: { allow: false } },
      ];
    case "secret":
      return [
        { id: "allow", label: "Send it", title: "Let the request go to the model with the secret in it", tone: "allow",
          send: { allow: true } },
        { id: "deny", label: "Block it", title: "Do not send it; the agent is told the request was refused", tone: "deny",
          send: { allow: false } },
      ];
    case "handover":
      return [
        { id: "allow", label: "Hand over all", tone: "allow", send: { allow: true },
          title: "Allow the hand-off, handing over all of this run's approvals: the other agent's actions are asked too" },
        { id: "handover-choose", label: "Choose…", title: "Choose what the other agent gets", tone: "explore", send: "open" },
        { id: "deny", label: "Deny", title: "Do not hand the task over", tone: "deny", send: { allow: false } },
      ];
    case "approval":
      return [
        { id: "allow", label: "Allow", title: "Let this action run", tone: "allow", send: { allow: true } },
        { id: "deny", label: "Deny", title: "Do not let it run; the agent is told", tone: "deny", send: { allow: false } },
        { id: "explore", label: "Explore", title: "Deny it, and have the model propose other ways for you to choose from",
          tone: "explore", send: { allow: false, explore: true } },
      ];
  }
}

/** A button's colours for an action's tone. */
export const ACTION_TONE: Record<AskAction["tone"], string> = {
  answer: "bg-sky-700 hover:bg-sky-800", allow: "bg-emerald-600 hover:bg-emerald-700",
  strong: "bg-emerald-800 hover:bg-emerald-900", deny: "bg-red-600 hover:bg-red-700",
  explore: "bg-indigo-600 hover:bg-indigo-700",
};

/** The words for a held use of what was revoked. */
export function revokedWords(authority: { kind: string; name: string }): string {
  const what: Record<string, string> = {
    model: "the model", tool: "the tool", agent: "handing a task to", exception: "running without asking",
    allowance: "an allowance",
  };
  return `${what[authority.kind] ?? authority.kind} ${authority.name}`;
}

/** Approvals a hand-off gives the child run (a task contract's approvals). */
export interface Handed {
  timeout_seconds: number;
  deny_limit?: number;
  explore_all?: boolean;
  aliases?: Record<string, string>;
  except?: string[];
}

export type Remember = "action" | "tool";
export type Handover = "all" | "none" | "selected";

/** One way the model proposed, as it wrote it. */
export interface Way {
  title: string;
  plan: string;
  tools: string[];
}

/** Other ways the model proposed after a person denied what it asked for,
 * waiting for the person to choose one (a "ways" event on the run's stream). */
export interface Ways {
  id: string;
  /** The model_call whose actions were denied. */
  call: string | null;
  paths: Way[];
  seconds_left: number;
  /** Proposed in another agent's run this run handed a task to (relayed here). */
  agent?: string;
  child_run?: string;
  /** The alternatives block the ways are: what a choice is signed over. */
  alternatives?: string;
  /** The gateway did not take a choice of them: not signed by your passkey. */
  unsigned?: "missing" | "invalid";
}

/** For a run whose contract pins your passkeys: its id and those passkeys. */
interface Signing {
  run_id: string;
  approvers: Approver[];
}

/** What waits in *run* now, with how to sign an answer, as the service says it. */
async function waitingIn(run: string): Promise<{ asks: Ask[]; ways: Ways[]; signing?: Signing } | null> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/asks`, { cache: "no-store" });
    return r.ok ? ((await r.json()) as { asks: Ask[]; ways: Ways[]; signing?: Signing }) : null;
  } catch {
    return null;
  }
}

/** Your passkey's signature over an answer, when the run asks for one, or
 * null when it does not; a string says why it could not be signed. */
type Signed = [kind: "approval" | "path_choice" | "authority" | "held" | "rule" | "input" | "stop" | "rerun" | "secret",
               members: Record<string, unknown>] | null;

/** What the watch records of a person's answer to a call it held, as they sign it. */
export function heldMembers(ask: Ask, allow: boolean, nonce: string): Record<string, unknown> {
  return { op: ask.held?.op, target: ask.commitment, decision: allow ? "allowed" : "refused",
           rule: ask.held?.rule, nonce };
}

async function signed(run: string, make: (s: Signing, now: { asks: Ask[]; ways: Ways[] }) =>
  Signed | Promise<Signed>,
): Promise<PasskeySignature | null | string> {
  const now = await waitingIn(run);
  if (!now?.signing) return null;
  const what = await make(now.signing, now);
  if (what === null) return null;
  try {
    return await signAnswer(what[0], now.signing.run_id, what[1], now.signing.approvers);
  } catch (e) {
    return `your passkey did not sign the answer: ${e instanceof Error ? e.message : String(e)}`;
  }
}

/** Answer *id*; with *remember*, allow that action (or tool) again for the rest
 * of the run; with *explore*, deny it and have the model propose other ways;
 * allowing a hand-off, *handover* (with *keep*, the items a selection keeps);
 * with *again*, allow an action that may have happened already as a new
 * operation (allowing it otherwise retries the same operation). */
export async function answerAsk(run: string, id: string, allow: boolean, remember?: Remember,
                                explore = false, handover?: Handover, keep?: string[],
                                restore = false, again = false): Promise<string | null> {
  // An action the model gateway holds is an approval: signed as it will record it;
  // a held use of what was revoked, the change it makes (allow once, restore, keep).
  const nonce = freshNonce();
  let change = false;
  const passkey = await signed(run, async (_s, now) => {
    const ask = now.asks.find((a) => a.id === id);
    if (ask?.edge === "watch" && ask.held && ask.commitment) {
      change = true;
      return ["held", heldMembers(ask, allow, nonce)];
    }
    if (ask?.secret) {
      change = true;
      return ["secret", { in: ask.secret.in, kinds: ask.secret.kinds, content: ask.secret.content,
                          decision: allow ? "approved" : "rejected", nonce }];
    }
    if (ask?.authority) {
      change = true;
      return ["authority", await authorityMembers(allow ? (restore ? "restore" : "allow_once") : "keep",
                                                  ask.authority.kind, ask.authority.name, nonce)];
    }
    if (!ask || ask.edge !== "model-gateway" || ask.call === null || ask.index === null) {
      return null;
    }
    return ["approval", approvalMembers(ask, allow, remember, explore, handover)];
  });
  if (typeof passkey === "string") return passkey;
  return post(run, { id, allow, ...(remember ? { remember } : {}), ...(explore ? { explore } : {}),
                     ...(handover ? { handover } : {}), ...(handover === "selected" ? { keep: keep ?? [] } : {}),
                     ...(restore ? { restore } : {}), ...(again ? { again } : {}),
                     ...(passkey ? { passkey, ...(change ? { nonce } : {}) } : {}) });
}

/** Answer a question the agent asked (*input*, the fields it asked for), or
 * decline it (null). In a run that pins passkeys, signed over exactly that. */
export async function answerQuestion(run: string, id: string, input: Record<string, unknown> | null,
): Promise<string | null> {
  if (input === null) return post(run, { id, allow: false });
  // Signed and recorded as a commitment to the answer, made with a salt chosen here.
  const nonce = freshNonce();
  const salt = freshSalt();
  const passkey = await signed(run, async () => ["input", {
    ask: id, input: await inputCommitment(input, salt.bytes), nonce }]);
  if (typeof passkey === "string") return passkey;
  return post(run, { id, allow: true, input, salt: salt.text, ...(passkey ? { passkey, nonce } : {}) });
}

/** *values* (as typed in the form) as the answer *fields* need: numbers as
 * numbers; or what is missing. */
export function questionInput(fields: readonly QuestionField[], values: Record<string, string | boolean>,
): Record<string, unknown> | string {
  const out: Record<string, unknown> = {};
  for (const field of fields) {
    const value = values[field.name];
    const name = field.label ?? field.name;
    const empty = value === undefined || (typeof value === "string" && value.trim() === "");
    if (field.optional && field.type !== "yes_no" && empty) continue;  // left out
    if (field.type === "yes_no") out[field.name] = value === true;
    else if (field.type === "number") {
      const n = typeof value === "string" && value.trim() !== "" ? Number(value) : Number.NaN;
      if (!Number.isFinite(n)) return `${name}: give a number`;
      if (field.integer && !Number.isInteger(n)) return `${name}: give a whole number`;
      out[field.name] = n;
    } else if (field.type === "choice") {
      if (typeof value !== "string" || !field.options?.includes(value)) return `${name}: choose one`;
      out[field.name] = value;
    } else {
      out[field.name] = typeof value === "string" ? value : "";
    }
  }
  return out;
}

/** What the gateway's approval of *ask* records of the person's answer, as it
 * signs it (model_gateway/approvals.py, _recorded): remember only allowing (never
 * a hand-off), explore only denying, a hand-off's handover (all, unless chosen). */
export function approvalMembers(ask: Ask, allow: boolean, remember?: Remember, explore = false,
                                handover?: Handover): Record<string, unknown> {
  const handoff = allow && ask.handover !== undefined;
  return {
    approves: ask.call, index: ask.index, tool: ask.record_tool ?? ask.tool,
    decision: allow ? "approved" : "rejected",
    ...(allow && remember && !handoff ? { remember } : {}),
    ...(!allow && explore ? { explore: true } : {}),
    ...(handoff ? { handover: handover ?? "all" } : {}),
  };
}

/** The items of a hand-off's approvals a person may keep or leave out, in two
 * groups: what the child must still ask about, and what it may do without
 * asking. The wait is not an item: keeping any asking keeps it. */
export function handoverItems(all: Handed): { oversight: [string, string][]; authority: [string, string][] } {
  const oversight: [string, string][] = [];
  if (all.deny_limit !== undefined) oversight.push(["deny_limit", `stop the run after ${all.deny_limit} denials`]);
  if (all.explore_all) oversight.push(["explore_all", "explore every denied action"]);
  if (all.aliases && Object.keys(all.aliases).length) {
    oversight.push(["aliases", `tool names: ${Object.entries(all.aliases).map(([k, v]) => `${k} = ${v}`).join(", ")}`]);
  }
  const authority = (all.except ?? []).map((tool): [string, string] => [`except:${tool}`, `run ${tool} without asking`]);
  return { oversight, authority };
}

/** Choose way *path* of the ways *id*, or none (null). */
export async function chooseWay(run: string, id: string, path: number | null): Promise<string | null> {
  const passkey = await signed(run, (_s, now) => {
    const ways = now.ways.find((w) => w.id === id);
    if (!ways?.alternatives) return null;
    return ["path_choice", { alternatives: ways.alternatives, decision: path === null ? "declined" : "chosen",
                             ...(path === null ? {} : { index: path }) }];
  });
  if (typeof passkey === "string") return passkey;
  return post(run, { ways: id, path, ...(passkey ? { passkey } : {}) });
}

async function post(run: string, body: unknown): Promise<string | null> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/asks`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (r.ok) return null;
    const got = (await r.json().catch(() => null)) as { error?: string } | null;
    return got?.error ?? `the answer was refused (HTTP ${r.status})`;
  } catch {
    return "the dashboard service could not be reached";
  }
}

/** An action's input on one line, as compact JSON. */
export function inputText(input: unknown): string {
  if (typeof input === "string") return input;
  try {
    return JSON.stringify(input) ?? String(input);
  } catch {
    return String(input);
  }
}

/** The guidance texts the run kept, each checked against the commitment the
 * signed contract holds for it: commitment -> text, the checked ones only. */
export async function checkedGuidance(kept: unknown, contract: unknown): Promise<ReadonlyMap<string, string>> {
  const out = new Map<string, string>();
  const rules = ((contract ?? {}) as { approvals?: { guidance?: Record<string, unknown>; default_guidance?: unknown } }).approvals;
  const texts = (kept ?? {}) as { guidance?: Record<string, { text?: unknown; salt?: unknown }>;
                                  default_guidance?: { text?: unknown; salt?: unknown } | null };
  if (!rules) return out;
  const check = async (given: { text?: unknown; salt?: unknown } | null | undefined, commitment: unknown) => {
    const text = await checkedTask({ statement: given?.text, salt: given?.salt }, commitment);
    if (text !== null && typeof commitment === "string") out.set(commitment, text);
  };
  for (const [tool, commitment] of Object.entries(rules.guidance ?? {})) {
    if (Object.hasOwn(texts.guidance ?? {}, tool)) await check(texts.guidance?.[tool], commitment);
  }
  await check(texts.default_guidance, rules.default_guidance);
  return out;
}

/** Who answered, in words. */
export function approverWords(approver: unknown): string {
  switch (approver) {
    case "local-user": return "the person approving this run's actions";
    case "timeout": return "no one: it was not answered in time";
    case "remembered": return "an earlier answer that allowed it again";
    case "shutdown": return "no one: the run ended while it waited";
    case "controls": return "the rules you keep for this agent (controls.md), with no one asked";
    default: return String(approver);
  }
}

/** What is left of *given* seconds, said by the service at *at*, at *now*
 * (both performance.now()). A *now* older than *at* (a timer that has not
 * ticked since) counts as no time passed: never more than the service said. */
export function secondsLeft(given: number, at: number, now: number): number {
  return Math.max(0, Math.round(given - Math.max(0, now - at) / 1000));
}

/** What waits for a person, in words: actions to approve, questions to answer
 * (*questions* of the *waiting*), ways to choose from. */
export function waitingWords(waiting: number, choosing: number, questions = 0): string {
  const actions = waiting - questions;
  const parts = [
    ...(actions > 0 ? [`${actions} action${actions === 1 ? "" : "s"} wait${actions === 1 ? "s" : ""} for your approval`] : []),
    ...(questions > 0 ? [`${questions} question${questions === 1 ? "" : "s"} wait${questions === 1 ? "s" : ""} for your answer`] : []),
    ...(choosing ? [`${choosing} choice${choosing === 1 ? "" : "s"} of ways wait${choosing === 1 ? "s" : ""} for you`] : []),
  ];
  return parts.join("; ");
}

/** What waits across *waiting* runs, each question once: one relayed into a
 * run from a run it handed a task to is counted there, not again here, when
 * that run is among *all* listed. */
export function waitingTotals(
  waiting: readonly { waiting?: number; choosing?: number; questions?: number; relayed?: string[];
                      relayed_ways?: string[] }[],
  all: readonly { run_id?: string | null }[],
): { waiting: number; choosing: number; questions: number } {
  const listed = new Set(all.map((r) => r.run_id).filter((id): id is string => typeof id === "string"));
  const twice = (ids: string[] | undefined) => (ids ?? []).filter((id) => listed.has(id)).length;
  let actions = 0;
  let choices = 0;
  let questions = 0;
  for (const r of waiting) {
    actions += (r.waiting ?? 0) - twice(r.relayed);
    choices += (r.choosing ?? 0) - twice(r.relayed_ways);
    questions += r.questions ?? 0;
  }
  return { waiting: Math.max(0, actions), choosing: Math.max(0, choices), questions };
}
