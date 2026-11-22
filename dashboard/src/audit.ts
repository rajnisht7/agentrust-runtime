// cMCP's own record of the run: its hash-linked audit chain, and the TRACE
// claim it signs when a session closes. Everything here is checked in this
// page: each entry's hash from the bytes cMCP stored, each link, the claim's
// signature, and the claim against the chain and against the signed blocks.

import { canonicalize } from "@agentrust-io/trust-record-verify";
import type { Block } from "./model";

export interface Entry {
  raw: string;
  value: Record<string, any>;
  /** The hash recomputed here from the stored bytes equals entry_hash. */
  hashOk: boolean;
}

export interface Session {
  id: string;
  entries: Entry[];
  /** Every link checks: genesis first, each prev the entry before. */
  linked: boolean;
  closed: boolean;
}

const hex = (buffer: ArrayBuffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes: Uint8Array) => hex(await crypto.subtle.digest("SHA-256", bytes as BufferSource));

/** The stored entry without its top-level "entry_hash" member: the exact bytes
 * cMCP hashed (AuditEntry._canonical_body), taken from the stored text rather
 * than re-encoded, so number spellings are kept. Null when the text is not a
 * single object with exactly one top-level entry_hash. */
export function canonicalBody(raw: string): string | null {
  let depth = 0;
  let inString = false;
  let inKey = false;
  let escaped = false;
  let keyStart = -1;
  const members: [number, number][] = []; // [start, end) of top-level members named entry_hash
  let memberStart = -1;
  let memberIsHash = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') {
        inString = false;
        if (inKey) memberIsHash = raw.slice(keyStart, i + 1) === '"entry_hash"';
        inKey = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      if (depth === 1 && (raw[i - 1] === "{" || raw[i - 1] === ",")) {
        inKey = true;
        keyStart = i;
        memberStart = i;
      }
    } else if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") {
      if (depth === 1 && memberIsHash) members.push([memberStart, i]);
      depth--;
      if (depth === 0 && i !== raw.length - 1) return null;
    } else if (ch === "," && depth === 1) {
      if (memberIsHash) members.push([memberStart, i]);
      memberIsHash = false;
    }
  }
  if (depth !== 0 || members.length !== 1) return null;
  const [start, end] = members[0] as [number, number];
  // Drop the member and one adjoining comma: "...,<member>" or "<member>,...".
  if (raw[start - 1] === ",") return raw.slice(0, start - 1) + raw.slice(end);
  if (raw[end] === ",") return raw.slice(0, start) + raw.slice(end + 1);
  return raw.slice(0, start) + raw.slice(end);
}

export async function readChain(raws: string[]): Promise<Session[]> {
  const sessions: Session[] = [];
  let current: Session | null = null;
  const enc = new TextEncoder();
  for (const raw of raws) {
    let value: Record<string, any>;
    try {
      value = JSON.parse(raw);
    } catch {
      continue;
    }
    const body = canonicalBody(raw);
    const hashOk = body !== null && (await sha256(enc.encode(body))) === value.entry_hash;
    // A new chain starts at genesis; cMCP opens one for each session.
    if (!current || value.prev_entry_hash === "genesis" || value.session_id !== current.id) {
      current = { id: String(value.session_id), entries: [], linked: true, closed: false };
      sessions.push(current);
    }
    const prev = current.entries.at(-1);
    const linkOk = prev ? value.prev_entry_hash === prev.value.entry_hash : value.prev_entry_hash === "genesis";
    current.linked = current.linked && linkOk && hashOk;
    current.entries.push({ raw, value, hashOk });
    if (value.entry_type === "session_end") current.closed = true;
  }
  return sessions;
}

const b64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

/** cMCP 1.1: Ed25519 over RFC 8785 of the claim without "signature", by the
 * key the claim names in trace.cnf.jwk (cmcp_verify _verify_signature). */
export async function claimSignature(claim: any): Promise<"valid" | "invalid" | "unsupported"> {
  if (claim?.cmcp_version !== "1.1") return "unsupported";
  try {
    const { signature, ...body } = claim;
    const key = await crypto.subtle.importKey("raw", b64url(claim.trace.cnf.jwk.x) as BufferSource,
                                              { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("Ed25519", key, b64url(String(signature)) as BufferSource,
                                          canonicalize(body) as BufferSource);
    return ok ? "valid" : "invalid";
  } catch {
    return "invalid";
  }
}

export interface Check {
  label: string;
  ok: boolean;
  detail: string;
}

/** The claim against the chain it closed and against what cMCP stated in its
 * signed blocks. */
export function claimChecks(claim: any, sessions: Session[], blocks: Block[]): Check[] {
  const checks: Check[] = [];
  const chain = claim?.gateway?.audit_chain ?? {};
  const session = sessions.find((s) => s.id === claim?.gateway?.session_id);
  if (!session) {
    return [{ label: "audit chain", ok: false, detail: "the claim names a session not in this run's audit chain" }];
  }
  const first = session.entries[0]?.value.entry_hash;
  const last = session.entries.at(-1)?.value.entry_hash;
  checks.push({ label: "audit chain", ok: chain.root === first && chain.tip === last && chain.length === session.entries.length,
                detail: `claim: ${chain.length} entries, root ${String(chain.root).slice(0, 12)}…, tip ${String(chain.tip).slice(0, 12)}…; ` +
                        `chain here: ${session.entries.length} entries, root ${String(first).slice(0, 12)}…, tip ${String(last).slice(0, 12)}…` });
  const stated = (key: string) => [...new Set(blocks.filter((b) => b.edge === "cmcp" && b.kind === "heartbeat")
    .map((b) => (b.body as { ext?: Record<string, unknown> }).ext?.[key]).filter((v): v is string => typeof v === "string"))];
  const compare = (label: string, claimed: unknown, key: string) => {
    const values = stated(key);
    checks.push({ label, ok: typeof claimed === "string" && values.includes(claimed),
                  detail: `claim: ${String(claimed)}; cMCP's signed blocks: ${values.join(", ") || "none stated"}` });
  };
  compare("policy bundle", claim?.trace?.policy?.bundle_hash, "policy_bundle");
  compare("tool catalog", claim?.gateway?.catalog?.hash, "catalog");
  compare("platform", claim?.trace?.runtime?.platform, "attestation");
  const calls = blocks.filter((b) => b.edge === "cmcp" && b.kind === "tool_call");
  const allowed = calls.filter((b) => b.body.decision === "allow").length;
  const summary = claim?.gateway?.call_summary ?? {};
  checks.push({ label: "calls", ok: summary.tool_calls_total === calls.length && summary.tool_calls_allowed === allowed,
                detail: `claim: ${summary.tool_calls_total} calls, ${summary.tool_calls_allowed} allowed; ` +
                        `signed blocks: ${calls.length} calls, ${allowed} allowed` });
  return checks;
}

/** Each audit tool_call entry beside the tool_call block it records: the k-th
 * entry for a tool with the k-th block for it, in each record's own order;
 * paired only if the decision and policy agree too (derived, not signed). */
export function pairEntries(sessions: Session[], digests: string[], blocks: Block[]): Map<string, string> {
  const pairs = new Map<string, string>(); // entry_hash -> block digest
  const calls = blocks.map((b, i) => [b, digests[i] as string] as const)
    .filter(([b]) => b.edge === "cmcp" && b.kind === "tool_call").sort(([a], [b]) => a.seq - b.seq);
  const used = new Set<string>();
  for (const entry of sessions.flatMap((s) => s.entries).filter((e) => e.value.entry_type === "tool_call")) {
    const v = entry.value;
    const match = calls.find(([b, d]) => !used.has(d) && b.body.tool === v.tool_name &&
      b.body.decision === v.policy_decision && (b.body.rule ?? null) === (v.policy_rule_matched ?? null));
    if (match) {
      used.add(match[1]);
      pairs.set(String(v.entry_hash), match[1]);
    }
  }
  return pairs;
}
