// cMCP's own record of the run: its hash-linked audit chain, and the TRACE
// claim it signs when a session closes. Everything here is checked in this
// page: each entry's hash from the bytes cMCP stored, each link, the claim's
// signature, and the claim against the chain and against the signed blocks.

import { canonicalize, guardRecordDigest } from "@agentrust-io/trust-record-verify";
import type { Line } from "./content";
import type { Block } from "./model";
import { clock } from "./time";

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
  const calls_ = (n: number) => `${n} call${n === 1 ? "" : "s"}`;
  const calls = blocks.filter((b) => b.edge === "cmcp" && b.kind === "tool_call");
  const allowed = calls.filter((b) => b.body.decision === "allow").length;
  const summary = claim?.gateway?.call_summary ?? {};
  checks.push({ label: "calls", ok: summary.tool_calls_total === calls.length && summary.tool_calls_allowed === allowed,
                detail: `claim: ${typeof summary.tool_calls_total === "number"
                          ? `${calls_(summary.tool_calls_total)}, ${summary.tool_calls_allowed} allowed` : "states no call count"}; ` +
                        `signed blocks: ${calls_(calls.length)}, ${allowed} allowed` });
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

export interface FactLine {
  label: string;
  value: string;
}

export interface FactSection {
  title: string;
  lines: FactLine[];
}

const list = (v: unknown) => (Array.isArray(v) && v.length ? v.map(String).join(", ") : "none");
const when = (seconds: unknown) => (typeof seconds === "number" ? clock(seconds * 1000) : "not stated");

// cmcp agent_manifest.verify_agent_manifest_binding: where the subject came from.
const SUBJECT_SOURCES: Record<string, string> = {
  "manifest-dev": "dev mode copied it from the manifest; the agent was not authenticated",
  config: "named by the operator in cMCP's config",
  svid: "authenticated by the agent's SPIFFE SVID",
};

/** Everything else cMCP's TRACE claim states, as it states it, worded by
 * cMCP's own definitions (cmcp audit/trace_claim.py, session/call_log.py).
 * Only meaningful once the claim's signature verified. */
export function claimFacts(claim: any): FactSection[] {
  const t = claim?.trace ?? {};
  const g = claim?.gateway ?? {};
  const s = g.call_summary ?? {};
  const graph = s.call_graph_summary ?? {};
  const sections: FactSection[] = [];
  sections.push({ title: "The claim", lines: [
    { label: "signed at", value: when(t.iat) },
    { label: "gateway", value: `${String(t.subject)}, cMCP ${String(g.gateway_version)}` },
    { label: "signing key", value: `${String(t.cnf?.jwk?.kid)} (made at this cMCP start)` },
    { label: "claim number", value: `${String(g.sequence_number)} from this cMCP start` +
      (g.prev_claim_hash ? `; links to the claim before it, ${String(g.prev_claim_hash)}` : "; no claim before it") },
    { label: "appraisal", value: t.appraisal?.status === "none" ? "none: no verifier appraised this gateway's evidence"
                                                              : `${String(t.appraisal?.status)} by ${String(t.appraisal?.verifier)}` },
    { label: "left out", value: Array.isArray(g.trace_omitted) && g.trace_omitted.length
        ? `${g.trace_omitted.join(", ")}: not observed by this gateway, so not claimed` : "nothing" },
  ] });
  const transcript = Array.isArray(g.transcript_entries) ? g.transcript_entries : [];
  sections.push({ title: "Calls", lines: [
    { label: "counts", value: `${String(s.tool_calls_total)} total: ${String(s.tool_calls_allowed)} allowed, ` +
      `${String(s.tool_calls_denied)} denied, ${String(s.tool_calls_faulted)} faulted` },
    { label: "tools", value: list(s.tools_invoked) },
    ...transcript.map((e: any, i: number) => ({ label: `call ${i + 1}`,
      value: `${String(e.tool_name)}: ${String(e.decision)}, data class ${String(e.data_class)}` })),
    { label: "transcript hash", value: String(t.tool_transcript?.hash ?? "not stated") +
      (t.tool_transcript?.hash === `sha256:${g.audit_chain?.tip}` ? " (the audit chain's tip)" : "") },
    { label: "repeated calls", value: g.call_log_summary
        ? `${String(g.call_log_summary.suspicious_sequences_detected)} flagged (the same tool called more than 3 times in a row)`
        : "not stated" },
  ] });
  const crossings = Array.isArray(graph.cross_boundary_events) ? graph.cross_boundary_events : [];
  sections.push({ title: "Data", lines: [
    { label: "data class", value: `${String(t.data_class)} (the most sensitive data the session touched)` },
    { label: "domains", value: list(graph.compliance_domains_touched) },
    { label: "crossings", value: crossings.length
        ? crossings.map((c: any) => `${String(c.tool_name)} (call ${String(c.sequence_number)}): ${String(c.from_domain)} → ${String(c.to_domain)}`).join("; ")
        : "none (a crossing is a call into another domain right after a pii, phi, pci or restricted one)" },
  ] });
  const r = t.runtime ?? {};
  const ev = g.attestation_evidence;
  sections.push({ title: "Protection", lines: [
    { label: "platform", value: `${String(r.platform)}, firmware ${String(r.firmware_version)}` },
    { label: "measurement", value: String(r.measurement) },
    { label: "attestation", value: `made ${String(g.attestation_generated_at)}, valid ${String(g.attestation_validity_seconds)} s; ` +
      (g.attestation_stale ? "STALE when the claim was signed" : "not stale when the claim was signed") },
    { label: "evidence", value: ev ? `carried: ${Object.keys(ev).join(", ")} (not checked here)` : "none carried" },
    { label: "build", value: t.build_provenance ? JSON.stringify(t.build_provenance) : "not claimed" },
    { label: "policy", value: `version ${String(t.policy?.version)}, ${String(t.policy?.enforcement_mode)}` },
    { label: "policy signing", value: g.policy_signing
        ? `key ${String(g.policy_signing.key_id ?? "none")}; revoked: ${list(g.policy_signing.revoked_key_ids)}`
        : "no policy signing key pinned" },
    { label: "kill switch", value: g.kill_switch
        ? `${g.kill_switch.enabled ? "armed" : "off"}: trips at a deny rate of ${String(g.kill_switch.deny_rate_threshold)} ` +
          `over ${String(g.kill_switch.window_seconds)} s, after ${String(g.kill_switch.min_calls)} calls; ` +
          (g.kill_switch.trigger ? `TRIPPED (${g.kill_switch.trigger === "operator" ? "by an operator" : "deny rate crossed"})` : "did not trip")
        : `not enabled on this gateway${g.kill_switch_triggered ? "; yet the claim says it tripped" : ""}` },
  ] });
  const exceptions = Array.isArray(g.catalog_exceptions) ? g.catalog_exceptions : [];
  sections.push({ title: "Catalog", lines: [
    { label: "drift", value: g.catalog?.drift_detected ? "DETECTED: a tool's definition changed from the approved one" : "none detected" },
    { label: "exceptions", value: exceptions.length
        ? exceptions.map((e: any) => `${String(e.tool_name)}: ${String(e.reason)}, by ${String(e.authorized_by)} at ${String(e.added_at)}`).join("; ")
        : "none" },
  ] });
  const a = g.agent_identity;
  sections.push({ title: "Agent identity", lines: a ? [
    { label: "manifest", value: `${String(a.manifest_id)}, agent ${String(a.agent_id)}` },
    { label: "subject", value: `${String(a.authenticated_subject)} (from ${String(a.subject_source)}: ${
        SUBJECT_SOURCES[String(a.subject_source)] ?? "a source this page does not know"})` },
    { label: "issuer", value: `${String(a.issuer)}, key ${String(a.issuer_key_id)}` },
    { label: "intent", value: a.intent_hash ? String(a.intent_hash) : "none declared" },
    { label: "agent key", value: a.agent_key_thumbprint ? String(a.agent_key_thumbprint) : "not stated" },
    { label: "enforcement", value: a.enforcement_mode ? String(a.enforcement_mode) : "not stated" },
  ] : [{ label: "manifest", value: "none bound" }] });
  return sections;
}

// ── Commit Guard (trace-spec docs/rfcs/commit-guard.md) ─────────────────────

/** What a service with a Commit Guard said of an audited tool call, from the
 * receipt cMCP attached to its entry: done; replayed (a retry of an operation
 * already done, given that call's receipt, so linked to another call); or
 * refused. Null when the entry carries no Commit Guard receipt. */
export interface GuardMark {
  kind: "done" | "replayed" | "refused";
  issuer: string;
}

export function guardMark(v: Record<string, any>): GuardMark | null {
  const r = v.external_execution_evidence;
  if (!r || typeof r !== "object" || typeof r.evidence_type !== "string") return null;
  const issuer = String(r.issuer ?? "");
  if (r.evidence_type === "commit-guard/effect") {
    return { kind: r.linked_call_id === v.call_id ? "done" : "replayed", issuer };
  }
  if (r.evidence_type === "commit-guard/refusal") return { kind: "refused", issuer };
  return null;
}

/** A service's answer to the run's stop notice, as cMCP noted it: a stop
 * receipt (whether it is a stop receipt for its record, by the record's
 * digest, and how many actions the service committed before the stop), or
 * that the stop was not confirmed there. */
export interface Stop {
  service: string;
  matches?: boolean;
  effects?: number;
  why?: string;
}

export async function readStops(raw: unknown): Promise<Stop[]> {
  const stops: Stop[] = [];
  for (const s of Array.isArray(raw) ? raw : []) {
    if (!s || typeof s !== "object" || typeof s.service !== "string") continue;
    if (s.receipt && typeof s.receipt === "object" && s.record && typeof s.record === "object") {
      let matches = false;
      try {
        matches = s.receipt.evidence_type === "commit-guard/stop" && s.record.kind === "stop"
          && s.receipt.evidence_hash === await guardRecordDigest(s.record);
      } catch {
        matches = false;
      }
      stops.push({ service: s.service, matches,
        ...(matches && Number.isSafeInteger(s.record.effects) ? { effects: s.record.effects } : {}) });
    } else {
      stops.push({ service: s.service, why: typeof s.why === "string" ? s.why : "" });
    }
  }
  return stops;
}

/** The Commit Guard lines for cMCP's record: its tool calls' receipts and the
 * services' answers to the stop. Empty when the run used no guarded service. */
export function guardLines(sessions: Session[], stops: Stop[]): Line[] {
  const marks = sessions.flatMap((s) => s.entries).filter((e) => e.value.entry_type === "tool_call")
    .map((e) => guardMark(e.value)).filter((m): m is GuardMark => m !== null);
  if (!marks.length && !stops.length) return [];
  const count = (k: GuardMark["kind"]) => marks.filter((m) => m.kind === k).length;
  const lines: Line[] = [];
  if (marks.length) {
    const parts = [`${count("done")} done`, `${count("replayed")} replayed (a retry given the first call's receipt)`,
                   `${count("refused")} refused`];
    lines.push({ label: "receipts", source: "derived",
      value: `${marks.length} call${marks.length === 1 ? "" : "s"} with a service's receipt: ${parts.join(", ")}` });
  }
  lines.push({ label: "signatures", source: null,
    value: "each receipt is signed by its service's key, named by its key id; this page does not hold those keys, so it does not check the signatures" });
  for (const s of stops) {
    lines.push(s.why !== undefined
      ? { label: "stop", source: "derived",
          value: `NOT confirmed at ${s.service} (${s.why || "no answer"}): a permit it already holds can still be used until it expires` }
      : s.matches
      ? { label: "stop", source: "derived",
          value: `confirmed at ${s.service}: ${s.effects ?? "?"} action${s.effects === 1 ? "" : "s"} committed before it, and this run's permits refused from then on; the receipt matches its record` }
      : { label: "stop", source: "derived",
          value: `a receipt from ${s.service} that is not a stop receipt for its record: not established` });
  }
  return lines;
}
