// The Agent Manifest the agent ran under. cMCP verifies and binds it at
// startup, then states the hash of the manifest file in its signed heartbeats;
// the wrapper keeps a copy. The page shows the manifest only when the copy's
// bytes hash to what cMCP stated, and checks its signature here too: v0.1 is
// Ed25519 over the SDK's pre-image (agent_manifest _signing.signing_pre_image),
// v0.2 a COSE_Sign1 envelope (RFC 9052) over the canonical JSON payload.

import { canonicalize } from "@agentrust-io/trust-record-verify";
import type { Check } from "./audit";
import type { Block } from "./model";

const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes: Uint8Array) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource)));
export const b64url = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

// ── CBOR, the subset a COSE envelope uses (RFC 8949) ────────────────────────

export class Tagged {
  constructor(readonly tag: number, readonly value: unknown) {}
}

/** One CBOR item filling all of *bytes*. Definite lengths only; maps become
 * Map (keys may be integers). Throws on anything else. */
export function cbor(bytes: Uint8Array): unknown {
  let at = 0;
  const take = (n: number) => {
    if (at + n > bytes.length) throw new Error("truncated");
    const out = bytes.subarray(at, at + n);
    at += n;
    return out;
  };
  const length = (info: number): number => {
    if (info < 24) return info;
    const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (!size) throw new Error("indefinite or reserved length");
    let n = 0;
    for (const b of take(size)) n = n * 256 + b;
    if (!Number.isSafeInteger(n)) throw new Error("length too large");
    return n;
  };
  const item = (depth: number): unknown => {
    if (depth > 32) throw new Error("too deep");
    const head = take(1)[0] as number;
    const major = head >> 5;
    const info = head & 31;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new Error("unsupported simple value");
    }
    const n = length(info);
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: return take(n).slice();
      case 3: return new TextDecoder("utf-8", { fatal: true }).decode(take(n));
      case 4: return Array.from({ length: n }, () => item(depth + 1));
      case 5: {
        const map = new Map<unknown, unknown>();
        for (let i = 0; i < n; i++) {
          const key = item(depth + 1);
          if (map.has(key)) throw new Error("duplicate map key");
          map.set(key, item(depth + 1));
        }
        return map;
      }
      default: return new Tagged(n, item(depth + 1));
    }
  };
  const value = item(0);
  if (at !== bytes.length) throw new Error("trailing bytes");
  return value;
}

function head(major: number, n: number): number[] {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 0xff];
  return [(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

/** RFC 9052 4.4 Sig_structure for COSE_Sign1: ["Signature1", protected, h'', payload]. */
export function sigStructure1(protectedHeader: Uint8Array, payload: Uint8Array): Uint8Array {
  const context = new TextEncoder().encode("Signature1");
  return Uint8Array.from([
    ...head(4, 4), ...head(3, context.length), ...context,
    ...head(2, protectedHeader.length), ...protectedHeader,
    ...head(2, 0),
    ...head(2, payload.length), ...payload,
  ]);
}

// ── the v0.1 pre-image ──────────────────────────────────────────────────────

const SIGNED_FIELDS = [
  "@context", "@type", "manifest_id", "previous_manifest_id", "agent_id", "agent_instance_id", "version",
  "min_verifier_version", "issued_at", "expires_at", "issuer", "crypto_profile", "profile", "unbound_artifacts",
  "source_bundle", "artifacts", "delegation_chain", "hitl_record", "prior_transparency_log_entry", "log_retention",
  "data_scope", "operational_lifecycle", "intent",
];

/** The SDK canonicalizes with nulls left out of every object. */
function withoutNulls(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutNulls);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== null).map(([k, v]) => [k, withoutNulls(v)]));
  }
  return value;
}

export function preImage(manifest: Record<string, unknown>): Uint8Array {
  const subset: Record<string, unknown> = {};
  for (const field of SIGNED_FIELDS) if (field in manifest) subset[field] = manifest[field];
  const hitl = subset.hitl_record;
  if (hitl && typeof hitl === "object" && !Array.isArray(hitl)) subset.hitl_record = { ...hitl, approvals: [] };
  return canonicalize(withoutNulls(subset));
}

// ── reading and checking the manifest ───────────────────────────────────────

export interface Read {
  format: "json (v0.1 signature)" | "COSE_Sign1" | "COSE_Sign (several signers)";
  manifest: Record<string, any>;
  /** What the signature is checked with: the key's id, the algorithm, the message and the signature. */
  signed: { keyId: string; alg: string; message: Uint8Array; signature: Uint8Array } | null;
}

const ALGS: Record<number, string> = { [-8]: "Ed25519", [-19]: "Ed25519", [-49]: "ML-DSA-65" };

export function readManifest(bytes: Uint8Array): Read | null {
  try {
    const manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return null;
    const s = manifest.signature;
    const signed = s && typeof s === "object" && typeof s.signature_value === "string"
      ? { keyId: String(s.key_id ?? ""), alg: String(s.algorithm), message: preImage(manifest), signature: b64url(s.signature_value) }
      : null;
    return { format: "json (v0.1 signature)", manifest, signed };
  } catch {
    // not JSON: a COSE envelope
  }
  try {
    const value = cbor(bytes);
    if (!(value instanceof Tagged)) return null;
    const parts = value.value;
    if (!Array.isArray(parts) || parts.length !== 4) return null;
    const [protectedHeader, , payload] = parts;
    if (!(protectedHeader instanceof Uint8Array) || !(payload instanceof Uint8Array)) return null;
    const manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payload));
    if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return null;
    if (value.tag === 98) return { format: "COSE_Sign (several signers)", manifest, signed: null };
    if (value.tag !== 18 || !(parts[3] instanceof Uint8Array)) return null;
    const header = protectedHeader.length ? cbor(protectedHeader) : new Map();
    if (!(header instanceof Map)) return null;
    const alg = header.get(1);
    const kid = header.get(4);
    // A header marked critical may change what the signature means: not read here.
    const signed = header.has(2) || typeof alg !== "number" || !(kid instanceof Uint8Array) ? null
      : { keyId: hex(kid), alg: ALGS[alg] ?? `COSE alg ${alg}`, message: sigStructure1(protectedHeader, payload), signature: parts[3] };
    return { format: "COSE_Sign1", manifest, signed };
  } catch {
    return null;
  }
}

export interface AnchorKey {
  keyId: string;
  publicKey: Uint8Array;
  issuers: string[] | null;
}

/** The trust anchor's keys, read as cMCP reads them (load_agent_manifest_trust_policy). */
export async function anchorKeys(anchor: any): Promise<AnchorKey[]> {
  const entries = anchor && typeof anchor === "object"
    ? ("public_key_base64url" in anchor ? [anchor] : Array.isArray(anchor.keys) ? anchor.keys : []) : [];
  const out: AnchorKey[] = [];
  for (const e of entries) {
    if (!e || typeof e.public_key_base64url !== "string") continue;
    const publicKey = b64url(e.public_key_base64url);
    out.push({ keyId: String(e.key_id || await sha256(publicKey)), publicKey,
               issuers: Array.isArray(e.issuers) ? e.issuers.map(String) : null });
  }
  return out;
}

export type Signature = "valid" | "invalid" | "not checked here";

export async function checkSignature(read: Read, keys: AnchorKey[]): Promise<{ signature: Signature; why: string; key: AnchorKey | null }> {
  if (!read.signed) {
    return { signature: "not checked here", key: null,
             why: read.format.startsWith("COSE_Sign (") ? "an envelope with several signers (e.g. Ed25519 + ML-DSA-65) is not read here"
                : "no signature this page can read" };
  }
  const key = keys.find((k) => k.keyId === read.signed!.keyId) ?? null;
  if (!key) return { signature: "invalid", key: null, why: `signed by key ${read.signed.keyId.slice(0, 16)}…, which is not in the kept trust anchor` };
  if (read.signed.alg !== "Ed25519") {
    return { signature: "not checked here", key, why: `${read.signed.alg} signatures cannot be checked in a browser` };
  }
  try {
    const k = await crypto.subtle.importKey("raw", key.publicKey as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("Ed25519", k, read.signed.signature as BufferSource, read.signed.message as BufferSource);
    return { signature: ok ? "valid" : "invalid", key, why: ok ? "Ed25519, by a key in the kept trust anchor" : "the signature does not verify" };
  } catch {
    return { signature: "invalid", key, why: "the signature or key could not be read" };
  }
}

export function statedManifests(blocks: Block[]): string[] {
  const out: string[] = [];
  for (const b of [...blocks].filter((x) => x.edge === "cmcp").sort((x, y) => x.seq - y.seq)) {
    const value = (b.body as { ext?: Record<string, unknown> }).ext?.agent_manifest;
    if (b.kind === "heartbeat" && typeof value === "string" && !out.includes(value)) out.push(value);
  }
  return out;
}

export interface ManifestView {
  stated: string[];
  kept: string | null;
  /** The kept bytes hash to a manifest cMCP stated: its content may be shown. */
  matches: boolean;
  read: Read | null;
  signature: Signature | null;
  why: string;
  key: AnchorKey | null;
  checks: Check[];
}

const ext = (blocks: Block[], name: string) => [...new Set(blocks.filter((b) => b.edge === "cmcp" && b.kind === "heartbeat")
  .map((b) => (b.body as { ext?: Record<string, unknown> }).ext?.[name]).filter((v): v is string => typeof v === "string"))];

export async function manifestView(kept: string | null, anchor: unknown, blocks: Block[], claim: any): Promise<ManifestView> {
  const stated = statedManifests(blocks);
  const bytes = kept === null ? null : b64url(kept);
  const keptHash = bytes === null ? null : `sha256:${await sha256(bytes)}`;
  const matches = keptHash !== null && stated.includes(keptHash);
  const none: ManifestView = { stated, kept: keptHash, matches, read: null, signature: null, why: "", key: null, checks: [] };
  if (!matches || bytes === null) return none;
  const read = readManifest(bytes);
  if (!read) return { ...none, why: "the kept manifest could not be read" };
  const { signature, why, key } = await checkSignature(read, await anchorKeys(anchor));
  const m = read.manifest;
  const checks: Check[] = [];
  const compare = (label: string, value: unknown, values: string[], source: string) =>
    checks.push({ label, ok: typeof value === "string" && values.includes(value),
                  detail: `manifest: ${String(value)}; ${source}: ${values.join(", ") || "none"}` });
  if (key) {
    checks.push({ label: "issuer", ok: !!key.issuers?.includes(String(m.issuer)),
                  detail: `manifest: ${String(m.issuer)}; the key may sign for: ${key.issuers?.join(", ") || "no issuer listed"}` });
  }
  compare("policy bundle", m.artifacts?.policy_bundle?.hash, ext(blocks, "policy_bundle"), "cMCP's signed blocks");
  compare("tool catalog", m.artifacts?.tool_manifest?.catalog_hash, ext(blocks, "catalog"), "cMCP's signed blocks");
  const start = blocks.find((b) => b.kind === "run_start")?.t?.observed_at;
  const from = Date.parse(String(m.issued_at));
  const until = Date.parse(String(m.expires_at));
  checks.push({ label: "in force", ok: typeof start === "number" && from <= start && start <= until,
                detail: `issued ${String(m.issued_at)}, expires ${String(m.expires_at)}; run started ${
                  typeof start === "number" ? new Date(start).toISOString() : "unknown"}` });
  const identity = claim?.gateway?.agent_identity;
  if (claim) {
    checks.push({ label: "TRACE claim", ok: !!identity && identity.manifest_id === m.manifest_id &&
                    identity.policy_bundle_hash === m.artifacts?.policy_bundle?.hash &&
                    identity.tool_catalog_hash === m.artifacts?.tool_manifest?.catalog_hash,
                  detail: identity ? `the claim binds manifest ${String(identity.manifest_id)}, agent ${String(identity.agent_id)}`
                                   : "the claim names no manifest" });
  }
  return { stated, kept: keptHash, matches, read, signature, why, key, checks };
}
