// The policies behind a run's decisions. cMCP states the hash of the policy
// bundle it enforces in its signed heartbeats; the wrapper keeps a copy of the
// bundle. The text is shown only when the copy hashes, by cMCP's own rule
// (cmcp policy/bundle.py, docs/spec/cedar-policy.md section 1), to a hash cMCP
// stated.

import { canonicalize } from "@agentrust-io/trust-record-verify";
import type { Block } from "./model";

const hex = (buffer: ArrayBuffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes: Uint8Array) => hex(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
/** As Python's read_text: universal newlines. */
const text = (s: string) => s.replace(/\r\n?/g, "\n");
const isCedar = (path: string) => /\.cedar$/.test(path.split("/").at(-1) ?? "");

/** The bundle hash of *files* (path -> text), or null when they are not a bundle. */
export async function bundleHash(files: Record<string, string>): Promise<string | null> {
  const manifestText = files["manifest.json"];
  const schema = files["schema.cedarschema"];
  const policies = Object.keys(files).filter(isCedar);
  if (manifestText === undefined || schema === undefined || !policies.length) return null;
  let manifest: unknown;
  try {
    manifest = JSON.parse(text(manifestText));
  } catch {
    return null;
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return null;
  const { signature: _signature, ...hashed } = manifest as Record<string, unknown>;
  const enc = new TextEncoder();
  const policyFiles: Record<string, string> = {};
  for (const path of policies.sort()) policyFiles[path] = await sha256(enc.encode(text(files[path] as string)));
  try {
    const canonical = canonicalize({ manifest: hashed, policy_files: policyFiles,
                                     schema_hash: await sha256(enc.encode(text(schema))) });
    return `sha256:${await sha256(canonical)}`;
  } catch {
    return null; // a manifest with no canonical form
  }
}

export interface Policy {
  /** Cedar's id by position, as cMCP numbers them: policy0, policy1, ... */
  position: string;
  /** The @id annotation, if any. */
  id: string | null;
  effect: "permit" | "forbid";
  source: string;
}

function stripLineComments(source: string): string {
  return source.split("\n").map((line) => {
    let inString = false;
    let escaped = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (escaped) { escaped = false; continue; }
      if (ch === "\\" && inString) { escaped = true; continue; }
      if (ch === '"') { inString = !inString; continue; }
      if (ch === "/" && !inString && line[i + 1] === "/") return line.slice(0, i);
    }
    return line;
  }).join("\n");
}

const STATEMENT = /((?:@[A-Za-z_][A-Za-z0-9_]*\s*\(\s*"(?:[^"\\]|\\.)*"\s*\)\s*)*)\b(permit|forbid)\s*\(/g;
const ANNOTATION = /@([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)/g;

/** The policies as cMCP hands them to Cedar: files sorted by path, joined by a
 * blank line, line comments stripped, the Nth statement being "policyN". */
export function policiesOf(files: Record<string, string>): Policy[] {
  const combined = stripLineComments(
    Object.keys(files).filter(isCedar).sort().map((p) => text(files[p] as string)).join("\n\n"));
  const found = [...combined.matchAll(STATEMENT)];
  return found.map((m, i) => {
    const annotations = Object.fromEntries([...(m[1] ?? "").matchAll(ANNOTATION)].map((a) => [a[1], a[2]]));
    const end = i + 1 < found.length ? (found[i + 1]?.index as number) : combined.length;
    return { position: `policy${i}`, id: (annotations.id as string | undefined) ?? null,
             effect: m[2] as "permit" | "forbid", source: combined.slice(m.index, end).trim() };
  });
}

/** The policies a recorded rule names ("a+b": each by @id, or by position). */
export function policiesFor(rule: string, policies: Policy[]): (Policy | null)[] {
  return rule.split("+").map((name) => policies.find((p) => p.id === name)
    ?? policies.find((p) => p.id === null && p.position === name) ?? null);
}

/** Every bundle hash cMCP stated in its signed heartbeats, in order, once each. */
export function statedBundles(blocks: Block[]): string[] {
  const out: string[] = [];
  for (const b of [...blocks].filter((x) => x.edge === "cmcp").sort((x, y) => x.seq - y.seq)) {
    const value = (b.body as { ext?: Record<string, unknown> }).ext?.policy_bundle;
    if (b.kind === "heartbeat" && typeof value === "string" && !out.includes(value)) out.push(value);
  }
  return out;
}

export interface PolicyView {
  stated: string[];
  /** The kept copy's hash, null when none was kept or it is not a bundle. */
  kept: string | null;
  /** The copy hashes to a bundle cMCP stated: its text may be shown. */
  matches: boolean;
  policies: Policy[];
}

export async function policyView(files: Record<string, string>, blocks: Block[]): Promise<PolicyView> {
  const stated = statedBundles(blocks);
  const kept = Object.keys(files).length ? await bundleHash(files) : null;
  const matches = kept !== null && stated.includes(kept);
  return { stated, kept, matches, policies: matches ? policiesOf(files) : [] };
}
