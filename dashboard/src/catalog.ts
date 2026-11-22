// The tool catalog cMCP loaded. cMCP states its hash in its signed heartbeats;
// the wrapper keeps a copy. The catalog is shown only when the copy hashes, by
// cMCP's own rule (cmcp catalog/loader.py _catalog_hash), to the stated hash.

import type { Block } from "./model";

const hex = (buffer: ArrayBuffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");

/** Python's json.dumps(value, sort_keys=True, separators=(",", ":"),
 * ensure_ascii=True), for the JSON values a catalog holds. A float that Python
 * would write as "1.0" comes out here as "1": that can only make a match fail,
 * never make a different catalog match. */
export function pythonJson(value: unknown): string {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return pythonString(value);
  if (Array.isArray(value)) return `[${value.map(pythonJson).join(",")}]`;
  if (typeof value === "object") {
    // Python sorts keys by code point.
    const keys = Object.keys(value as object).sort((a, b) => (codePoints(a) < codePoints(b) ? -1 : codePoints(a) > codePoints(b) ? 1 : 0));
    return `{${keys.map((k) => `${pythonString(k)}:${pythonJson((value as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  throw new Error("not JSON");
}

const codePoints = (s: string) => [...s].map((c) => (c.codePointAt(0) as number).toString(16).padStart(6, "0")).join("");

const ESCAPES: Record<string, string> = { '"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f" };

function pythonString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i] as string;
    const code = s.charCodeAt(i);
    if (ESCAPES[ch]) out += ESCAPES[ch];
    else if (code < 0x20 || code > 0x7e) out += `\\u${code.toString(16).padStart(4, "0")}`; // UTF-16 units, as Python
    else out += ch;
  }
  return `${out}"`;
}

/** cMCP's catalog hash, or null when the copy is not a list of entries. */
export async function catalogHash(catalog: unknown): Promise<string | null> {
  if (!Array.isArray(catalog) || catalog.some((e) => !e || typeof e !== "object" || typeof e.tool_name !== "string")) {
    return null;
  }
  const sorted = [...catalog].sort((a, b) => (a.tool_name < b.tool_name ? -1 : a.tool_name > b.tool_name ? 1 : 0));
  const bytes = new TextEncoder().encode(pythonJson(sorted));
  return `sha256:${hex(await crypto.subtle.digest("SHA-256", bytes as BufferSource))}`;
}

export function statedCatalogs(blocks: Block[]): string[] {
  const out: string[] = [];
  for (const b of [...blocks].filter((x) => x.edge === "cmcp").sort((x, y) => x.seq - y.seq)) {
    const value = (b.body as { ext?: Record<string, unknown> }).ext?.catalog;
    if (b.kind === "heartbeat" && typeof value === "string" && !out.includes(value)) out.push(value);
  }
  return out;
}

export interface CatalogView {
  stated: string[];
  kept: string | null;
  matches: boolean;
  /** The entries, only when the copy matches what cMCP stated. */
  entries: Record<string, any>[];
}

export async function catalogView(copy: unknown, blocks: Block[]): Promise<CatalogView> {
  const stated = statedCatalogs(blocks);
  const kept = copy == null ? null : await catalogHash(copy);
  const matches = kept !== null && stated.includes(kept);
  return { stated, kept, matches, entries: matches ? (copy as Record<string, any>[]) : [] };
}
