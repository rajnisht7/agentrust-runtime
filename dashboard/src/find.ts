// Searching every run: what a run's verified record says in plain words (its
// tools, models, signals, answers, hand-offs, outcome), and what the edges kept
// of what they committed to (commands, paths, hosts, inputs), each kept match
// shown only once checked here against a commitment one of the run's signed
// blocks makes.

import { plainReason } from "./signals";
import type { Block } from "./model";

export type FactKind = "tool" | "model" | "signal" | "answer" | "handoff" | "outcome" | "kept";

export interface Fact {
  kind: FactKind;
  /** What is searched and shown. */
  text: string;
  /** The block it is read from, when one. */
  step: string | null;
  /** For kept text: what it is (a command, a file read, ...). */
  where?: string;
}

/** Where a run's signed blocks commit to content: each commitment, the first block
 * that names it, and what it is there. */
export type Committed = Map<string, { step: string; where: string }>;

interface Index {
  facts: Fact[];
  committed: Committed;
}

const CHANGES = new Set(["write", "create", "delete", "rename", "mkdir"]);

/** What a commitment found at *path* in a block's body is, in words. */
function whereOf(kind: string, path: (string | number)[], body: Record<string, unknown>): string {
  const last = path[path.length - 1];
  if (path[0] === "requested_tools") return path.includes("commands") ? "command" : "tool input";
  if (path[0] === "entries" && typeof path[1] === "number") {
    const entry = ((body.entries as Record<string, unknown>[] | undefined) ?? [])[path[1]] ?? {};
    const op = String(entry.op ?? "");
    if (last === "argv") return "program arguments";
    if (last === "command") return "command";
    if (last === "to") return "file renamed to";
    if (op === "exec") return "program";
    if (op === "connect" || op === "send") return "connection";
    if (CHANGES.has(op)) return "file changed";
    return op === "read" || op === "open" || op === "list" ? "file read" : op || "on the machine";
  }
  if (kind === "tool_call" && last === "args") return "tool input";
  if (kind === "tool_result" && last === "result") return "tool result";
  if (kind === "model_call") return last === "response" ? "model reply" : last === "request" ? "model request" : String(last);
  if (kind === "run_start") return path[0] === "command" ? "command line" : String(last);
  return String(path.join("."));
}

function walk(value: unknown, path: (string | number)[], found: (commitment: string, path: (string | number)[]) => void): void {
  if (typeof value === "string") {
    if (value.startsWith("hmac-sha256:")) found(value, path);
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => walk(v, [...path, i], found));
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) walk(v, [...path, k], found);
  }
}

/** A verified run's index: its facts, and where its blocks commit to content. */
export function indexOf(blocks: readonly Block[], digests: readonly string[],
                        signals: readonly { signal?: unknown; block?: unknown; severity?: unknown }[] = []): Index {
  const facts: Fact[] = [];
  const committed: Committed = new Map();
  blocks.forEach((b, i) => {
    const step = digests[i] as string;
    const body = (b.body ?? {}) as Record<string, unknown>;
    walk(body, [], (commitment, path) => {
      if (!committed.has(commitment)) committed.set(commitment, { step, where: whereOf(b.kind, path, body) });
    });
    if (b.kind === "tool_call") facts.push({ kind: "tool", text: `${String(body.tool)}: ${String(body.decision)}`, step });
    if (b.kind === "model_call" && typeof body.model === "string") facts.push({ kind: "model", text: body.model, step });
    if (b.kind === "approval" && !["remembered", "controls"].includes(String(body.approver))) {
      const word = body.approver === "timeout" ? "not answered" : body.decision === "approved" ? "allowed" : "denied";
      facts.push({ kind: "answer", text: `${word} ${String(body.tool ?? "")}`.trim(), step });
    }
    if (b.kind === "delegation") facts.push({ kind: "handoff", text: `handed to ${String(body.agent ?? "another agent")}`, step });
    if (b.kind === "run_end") facts.push({ kind: "outcome", text: `run ${String(body.outcome)}`, step });
  });
  for (const s of signals) {
    if (typeof s.signal !== "string") continue;
    const severity = s.severity === "hard" ? "hard" : "info";
    const plain = plainReason({ type: "signal", name: s.signal, severity });
    facts.push({ kind: "signal", text: `${plain.title} (${s.signal})`, step: typeof s.block === "string" ? s.block : null });
  }
  return { facts, committed };
}

/** The facts of *facts* that hold *query* (case aside), each once. */
export function matching(facts: readonly Fact[], query: string): Fact[] {
  const wanted = query.trim().toLowerCase();
  if (!wanted) return [];
  const seen = new Set<string>();
  return facts.filter((f) => {
    const key = `${f.kind}\u0000${f.text}\u0000${f.step}`;
    if (!f.text.toLowerCase().includes(wanted) || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function fromBase64url(text: string): Uint8Array {
  const plain = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(plain, (c) => c.charCodeAt(0));
}

/** The kept items of one run the service found holding *query*, each kept only
 * if its keyed hash is its commitment and one of the run's signed blocks makes
 * that commitment: then shown with where it is and its block. */
export async function checkedKept(key: string, hits: readonly { commitment: string; data: string }[],
                                  committed: Committed, query: string): Promise<Fact[]> {
  let mac: CryptoKey;
  try {
    mac = await crypto.subtle.importKey("raw", fromBase64url(key) as BufferSource, { name: "HMAC", hash: "SHA-256" },
                                        false, ["sign"]);
  } catch {
    return [];
  }
  const out: Fact[] = [];
  for (const hit of hits) {
    const place = committed.get(hit.commitment);
    if (!place) continue;  // kept, but no signed block commits to it
    let bytes: Uint8Array;
    try {
      bytes = fromBase64url(hit.data);
    } catch {
      continue;
    }
    const signed = new Uint8Array(await crypto.subtle.sign("HMAC", mac, bytes as BufferSource));
    const hex = [...signed].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (`hmac-sha256:${hex}` !== hit.commitment) continue;
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (!text.toLowerCase().includes(query.trim().toLowerCase())) continue;
    out.push({ kind: "kept", text, step: place.step, where: place.where });
  }
  return out;
}
