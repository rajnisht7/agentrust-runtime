// Rules a person adds while a run goes on (the model gateway signs each as a
// "rule" block): writing one as the page sends it, and checking what the run
// keeps of each (its line and salt) against the block's commitments.

import { encodeBase64url } from "@agentrust-io/trust-record-verify";
import { checkedTask } from "./naming";

/** What a rule restricts or tells, as the page offers it. */
export type RuleMode = "prefer" | "tool" | "model" | "agent" | "command";

/** A pattern written as controls.md takes it: in backticks when it has spaces or a colon. */
function patternWord(pattern: string): string {
  return /[\s:`]/.test(pattern) ? `\`${pattern.replaceAll("`", "")}\`` : pattern;
}

/** The rule line (as controls.md writes one) for *mode* with *text* (the
 * preference, or the pattern) and an optional *reason*; null when empty. */
export function ruleLine(mode: RuleMode, text: string, reason = ""): string | null {
  const what = text.trim();
  if (!what) return null;
  if (mode === "prefer") return `prefer: ${what}`;
  const why = reason.trim();
  return `restrict ${mode} ${patternWord(what)}${why ? `: ${why}` : ""}`;
}

/** A restriction line's kind and pattern, read as controls.md reads one: a
 * pattern in backticks as written, else its first word (less a ':' after it). */
export function restrictParts(line: string): { kind: string; pattern: string } | null {
  const found = /^-?\s*restrict\s+(\S+)\s+(.*)$/.exec(line.trim());
  if (!found) return null;
  const rest = found[2] as string;
  let pattern: string;
  if (rest.startsWith("`")) {
    const end = rest.indexOf("`", 1);
    if (end < 0) return null;
    pattern = rest.slice(1, end);
  } else {
    pattern = rest.split(" ")[0] as string;
    if (pattern.endsWith(":")) pattern = pattern.slice(0, -1);
  }
  return pattern.trim() ? { kind: found[1] as string, pattern } : null;
}

/** The text a line commits to, when it does: a preference's text, or a
 * command restriction's pattern (named kinds are signed in the clear). */
export function committedText(line: string): { kind: "prefer" | "command"; text: string } | null {
  const prefer = /^-?\s*prefer\s*:\s*(.*?)\s*$/.exec(line.trim());
  if (prefer && prefer[1]) return { kind: "prefer", text: prefer[1] };
  const parts = restrictParts(line);
  return parts?.kind === "command" ? { kind: "command", text: parts.pattern } : null;
}

/** SHA-256 of *salt* then *text*, as the contract's controls commit (sha256:hex). */
export async function commitTo(text: string, salt: Uint8Array): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const joined = new Uint8Array(salt.length + bytes.length);
  joined.set(salt);
  joined.set(bytes, salt.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  return `sha256:${[...digest].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** What the gateway's rule block will record of *line* made with *salt*: its
 * restrict or prefer member (null for a line that is neither). */
export async function ruleMembers(line: string, salt: Uint8Array): Promise<Record<string, unknown> | null> {
  const committed = committedText(line);
  if (committed?.kind === "prefer") return { prefer: await commitTo(committed.text, salt) };
  if (committed?.kind === "command") return { restrict: { kind: "command", commitment: await commitTo(committed.text, salt) } };
  const parts = restrictParts(line);
  return parts && ["tool", "model", "agent"].includes(parts.kind)
    ? { restrict: { kind: parts.kind, pattern: parts.pattern } } : null;
}

/** A fresh salt for a rule's commitments, and how it is sent. */
export function freshSalt(): { bytes: Uint8Array; text: string } {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return { bytes, text: encodeBase64url(bytes) };
}

/** Each added rule's text, by its block: a preference's text or a command's
 * pattern, kept with the run and matching the block's commitment (checked
 * here); none for one that does not match. */
export async function checkedAdded(
  kept: unknown, blocks: ReadonlyMap<string, { kind: string; body?: Record<string, unknown> }>,
): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  for (const entry of Array.isArray(kept) ? kept : []) {
    const { block, salt, rule } = (entry ?? {}) as { block?: unknown; salt?: unknown; rule?: unknown };
    if (typeof block !== "string" || typeof rule !== "string") continue;
    const signed = blocks.get(block);
    const committed = committedText(rule);
    if (signed?.kind !== "rule" || !committed) continue;
    const body = signed.body ?? {};
    const commitment = committed.kind === "prefer" ? body.prefer
      : (body.restrict as { commitment?: unknown } | undefined)?.commitment;
    const text = await checkedTask({ statement: committed.text, salt }, commitment);
    if (text !== null) out.set(block, text);
  }
  return out;
}
