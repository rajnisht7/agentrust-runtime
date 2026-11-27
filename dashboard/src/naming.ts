// What a run is called. In order: the owner's label (a note in the run
// directory, not part of the record); the name signed in the contract; else
// "<agent>: <task>" from what the wrapper kept, each part shown only when it
// matches the signed record:
//   task   its salted SHA-256 equals the contract's task.statement_commitment;
//   agent  the command's keyed commitment equals run_start's body.command.

import { checkKept, fromBase64url, NOTHING_KEPT, type Kept } from "./content";
import type { RunData } from "./model";

export interface Names {
  /** The contract's signed name. */
  signed: string | null;
  /** The task text, checked against the contract. */
  task: string | null;
  /** The agent, read from the checked command. */
  agent: string | null;
}

export const NO_NAMES: Names = { signed: null, task: null, agent: null };

/** The title to show, or null to fall back to the run's directory name. */
export function titleOf(names: Names, label: string | null): string | null {
  if (label) return label;
  if (names.signed) return names.signed;
  if (names.agent && names.task) return `${names.agent}: ${names.task}`;
  return names.task ?? names.agent;
}

const INTERPRETER = /^(python[0-9.]*|node|bun|deno)$/;

/** The agent's name from its arguments: the program, or the script an
 * interpreter runs (`python3 agents/weather.py` is "weather"). */
export function agentOf(argv: unknown): string | null {
  if (!Array.isArray(argv) || !argv.every((a) => typeof a === "string") || argv.length === 0) return null;
  const base = (path: string) => path.split(/[\\/]/).pop() ?? path;
  const program = base(argv[0] as string);
  const script = argv[1] as string | undefined;
  if (INTERPRETER.test(program) && script && !script.startsWith("-")) {
    return base(script).replace(/\.[A-Za-z0-9]+$/, "") || program;
  }
  return program || null;
}

/** Whether the kept task text is the one the contract commits to. */
export async function checkedTask(kept: unknown, commitment: unknown): Promise<string | null> {
  const { statement, salt } = (kept ?? {}) as { statement?: unknown; salt?: unknown };
  if (typeof statement !== "string" || typeof salt !== "string" || typeof commitment !== "string") return null;
  let saltBytes: Uint8Array;
  try {
    saltBytes = fromBase64url(salt);
  } catch {
    return null;
  }
  const text = new TextEncoder().encode(statement);
  const joined = new Uint8Array(saltBytes.length + text.length);
  joined.set(saltBytes);
  joined.set(text, saltBytes.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `sha256:${hex}` === commitment ? statement : null;
}

/** A run's names, from its signed contract and run_start and, when served,
 * what the wrapper kept (*kept*, already checked against its commitments, and
 * the task text with its salt). */
export async function namesOf(run: { contract: unknown; blocks: unknown }, kept: Kept,
                              task: unknown): Promise<Names> {
  const contract = (run.contract ?? {}) as { name?: unknown; task?: { statement_commitment?: unknown } };
  const signed = typeof contract.name === "string" && contract.name ? contract.name : null;
  const blocks = Array.isArray(run.blocks) ? run.blocks : [];
  const start = blocks.find((b) => (b as { kind?: unknown } | null)?.kind === "run_start") as
    { body?: { command?: unknown } } | undefined;
  const command = start?.body?.command;
  const bytes = typeof command === "string" ? kept.values.get(command) : undefined;
  let argv: unknown;
  try {
    argv = bytes ? JSON.parse(new TextDecoder().decode(bytes)) : undefined;
  } catch {
    argv = undefined;
  }
  return { signed, task: await checkedTask(task, contract.task?.statement_commitment), agent: agentOf(argv) };
}

/** A served run's names, with what the wrapper kept checked here. */
export async function runNames(run: RunData): Promise<Names> {
  try {
    // The wrapper's content only (the command and the task): naming a run must
    // not download everything the model gateway and cMCP kept.
    const r = await fetch(`api/runs/${encodeURIComponent(run.name)}/content?edge=wrapper`);
    const served = r.ok ? await r.json() : null;
    return await namesOf(run, served ? await checkKept(served) : NOTHING_KEPT, served?.task ?? null);
  } catch {
    return namesOf(run, NOTHING_KEPT, null);
  }
}
