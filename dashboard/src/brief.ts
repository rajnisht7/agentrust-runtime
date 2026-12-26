// A run in brief: a few figures, each read from signed blocks (and, for the
// machine, from the watch's view of them), each leading to where it comes from.

import { took } from "./list";
import type { MachineView } from "./machine";
import type { Node } from "./model";

/** Where a figure leads: one step, the incidents, or the machine panel. */
export type Go = { step: string } | { tab: "incidents" } | { machine: true };

export interface Figure {
  key: string;
  text: string;
  /** "bad": something went wrong or was refused; "warn": worth a look. */
  tone: "plain" | "warn" | "bad";
  /** What the figure counts, in a sentence. */
  title: string;
  go?: Go;
}

/** Approvers that are not a person (docs/rfcs/behavior-trace.md, approvals). */
const NOT_A_PERSON = new Set(["timeout", "shutdown", "remembered", "controls"]);

/** 41200 as "41.2k". */
export function count(n: number): string {
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 100_000 ? 1 : 0).replace(/\.0$/, "")}k`;
  return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function runBrief(nodes: readonly Node[], machine: MachineView | null): Figure[] {
  const present = nodes.filter((n) => !n.missing);
  const of = (kind: string, edge?: string) => present.filter((n) => n.block.kind === kind && (!edge || n.block.edge === edge));
  const first = (list: readonly Node[]): Go | undefined => (list[0] ? { step: list[0].digest } : undefined);
  const at = (n: Node) => n.block.t?.observed_at;
  const figures: Figure[] = [];

  // How long: from the first block to the run's end, or to the latest block so far.
  const times = present.map(at).filter((t): t is number => typeof t === "number");
  const ended = of("run_end", "wrapper")[0];
  if (times.length > 1) {
    const span = took(Math.max(...times) - Math.min(...times));
    figures.push({ key: "time", text: ended ? span : `${span} so far`, tone: "plain",
                   title: ended ? "From the run's first step to its end" : "From the run's first step to its latest one" });
  }

  const calls = of("model_call", "model-gateway");
  if (calls.length) {
    let tokens = 0;
    for (const n of calls) {
      const usage = n.block.body?.usage as { input_tokens?: number; output_tokens?: number } | undefined;
      tokens += (usage?.input_tokens ?? 0) + (usage?.output_tokens ?? 0);
    }
    figures.push({ key: "model", text: plural(calls.length, "model call") + (tokens ? ` (${count(tokens)} tokens)` : ""),
                   tone: "plain", title: "Calls to the model, and the tokens they used, as the model gateway signed them",
                   go: first(calls) });
  }

  const tools = of("tool_call", "cmcp");
  if (tools.length) {
    figures.push({ key: "tools", text: plural(tools.length, "tool call"), tone: "plain",
                   title: "Tool calls cMCP signed", go: first(tools) });
    const refused = tools.filter((n) => n.block.body?.decision === "deny");
    if (refused.length) {
      figures.push({ key: "refused", text: `${refused.length} refused by policy`, tone: "bad",
                     title: "Tool calls cMCP's policy refused: they never ran", go: first(refused) });
    }
  }
  const results = of("tool_result", "cmcp");
  const lost = results.filter((n) => n.block.body?.status === "unknown");
  if (lost.length) {
    figures.push({ key: "unknown", text: `${lost.length} may have happened (reply lost)`, tone: "bad",
                   title: "Tool calls whose reply never came: they may have taken effect", go: first(lost) });
  }
  const failed = results.filter((n) => n.block.body?.status === "error");
  if (failed.length) {
    figures.push({ key: "errors", text: plural(failed.length, "tool error"), tone: "warn",
                   title: "Tool calls that came back with an error", go: first(failed) });
  }

  // A person's answers, and how long the agent waited for them.
  const answers = of("approval", "model-gateway");
  const byPerson = answers.filter((n) => !NOT_A_PERSON.has(String(n.block.body?.approver)));
  if (byPerson.length) {
    const allowed = byPerson.filter((n) => n.block.body?.decision === "approved").length;
    const denied = byPerson.length - allowed;
    const asked = new Map(present.map((n) => [n.digest, n]));
    let waited = 0;
    for (const n of byPerson) {
      const from = asked.get(String(n.block.body?.approves));
      const a = at(n);
      const b = from ? at(from) : undefined;
      if (typeof a === "number" && typeof b === "number" && a >= b) waited += a - b;
    }
    const parts = [allowed && `allowed ${allowed}`, denied && `denied ${denied}`].filter(Boolean).join(", ");
    figures.push({ key: "answers", text: `You ${parts}` + (waited ? ` (waited ${took(waited)})` : ""),
                   tone: denied ? "warn" : "plain",
                   title: "Actions a person answered, and how long the agent waited for those answers in all",
                   go: first(byPerson) });
  }
  const timedOut = answers.filter((n) => n.block.body?.approver === "timeout");
  if (timedOut.length) {
    figures.push({ key: "timeout", text: `${timedOut.length} not answered in time`, tone: "warn",
                   title: "Actions no one answered before the time ran out: they were denied", go: first(timedOut) });
  }

  const handed = of("delegation", "ca2a");
  if (handed.length) {
    figures.push({ key: "handoffs", text: plural(handed.length, "hand-off"), tone: "plain",
                   title: "Tasks handed to another agent", go: first(handed) });
  }

  if (machine) {
    const programs = machine.processes.reduce((sum, p) => sum + p.runs.length, 0);
    const entries = machine.files.flatMap((g) => g.entries);
    const outside = entries.filter((e) => e.flags.includes("outside_change")).length;
    const secret = entries.filter((e) => e.flags.includes("private_read")).length;
    const hosts = machine.network.filter((g) => g.place === "internet" || g.place === "local")
      .reduce((sum, g) => sum + g.entries.length, 0);
    const go: Go = { machine: true };
    figures.push({ key: "programs", text: plural(programs, "program") + " run", tone: "plain",
                   title: "Programs the agent and its tools started on this machine", go });
    if (outside) figures.push({ key: "outside", text: `${plural(outside, "file")} changed outside the work folder`, tone: "warn",
                                title: "Files written, made or removed outside the folder the agent was given", go });
    if (secret) figures.push({ key: "private", text: `${plural(secret, "private file")} read`, tone: "warn",
                               title: "Reads of private places: keys, credentials, browser profiles, .env files", go });
    if (hosts) figures.push({ key: "hosts", text: plural(hosts, "address", "addresses") + " reached", tone: "plain",
                              title: "Network addresses the agent connected or sent to", go });
  }

  const hard = present.filter((n) => n.reasons.some((r) => r.severity !== "info")).length;
  if (hard) {
    // As the status names it (a hard rule), not the list view's wider "problems"
    // (which also counts gaps in the record and failed steps).
    figures.push({ key: "look", text: `${plural(hard, "step")} with a hard rule`, tone: "bad",
                   title: "Steps where a hard rule fired: see the incidents", go: { tab: "incidents" } });
  }
  return figures;
}
