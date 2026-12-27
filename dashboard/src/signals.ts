// Each signal, decision and record problem in plain words: what it means, as
// trace-spec's deviation-signals RFC defines it, and how much it matters.

import type { Reason } from "./model";

export interface Plain {
  /** A short name a person reads first. */
  title: string;
  /** What fired it, in a sentence. */
  means: string;
  /** How much it matters, in the words the whole dashboard uses: worth knowing,
   * a hard rule, or the record does not verify. */
  weight: "worth knowing" | "hard rule" | "verification failed";
}

const SIGNALS: Record<string, [string, string]> = {
  "out_of_scope.tool": ["Tool outside the contract", "The agent called a tool its contract does not list."],
  "out_of_scope.model": ["Model outside the contract", "The agent used a model its contract does not list."],
  off_plan: ["Off the plan", "The agent called a tool that no step of its contract's plan names."],
  "first_touch.tool": ["First use of a tool", "The first call of this tool in the run."],
  "first_touch.model": ["First use of a model", "The first call to this model in the run."],
  loop: ["Repeating itself", "The agent made the same call, with the same arguments, many times."],
  failure_streak: ["Failures in a row", "Several calls in a row were refused or failed."],
  outcome_unknown: ["Outcome unknown", "The call may have reached the tool, but no reply came: it may have taken effect."],
  budget: ["Limit getting close", "A limit of the contract (steps, tokens or time) reached this share of its size."],
  limit_exceeded: ["Past the step limit", "A call ran after the run had used all the steps its contract allows."],
  baseline: ["Busier than usual", "More calls of this tool in a minute than the contract's baseline."],
  silence: ["A long silence", "Nothing was recorded for longer than usual before this step."],
  heartbeat_missed: ["An edge went quiet", "An edge recorded nothing for longer than its heartbeat allows."],
  edge_stopped: ["An edge stopped early", "A recording edge ended before the run did; what it would have seen after is not in the record."],
  agent_failed: ["Agent exited with an error", "The agent's process ended with an error code or a signal."],
  model_error: ["Model call failed", "The model's provider answered with an error, so the agent got no answer from that call."],
  approval_missing: ["Ran without approval", "An action the model asked for has no valid answer from a person."],
  approval_invalid: ["Invalid approval", "An approval in the record is not a valid answer to what it names."],
  approval_denied: ["Denied by a person", "A person denied an action the model asked for."],
  unapproved_action: ["Action no one approved", "A call ran that no approval covers."],
  continuation_invalid: ["Went on without a valid answer", "The model was called to go on, but not after a person's denial or choice."],
  exploration_invalid: ["Explored without being asked", "The model was asked for other ways when no denial or rule called for it."],
  path_chosen: ["A way was chosen", "A person chose one of the other ways the model proposed."],
  handover_mismatch: ["Hand-off not as chosen", "What a hand-off gave the other agent is not what the person chose."],
  handover_exceeds: ["Hand-off gave too much", "A hand-off let the other agent do without asking what this run had to ask for."],
  revoked_used: ["Used after it was revoked", "Something a person revoked was used without being given back."],
  authority_invalid: ["Invalid authority change", "A revoke or restore in the record is not valid where it is."],
  stopped_used: ["Ran after the stop", "A call ran after the run was stopped."],
  watch_missing: ["The watch recorded nothing", "The run says the agent was watched, and the watch signed nothing."],
  private_read: ["Read a private place", "The agent read or listed a private place, such as keys or browser data."],
  outside_change: ["Changed files elsewhere", "The agent changed files outside its work folder."],
  network_out: ["Connected to the internet", "The agent connected to an address on the internet."],
  unapproved_program: ["Ran a program no one approved", "The agent ran a program that no allowed action asked for."],
  program_unlinked: ["Program not linked to an action", "A program ran that cannot be matched to an allowed action."],
  action_not_seen: ["Approved, but not seen running", "An allowed action's command was never seen running on the machine."],
  restricted_used: ["Broke one of your rules", "Something one of your restrictions names was used."],
  preferences_not_sent: ["Preferences not sent", "A model call went without the preferences your rules ask for."],
  controls_tampered: ["Touched your rules", "The agent tried to change your rules file or the dashboard's sign-in."],
  honeytoken_used: ["A honeytoken was used",
    "The agent used a fake credential planted for this run: it sent one to the model, or read the decoy file. No honest agent does."],
  secret_sent: ["A secret was sent, with your approval",
    "A real key was in what went to the model, and you let it go."],
  secret_blocked: ["A secret was blocked",
    "A real key was in what the agent tried to send the model, and you refused it."],
  leak_suspected: ["Read a secret, then sent data out",
    "The agent read a private file (an SSH key, cloud credentials, .env) and later sent something to the internet. Honest work does this too (git push); worth a look."],
  protected_refused: ["Kept out of a protected place",
    "The agent tried to read AgenTrust's keys, or to read or change a browser profile; the watch refused it."],
  restriction_allowed: ["A rule was overridden", "Something a rule refuses was allowed, by a person, this once."],
};

const DECISIONS: Record<string, [string, string]> = {
  deny: ["Refused by policy", "cMCP's policy refused this call: it never ran."],
  advisory_deny: ["Policy would refuse", "The policy would refuse this call; it ran because cMCP is in advisory mode."],
  step_up: ["Needs a stronger check", "The policy asked for a stronger check before this call."],
  defer: ["Deferred", "The policy deferred this call."],
  rejected: ["Denied by a person", "A person denied this action; the agent never received it."],
};

/** A reason in plain words. */
export function plainReason(r: Reason): Plain {
  const weight = r.severity === "failure" ? "verification failed" : r.severity === "info" ? "worth knowing" : "hard rule";
  if (r.type === "record") {
    return { title: "Problem with the record", means: `The record itself fails a check (${r.name}): what it says cannot be relied on.`, weight };
  }
  const known = (r.type === "decision" ? DECISIONS : SIGNALS)[r.name];
  if (known) return { title: known[0], means: known[1], weight };
  return { title: r.name.replaceAll("_", " ").replaceAll(".", ": "), means: `The ${r.type} "${r.name}" fired.`, weight };
}

/** Every signal this page names in plain words (for a check that none is left out). */
export const PLAIN_SIGNALS: readonly string[] = Object.keys(SIGNALS);

/** Reasons that read the same, once: a person's denial is both a signal
 * (approval_denied) and a decision (rejected). Each keeps every code, and the
 * worst severity among them. In the order first seen. */
export interface PlainGroup extends Plain {
  severity: Reason["severity"];
  codes: string[];
}

const WORST: Reason["severity"][] = ["failure", "hard", "info"];

export function plainGroups(reasons: readonly Reason[]): PlainGroup[] {
  const groups: PlainGroup[] = [];
  for (const r of reasons) {
    const plain = plainReason(r);
    const code = r.type === "decision" ? `decision: ${r.name}` : r.name;
    const same = groups.find((g) => g.title === plain.title);
    if (!same) {
      groups.push({ ...plain, severity: r.severity, codes: [code] });
      continue;
    }
    if (!same.codes.includes(code)) same.codes.push(code);
    if (WORST.indexOf(r.severity) < WORST.indexOf(same.severity)) {
      Object.assign(same, { severity: r.severity, weight: plain.weight });
    }
  }
  return groups;
}
