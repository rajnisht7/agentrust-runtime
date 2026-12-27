import { describe as group, expect, it } from "vitest";
import { PLAIN_SIGNALS, plainGroups, plainReason } from "../src/signals";

/** Every signal trace-spec's verifiers report (agentrust_trace.signals.SEVERITY). */
const TRACE_SIGNALS = [
  "out_of_scope.tool", "out_of_scope.model", "off_plan", "first_touch.tool", "first_touch.model", "loop", "failure_streak", "outcome_unknown", "budget", "baseline", "silence", "heartbeat_missed", "edge_stopped", "agent_failed", "model_error", "approval_missing", "approval_invalid", "approval_denied", "unapproved_action", "continuation_invalid", "exploration_invalid", "path_chosen", "handover_mismatch", "handover_exceeds", "revoked_used", "authority_invalid", "stopped_used", "limit_exceeded", "watch_missing", "private_read", "outside_change", "network_out", "unapproved_program", "program_unlinked", "action_not_seen", "restricted_used", "preferences_not_sent", "controls_tampered", "protected_refused", "restriction_allowed", "honeytoken_used", "secret_sent", "secret_blocked", "leak_suspected",
];

group("signals in plain words", () => {
  it("names every signal the verifiers report", () => {
    expect([...TRACE_SIGNALS].sort()).toEqual([...PLAIN_SIGNALS].sort());
  });

  it("says how much each matters", () => {
    expect(plainReason({ type: "signal", name: "first_touch.tool", severity: "info" }))
      .toEqual({ title: "First use of a tool", means: "The first call of this tool in the run.", weight: "worth knowing" });
    expect(plainReason({ type: "signal", name: "stopped_used", severity: "hard" }).weight).toBe("hard rule");
    expect(plainReason({ type: "decision", name: "deny", severity: "hard" }).title).toBe("Refused by policy");
    expect(plainReason({ type: "decision", name: "rejected", severity: "info" }).title).toBe("Denied by a person");
    const record = plainReason({ type: "record", name: "signature_invalid", severity: "failure" });
    expect([record.title, record.weight]).toEqual(["Problem with the record", "verification failed"]);
    expect(record.means).toContain("signature_invalid");
  });

  it("still says something for a signal it does not know", () => {
    expect(plainReason({ type: "signal", name: "brand_new.thing", severity: "info" }))
      .toMatchObject({ title: "brand new: thing", weight: "worth knowing" });
  });
});

group("reasons that read the same, once", () => {
  it("joins them, keeping every code and the worst severity, in order", () => {
    const groups = plainGroups([
      { type: "signal", name: "approval_denied", severity: "info" },
      { type: "signal", name: "first_touch.tool", severity: "info" },
      { type: "decision", name: "rejected", severity: "info" },
      { type: "decision", name: "rejected", severity: "info" },
    ]);
    expect(groups.map((g) => [g.title, g.codes])).toEqual([
      ["Denied by a person", ["approval_denied", "decision: rejected"]],
      ["First use of a tool", ["first_touch.tool"]],
    ]);
    const worst = plainGroups([{ type: "signal", name: "approval_denied", severity: "info" },
                               { type: "decision", name: "rejected", severity: "hard" }]);
    expect([worst[0]?.severity, worst[0]?.weight]).toEqual(["hard", "hard rule"]);
  });
});
