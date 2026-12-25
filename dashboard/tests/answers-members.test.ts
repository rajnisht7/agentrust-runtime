import { describe as group, expect, it } from "vitest";
import { approvalMembers, type Ask } from "../src/asks";

const ask: Ask = { id: "a", call: "sha256:c", index: 1, tool: "pay", input: {}, seconds_left: 9 };
const handoff: Ask = { ...ask, handover: { all: { timeout_seconds: 60 } } };

group("what an answer is signed over (as the gateway records it)", () => {
  it("names the action and the decision", () => {
    expect(approvalMembers(ask, true)).toEqual({ approves: "sha256:c", index: 1, tool: "pay", decision: "approved" });
    expect(approvalMembers(ask, false)).toEqual({ approves: "sha256:c", index: 1, tool: "pay", decision: "rejected" });
  });

  it("remembers only an allow, explores only a denial", () => {
    expect(approvalMembers(ask, true, "tool")).toMatchObject({ remember: "tool" });
    expect(approvalMembers(ask, false, "tool")).not.toHaveProperty("remember");
    expect(approvalMembers(ask, false, undefined, true)).toMatchObject({ explore: true });
    expect(approvalMembers(ask, true, undefined, true)).not.toHaveProperty("explore");
  });

  it("allowing a hand-off: its handover (all unless chosen), never remembered", () => {
    expect(approvalMembers(handoff, true, "action")).toEqual({
      approves: "sha256:c", index: 1, tool: "pay", decision: "approved", handover: "all" });
    expect(approvalMembers(handoff, true, undefined, false, "selected")).toMatchObject({ handover: "selected" });
    expect(approvalMembers(handoff, false)).not.toHaveProperty("handover");
  });

  it("signs over the tool's name as the record has it", () => {
    expect(approvalMembers({ ...ask, tool: "météo du jour", record_tool: "sha256:ab" }, true))
      .toMatchObject({ tool: "sha256:ab" });
  });
});
