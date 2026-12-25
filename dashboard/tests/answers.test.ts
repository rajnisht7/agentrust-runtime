import { describe as group, expect, it } from "vitest";
import { answersOf, keepsAnswer, medianWait, type Answer } from "../src/answers";
import type { Block } from "../src/model";

const block = (edge: string, kind: string, at: number, body: Record<string, unknown> = {}): Block =>
  ({ edge, seq: 0, kind, prev: null, parents: [], t: { observed_at: at }, body }) as never;

group("your answers", () => {
  const blocks = [
    block("model-gateway", "model_call", 1000),
    block("model-gateway", "approval", 4000, { approver: "local-user", approves: "d0", decision: "approved",
                                                tool: "weather_get", remember: "tool" }),
    block("model-gateway", "approval", 5000, { approver: "local-user", approves: "d0", decision: "rejected",
                                                tool: "rm", explore: true }),
    block("model-gateway", "approval", 6000, { approver: "remembered", approves: "d0", decision: "approved" }),
    block("model-gateway", "approval", 6001, { approver: "controls", approves: "d0", decision: "rejected", rule: 0 }),
    block("model-gateway", "approval", 6002, { approver: "shutdown", approves: "d0", decision: "rejected" }),
    block("model-gateway", "approval", 9000, { approver: "timeout", approves: "d0", decision: "rejected", tool: "x" }),
    block("model-gateway", "alternatives", 10_000),
    block("model-gateway", "path_choice", 12_500, { approver: "local-user", alternatives: "d7", decision: "chosen", index: 1 }),
    block("model-gateway", "path_choice", 13_000, { approver: "timeout", alternatives: "d7", decision: "declined" }),
    block("cmcp", "approval", 1, { approver: "local-user", decision: "approved" }), // not the gateway's
  ];
  const digests = blocks.map((_, i) => `d${i}`);
  const got = answersOf("run1", blocks, digests);

  it("lists a person's answers and timeouts, not the gateway's own", () => {
    expect(got.map((a) => [a.step, a.kind, a.tool, a.waited])).toEqual([
      ["d1", "allowed", "weather_get", 3000],
      ["d2", "denied", "rm", 4000],
      ["d6", "timeout", "x", 8000],
      ["d8", "chose", null, 2500],
      ["d9", "timeout", null, 3000],
    ]);
    expect(got[0]?.remember).toBe("tool");
    expect(got[1]?.explore).toBe(true);
    expect(got[3]?.way).toBe(1);
    expect(got.every((a) => a.run === "run1")).toBe(true);
  });

  it("filters them, and finds the middle wait", () => {
    const under = (f: Parameters<typeof keepsAnswer>[1]) => got.filter((a) => keepsAnswer(a, f)).map((a) => a.step);
    expect([under("all").length, under("allowed"), under("denied"), under("timeout"), under("ways")])
      .toEqual([5, ["d1"], ["d2"], ["d6", "d9"], ["d8"]]);
    expect(medianWait(got)).toBe(3000);
    expect(medianWait(got.slice(0, 2))).toBe(3500);
    expect(medianWait([])).toBeNull();
    expect(medianWait([{ ...(got[0] as Answer), waited: null }])).toBeNull();
  });

  it("names no wait when the asking block is not there or came later", () => {
    const loose = answersOf("r", [block("model-gateway", "approval", 5, { approver: "p", approves: "gone",
                                                                          decision: "approved" })], ["a"]);
    expect(loose[0]?.waited).toBeNull();
    const early = answersOf("r", [block("model-gateway", "model_call", 9),
                                  block("model-gateway", "approval", 5, { approver: "p", approves: "m",
                                                                          decision: "approved" })], ["m", "a"]);
    expect(early[0]?.waited).toBeNull();  // its clock ran behind: no wait is made up
  });
});
