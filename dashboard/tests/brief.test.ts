import { describe as group, expect, it } from "vitest";
import { count, runBrief } from "../src/brief";
import type { MachineView } from "../src/machine";
import type { Node, Reason } from "../src/model";

let seq = 0;
function node(edge: string, kind: string, at: number, body: Record<string, unknown> = {},
              extra: { digest?: string; missing?: Node["missing"]; reasons?: Reason[] } = {}): Node {
  seq += 1;
  return {
    digest: extra.digest ?? `d${seq}`,
    block: { edge, seq, kind, prev: null, parents: [], t: { observed_at: at }, body } as never,
    lane: 0, rank: seq, missing: extra.missing, signals: [], reasons: extra.reasons ?? [],
  };
}
const texts = (nodes: Node[], machine: MachineView | null = null) =>
  Object.fromEntries(runBrief(nodes, machine).map((f) => [f.key, f.text]));

group("count", () => {
  it("shortens big numbers", () => {
    expect([count(0), count(999), count(1000), count(1234), count(41_200), count(2_500_000)])
      .toEqual(["0", "999", "1k", "1.2k", "41.2k", "2.5M"]);
  });
});

group("a run in brief", () => {
  const start = node("wrapper", "run_start", 1000);
  const asked = node("model-gateway", "model_call", 2000, { usage: { input_tokens: 30_000, output_tokens: 1_200 } },
                     { digest: "ask" });
  const later = node("model-gateway", "model_call", 3000, { usage: { input_tokens: 10_000 } });
  const allowed = node("model-gateway", "approval", 14_000, { approver: "person", approves: "ask", decision: "approved" });
  const denied = node("model-gateway", "approval", 4000, { approver: "local-user", approves: "ask", decision: "rejected" });
  const remembered = node("model-gateway", "approval", 4001, { approver: "remembered", approves: "ask", decision: "approved" });
  const timeout = node("model-gateway", "approval", 5000, { approver: "timeout", approves: "ask", decision: "rejected" });
  const call = node("cmcp", "tool_call", 6000, { decision: "allow" });
  const refused = node("cmcp", "tool_call", 6100, { decision: "deny" }, { digest: "refused" });
  const advisory = node("cmcp", "tool_call", 6200, { decision: "advisory_deny" });
  const lost = node("cmcp", "tool_result", 6300, { status: "unknown" }, { digest: "lost" });
  const failed = node("cmcp", "tool_result", 6400, { status: "error" });
  const handed = node("ca2a", "delegation", 6500, {});
  const end = node("wrapper", "run_end", 131_000, { outcome: "completed" });
  const run = [start, asked, later, allowed, denied, remembered, timeout, call, refused, advisory, lost, failed, handed, end];

  it("counts what the record signed", () => {
    expect(texts(run)).toEqual({
      time: "2\u00a0min\u00a010\u00a0s",
      model: "2 model calls (41.2k tokens)",
      tools: "3 tool calls",
      refused: "1 refused by policy",
      unknown: "1 may have happened (reply lost)",
      errors: "1 tool error",
      // A person's answers only (not remembered, timeout); waits from the asking call: 12 s + 2 s.
      answers: "You allowed 1, denied 1 (waited 14.0\u00a0s)",
      timeout: "1 not answered in time",
      handoffs: "1 hand-off",
    });
  });

  it("leads each figure to where it comes from", () => {
    const go = Object.fromEntries(runBrief(run, null).map((f) => [f.key, f.go]));
    expect(go.refused).toEqual({ step: "refused" });
    expect(go.unknown).toEqual({ step: "lost" });
    expect(go.model).toEqual({ step: "ask" });
    expect(go.time).toBeUndefined();
  });

  it("says a live run's time is so far, and leaves out blocks that are not there", () => {
    const gone = node("model-gateway", "model_call", 900_000, {}, { missing: "prev" });
    expect(texts([start, asked, gone]).time).toBe("1.0\u00a0s so far");
    expect(texts([start, asked, gone]).model).toBe("1 model call (31.2k tokens)");
  });

  it("names no tokens when none were signed, and no waits when there are none", () => {
    const plain = node("model-gateway", "model_call", 2000, {}, { digest: "plain" });
    const quick = node("model-gateway", "approval", 1500, { approver: "person", approves: "plain", decision: "approved" });
    expect(texts([plain, quick])).toEqual({ time: "500\u00a0ms so far", model: "1 model call", answers: "You allowed 1" });
  });

  it("points to the incidents when a step needs a look, not for info signals", () => {
    const info = node("cmcp", "tool_call", 1, { decision: "allow" },
                      { reasons: [{ type: "signal", name: "first_touch.tool", severity: "info" }] });
    const hard = node("cmcp", "tool_call", 2, { decision: "deny" },
                      { reasons: [{ type: "decision", name: "deny", severity: "hard" }] });
    expect(texts([info]).look).toBeUndefined();
    const look = runBrief([info, hard], null).find((f) => f.key === "look");
    expect([look?.text, look?.go, look?.tone]).toEqual(["1 step with a hard rule", { tab: "incidents" }, "bad"]);
  });

  it("adds what the agent did on the machine", () => {
    const entry = (flags: string[]) => ({ op: "write", place: "home", target: "t", text: null, count: 1, at: 0, process: 1, flags });
    const machine = {
      watched: null, roots: [1], calls: 9,
      processes: [{ number: 1, runs: [entry([]), entry([])], children: [], toolRun: false, ranFor: [], flags: [] },
                  { number: 2, runs: [entry([])], children: [], toolRun: false, ranFor: [], flags: [] }],
      files: [{ place: "home", calls: 2, entries: [entry(["outside_change"]), entry(["private_read"]), entry([])] }],
      network: [{ place: "internet", calls: 2, entries: [entry([]), entry([])] },
                { place: "edge", calls: 1, entries: [entry([])] }],
    } as unknown as MachineView;
    const got = texts([], machine);
    expect(got).toEqual({ programs: "3 programs run", outside: "1 file changed outside the work folder",
                          private: "1 private file read", hosts: "2 addresses reached" });
    expect(runBrief([], machine).every((f) => JSON.stringify(f.go) === JSON.stringify({ machine: true }))).toBe(true);
  });
});
