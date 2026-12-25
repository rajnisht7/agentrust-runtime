import { describe as group, expect, it } from "vitest";
import { contractDifferences, countRows, figuresOf, firstDifference, flatten, stepKey } from "../src/compare";

function b(kind: string, edge: string, at: number, body: Record<string, unknown> = {}, seq = 0) {
  return { kind, edge, seq, body, t: { observed_at: at } };
}
function run(...blocks: ReturnType<typeof b>[]) {
  return { blocks, digests: blocks.map((_, i) => `d${i}`), report: null } as never;
}

group("compare", () => {
  it("flattens a contract, leaving out signatures, and lists where two differ", () => {
    expect([...flatten({ a: { b: [1, { c: "x" }] }, sig: { v: 1 }, e: [], f: {} })]).toEqual(
      [["a.b[0]", "1"], ["a.b[1].c", '"x"'], ["e", "[]"], ["f", "{}"]]);
    expect(contractDifferences({ scope: { tools: ["a"] }, tier: "quick", signature: "s1" },
                               { scope: { tools: ["a", "b"] }, tier: "quick", signature: "s2" }))
      .toEqual([{ path: "scope.tools[1]", a: null, b: '"b"' }]);
  });

  it("counts per name, most first", () => {
    expect(countRows({ x: 1, y: 3 }, { x: 4 })).toEqual([{ name: "x", a: 1, b: 4 }, { name: "y", a: 3, b: 0 }]);
  });

  it("reads each run's figures", () => {
    const f = figuresOf("r", run(b("run_start", "wrapper", 1000), b("model_call", "model-gateway", 1500,
      { usage: { input_tokens: 7, output_tokens: 3 } }), b("tool_call", "cmcp", 2000, { tool: "t", decision: "deny" }),
      b("run_end", "wrapper", 4000, { outcome: "blocked" })));
    expect(f).toMatchObject({ outcome: "blocked", duration: 3000, modelCalls: 1, tokensIn: 7, tokensOut: 3,
                              toolCalls: 1, refused: 1, hard: 0 });
  });

  it("finds the first step where two runs part, in time order, heartbeats left out", () => {
    const same = [b("run_start", "wrapper", 0), b("heartbeat", "cmcp", 1), b("tool_call", "cmcp", 2, { tool: "a", decision: "allow" })];
    const left = run(...same, b("tool_call", "cmcp", 3, { tool: "b", decision: "allow" }));
    const right = run(...same.filter((x) => x.kind !== "heartbeat"), b("tool_call", "cmcp", 3, { tool: "b", decision: "deny" }));
    const part = firstDifference(left, right);
    expect(part?.index).toBe(2);
    expect(stepKey(part!.a!.block)).toBe("cmcp tool_call b allow");
    expect(stepKey(part!.b!.block)).toBe("cmcp tool_call b deny");
    expect(firstDifference(run(...same), run(...same))).toBeNull();
    const shorter = firstDifference(run(...same), run(...same, b("run_end", "wrapper", 9, { outcome: "completed" })));
    expect(shorter?.a).toBeNull();
  });
});

group("key material", () => {
  it("knows each run's own keys from the rest of the contract", async () => {
    const { isKeyMaterial } = await import("../src/compare");
    for (const p of ["edge_keys.cmcp[0].x", "edge_keys.ca2a[0].kty", "requester.key.x", "requester.key"]) {
      expect(isKeyMaterial(p)).toBe(true);
    }
    for (const p of ["scope.tools[0]", "requester.id", "approvals.approvers[0].key.x", "edge_keysx"]) {
      expect(isKeyMaterial(p)).toBe(false);
    }
  });
});
