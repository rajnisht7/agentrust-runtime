import { describe as group, expect, it } from "vitest";
import { contractSections, usedIn } from "../src/contract";
import { verify, type Block, type RunData } from "../src/model";
import denied from "./fixtures/deny.json";

// A real run: its contract allows only weather.get, and the agent also called
// admin.delete, which cMCP denied.
const bundle = denied as any;
const run = (changes: Partial<RunData> = {}): RunData => ({
  name: "r", finished: true, contract: structuredClone(bundle.contract), blocks: structuredClone(bundle.blocks),
  report: null, ...changes,
});

async function sections(r: RunData) {
  const v = await verify(r);
  return Object.fromEntries(contractSections(r.contract, v, v.contractFacts)
    .map((s) => [s.title, Object.fromEntries(s.lines.map((l) => [l.label, l]))]));
}

group("the contract tab", () => {
  it("shows a verified contract, bound to the run by the digest run_start signed", async () => {
    const s = await sections(run());
    expect(s["The contract"]!.signature).toEqual(
      { label: "signature", value: "signed by the requester key it names; checked here", source: "derived" });
    const start = bundle.blocks.find((b: any) => b.kind === "run_start");
    expect(s["The contract"]!.digest!.value).toBe(start.body.contract);
    expect(s["The contract"]!["bound to the run"]!.value).toBe("yes: run_start names this digest");
    expect(s["Who asked"]!.requester).toEqual({ label: "requester", value: "workload:test", source: "signed" });
    expect(s["Who asked"]!.holder!.value).toMatch(/not checked here/);
  });

  it("shows the signed name, and the task text only when it was kept and checked", async () => {
    const v = await verify(run());
    const at = (task: string | null) => Object.fromEntries(contractSections(bundle.contract, v, v.contractFacts, task)
      .map((x) => [x.title, Object.fromEntries(x.lines.map((l) => [l.label, l]))]));
    expect(at(null)["The contract"]!.name).toEqual({ label: "name", value: "none given", source: null });
    expect(at(null)["The task"]!["its text"]!.source).toBe("derived");
    expect(at("Weather in Paris")["The task"]!["its text"]).toEqual(
      { label: "its text", value: "Weather in Paris", source: "kept" });
    const named = run({ contract: { ...structuredClone(bundle.contract), name: "Paris" } });
    expect((await sections(named))["The contract"]!.name).toEqual({ label: "name", value: "Paris", source: "signed" });
  });

  it("shows what the run used against what it was allowed", async () => {
    const s = await sections(run());
    expect(s["The task"]!["tools allowed"]).toEqual({ label: "tools allowed", value: "weather.get", source: "signed" });
    expect(s["The task"]!["tools allowed: used"]!.value).toBe("admin.delete, weather.get; outside the list: admin.delete");
    expect(s["The task"]!["models allowed"]!.value).toBe("not restricted (no list in the contract)");
    expect(s["The task"]!["its text"]!.value).toMatch(/not in the record/);
  });

  it("counts each pinned key's blocks, adding up to the whole run", async () => {
    const s = await sections(run());
    const counts = Object.values(s["Pinned edge keys"]!).map((l) => Number(/signed (\d+) block/.exec(l.value)![1]));
    expect(counts.reduce((a, b) => a + b, 0)).toBe(bundle.blocks.length);
  });

  it("counts only the blocks each key signed", async () => {
    const changed = run();
    const beat = (changed.blocks as any[]).find((b) => b.edge === "cmcp" && b.kind === "heartbeat");
    beat.sig.kid = "A".repeat(43); // signed (it claims) by a key the contract does not pin
    const s = await sections(changed);
    const counts = Object.values(s["Pinned edge keys"]!).map((l) => Number(/signed (\d+) block/.exec(l.value)![1]));
    expect(counts.reduce((a, b) => a + b, 0)).toBe(bundle.blocks.length - 1);
  });

  it("says when the contract does not verify, and that nothing below is established", async () => {
    const changed = run();
    (changed.contract as any).scope.tools.push("admin.delete");
    const s = await sections(changed);
    expect(s["The contract"]!.signature!.value).toBe(
      "does not verify: contract_signature_invalid; nothing below is established");
    expect(s["The contract"]!["bound to the run"]!.value).toBe("not checked");
  });

  it("marks defaults as defaults, not as the contract's", async () => {
    const s = await sections(run());
    expect(s["Heartbeats and signals"]!["heartbeat every seconds"]).toEqual(
      { label: "heartbeat every seconds", value: "10 (the default; not in the contract)", source: null });
    expect(s["Limits and use"]!.limits!.value).toBe("none given");
    // What the run used is shown even with no limit to compare it with.
    expect(s["Limits and use"]!["tool calls used"]).toEqual({ label: "tool calls used", value: "2", source: "derived" });
    expect(s["Limits and use"]!["input tokens used"]!.source).toBe("derived");
  });
});

group("usage, counted as the budget signal counts it", () => {
  it("steps are cMCP's tool calls only, tokens the model gateway's sums", () => {
    const used = usedIn(bundle.blocks as Block[]);
    const toolCalls = bundle.blocks.filter((b: any) => b.edge === "cmcp" && b.kind === "tool_call").length;
    expect(used.steps).toBe(toolCalls);
    expect(used.steps).toBe(2); // model calls are not steps
    const input = bundle.blocks.filter((b: any) => b.kind === "model_call")
      .reduce((n: number, b: any) => n + (b.body.usage?.input_tokens ?? 0), 0);
    expect(used.inputTokens).toBe(input);
    expect(used.models).toEqual(["fake-text", "fake-tool"]);
  });

  it("seconds are the furthest any block got past run_start", () => {
    const b = (edge: string, kind: string, at: number) =>
      ({ edge, kind, seq: 0, prev: null, parents: [], t: { observed_at: at }, body: {} }) as unknown as Block;
    expect(usedIn([b("wrapper", "run_start", 1000), b("cmcp", "heartbeat", 4500), b("wrapper", "run_end", 3000)])
      .seconds).toBe(3.5);
  });
});
