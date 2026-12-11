import { describe as group, expect, it } from "vitest";
import { agentInfo } from "../src/agents";
import { handedBy } from "../src/AgentsPanel";
import type { Block, Verified } from "../src/model";

const block = (edge: string, kind: string, body: object, at = 0): Block =>
  ({ edge, kind, seq: 0, prev: null, parents: [], t: { observed_at: 1_800_000_000_000 + at }, body }) as unknown as Block;

function run(blocks: Block[], contract: object, digests?: string[]) {
  const verified = { blocks, digests: digests ?? blocks.map((_, i) => `d${i}`), incidents: [],
                     contractFacts: { digest: "sha256:c", keys: { wrapper: ["k1"] } } } as unknown as Verified;
  return { run: "r1", role: "this run", verified, contract };
}

const CONTRACT = {
  requester: { id: "workload:me" }, scope: { tools: ["weather.get", "book", "notes"], models: ["m1"] },
  approvals: { timeout_seconds: 60, deny_limit: 3, except: ["notes"], aliases: { get_weather: "weather.get" } },
};

group("an agent, from its record", () => {
  const blocks = [
    block("wrapper", "run_start", { contract: "sha256:c" }),
    block("model-gateway", "model_call", { model: "m1", usage: { input_tokens: 10, output_tokens: 2 },
                                           requested_tools: [{ tool: "get_weather", args: "a" }] }),
    block("model-gateway", "approval", { approver: "local-user", decision: "approved", tool: "book",
                                         remember: "tool", approves: "x", index: 0, args: "b" }, 5),
    // An allowance no person gave (not one: "remembered" repeats an answer).
    block("model-gateway", "approval", { approver: "remembered", decision: "approved", tool: "get_weather",
                                         remember: "tool", approves: "x", index: 0, args: "c" }),
    block("model-gateway", "approval", { approver: "local-user", decision: "rejected", tool: "x",
                                         approves: "x", index: 0, args: "d" }),
    block("model-gateway", "model_call", { model: "m1", usage: { input_tokens: 5, output_tokens: 1 } }),
    block("cmcp", "tool_call", { tool: "weather.get", decision: "allow", args: "a" }),
    block("cmcp", "tool_call", { tool: "weather.get", decision: "deny", args: "z" }),
    block("ca2a", "delegation", { credential: "c", child_run: "sha256:child", handover: "selected",
                                  approvals: { timeout_seconds: 60 } }),
  ];
  const info = agentInfo(run(blocks, CONTRACT));
  const tool = (name: string) => info.tools.find((t) => t.name === name);

  it("each tool's status, by the contract and the person's answers", () => {
    expect(tool("weather.get")?.status).toBe("asks first");
    expect(tool("notes")?.status).toBe("runs without asking");
    expect(tool("book")?.status).toBe("allowed for the run");
    expect(tool("book")?.allowedBy).toBe("local-user, at 2027-01-15T08:00:00.005Z");
    expect(tool("book")?.allowances).toEqual(["d2"]);  // the person's, not the remembered one
    expect(tool("notes")?.exception).toBe("notes");
    expect(tool("weather.get")?.exception).toBeNull();
    expect(tool("weather.get")?.allowances).toEqual([]);
  });

  it("a tool the model names otherwise is cMCP's tool, not another", () => {
    expect(info.tools.map((t) => t.name)).toEqual(["book", "notes", "weather.get"]);
    expect(tool("weather.get")?.calls).toBe(2);
    expect(tool("weather.get")?.decisions).toEqual({ allow: 1, deny: 1 });
  });

  it("models, scope, tokens", () => {
    expect(info.models).toEqual([{ name: "m1", inScope: true, calls: 2, inputTokens: 15, outputTokens: 3 }]);
  });

  it("what it must ask, with the denials so far", () => {
    const oversight = Object.fromEntries(info.oversight.map((f) => [f.label, f.value]));
    expect(oversight["deny limit"]).toBe("3 (1 denied so far)");
    expect(oversight["runs without asking"]).toBe("notes");
    expect(oversight["tool names"]).toBe("get_weather = weather.get");
  });

  it("what it handed to other agents", () => {
    expect(info.handOffs).toEqual([{ child: "sha256:child", handover: "selected",
                                     handed: { timeout_seconds: 60 }, outcome: null }]);
  });

  it("without approvals, nothing is asked", () => {
    const plain = agentInfo(run(blocks, { requester: { id: "w" } }));
    expect(plain.tools.every((t) => t.status === "no approvals")).toBe(true);
    expect(plain.oversight[0]?.value).toBe("off: its actions are not held for a person");
    expect(plain.toolScope).toBeNull();
  });

  it("an agent handed a task says what its parent handed over", () => {
    const child = agentInfo({ ...run([block("wrapper", "run_start", { contract: "c" })], { requester: { id: "w" } },
                                     ["sha256:child"]), run: "r2", role: "was handed a task" });
    const [parent, after] = handedBy([info, child]);
    expect(parent?.oversight).toEqual(info.oversight);
    expect(after?.oversight[0]).toEqual({ label: `handed by ${info.name}`, source: "signed",
                                          value: 'a selection of its approvals: {"timeout_seconds":60}' });
  });
});
