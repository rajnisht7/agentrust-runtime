import { describe as group, expect, it } from "vitest";
import { actionOf, contextOf, evidenceFor } from "../src/actionEvidence";
import type { Block, Node } from "../src/model";

const enc = new TextEncoder();
const bytes = (v: unknown) => enc.encode(typeof v === "string" ? v : JSON.stringify(v));

const node = (digest: string, kind: string, edge: string, at: number, body: Record<string, unknown>): Node =>
  ({ digest, lane: 0, rank: at, signals: [], reasons: [],
     block: { kind, edge, seq: 0, prev: null, parents: [], t: { observed_at: at }, body } as Block }) as Node;

group("a model's input, in each provider's format", () => {
  it("reads Anthropic Messages: system, turns, tool calls and results", () => {
    const { items, elsewhere } = contextOf(bytes({
      system: "be brief",
      messages: [
        { role: "user", content: "weather in Paris?" },
        { role: "assistant", content: [{ type: "text", text: "checking" },
                                       { type: "tool_use", id: "toolu_1", name: "get_weather", input: { city: "Paris" } }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: [{ type: "text", text: "18C" }] },
                                  { type: "image", source: {} }] },
      ] }));
    expect(elsewhere).toBe(false);
    expect(items.map((i) => [i.role, i.text])).toEqual([
      ["instructions", "be brief"], ["user", "weather in Paris?"], ["assistant", "checking"], ["user", ""], ["tool", "18C"]]);
    expect(items[2]?.calls).toEqual([{ id: "toolu_1", name: "get_weather", input: '{"city":"Paris"}' }]);
    expect(items[3]?.other).toBe(1);  // the image
    expect(items[4]?.answers).toBe("toolu_1");
  });

  it("reads OpenAI Chat Completions: tool calls and tool messages", () => {
    const { items } = contextOf(bytes({ messages: [
      { role: "system", content: "rules" }, { role: "user", content: "go" },
      { role: "assistant", content: null, tool_calls: [{ id: "call_1", function: { name: "f", arguments: "{\"a\":1}" } }] },
      { role: "tool", tool_call_id: "call_1", content: "done" }] }));
    expect(items.map((i) => i.role)).toEqual(["instructions", "user", "assistant", "tool"]);
    expect(items[2]?.calls?.[0]).toEqual({ id: "call_1", name: "f", input: "{\"a\":1}" });
    expect(items[3]).toMatchObject({ text: "done", answers: "call_1" });
  });

  it("reads OpenAI Responses, and says when the provider keeps the earlier turns", () => {
    const { items, elsewhere } = contextOf(bytes({ instructions: "you are codex", previous_response_id: "resp_1", input: [
      { type: "message", role: "user", content: [{ type: "input_text", text: "list files" }] },
      { type: "function_call", call_id: "c1", name: "shell", arguments: "{\"cmd\":\"ls\"}" },
      { type: "function_call_output", call_id: "c1", output: "a.txt" }] }));
    expect(elsewhere).toBe(true);
    expect(items.map((i) => [i.role, i.text])).toEqual([
      ["instructions", "you are codex"], ["user", "list files"], ["assistant", ""], ["tool", "a.txt"]]);
  });

  it("reads nothing from what is not a model request", () => {
    expect(contextOf(bytes("not json")).items).toEqual([]);
    expect(contextOf(undefined).items).toEqual([]);
  });
});

group("an action's evidence", () => {
  const c = (n: number) => `hmac-sha256:${String(n).padStart(64, "0")}`;
  const request = {
    messages: [
      { role: "user", content: "Find the docs for the parser and read them" },
      { role: "assistant", content: [{ type: "tool_use", id: "toolu_A", name: "search", input: { q: "parser docs" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_A",
                                  content: "found https://example.org/parser/guide.html" }] },
    ] };
  const kept = new Map<string, Uint8Array>([
    [c(1), bytes(request)],
    [c(2), bytes({ url: "https://example.org/parser/guide.html" })],
    [c(3), bytes("found https://example.org/parser/guide.html")],
    [c(4), bytes({ content: [{ type: "tool_use", id: "toolu_A", name: "search" }] })],
    [c(5), bytes("/home/me/.ssh/id_ed25519")],
  ]);
  const nodes: Node[] = [
    node("W0", "run_start", "wrapper", 0, {}),
    node("M0", "model_call", "model-gateway", 10, { request: c(9), response: c(4) }),
    node("C0", "tool_call", "cmcp", 20, { tool: "search", args: c(8), decision: "allow" }),
    node("R0", "tool_result", "cmcp", 30, { tool: "search", status: "ok", result: c(3) }),
    node("V0", "activity", "watch", 35, { entries: [{ op: "read", target: c(5), place: "private", process: 1 }] }),
    node("V1", "activity", "watch", 5, { entries: [{ op: "read", target: c(5), place: "private", process: 1 }] }),
    node("M1", "model_call", "model-gateway", 40, { request: c(1), response: c(6),
                                                   requested_tools: [{ tool: "fetch", args: c(2) }] }),
    node("C1", "tool_call", "cmcp", 50, { tool: "fetch", args: c(2), decision: "allow" }),
  ];

  it("lists the model's input in order, each linked where it is proven, new items marked", () => {
    const e = evidenceFor(nodes, kept, nodes[6] as Node, 0, "Find the docs for the parser");
    expect(e.tool).toBe("fetch");
    expect(e.items.map((i) => [i.kind, i.block, i.fresh])).toEqual([
      ["task", "W0", false],          // the task, as the run's contract commits to it
      ["reply", "M0", false],         // the earlier model call, by its tool call's id
      ["tool_result", "R0", true],    // cMCP's result, by its exact text: new for this decision
    ]);
    expect(e.items[2]?.source).toBe("cMCP carried search");
    expect(e.notes).toEqual([]);
  });

  it("marks where the action's values first appear, exactly", () => {
    const e = evidenceFor(nodes, kept, nodes[6] as Node, 0);
    expect(e.items[2]?.origins).toEqual(["https://example.org/parser/guide.html"]);
    expect(e.items.slice(0, 2).every((i) => i.origins.length === 0)).toBe(true);
  });

  it("gathers what the watch saw since the previous model call only", () => {
    const e = evidenceFor(nodes, kept, nodes[6] as Node, 0);
    expect(e.machine.map((m) => [m.block, m.title])).toEqual([["V0", "read /home/me/.ssh/id_ed25519"]]);
  });

  it("finds the model call behind an action, an approval or a call cMCP carried", () => {
    expect(actionOf(nodes, "M1", 0)?.model.digest).toBe("M1");
    expect(actionOf(nodes, "M1", 3)).toBeNull();
    expect(actionOf(nodes, "C1", null)).toMatchObject({ index: 0 });
    expect(actionOf(nodes, "C1", null)?.model.digest).toBe("M1");
    expect(actionOf(nodes, "C0", null)).toBeNull();  // no model call asked with its arguments
  });

  it("says when the request was not kept", () => {
    const e = evidenceFor(nodes, new Map(), nodes[6] as Node, 0);
    expect(e.items).toEqual([]);
    expect(e.notes[0]).toContain("did not keep this model call's request");
  });
});

// Requests as the model gateway recorded them in real runs (the official
// Anthropic and OpenAI clients, through cMCP's weather tool).
import recorded from "./fixtures/model-requests.json";

group("requests recorded in real runs", () => {
  it("reads an OpenAI Chat request the official client sent", () => {
    const { items } = contextOf(bytes(recorded.openai));
    expect(items.map((i) => i.role)).toEqual(["user", "assistant", "tool"]);
    expect(items[1]?.calls?.[0]).toMatchObject({ id: "call_1", name: "weather_get" });
    expect(items[2]).toMatchObject({ answers: "call_1", text: '{"forecast": "sunny in Paris"}' });
  });

  it("reads an Anthropic request the official client sent", () => {
    const { items } = contextOf(bytes(recorded.anthropic));
    expect(items.map((i) => i.role)).toEqual(["user", "assistant", "tool"]);
    expect(items[1]).toMatchObject({ text: "Let me look." });
    expect(items[1]?.calls?.[0]).toMatchObject({ id: "toolu_agent", name: "weather_get" });
    expect(items[2]?.answers).toBe("toolu_agent");
    expect(items[2]?.text).toContain("sunny in Paris");
  });
});

group("a request Codex really sent (its texts left out of the fixture)", () => {
  it("reads custom tool calls and their outputs, and skips tool definitions", () => {
    const { items } = contextOf(bytes(recorded.codex));
    const roles = items.map((i) => i.role);
    expect(roles.filter((r) => r === "instructions")).toHaveLength(4);
    expect(roles.slice(-2)).toEqual(["assistant", "tool"]);
    const call = items.at(-2)?.calls?.[0];
    expect(call?.name).toBe("exec");
    expect(call?.input).toContain("tools.exec_command");
    const result = items.at(-1);
    expect(result?.answers).toBe(call?.id);
    expect(result?.text).toContain("notes.txt");
    expect(items.some((i) => i.text.includes("First run ls on its own"))).toBe(true);
  });
});

group("what the watch saw, for an action", () => {
  it("merges the same call into one line, counted, and keeps where it was", () => {
    const c = (n: number) => `hmac-sha256:${String(n).padStart(64, "0")}`;
    const kept = new Map([[c(1), bytes("/usr/bin/ls")], [c(2), bytes("/work")]]);
    const nodes: Node[] = [
      node("M0", "model_call", "model-gateway", 10, { request: c(9), response: c(8) }),
      node("V0", "activity", "watch", 20, { entries: [
        { op: "exec", target: c(1), place: "system", process: 2, count: 1 },
        { op: "list", target: c(2), place: "work", process: 2, count: 2 }] }),
      node("V1", "activity", "watch", 25, { entries: [{ op: "list", target: c(2), place: "work", process: 2, count: 3 }] }),
      node("M1", "model_call", "model-gateway", 30, { request: c(7), response: c(6), requested_tools: [{ tool: "x", args: c(5) }] }),
    ];
    const e = evidenceFor(nodes, kept, nodes[3] as Node, 0);
    expect(e.machine.map((m) => [m.title, m.place, m.times, m.block])).toEqual([
      ["exec /usr/bin/ls", "system", 1, "V0"], ["list /work", "work", 5, "V0"]]);
  });
});
