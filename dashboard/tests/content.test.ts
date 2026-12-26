import { describe as group, expect, it } from "vitest";
import { checkKept, compact, lines, mergeKept, NOTHING_KEPT, readRequest, readResponse, summary, type Context } from "../src/content";
import { askedBy, sameTool, type Block } from "../src/model";
import { clock } from "../src/time";
import anthropicRun from "./fixtures/content-anthropic.json";
import openaiRun from "./fixtures/content-openai.json";
import denyRun from "./fixtures/deny.json";

// Two real recorded runs that kept their content (test data only): the
// Anthropic SDK with a streamed call then a tool loop, and the OpenAI SDK's loop.
type Fixture = { bundle: { blocks: Block[] }; key: string; items: { commitment: string; data: string }[] };
const ANTHROPIC = anthropicRun as unknown as Fixture;
const OPENAI = openaiRun as unknown as Fixture;

async function context(f: Fixture, kept = true): Promise<{ ctx: Context; at: (kind: string, n?: number) => [string, Block] }> {
  const { blockDigest } = await import("@agentrust-io/trust-record-verify");
  const digests = await Promise.all(f.bundle.blocks.map((b) => blockDigest(b)));
  const blocks = f.bundle.blocks;
  const ctx: Context = {
    kept: kept ? await checkKept({ key: f.key, items: f.items }) : NOTHING_KEPT,
    available: true,
    byDigest: new Map(digests.map((d, i) => [d, blocks[i] as Block])),
    askedBy: askedBy(digests, blocks),
    modelEdge: true,
  };
  const at = (kind: string, n = 0): [string, Block] => {
    const found = blocks.map((b, i) => [digests[i] as string, b] as [string, Block])
      .filter(([, b]) => b.kind === kind).sort(([, a], [, b]) => a.seq - b.seq)[n];
    if (!found) throw new Error(`no ${kind} #${n}`);
    return found;
  };
  return { ctx, at };
}

const line = (all: ReturnType<typeof lines>, label: string) => all.find((l) => l.label === label);

group("checking kept content", () => {
  it("accepts every kept value of a real run", async () => {
    const kept = await checkKept({ key: ANTHROPIC.key, items: ANTHROPIC.items });
    const distinct = new Set(ANTHROPIC.items.map((i) => i.commitment));
    expect(kept.values.size).toBe(distinct.size);
    expect(kept.rejected).toBe(0);
    // The model gateway and cMCP each kept the tool's arguments, under the same
    // commitment: the equality the "asked for" link rests on.
    expect(ANTHROPIC.items.length - distinct.size).toBe(1);
  });

  it("rejects data that was changed, a commitment that was swapped, and the wrong key", async () => {
    const [a, b] = ANTHROPIC.items as [Fixture["items"][0], Fixture["items"][0]];
    const changed = { ...a, data: a.data.slice(0, -2) + (a.data.endsWith("AA") ? "AB" : "AA") };
    const swapped = { commitment: b.commitment, data: a.data };
    const kept = await checkKept({ key: ANTHROPIC.key, items: [changed, swapped, { commitment: 3 }, b] });
    expect([...kept.values.keys()]).toEqual([b.commitment]);
    expect(kept.rejected).toBe(3);
    const wrong = await checkKept({ key: OPENAI.key, items: ANTHROPIC.items });
    expect(wrong.values.size).toBe(0);
    expect(wrong.rejected).toBe(ANTHROPIC.items.length);
  });

  it("knows when nothing was kept", async () => {
    expect(await checkKept({ key: null, items: [] })).toEqual(NOTHING_KEPT);
  });
});

group("what each block did, Anthropic", () => {
  it("a tool call: its arguments, and the model call that asked for it", async () => {
    const { ctx, at } = await context(ANTHROPIC);
    const [digest, call] = at("tool_call");
    const all = lines(digest, call, ctx);
    expect(line(all, "tool")).toEqual({ label: "tool", value: "weather.get", source: "signed" });
    expect(line(all, "decision")).toEqual({ label: "decision", value: "allow", source: "signed" });
    expect(line(all, "arguments")).toEqual({ label: "arguments", value: 'city: "Paris", days: 3', source: "kept" });
    const asker = ctx.byDigest.get(ctx.askedBy.get(digest)!)!;
    expect(asker.kind).toBe("model_call");
    expect(line(all, "asked for by")?.source).toBe("derived");
    expect(line(all, "time")?.source).toBe("signed");
  });

  it("a tool result: what came back, and how long after its call", async () => {
    const { ctx, at } = await context(ANTHROPIC);
    const [digest, result] = at("tool_result");
    const [, call] = at("tool_call");
    const all = lines(digest, result, ctx);
    expect(line(all, "status")?.value).toBe("ok");
    expect(line(all, "result")?.source).toBe("kept");
    expect(line(all, "result")?.value).toMatch(/Paris/);
    const gap = result.t.observed_at - call.t.observed_at;
    expect(line(all, "came")).toEqual({ label: "came", value: `${gap}\u00a0ms after its call (cmcp's clock)`, source: "derived" });
  });

  it("model calls: what was sent, what it asked for, what it answered, signed duration", async () => {
    const { ctx, at } = await context(ANTHROPIC);
    // #0 streamed (fake-tool), #1 the loop's tool request, #2 the loop's answer.
    const [d0, streamed] = at("model_call", 0);
    const first = lines(d0, streamed, ctx);
    expect(line(first, "sent")?.value).toBe("hi");
    expect(line(first, "answered")?.value).toBe("Let me look.");
    expect(line(first, "took")?.source).toBe("signed");
    const [d1, asking] = at("model_call", 1);
    const second = lines(d1, asking, ctx);
    expect(line(second, "sent")?.value).toBe("Weather in Paris?");
    expect(line(second, "asked for weather_get")).toEqual(
      { label: "asked for weather_get", value: 'city: "Paris", days: 3', source: "kept" });
    const [d2, answering] = at("model_call", 2);
    const third = lines(d2, answering, ctx);
    expect(line(third, "sent")?.value).toMatch(/^tool result handed back: /);
    expect(line(third, "answered")?.value).toMatch(/^Done\. The tool said: /);
  });

  it("the step list reads the content", async () => {
    const { ctx, at } = await context(ANTHROPIC);
    expect(summary(at("tool_call")[1], ctx)).toBe('weather.get(city: "Paris", days: 3): allow');
    expect(summary(at("model_call", 1)[1], ctx)).toBe('fake-agent asks for weather_get(city: "Paris", days: 3)');
    expect(summary(at("model_call", 2)[1], ctx)).toMatch(/^fake-agent answers: Done\. The tool said: /);
  });

  it("without kept content, says so and still shows the signed facts", async () => {
    const { ctx, at } = await context(ANTHROPIC, false);
    const [digest, call] = at("tool_call");
    const all = lines(digest, call, ctx);
    expect(line(all, "arguments")).toEqual({ label: "arguments", value: "not kept", source: null });
    expect(line(all, "tool")?.source).toBe("signed");
    expect(summary(call, ctx)).toBeNull();
    expect(lines(digest, call, { ...ctx, available: false }).find((l) => l.label === "arguments")?.value)
      .toBe("not available: opened from a file");
  });
});

group("a tool call no model asked for", () => {
  it("says so, rather than naming a model call", async () => {
    // The deny run's agent called admin.delete itself; the model never asked.
    const deny = { bundle: denyRun, key: "", items: [] } as unknown as Fixture;
    const { ctx, at } = await context(deny, false);
    const [digest, call] = at("tool_call", 1);
    expect(call.body.tool).toBe("admin.delete");
    expect(ctx.askedBy.has(digest)).toBe(false);
    expect(line(lines(digest, call, ctx), "asked for by")).toEqual({
      label: "asked for by", value: "no recorded model call asked for these exact arguments", source: "derived" });
    expect(line(lines(digest, call, { ...ctx, modelEdge: false }), "asked for by")).toBeUndefined();
  });
});

group("never claiming a model call did not ask", () => {
  it("names a model call that asked for the same arguments under another name", async () => {
    const { ctx, at } = await context(ANTHROPIC, false);
    const [digest, call] = at("tool_call");
    // Rename what the model asked for, keeping its arguments' commitment.
    const renamed = new Map([...ctx.byDigest].map(([d, b]) => [d, b.kind === "model_call" && Array.isArray(b.body.requested_tools)
      ? { ...b, body: { ...b.body, requested_tools: (b.body.requested_tools as any[]).map((r) => ({ ...r, tool: "lookup" })) } }
      : b] as [string, Block]));
    const all = lines(digest, call, { ...ctx, byDigest: renamed, askedBy: new Map() });
    expect(line(all, "asked for by")?.value).toMatch(/asked for "lookup" with these exact arguments; its tool name does not correspond/);
  });
});

group("what each block did, OpenAI", () => {
  it("reads Chat Completions requests and replies, and links the tool call", async () => {
    const { ctx, at } = await context(OPENAI);
    const [d0, asking] = at("model_call", 0);
    expect(line(lines(d0, asking, ctx), "sent")?.value).toBe("Weather in Paris?");
    const [digest] = at("tool_call");
    expect(ctx.askedBy.get(digest)).toBe(d0);
    const [d1, answering] = at("model_call", 1);
    const last = lines(d1, answering, ctx);
    expect(line(last, "sent")?.value).toMatch(/^tool result handed back: /);
    expect(line(last, "answered")?.value).toMatch(/^Done\. The tool said: /);
  });
});

group("pieces", () => {
  it("matches tool names as MCP clients spell them, and nothing looser", () => {
    expect(sameTool("mcp__cmcp__weather_current", "weather.current")).toBe(true);
    expect(sameTool("weather_get", "weather.get")).toBe(true);
    expect(sameTool("weather.get", "weather.get")).toBe(true);
    expect(sameTool("mcp__other__weather_get", "weather.current")).toBe(false);
    expect(sameTool("cmcp_weather_current", "weather.current")).toBe(true); // OpenCode's spelling
    expect(sameTool("get_weather", "weather.get")).toBe(false);
    expect(sameTool("xweather_get", "weather.get")).toBe(false); // a prefix needs its separator
    expect(sameTool("weather_get_v2", "weather.get")).toBe(false);
  });

  it("pairs repeated identical requests with calls in chain order, one each", () => {
    const b = (kind: string, edge: string, seq: number, body: object) =>
      ({ kind, edge, seq, prev: null, parents: [], t: { observed_at: 0 }, body }) as unknown as Block;
    const ask = { requested_tools: [{ tool: "t_x", args: "hmac-sha256:a" }] };
    const call = { tool: "t.x", args: "hmac-sha256:a", decision: "allow" };
    const blocks = [b("model_call", "model-gateway", 1, ask), b("tool_call", "cmcp", 2, call),
                    b("model_call", "model-gateway", 0, ask), b("tool_call", "cmcp", 1, call),
                    b("tool_call", "cmcp", 3, call)];
    expect([...askedBy(["m1", "c2", "m0", "c1", "c3"], blocks)]).toEqual([["c1", "m0"], ["c2", "m1"]]);
    // The same tool with other arguments is not linked.
    const other = [b("model_call", "model-gateway", 0, ask),
                   b("tool_call", "cmcp", 0, { ...call, args: "hmac-sha256:b" })];
    expect(askedBy(["m", "c"], other).size).toBe(0);
  });

  it("reads requests and replies it cannot parse as unreadable, not as something else", () => {
    const bytes = (s: string) => new TextEncoder().encode(s);
    expect(readRequest(bytes("not json"))).toEqual({});
    expect(readResponse(bytes("not json"))).toBeNull();
    expect(readResponse(bytes('{"type": "error"}'))).toBeNull();
    expect(compact({ a: 1, b: "x" })).toBe('a: 1, b: "x"');
  });
});

group("details from Claude Code's real request shapes", () => {
  const bytes = (v: unknown) => new TextEncoder().encode(typeof v === "string" ? v : JSON.stringify(v));

  it("reads the user's question even when a system message comes after it", () => {
    const request = { messages: [
      { role: "user", content: [{ type: "text", text: "What is the current weather in Paris?" }] },
      { role: "system", content: [{ type: "text", text: "# Environment ..." }] },
    ] };
    expect(readRequest(bytes(request))).toEqual({ asked: "What is the current weather in Paris?" });
  });

  it("keeps the agent's <system-reminder> context apart from the question, without dropping it", () => {
    const reminder = "<system-reminder>\nContext the agent adds.\n</system-reminder>";
    const request = bytes({ messages: [{ role: "user", content: [
      { type: "text", text: reminder }, { type: "text", text: "What is the current weather in Paris?" },
    ] }] });
    expect(readRequest(request)).toEqual({ asked: "What is the current weather in Paris?", context: [reminder] });
    const block = { kind: "model_call", edge: "model-gateway", seq: 1, prev: null, parents: [],
                    t: { observed_at: 0 }, body: { model: "m", request: "c0", response: "c1" } } as unknown as Block;
    const ctx: Context = { kept: { values: new Map([["c0", request]]), rejected: 0, any: true }, available: true,
                           byDigest: new Map(), askedBy: new Map(), modelEdge: true };
    expect(line(lines("d", block, ctx), "sent")?.value).toBe(
      "What is the current weather in Paris? (plus 1 context part the agent added in <system-reminder> tags)");
    expect(line(lines("d", block, ctx), "agent context")).toBeUndefined(); // the box stays short
    expect(line(lines("d", block, ctx, true), "agent context")).toEqual(
      { label: "agent context", value: reminder, source: "kept" }); // the panel shows it whole
  });

  it("reads cached input tokens from a streamed or a whole reply", () => {
    const stream = [
      'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":2,"cache_read_input_tokens":3307}}}',
      'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}',
    ].join("\n\n") + "\n\n";
    expect(readResponse(bytes(stream))).toEqual({ text: "Hi", tools: [], cached: 3307 });
    const whole = { type: "message", content: [{ type: "text", text: "Hi" }],
                    usage: { input_tokens: 2, cache_read_input_tokens: 12 } };
    expect(readResponse(bytes(whole))?.cached).toBe(12);
    const openai = { choices: [{ message: { content: "Hi" } }], usage: { prompt_tokens_details: { cached_tokens: 7 } } };
    expect(readResponse(bytes(openai))?.cached).toBe(7);
    expect(readResponse(bytes({ type: "message", content: [] }))?.cached).toBeUndefined();
  });

  it("shows the signed token counts as reported, and the cached count from the kept reply", () => {
    const reply = bytes({ type: "message", content: [{ type: "text", text: "Hi" }],
                          usage: { input_tokens: 2, output_tokens: 59, cache_read_input_tokens: 3307 } });
    const block = { kind: "model_call", edge: "model-gateway", seq: 1, prev: null, parents: [],
                    t: { observed_at: 0 }, body: { model: "m", request: "c0", response: "c1",
                                                   usage: { input_tokens: 2, output_tokens: 59 } } } as unknown as Block;
    const ctx: Context = { kept: { values: new Map([["c1", reply]]), rejected: 0, any: true }, available: true,
                           byDigest: new Map(), askedBy: new Map(), modelEdge: true };
    const all = lines("d", block, ctx);
    expect(line(all, "tokens")).toEqual({ label: "tokens", source: "signed",
                                          value: "input 2, output 59, as the provider reported them" });
    expect(line(all, "cached input")).toEqual({ label: "cached input", source: "kept",
                                                value: "3307 tokens read from the provider's cache" });
  });

  it("gives times to the millisecond with the viewer's offset from UTC", () => {
    // Local time, with the zone as the browser names it (or its offset).
    expect(clock(Date.UTC(2026, 10, 22, 8, 5, 29, 250))).toMatch(
      /^2026-11-2[12] \d\d:\d\d:29\.250 [A-Za-z][\w+:-]*$/);
    expect(clock("2026-11-22T08:05:29.250Z")).toBe(clock(Date.UTC(2026, 10, 22, 8, 5, 29, 250)));
    expect(clock(Date.UTC(2026, 10, 22, 8, 5, 29), true)).toMatch(/^2[12] \S+, \d\d:\d\d [A-Za-z][\w+:-]*$/);
    expect(clock(undefined)).toBe("unknown");
    expect(clock("not a time")).toBe("not a time");
  });
});

group("the run's start and a policy decision", () => {
  const bytes = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
  const block = (kind: string, body: object, parents: string[] = []) =>
    ({ kind, edge: "wrapper", seq: 0, prev: null, parents, t: { observed_at: 0 }, body }) as unknown as Block;
  const ctxWith = (values: [string, Uint8Array][], extra: Partial<Context> = {}): Context => ({
    kept: { values: new Map(values), rejected: 0, any: true }, available: true,
    byDigest: new Map(), askedBy: new Map(), modelEdge: true, ...extra });

  it("shows the checked task and the kept command, quoted as typed", () => {
    const argv = ["claude", "-p", "What's the weather?", "--tools", ""];
    const start = block("run_start", { contract: "sha256:x", command: "c9" });
    const all = lines("d", start, ctxWith([["c9", bytes(argv)]], { task: "What's the weather?" }));
    expect(line(all, "task")).toEqual({ label: "task", value: "What's the weather?", source: "kept" });
    expect(line(all, "command")).toEqual({
      label: "command", value: "claude -p 'What'\\''s the weather?' --tools ''", source: "kept" });
  });

  it("says when the command was not kept, and shows nothing for a run without one", () => {
    expect(line(lines("d", block("run_start", { command: "c9" }), ctxWith([])), "command")?.value).toBe("not kept");
    const plain = lines("d", block("run_start", {}), ctxWith([]));
    expect(line(plain, "command")).toBeUndefined();
    expect(line(plain, "task")).toBeUndefined();
  });

  it("reads a policy decision and the block it followed", () => {
    const call = { ...block("tool_result", { tool: "t", status: "ok" }), t: { observed_at: Date.UTC(2026, 0, 1) } } as Block;
    const decision = block("policy_decision", { tool: "t", decision: "redact", rule: "no-pii" }, ["p"]);
    const all = lines("d", decision, ctxWith([], { byDigest: new Map([["p", call]]) }));
    expect(all.map((l) => [l.label, l.source])).toEqual([
      ["time", "signed"], ["tool", "signed"], ["decision", "signed"], ["policy", "signed"], ["taken after", "derived"]]);
    expect(line(all, "decision")?.value).toBe("redact");
    expect(line(all, "taken after")?.value).toMatch(/^the tool result at 2026-/);
  });
});

group("a provider's error reply", () => {
  const enc = (s: string) => new TextEncoder().encode(s);
  it("reads OpenAI's and Anthropic's error bodies and a streamed error", () => {
    expect(readResponse(enc('{"error":{"message":"Rate limit reached","type":"tokens"}}')))
      .toEqual({ text: "", tools: [], error: "Rate limit reached" });
    expect(readResponse(enc('{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}'))?.error)
      .toBe("Overloaded");
    const stream = 'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":2}}}\n\n' +
      'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}\n\n';
    expect(readResponse(enc(stream))?.error).toBe("Overloaded");
    expect(readResponse(enc('{"type":"message","content":[{"type":"text","text":"Hi"}]}'))?.error).toBeUndefined();
  });

  it("says so on the answered line and in the step list", () => {
    const reply = enc('{"error":{"message":"Rate limit reached for model x"}}');
    const block = { kind: "model_call", edge: "model-gateway", seq: 1, prev: null, parents: [],
                    t: { observed_at: 0 }, body: { model: "m", request: "c0", response: "c1" } } as unknown as Block;
    const ctx: Context = { kept: { values: new Map([["c1", reply]]), rejected: 0, any: true }, available: true,
                           byDigest: new Map(), askedBy: new Map(), modelEdge: true };
    expect(line(lines("d", block, ctx), "answered")).toEqual({ label: "answered", source: "kept",
      value: "no answer: the provider returned an error: Rate limit reached for model x" });
    expect(summary(block, ctx)).toBe("m returned an error: Rate limit reached for model x");
  });
});

group("a decision without a recorded rule", () => {
  it("is Cedar's default only for a deny", () => {
    const at = (decision: string) => {
      const block = { kind: "tool_call", edge: "cmcp", seq: 1, prev: null, parents: [], t: { observed_at: 0 },
                      body: { tool: "t", args: "c", decision } } as unknown as Block;
      const ctx: Context = { kept: NOTHING_KEPT, available: true, byDigest: new Map(), askedBy: new Map(), modelEdge: false };
      return line(lines("d", block, ctx), "policy")?.value;
    };
    expect(at("deny")).toBe("none recorded: no policy matched (Cedar's default deny)");
    expect(at("redact")).toBe("none recorded");
    expect(at("step_up")).toBe("none recorded");
  });
});

group("kept content read in parts", () => {
  it("adds what was checked since, and keeps what it had when nothing new came", () => {
    const a = { values: new Map([["c1", new Uint8Array([1])]]), rejected: 1, any: true };
    const b = { values: new Map([["c2", new Uint8Array([2])]]), rejected: 0, any: true };
    const both = mergeKept(a, b);
    expect([...both.values.keys()]).toEqual(["c1", "c2"]);
    expect(both.rejected).toBe(1);
    expect(mergeKept(a, NOTHING_KEPT)).toBe(a);
    expect(mergeKept(NOTHING_KEPT, NOTHING_KEPT).any).toBe(false);
  });
});

group("exploring other ways, read", () => {
  const text = (s: string) => new TextEncoder().encode(s);
  const block = (kind: string, body: object, parents: string[] = []) =>
    ({ kind, edge: "model-gateway", seq: 0, prev: null, parents, t: { observed_at: 0 }, body }) as unknown as Block;
  const ways = block("alternatives", { explored: "sha256:x", paths: [
    { title: "t0", plan: "p0", tools: ["search"] }, { title: "t1", plan: "p1", tools: [] }] });
  const ctx = (values: [string, string][]): Context => ({
    kept: { values: new Map(values.map(([c, s]) => [c, text(s)])), rejected: 0, any: true }, available: true,
    byDigest: new Map([["sha256:ways", ways]]), askedBy: new Map(), modelEdge: true });
  const all = ctx([["t0", "Use the forecast"], ["p0", "1. Ask.\n2. Sum up."], ["t1", "Ask the user"], ["p1", "Ask."]]);

  it("names the ways by their checked titles, and the one chosen", () => {
    expect(summary(ways, all)).toBe("2 other ways proposed: Use the forecast · Ask the user");
    expect(summary(block("path_choice", { approver: "local-user", alternatives: "sha256:ways",
                                          decision: "chosen", index: 1 }), all)).toBe("way 1 chosen: Ask the user");
  });

  it("a title not kept is never guessed", () => {
    const some = ctx([["t0", "Use the forecast"]]);
    expect(summary(ways, some)).toBeNull();
    expect(summary(block("path_choice", { approver: "local-user", alternatives: "sha256:ways",
                                          decision: "chosen", index: 1 }), some)).toBeNull();
  });

  it("the gateway's own calls say so", () => {
    expect(summary(block("model_call", { model: "m", request: "r", response: "s", explores: "sha256:a" }), all))
      .toBe("asks m for other ways, after the denial");
    const going = block("model_call", { model: "m", request: "r", response: "s", continues: "sha256:a" });
    const said = ctx([["s", JSON.stringify({ type: "message", content: [{ type: "text", text: "Fine." }] })]]);
    expect(summary(going, said)).toBe("goes on after the person's answer: m answers: Fine.");
  });

  it("each way's text in the details, checked, and its tools as signed", () => {
    const shown = lines("d", ways, all);
    expect(shown.find((l) => l.label === "way 1")).toEqual({ label: "way 1", value: "Ask the user", source: "kept" });
    expect(shown.find((l) => l.label === "way 0, plan")?.value).toBe("1. Ask.\n2. Sum up.");
    expect(shown.find((l) => l.label === "way 1, tools")).toEqual({ label: "way 1, tools", value: "none", source: "signed" });
  });

  it("a denial that explores says so", () => {
    const denied = block("approval", { approver: "local-user", approves: "sha256:a", decision: "rejected",
                                       index: 0, tool: "search", args: "a0", explore: true });
    expect(summary(denied, ctx([["a0", "{\"q\":1}"]]))).toBe("denied, exploring other ways: search(q: 1)");
  });
});
