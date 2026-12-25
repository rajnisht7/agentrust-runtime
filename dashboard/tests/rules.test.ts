import { describe, expect, it } from "vitest";
import { rulesOf } from "../src/agents";
import { checkedTask } from "../src/naming";
import {
  agentSection, blockItems, caught, catches, choices, controlsView, described, preference, preferLine,
  quoted, restrictLine, ruleWords, runItem, runItems, type Choice, type Item,
} from "../src/rules";

const c = (n: number) => `hmac-sha256:${String(n).padStart(64, "0")}`;
const bytes = (s: string) => new TextEncoder().encode(s);
const kinds = (item: Item) => choices(item).map((x) => `${x.kind} ${x.pattern}`);

async function commit(text: string, salt: Uint8Array): Promise<string> {
  const joined = new Uint8Array([...salt, ...bytes(text)]);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  return `sha256:${[...digest].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

describe("choices", () => {
  it("offers a shell action's command, its program's commands, then the tool", () => {
    const item: Item = { kind: "action", tool: "Bash", args: { command: "git push --force" },
                         commands: ["git push --force"] };
    expect(kinds(item)).toEqual(["command git push --force", "command git *", "tool Bash"]);
  });
  it("offers a file action's file and folder, a fetch's host and domain", () => {
    expect(kinds({ kind: "action", tool: "Read", args: { file_path: "/home/a/.ssh/id" }, commands: [] }))
      .toEqual(["path /home/a/.ssh/id", "path /home/a/.ssh/*", "tool Read"]);
    expect(kinds({ kind: "action", tool: "WebFetch", args: { url: "https://API.example.com/x" }, commands: [] }))
      .toEqual(["host api.example.com", "host *.example.com", "tool WebFetch"]);
    expect(kinds({ kind: "action", tool: "WebFetch", args: { url: "https://example.com" }, commands: [] }))
      .toEqual(["host example.com", "tool WebFetch"]);
  });
  it("offers a program by command, name and path; a file; a host; a model and its versions; an agent", () => {
    expect(kinds({ kind: "program", path: "/usr/bin/rm", command: "rm -rf x" }))
      .toEqual(["command rm -rf x", "program rm", "program /usr/bin/rm"]);
    expect(kinds({ kind: "file", path: "/etc/passwd" })).toEqual(["path /etc/passwd", "path /etc/*"]);
    expect(kinds({ kind: "host", host: "a.b.example.org" })).toEqual(["host a.b.example.org", "host *.example.org"]);
    expect(kinds({ kind: "model", name: "claude-opus-5-5" })).toEqual(["model claude-opus-5-5", "model claude-opus*"]);
    expect(kinds({ kind: "model", name: "gpt" })).toEqual(["model gpt"]);
    expect(kinds({ kind: "agent", name: "worker" })).toEqual(["agent worker"]);
    expect(kinds({ kind: "way", title: "t", plan: "p", tools: ["search", "search", "get x"] })).toEqual(["tool search"]);
    expect(kinds({ kind: "run", task: "x", tools: [] })).toEqual([]);
  });
  it("leaves out a name that cannot be signed in the clear", () => {
    expect(kinds({ kind: "action", tool: "météo du jour", args: {}, commands: [] })).toEqual([]);
  });
});

describe("rule lines", () => {
  const tool: Choice = { kind: "tool", pattern: "WebSearch", label: "" };
  it("quotes a pattern with a space or a colon, and refuses one with a backtick", () => {
    expect(quoted("WebSearch")).toBe("WebSearch");
    expect(quoted("git push *")).toBe("`git push *`");
    expect(quoted("a:b")).toBe("`a:b`");
    expect(quoted("a`b")).toBeNull();
    expect(quoted("a\nb")).toBeNull();
  });
  it("writes a restriction with its reason on one line, and a preference", () => {
    expect(restrictLine(tool, "")).toBe("restrict tool WebSearch");
    expect(restrictLine(tool, "  no\nweb ")).toBe("restrict tool WebSearch: no web");
    expect(restrictLine({ kind: "command", pattern: "rm -rf *", label: "" }, "never")).toBe("restrict command `rm -rf *`: never");
    expect(restrictLine({ kind: "command", pattern: "a`b", label: "" }, "")).toBeNull();
    expect(preferLine(" Use\npytest. ")).toBe("prefer: Use pytest.");
    expect(preferLine("  ")).toBeNull();
  });
  it("starts a preference from what was done", () => {
    expect(preference({ kind: "action", tool: "Bash", args: {}, commands: ["pytest -q"] })).toBe("When it fits the task, run `pytest -q`.");
    expect(preference({ kind: "way", title: "Use the forecast", plan: "1. Call it.\n2. Sum up.", tools: [] }))
      .toBe("When it fits the task, take this way: Use the forecast. 1. Call it. 2. Sum up.");
    expect(preference({ kind: "run", task: "fix the tests", tools: ["Bash"] })).toContain('For tasks like "fix the tests"');
  });
});

describe("what a rule would have caught", () => {
  const items: Item[] = [
    { kind: "action", tool: "mcp__cmcp__weather_get", args: {}, commands: [] },
    { kind: "action", tool: "Bash", args: { command: "git push --force" }, commands: ["git push --force"] },
    { kind: "action", tool: "Read", args: { file_path: "/home/a/.ssh/id" }, commands: [] },
    { kind: "action", tool: "WebFetch", args: { url: "https://Api.Example.com" }, commands: [] },
    { kind: "program", path: "/usr/bin/git", command: "git push --force" },
    { kind: "file", path: "/home/a/.ssh/config" },
    { kind: "host", host: "cdn.example.com" },
    { kind: "model", name: "claude-opus-5-5" },
    { kind: "agent", name: "worker" },
  ];
  const n = (kind: Choice["kind"], pattern: string) => caught({ kind, pattern, label: "" }, items);
  it("matches as the gateway does", () => {
    expect(n("tool", "weather.get")).toBe(1);  // cMCP's name, as the model writes it
    expect(n("tool", "mcp__*")).toBe(1);
    expect(n("command", "git push*")).toBe(2);  // the action and the program that ran it
    expect(n("command", "push*")).toBe(0);
    expect(n("path", "/home/a/.ssh/*")).toBe(2);
    expect(n("path", "~/.ssh/*")).toBe(0);  // not judged here: the page does not know home
    expect(n("path", "*/.ssh/*")).toBe(2);  // as the gateway takes it, whole
    expect(n("host", "*.example.com")).toBe(2);
    expect(n("host", "*.EXAMPLE.com")).toBe(2);
    expect(n("model", "claude-*")).toBe(1);
    expect(n("agent", "w*")).toBe(1);
    expect(n("program", "git")).toBe(1);
    expect(n("program", "/usr/bin/*")).toBe(1);
  });
  it("a kind catches only its own kind of thing", () => {
    expect(catches({ kind: "tool", pattern: "worker", label: "" }, { kind: "agent", name: "worker" })).toBe(false);
    expect(catches({ kind: "model", pattern: "Bash", label: "" }, items[1] as Item)).toBe(false);
  });
});

describe("items from blocks", () => {
  const values = new Map([[c(1), bytes(JSON.stringify({ command: "ls -l" }))], [c(2), bytes("ls -l")],
                          [c(3), bytes("Use the forecast")], [c(4), bytes("Call get_forecast.")],
                          [c(5), bytes("/home/a/notes.txt")], [c(6), bytes("93.184.216.34:443")]]);
  const call = { kind: "model_call", edge: "model-gateway",
                 body: { model: "m-1", requested_tools: [{ tool: "Bash", args: c(1), commands: [c(2)] },
                                                         { tool: "agentrust_propose_paths", args: c(9) }] } };
  const byDigest = new Map([["d1", call]]);
  it("reads a model call's actions (kept content) and its model, an answer's action", () => {
    expect(blockItems(call, byDigest, values)).toEqual([
      { kind: "action", tool: "Bash", args: { command: "ls -l" }, commands: ["ls -l"] },
      { kind: "model", name: "m-1" }]);
    expect(blockItems({ kind: "approval", edge: "model-gateway", body: { approves: "d1", index: 0 } }, byDigest, values))
      .toEqual([{ kind: "action", tool: "Bash", args: { command: "ls -l" }, commands: ["ls -l"] }]);
    expect(blockItems({ kind: "approval", edge: "model-gateway", body: { approves: "nope", index: 0 } }, byDigest, values)).toEqual([]);
  });
  it("without kept content, names only", () => {
    expect(blockItems(call, byDigest, new Map())).toEqual([
      { kind: "action", tool: "Bash", args: null, commands: [] }, { kind: "model", name: "m-1" }]);
  });
  it("reads a hand-off's agent, the ways proposed, the watch's entries", () => {
    expect(blockItems({ kind: "delegation", edge: "ca2a", body: { agent: "worker" } }, byDigest, values))
      .toEqual([{ kind: "agent", name: "worker" }]);
    expect(blockItems({ kind: "alternatives", edge: "model-gateway",
                        body: { paths: [{ title: c(3), plan: c(4), tools: ["get_forecast"] }] } }, byDigest, values))
      .toEqual([{ kind: "way", title: "Use the forecast", plan: "Call get_forecast.", tools: ["get_forecast"] }]);
    expect(blockItems({ kind: "activity", edge: "watch", body: { entries: [
      { op: "read", target: c(5) }, { op: "connect", target: c(6) }, { op: "read", target: c(99) }] } }, byDigest, values))
      .toEqual([{ kind: "file", path: "/home/a/notes.txt" }, { kind: "host", host: "93.184.216.34" }]);
  });
  it("a run's items leave answers out (their action is its model call's); the run as one item", () => {
    const all = runItems([call, { kind: "approval", edge: "model-gateway", body: { approves: "d1", index: 0 } }], byDigest, values);
    expect(all.length).toBe(2);
    expect(runItem(all, "list files")).toEqual({ kind: "run", task: "list files", tools: ["Bash"] });
    expect(described(runItem(all, null))).toBe("this run");
  });
});

describe("the agent's section", () => {
  it("is its program's name", () => {
    expect(agentSection("/usr/bin/claude -p hi")).toBe("claude");
    expect(agentSection("'/opt/my agent/codex' exec")).toBe("codex");
    expect(agentSection(null)).toBeNull();
    expect(agentSection("")).toBeNull();
  });
});

describe("controlsView", () => {
  it("shows plain patterns as signed, committed ones as kept when they match, and the told text", async () => {
    const salt = new Uint8Array(32).fill(7);
    const b64 = btoa(String.fromCharCode(...salt)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const contract = { controls: { limit: 2, explore: true, prefer: await commit("RULES", salt), restrict: [
      { kind: "tool", pattern: "WebSearch" }, { kind: "command", commitment: await commit("rm *", salt) },
      { kind: "path", commitment: await commit("/etc/*", salt) }] } };
    const kept = { salt: b64, instructions: "RULES", restrict: [
      { kind: "tool", pattern: "WebSearch", reason: "no web" }, { kind: "command", pattern: "rm *", reason: "never" },
      { kind: "path", pattern: "/etc/x" }] };
    const shifted = await controlsView(contract, { ...kept, restrict: [{ kind: "tool", pattern: "Other", reason: "not its" }] },
                                       checkedTask);
    expect(shifted?.rules[0]).toEqual({ kind: "tool", pattern: "WebSearch", source: "signed", reason: null, run: false });
    const view = await controlsView(contract, kept, checkedTask);
    expect(view?.rules).toEqual([
      { kind: "tool", pattern: "WebSearch", source: "signed", reason: "no web", run: false },
      { kind: "command", pattern: "rm *", source: "kept", reason: "never", run: false },
      { kind: "path", pattern: null, source: null, reason: null, run: false }]);  // kept, but not what was signed
    expect(view?.instructions).toBe("RULES");
    expect(ruleWords(view?.rules[1])).toBe("command rm *");
    expect(ruleWords(view?.rules[2])).toBe("a path rule (its pattern is not kept)");
    expect(ruleWords(undefined)).toBe("a rule the contract does not hold");
    const facts = rulesOf(view, [{ kind: "approval", edge: "model-gateway", body: { approver: "controls" } }] as never);
    expect(facts.map((f) => [f.label, f.source])).toEqual([
      ["restrict tool (rule 0)", "signed"], ["restrict command (rule 1)", "kept"], ["restrict path (rule 2)", "signed"],
      ["refusals before the run stops", "signed"], ["a refusal", "signed"], ["told the model", "kept"],
      ["refused in this run", "derived"]]);
    expect(facts.at(-1)?.value).toBe("1");
    expect(await controlsView({}, kept, checkedTask)).toBeNull();
    const wrong = await controlsView(contract, { ...kept, instructions: "OTHER" }, checkedTask);
    expect(wrong?.instructions).toBeNull();
  });
});

describe("a run's own rules", () => {
  it("are marked as the run's, and its preferences count only inside the signed text", async () => {
    const salt = new Uint8Array(32).fill(3);
    const b64 = btoa(String.fromCharCode(...salt)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const told = "Prefer: be brief\nFor this run: say the date";
    const contract = { controls: { limit: 3, prefer: await commit(told, salt), restrict: [
      { kind: "tool", pattern: "rm" }, { kind: "tool", pattern: "admin.*", layer: "run" }] } };
    const kept = { salt: b64, instructions: told, run_prefer: ["say the date", "not in the text"],
                   restrict: [{ kind: "tool", pattern: "rm" }, { kind: "tool", pattern: "admin.*", layer: "run" }] };
    const view = await controlsView(contract, kept, checkedTask);
    expect(view?.rules.map((r) => r.run)).toEqual([false, true]);
    expect(view?.runPrefer).toEqual(["say the date"]);
    const facts = rulesOf(view, []).map((f) => f.label);
    expect(facts).toContain("restrict tool (rule 1, this run only)");
    expect(facts).toContain("prefer (this run only)");
    // A kept text that is not the signed one: no preference of it is shown as the run's.
    expect((await controlsView(contract, { ...kept, instructions: "other" }, checkedTask))?.runPrefer).toEqual([]);
  });
});
