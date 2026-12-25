import { describe as group, expect, it } from "vitest";
import { checkedKept, indexOf, matching } from "../src/find";
import type { Block } from "../src/model";

const block = (edge: string, kind: string, body: Record<string, unknown>): Block =>
  ({ edge, seq: 0, kind, prev: null, parents: [], t: { observed_at: 0 }, body }) as never;

const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function commit(keyBytes: Uint8Array, text: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text) as BufferSource));
  return "hmac-sha256:" + [...mac].map((x) => x.toString(16).padStart(2, "0")).join("");
}

group("searching every run", () => {
  it("indexes what a verified record says, and where it commits to content", async () => {
    const blocks = [
      block("model-gateway", "model_call", { model: "claude-x", request: "hmac-sha256:aa",
                                             requested_tools: [{ tool: "Bash", args: "hmac-sha256:bb", commands: ["hmac-sha256:cc"] }] }),
      block("model-gateway", "approval", { approver: "you", decision: "rejected", tool: "Bash" }),
      block("model-gateway", "approval", { approver: "remembered", decision: "approved", tool: "Bash" }),
      block("cmcp", "tool_call", { tool: "admin.delete", decision: "deny", args: "hmac-sha256:dd" }),
      block("watch", "activity", { entries: [{ op: "read", target: "hmac-sha256:ee" }, { op: "exec", target: "hmac-sha256:ff", argv: "hmac-sha256:11" }] }),
      block("wrapper", "run_end", { outcome: "blocked" }),
    ];
    const { facts, committed } = indexOf(blocks, ["d0", "d1", "d2", "d3", "d4", "d5"],
                                         [{ signal: "first_touch.tool", block: "d3", severity: "info" }]);
    expect(facts.map((f) => [f.kind, f.text, f.step])).toEqual([
      ["model", "claude-x", "d0"], ["answer", "denied Bash", "d1"], ["tool", "admin.delete: deny", "d3"],
      ["outcome", "run blocked", "d5"], ["signal", "First use of a tool (first_touch.tool)", "d3"]]);
    expect(Object.fromEntries([...committed].map(([c, v]) => [c.slice(12), v.where]))).toEqual({
      aa: "model request", bb: "tool input", cc: "command", dd: "tool input", ee: "file read", ff: "program",
      "11": "program arguments" });
    expect(committed.get("hmac-sha256:cc")?.step).toBe("d0");
    expect(matching(facts, "BASH").map((f) => f.text)).toEqual(["denied Bash"]);
    expect(matching(facts, "  ")).toEqual([]);
  });

  it("shows a kept match only when its keyed hash is a commitment the record makes", async () => {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const pushed = await commit(key, "git push --force origin main");
    const stray = await commit(key, "git push elsewhere");  // kept, but no block names it
    const committed = new Map([[pushed, { step: "d7", where: "command" }]]);
    const data = (text: string) => b64(new TextEncoder().encode(text));
    const got = await checkedKept(b64(key), [
      { commitment: pushed, data: data("git push --force origin main") },
      { commitment: pushed, data: data("git push --force origin evil") },  // not what was committed to
      { commitment: stray, data: data("git push elsewhere") },
    ], committed, "git push");
    expect(got).toEqual([{ kind: "kept", text: "git push --force origin main", step: "d7", where: "command" }]);
    expect(await checkedKept("not a key!", [], committed, "x")).toEqual([]);
  });

  it("counts the same hit once", async () => {
    const { alike } = await import("../src/Find");
    const hit = (text: string, step: string) => ({ kind: "tool" as const, text, step });
    expect(alike([hit("a: allow", "s1"), hit("a: deny", "s2"), hit("a: allow", "s3")]))
      .toEqual([{ hit: hit("a: allow", "s1"), times: 2 }, { hit: hit("a: deny", "s2"), times: 1 }]);
  });
});
