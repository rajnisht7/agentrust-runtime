import { describe as group, expect, it } from "vitest";
import { isRevoked, revokedWords, type AuthorityState } from "../src/asks";
import { describe, type Block } from "../src/model";
import { stepRows } from "../src/RunView";

const b = (kind: string, edge: string, body: object): Block =>
  ({ edge, kind, seq: 0, prev: null, parents: [], t: { observed_at: 0 }, body }) as unknown as Block;

group("revoking, as the page says it", () => {
  it("each change, by whom", () => {
    expect(describe(b("authority", "cmcp", { change: "revoke", kind: "tool", name: "search", by: "local-user" })))
      .toBe("revoked: tool search (person)");
    expect(describe(b("authority", "model-gateway", { change: "allow_once", kind: "model", name: "m", by: "local-user" })))
      .toBe("allowed once: model m (person)");
    expect(describe(b("authority", "ca2a", { change: "keep", kind: "agent", name: "worker", by: "timeout" })))
      .toBe("kept revoked: hand-offs to worker (no answer in time)");
    expect(describe(b("authority", "cmcp", { change: "keep", kind: "tool", name: "t", by: "shutdown" })))
      .toBe("kept revoked: tool t (the use was gone)");
    expect(describe(b("authority", "model-gateway", { change: "restore", kind: "allowance", approval: "sha256:a", by: "local-user" })))
      .toBe("restored: an allowance for the run (person)");
    expect(describe(b("authority", "cmcp", { change: "revoke", kind: "exception", name: "notes", by: "local-user" })))
      .toBe("revoked: running without asking: notes (person)");
  });

  it("a hand-off names its agent", () => {
    expect(describe(b("delegation", "ca2a", { credential: "c", child_run: "sha256:x", agent: "worker" })))
      .toBe("handed a task to worker");
    expect(describe(b("delegation", "ca2a", { credential: "c", child_run: "sha256:x" })))
      .toBe("handed a task to another run");
  });

  it("what is revoked, by any edge", () => {
    const state: AuthorityState = {
      revoked: { cmcp: [{ kind: "tool", name: "search" }, { kind: "exception", name: "notes" }],
                 "model-gateway": [{ kind: "allowance", approval: "sha256:a" }] },
      agents: [], live: true,
    };
    expect(isRevoked(state, "tool", "search")).toBe(true);
    expect(isRevoked(state, "model", "search")).toBe(false);
    expect(isRevoked(state, "exception", "notes")).toBe(true);
    expect(isRevoked(state, "allowance", "sha256:a")).toBe(true);
    expect(isRevoked(state, "allowance", "sha256:b")).toBe(false);
    expect(isRevoked(null, "tool", "search")).toBe(false);
  });

  it("a held use, in words, at the end of the steps", () => {
    expect(revokedWords({ kind: "model", name: "m" })).toBe("the model m");
    expect(revokedWords({ kind: "agent", name: "worker" })).toBe("handing a task to worker");
    const held = { id: "a1", call: null, index: null, tool: "", input: null, seconds_left: 30,
                   authority: { kind: "tool", name: "t" }, edge: "cmcp" };
    const node = { digest: "d1", block: b("model_call", "model-gateway", {}) } as never;
    expect(stepRows([node], [held]).map((r) => ("ask" in r ? "ask" : "node"))).toEqual(["node", "ask"]);
  });
});
