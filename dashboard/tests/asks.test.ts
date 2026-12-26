import { describe as group, expect, it } from "vitest";
import { approverWords, askActions, askHeading, askKind, checkedGuidance, inputText, rulesCommitment, secondsLeft, shellWord, type Ask } from "../src/asks";
import { lines, NOTHING_KEPT, type Context } from "../src/content";
import { describe, type Block, type Verified } from "../src/model";
import { stepRows, waitingAside } from "../src/RunView";

async function commit(text: string, salt: Uint8Array): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const joined = new Uint8Array(salt.length + bytes.length);
  joined.set(salt);
  joined.set(bytes, salt.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", joined));
  return `sha256:${[...digest].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

group("the guidance texts", () => {
  it("are shown only when their salted digest is the contract's", async () => {
    const salt = new Uint8Array(32).fill(7);
    const bash = await commit("Describe it instead.", salt);
    const any = await commit("Ask first.", salt);
    const contract = { approvals: { guidance: { Bash: bash, Write: "sha256:" + "0".repeat(64) }, default_guidance: any } };
    const kept = {
      guidance: {
        Bash: { text: "Describe it instead.", salt: b64url(salt) },
        Write: { text: "Not what was committed.", salt: b64url(salt) },
      },
      default_guidance: { text: "Ask first.", salt: b64url(salt) },
    };
    const checked = await checkedGuidance(kept, contract);
    expect([...checked.entries()].sort()).toEqual([[any, "Ask first."], [bash, "Describe it instead."]].sort());
  });

  it("a text kept for one tool is not taken for another's commitment", async () => {
    const salt = new Uint8Array(32).fill(1);
    const bash = await commit("Describe it instead.", salt);
    const contract = { approvals: { guidance: { Bash: bash } } };
    const kept = { guidance: { Other: { text: "Describe it instead.", salt: b64url(salt) } } };
    expect((await checkedGuidance(kept, contract)).size).toBe(0);
  });

  it("nothing without approvals or kept texts", async () => {
    expect((await checkedGuidance(null, { approvals: { default_guidance: "sha256:" + "a".repeat(64) } })).size).toBe(0);
    expect((await checkedGuidance({ guidance: {} }, {})).size).toBe(0);
  });
});

const approval = (body: Record<string, unknown>): Block =>
  ({ v: "x", edge: "model-gateway", seq: 2, kind: "approval", t: { observed_at: 1_800_000_000_000 }, body }) as unknown as Block;

group("an answer in the record", () => {
  it("reads as what happened to the action", () => {
    expect(describe(approval({ approver: "local-user", decision: "approved", tool: "Bash" }))).toBe("approved: Bash (person)");
    expect(describe(approval({ approver: "timeout", decision: "rejected", tool: "Bash" }))).toBe("denied: Bash (no answer in time)");
    expect(describe(approval({ approver: "remembered", decision: "approved", tool: "Read" }))).toBe("approved: Read (allowed again)");
    expect(describe(approval({ approver: "shutdown", decision: "rejected", tool: "Bash" }))).toBe("denied: Bash (run ended first)");
    expect(describe(approval({ approver: "alice", decision: "approved", approves: "x" }))).toBe("approved: an action (person)");
  });

  it("names who answered", () => {
    expect(approverWords("timeout")).toMatch(/not answered in time/);
    expect(approverWords("someone@example.org")).toBe("someone@example.org");
  });

  it("shows the guidance sent back once it is checked, and says when it is not", () => {
    const guide = "sha256:" + "a".repeat(64);
    const ctx: Context = { kept: NOTHING_KEPT, available: true, byDigest: new Map(), askedBy: new Map(), modelEdge: true,
                           guidance: new Map([[guide, "Describe it instead."]]) };
    const denied = approval({ approver: "local-user", decision: "rejected", tool: "Bash", index: 0,
                              args: "hmac-sha256:" + "b".repeat(64), approves: "sha256:" + "c".repeat(64), guidance: guide });
    const got = lines("d", denied, ctx);
    expect(got.find((l) => l.label === "decision")?.value).toMatch(/^denied: the action never reached the agent/);
    expect(got.find((l) => l.label === "sent back instead")).toEqual(
      { label: "sent back instead", value: "Describe it instead.", source: "kept" });
    expect(got.find((l) => l.label === "its input")?.value).toBe("not kept");
    const unchecked = lines("d", denied, { ...ctx, guidance: new Map() });
    expect(unchecked.find((l) => l.label === "sent back instead")?.source).toBe("signed");
  });
});

group("an action's input on one line", () => {
  it("as compact JSON, text as it is", () => {
    expect(inputText({ command: "ls -la" })).toBe('{"command":"ls -la"}');
    expect(inputText("not json")).toBe("not json");
  });
});

group("an action that waits for an answer", () => {
  const verified = (signals: unknown[], incidents: unknown[]) =>
    ({ report: { signals }, incidents }) as unknown as Verified;
  const missing = (block: string, index: number) => ({ signal: "approval_missing", block, index, tool: "t", severity: "hard" });
  const reason = { type: "signal", name: "approval_missing", severity: "hard" };
  const touch = { type: "signal", name: "first_touch.model", severity: "info" };
  const ask = (call: string, index: number) => ({ id: "a", call, index, tool: "t", input: {}, seconds_left: 9 });

  it("is not reported missing while it waits", () => {
    const v = verified([missing("M", 0)], [{ block: "M", reasons: [reason, touch] }]);
    expect(waitingAside(v, [ask("M", 0)]).incidents).toEqual([{ block: "M", reasons: [touch] }]);
  });

  it("an action that does not wait is still missing, on the same call too", () => {
    const v = verified([missing("M", 0), missing("M", 1)], [{ block: "M", reasons: [reason] }]);
    expect(waitingAside(v, [ask("M", 0)]).incidents).toEqual([{ block: "M", reasons: [reason] }]);
    expect(waitingAside(v, []).incidents).toEqual(v.incidents);
  });
});

group("where a held action is shown", () => {
  const node = (digest: string, kind = "model_call") =>
    ({ digest, block: { kind } }) as unknown as import("../src/model").Node;
  const ask = (id: string, call: string | null) => ({ id, call, index: 0, tool: "t", input: {}, seconds_left: 9 });
  const keys = (rows: ReturnType<typeof stepRows>) =>
    rows.map((r) => ("ask" in r ? `ask:${r.ask.id}` : "ways" in r ? `ways:${r.ways.id}` : r.node.digest));
  const ways = (id: string) => ({ id, call: "M", paths: [], seconds_left: 9 });

  it("ways to choose from: right after the last ways the model proposed", () => {
    const nodes = [node("M"), node("X"), node("L1", "alternatives"), node("P"), node("L2", "alternatives"), node("B")];
    expect(keys(stepRows(nodes, [], [ways("w")]))).toEqual(["M", "X", "L1", "P", "L2", "ways:w", "B"]);
  });

  it("ways whose list is not shown yet: at the end", () => {
    expect(keys(stepRows([node("M"), node("X")], [], [ways("w")]))).toEqual(["M", "X", "ways:w"]);
  });

  it("right after the call that asked for it, before the steps after that call", () => {
    expect(keys(stepRows([node("A"), node("M"), node("B")], [ask("x", "M")]))).toEqual(["A", "M", "ask:x", "B"]);
  });

  it("at the end when its call is not shown yet", () => {
    expect(keys(stepRows([node("A"), node("B")], [ask("x", "M"), ask("y", null)]))).toEqual(["A", "B", "ask:x", "ask:y"]);
  });
});

group("the countdown", () => {
  it("counts down from what the service said", () => {
    expect(secondsLeft(300, 1000, 1000)).toBe(300);
    expect(secondsLeft(300, 1000, 31_000)).toBe(270);
    expect(secondsLeft(5, 0, 9_000)).toBe(0);
  });

  it("never shows more than the service said, whatever the timer", () => {
    expect(secondsLeft(300, 6_000, 1_000)).toBe(300);
  });
});

group("what waits, in words", () => {
  it("names actions and choices apart", async () => {
    const { waitingWords } = await import("../src/asks");
    expect(waitingWords(1, 0)).toBe("1 action waits for your approval");
    expect(waitingWords(2, 1)).toBe("2 actions wait for your approval; 1 choice of ways waits for you");
    expect(waitingWords(0, 3)).toBe("3 choices of ways wait for you");
    expect(waitingWords(1, 0, 1)).toBe("1 question waits for your answer");
    expect(waitingWords(3, 0, 1)).toBe("2 actions wait for your approval; 1 question waits for your answer");
  });
});

group("handing over approvals", () => {
  it("lists what may be kept, in two groups, the wait never among them", async () => {
    const { handoverItems } = await import("../src/asks");
    const items = handoverItems({ timeout_seconds: 60, deny_limit: 3, explore_all: true,
                                  aliases: { web: "search" }, except: ["search", "book"] });
    expect(items.oversight.map(([k]) => k)).toEqual(["deny_limit", "explore_all", "aliases"]);
    expect(items.authority).toEqual([["except:search", "run search without asking"],
                                     ["except:book", "run book without asking"]]);
    expect(handoverItems({ timeout_seconds: 60 })).toEqual({ oversight: [], authority: [] });
  });

  it("says what a hand-off handed over, in the steps", () => {
    const block = (kind: string, body: object) =>
      ({ kind, edge: "x", seq: 0, prev: null, parents: [], t: { observed_at: 0 }, body }) as unknown as Block;
    expect(describe(block("approval", { approver: "local-user", decision: "approved", tool: "agent_delegate",
                                        handover: "none" })))
      .toBe("approved: agent_delegate (person), handing over none of the approvals");
    expect(describe(block("delegation", { credential: "c", child_run: "sha256:x", handover: "selected" })))
      .toBe("handed a task to another run, with a selection of the approvals");
    expect(describe(block("delegation", { credential: "c" }))).toBe("hand-off refused: no run started");
  });

  it("never calls a run without oversight a loop", async () => {
    const { GROUP_SIGNAL_WORD } = await import("../src/linked");
    expect(GROUP_SIGNAL_WORD.oversight_dropped).toContain("handed over none of the approvals");
    expect(GROUP_SIGNAL_WORD.delegation_loop).toContain("appears twice");
  });
});

group("what waits, counted once", () => {
  it("a question relayed from a run listed here is counted there only", async () => {
    const { waitingTotals } = await import("../src/asks");
    const parent = { waiting: 2, choosing: 1, relayed: ["child", "gone"], relayed_ways: ["child"] };
    const child = { waiting: 1, choosing: 1 };
    // "child" is listed (its questions count there); "gone" is not (counted here).
    expect(waitingTotals([parent, child], [{ run_id: "p" }, { run_id: "child" }]))
      .toEqual({ waiting: 2, choosing: 1, questions: 0 });
    expect(waitingTotals([parent], [{ run_id: "p" }])).toEqual({ waiting: 2, choosing: 1, questions: 0 });
    // Of what waits, the questions (the agent's or a tool's), added up.
    expect(waitingTotals([{ waiting: 2, questions: 1 }, { waiting: 1, questions: 1 }], []))
      .toEqual({ waiting: 3, choosing: 0, questions: 2 });
  });
});

group("a call whose reply was lost", () => {
  const result = (status: string) =>
    ({ kind: "tool_result", edge: "cmcp", seq: 1, body: { tool: "pay", status } }) as unknown as Block;

  it("is said to be unknown, and that it may have taken effect", () => {
    expect(describe(result("unknown"))).toBe("result unknown: the reply was lost, it may have taken effect");
    expect(describe(result("error"))).toBe("result: error");
  });

  it("is drawn as an outcome to look at, like a failure", async () => {
    const { failedBlock } = await import("../src/model");
    expect(failedBlock(result("unknown"))).toBe(true);
    expect(failedBlock(result("ok"))).toBe(false);
  });
});

group("each kind of ask, answered the same way wherever it is shown", () => {
  const base: Ask = { id: "a1", call: null, index: null, tool: "weather_get", input: { city: "Paris" }, seconds_left: 60 };
  const ids = (a: Ask) => askActions(a).map((x) => x.id);
  it("a question opens its form, and is never allowed, denied or explored", () => {
    const q = { ...base, tool: "person.ask", question: "Which place?", fields: [{ name: "place", type: "text" as const }] };
    expect(askKind(q)).toBe("question");
    expect(askHeading(q)).toEqual({ word: "The agent asks:", text: "Which place?" });
    expect(askActions(q)).toEqual([expect.objectContaining({ id: "answer", send: "open" })]);
    const tool = { ...q, tool: "hotels.book", fields: undefined, schema: { properties: {} } };
    expect(askHeading(tool).word).toBe("hotels.book asks:");
  });
  it("a held call, a revoked use, a hand-off and an approval each have their own answers", () => {
    const held = { ...base, held: { rule: 1, words: "", op: "open", target: "~/.ssh/id" } };
    expect([askKind(held), askHeading(held).text, ids(held)]).toEqual(["held", "open ~/.ssh/id", ["allow", "deny"]]);
    const used = { ...base, authority: { kind: "tool", name: "weather.get" } };
    expect([askKind(used), ids(used)]).toEqual(["authority", ["allow-once", "restore", "keep"]]);
    expect(askActions(used).find((x) => x.id === "restore")?.send).toEqual({ allow: true, restore: true });
    const handover = { ...base, handover: { all: {} as never } };
    expect([askKind(handover), ids(handover)]).toEqual(["handover", ["allow", "handover-choose", "deny"]]);
    expect([askKind(base), askHeading(base).word, ids(base)]).toEqual(["approval", "Approve?", ["allow", "deny", "explore"]]);
    expect(askActions(base).find((x) => x.id === "explore")?.send).toEqual({ allow: false, explore: true });
  });
});

group("a re-run's command", () => {
  it("quotes each rule as one shell word", () => {
    expect(shellWord("/runs/2026-x")).toBe("/runs/2026-x");
    expect(shellWord("prefer: say the date")).toBe("'prefer: say the date'");
    expect(shellWord("prefer: don't guess")).toBe("'prefer: don'\\''t guess'");
  });
});

group("a re-run's rules, as its signature binds them", () => {
  it("are committed as the runtime commits them (the same bytes, RFC 8785)", async () => {
    const salt = new Uint8Array(32).fill(1);  // as agentrust_runtime.signed_changes.rules_commitment
    expect(await rulesCommitment(["prefer: café \u201cquoted\u201d \\ \"x\"\n", "restrict tool rm", "\u2028\u007f\u0001"], salt))
      .toBe("sha256:7f46509ba3edb069e25771c5642ec24e7c811d2464bc17b87dcd68151ff8232e");
    expect(await rulesCommitment([], salt))
      .toBe("sha256:945db529bd0b0ebdae7c6fbe96d40521bc17834eee7d7f7741a922121ab1d80d");
  });
});
