import { describe, expect, it } from "vitest";
import { checkKept, NOTHING_KEPT } from "../src/content";
import { agentOf, checkedTask, namesOf, titleOf, NO_NAMES } from "../src/naming";

const enc = new TextEncoder();
const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const SALT = new Uint8Array(32).fill(7);
const ZERO_SALT = new Uint8Array(32);
const TASK = "What is the current weather in Tokyo?";
const COMMITMENT = "sha256:" + hex(await crypto.subtle.digest("SHA-256", new Uint8Array([...SALT, ...enc.encode(TASK)])));
const KEY = new Uint8Array(32).fill(9);
const ARGV = ["claude", "-p", TASK];
const argvBytes = enc.encode(JSON.stringify(ARGV));
const hmacKey = await crypto.subtle.importKey("raw", KEY, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const COMMAND = "hmac-sha256:" + hex(await crypto.subtle.sign("HMAC", hmacKey, argvBytes));

const run = (contract: unknown, command: string | undefined = COMMAND) => ({
  contract, blocks: [{ kind: "run_start", body: command ? { command } : {} }],
});

describe("titleOf", () => {
  it("prefers the label, then the signed name, then agent: task", () => {
    const names = { signed: "Signed", task: "the task", agent: "claude" };
    expect(titleOf(names, "Mine")).toBe("Mine");
    expect(titleOf(names, null)).toBe("Signed");
    expect(titleOf({ ...names, signed: null }, null)).toBe("claude: the task");
    expect(titleOf({ ...names, signed: null, agent: null }, null)).toBe("the task");
    expect(titleOf({ ...names, signed: null, task: null }, null)).toBe("claude");
    expect(titleOf(NO_NAMES, null)).toBeNull();
  });
});

describe("agentOf", () => {
  it.each([
    [["claude", "-p", "x"], "claude"],
    [["/usr/local/bin/claude"], "claude"],
    [["/venv/bin/python3", "agents/weather_demo.py"], "weather_demo"],
    [["node", "dist/agent.mjs"], "agent"],
    [["python3", "-m", "agent"], "python3"],
    [[], null],
    [[1, 2], null],
    ["claude", null],
  ])("%j is %j", (argv, name) => expect(agentOf(argv)).toBe(name));
});

describe("checkedTask", () => {
  it("gives the text only when its salted hash is the contract's", async () => {
    expect(await checkedTask({ statement: TASK, salt: b64url(SALT) }, COMMITMENT)).toBe(TASK);
    expect(await checkedTask({ statement: TASK + "!", salt: b64url(SALT) }, COMMITMENT)).toBeNull();
    expect(await checkedTask({ statement: TASK, salt: b64url(ZERO_SALT) }, COMMITMENT)).toBeNull();
    expect(await checkedTask({ statement: TASK }, COMMITMENT)).toBeNull();
    expect(await checkedTask(null, COMMITMENT)).toBeNull();
    expect(await checkedTask({ statement: TASK, salt: b64url(SALT) }, undefined)).toBeNull();
  });
});

describe("namesOf", () => {
  const served = { key: b64url(KEY), items: [{ commitment: COMMAND, data: b64url(argvBytes) }] };
  const contract = { task: { statement_commitment: COMMITMENT } };

  it("reads the signed name, the checked task and the checked command", async () => {
    const kept = await checkKept(served);
    expect(await namesOf(run({ ...contract, name: "Tokyo" }), kept, { statement: TASK, salt: b64url(SALT) }))
      .toEqual({ signed: "Tokyo", task: TASK, agent: "claude" });
  });

  it("names no agent when the kept command does not match run_start", async () => {
    const forged = { key: b64url(KEY), items: [{ commitment: COMMAND, data: b64url(enc.encode('["evil"]')) }] };
    expect((await namesOf(run(contract), await checkKept(forged), null)).agent).toBeNull();
    const other = "hmac-sha256:" + "0".repeat(64);
    expect((await namesOf(run(contract, other), await checkKept(served), null)).agent).toBeNull();
  });

  it("names nothing, without throwing, for a malformed run", async () => {
    for (const bad of [{ contract: null, blocks: null }, { contract: "x", blocks: [null, 7] },
                       { contract: { task: "x", name: 5 }, blocks: {} }]) {
      expect(await namesOf(bad, NOTHING_KEPT, { statement: 1 })).toEqual(NO_NAMES);
    }
  });

  it("gives only the signed name for a file opened with nothing kept", async () => {
    expect(await namesOf(run({ ...contract, name: "Tokyo" }), NOTHING_KEPT, null))
      .toEqual({ signed: "Tokyo", task: null, agent: null });
  });
});
