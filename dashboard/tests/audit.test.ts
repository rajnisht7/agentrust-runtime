import { blockDigest } from "@agentrust-io/trust-record-verify";
import { describe as group, expect, it } from "vitest";
import { canonicalBody, claimChecks, claimSignature, pairEntries, readChain } from "../src/audit";
import type { Block } from "../src/model";
import auditRun from "./fixtures/audit-run.json";

// A real run: cMCP's stored audit entries (as text), its signed TRACE claim,
// and the run's bundle (test data only).
const RUN = auditRun as unknown as { entries: string[]; claim: any; bundle: { blocks: Block[] } };

group("the audit chain", () => {
  it("recomputes every hash from the stored bytes and checks every link", async () => {
    const sessions = await readChain(RUN.entries);
    expect(sessions.map((s) => [s.entries.map((e) => e.value.entry_type), s.linked, s.closed])).toEqual([
      [["session_start", "tool_call", "tool_call", "session_end"], true, true],
      [["session_start"], true, false], // opened by cMCP when the first closed
    ]);
    expect(sessions.flatMap((s) => s.entries).every((e) => e.hashOk)).toBe(true);
  });

  it("finds an entry whose stored bytes were changed", async () => {
    const edited = [...RUN.entries];
    edited[2] = (edited[2] as string).replace('"policy_decision":"deny"', '"policy_decision":"allow"');
    expect(edited[2]).not.toBe(RUN.entries[2]);
    const [first] = await readChain(edited);
    expect(first!.entries[2]!.hashOk).toBe(false);
    expect(first!.linked).toBe(false);
  });

  it("finds an entry taken out of the chain", async () => {
    const [first] = await readChain(RUN.entries.filter((_, i) => i !== 1));
    expect(first!.linked).toBe(false);
  });
});

group("the stored bytes cMCP hashed", () => {
  const H = "a".repeat(64);
  it("drops the top-level entry_hash member wherever it is", () => {
    expect(canonicalBody(`{"a":1,"entry_hash":"${H}","z":2}`)).toBe('{"a":1,"z":2}');
    expect(canonicalBody(`{"entry_hash":"${H}","z":2}`)).toBe('{"z":2}');
    expect(canonicalBody(`{"a":1,"entry_hash":"${H}"}`)).toBe('{"a":1}');
  });

  it("leaves a nested entry_hash, and the text inside a string, alone", () => {
    expect(canonicalBody(`{"d":{"entry_hash":"x"},"entry_hash":"${H}","s":"\\"entry_hash\\":\\"y\\""}`))
      .toBe('{"d":{"entry_hash":"x"},"s":"\\"entry_hash\\":\\"y\\""}');
  });

  it("refuses text that is not one object with exactly one entry_hash", () => {
    expect(canonicalBody(`{"a":1}`)).toBeNull();
    expect(canonicalBody(`{"entry_hash":"${H}","entry_hash":"${H}"}`)).toBeNull();
    expect(canonicalBody(`{"entry_hash":"${H}"} {}`)).toBeNull();
  });
});

group("the TRACE claim", () => {
  it("is signed by the key it names, checked here", async () => {
    expect(await claimSignature(RUN.claim)).toBe("valid");
    const edited = structuredClone(RUN.claim);
    edited.gateway.call_summary.tool_calls_denied = 0;
    expect(await claimSignature(edited)).toBe("invalid");
    expect(await claimSignature({ ...RUN.claim, cmcp_version: "1.0" })).toBe("unsupported");
  });

  it("agrees with the chain and with what cMCP stated in its signed blocks", async () => {
    const checks = claimChecks(RUN.claim, await readChain(RUN.entries), RUN.bundle.blocks);
    expect(checks.map((c) => [c.label, c.ok])).toEqual([
      ["audit chain", true], ["policy bundle", true], ["tool catalog", true], ["platform", true], ["calls", true],
    ]);
  });

  it("disagrees when the chain it signed is not the chain here", async () => {
    const shorter = RUN.entries.filter((e) => !e.includes('"entry_type":"session_end"'));
    const [chain] = claimChecks(RUN.claim, await readChain(shorter), RUN.bundle.blocks);
    expect(chain).toMatchObject({ label: "audit chain", ok: false });
  });
});

group("pairing entries with blocks", () => {
  it("pairs each audit tool call with the block that records it", async () => {
    const blocks = RUN.bundle.blocks;
    const digests = await Promise.all(blocks.map((b) => blockDigest(b)));
    const sessions = await readChain(RUN.entries);
    const pairs = pairEntries(sessions, digests, blocks);
    expect(pairs.size).toBe(2);
    for (const [entryHash, digest] of pairs) {
      const entry = sessions.flatMap((s) => s.entries).find((e) => e.value.entry_hash === entryHash)!.value;
      const block = blocks[digests.indexOf(digest)]!;
      expect([block.body.tool, block.body.decision]).toEqual([entry.tool_name, entry.policy_decision]);
    }
  });

  it("does not pair records that disagree on the decision or the policy", async () => {
    const blocks = structuredClone(RUN.bundle.blocks);
    const call = blocks.find((b) => b.kind === "tool_call" && b.body.tool === "weather.get")!;
    call.body.decision = "deny"; // the record of the call no longer agrees with the audit entry
    const digests = await Promise.all(blocks.map((b) => blockDigest(b)));
    const pairs = pairEntries(await readChain(RUN.entries), digests, blocks);
    expect(pairs.size).toBe(1);
    const other = structuredClone(RUN.bundle.blocks);
    other.find((b) => b.kind === "tool_call" && b.body.tool === "weather.get")!.body.rule = "another-policy";
    const otherDigests = await Promise.all(other.map((b) => blockDigest(b)));
    expect(pairEntries(await readChain(RUN.entries), otherDigests, other).size).toBe(1);
  });
});
