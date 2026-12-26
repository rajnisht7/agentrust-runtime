import { blockDigest, guardRecordDigest } from "@agentrust-io/trust-record-verify";
import { describe as group, expect, it } from "vitest";
import { canonicalBody, claimChecks, claimFacts, claimSignature, guardLines, guardMark, pairEntries, readChain,
         readStops } from "../src/audit";
import type { Block } from "../src/model";
import { clock } from "../src/time";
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

  it("says how many calls each side counts, in words", async () => {
    const sessions = await readChain(RUN.entries);
    const of = (claim: any) => claimChecks(claim, sessions, RUN.bundle.blocks).find((c) => c.label === "calls");
    const one = RUN.bundle.blocks.filter((b) => b.kind === "tool_call").slice(0, 1);
    const said = claimChecks({ ...RUN.claim, gateway: { ...RUN.claim.gateway,
      call_summary: { tool_calls_total: 1, tool_calls_allowed: 1 } } }, sessions, one).find((c) => c.label === "calls");
    expect(said?.detail).toMatch(/^claim: 1 call, 1 allowed; signed blocks: 1 call, /);
    // A claim with no call summary says so, not "undefined calls".
    const none = of({ ...RUN.claim, gateway: { ...RUN.claim.gateway, call_summary: undefined } });
    expect(none).toMatchObject({ ok: false });
    expect(none?.detail).toMatch(/^claim: states no call count; signed blocks: \d+ calls?, /);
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

group("what the claim states", () => {
  const facts = (claim: any) => Object.fromEntries(claimFacts(claim).flatMap((s) => s.lines.map((l) => [`${s.title}/${l.label}`, l.value])));

  it("reads a real claim as cMCP wrote it", () => {
    const f = facts(RUN.claim);
    expect(f["Calls/counts"]).toBe("2 total: 1 allowed, 1 denied, 0 faulted");
    expect(f["Calls/tools"]).toBe(RUN.claim.gateway.call_summary.tools_invoked.join(", "));
    expect(f["Calls/call 1"]).toMatch(/^weather\.get: allow, data class /);
    expect(f["Calls/call 2"]).toMatch(/^admin\.delete: deny, data class /);
    expect(f["Calls/transcript hash"]).toMatch(/\(the audit chain's tip\)$/);
    expect(f["Calls/repeated calls"]).toMatch(/^0 flagged/);
    expect(f["Data/data class"]).toBe("public (the most sensitive data the session touched)");
    expect(f["Data/crossings"]).toMatch(/^none/);
    expect(f["Protection/platform"]).toBe("software-only, firmware software-only-dev-mode");
    expect(f["Protection/attestation"]).toMatch(/not stale/);
    expect(f["Protection/evidence"]).toBe("none carried");
    expect(f["Protection/kill switch"]).toBe("not enabled on this gateway");
    expect(f["The claim/claim number"]).toBe("1 from this cMCP start; no claim before it");
    expect(f["The claim/appraisal"]).toBe("none: no verifier appraised this gateway's evidence");
    expect(f["The claim/left out"]).toBe("model, build_provenance: not observed by this gateway, so not claimed");
    expect(f["Catalog/drift"]).toBe("none detected");
    expect(f["Agent identity/manifest"]).toBe("none bound");
    expect(f["The claim/signed at"]).toBe(clock(RUN.claim.trace.iat * 1000));
  });

  it("states a tripped kill switch, drift, exceptions, crossings and a stale attestation", () => {
    const c = structuredClone(RUN.claim);
    c.gateway.kill_switch = { enabled: true, window_seconds: 60, deny_rate_threshold: 0.5, min_calls: 4, trigger: "deny_rate" };
    c.gateway.kill_switch_triggered = true;
    c.gateway.catalog.drift_detected = true;
    c.gateway.catalog_exceptions = [{ tool_name: "x.y", reason: "trial", authorized_by: "ops", added_at: "2026-11-01" }];
    c.gateway.call_summary.call_graph_summary.cross_boundary_events =
      [{ from_domain: "pii", to_domain: "internal", call_id: "c", tool_name: "mail.send", sequence_number: 3 }];
    c.gateway.attestation_stale = true;
    c.gateway.prev_claim_hash = "sha256:" + "9".repeat(64);
    c.gateway.transcript_entries = [];
    c.trace.tool_transcript.hash = "sha256:" + "1".repeat(64);
    const f = facts(c);
    expect(f["Protection/kill switch"]).toBe("armed: trips at a deny rate of 0.5 over 60 s, after 4 calls; TRIPPED (deny rate crossed)");
    expect(f["Catalog/drift"]).toMatch(/^DETECTED/);
    expect(f["Catalog/exceptions"]).toBe("x.y: trial, by ops at 2026-11-01");
    expect(f["Data/crossings"]).toBe("mail.send (call 3): pii → internal");
    expect(f["Protection/attestation"]).toMatch(/STALE/);
    expect(f["The claim/claim number"]).toMatch(/links to the claim before it, sha256:9{64}$/);
    expect(f["Calls/transcript hash"]).toBe("sha256:" + "1".repeat(64));
    expect(f["Calls/call 1"]).toBeUndefined();
    delete c.gateway.kill_switch;
    expect(facts(c)["Protection/kill switch"]).toBe("not enabled on this gateway; yet the claim says it tripped");
  });
});

group("Commit Guard receipts", () => {
  const receipt = (type: string, linked: string) => ({ evidence_type: type, issuer: "http://pay/mcp", linked_call_id: linked,
                                                       issuer_key_id: "k", evidence_hash: "sha256:00", signature: "s" });
  const entry = (value: Record<string, unknown>) => ({ raw: "", value, hashOk: true });

  it("marks a call done, replayed (a receipt linked to another call) or refused", () => {
    expect(guardMark({ call_id: "c1", external_execution_evidence: receipt("commit-guard/effect", "c1") }))
      .toEqual({ kind: "done", issuer: "http://pay/mcp" });
    expect(guardMark({ call_id: "c2", external_execution_evidence: receipt("commit-guard/effect", "c1") })?.kind)
      .toBe("replayed");
    expect(guardMark({ call_id: "c3", external_execution_evidence: receipt("commit-guard/refusal", "c3") })?.kind)
      .toBe("refused");
    expect(guardMark({ call_id: "c4", external_execution_evidence: receipt("other/thing", "c4") })).toBeNull();
    expect(guardMark({ call_id: "c5" })).toBeNull();
  });

  it("checks a stop receipt against its record's digest", async () => {
    const record = { kind: "stop", run: "r", seq: 3, prev: "sha256:" + "1".repeat(64), at: 5, effects: 2, last: null };
    const good = { evidence_type: "commit-guard/stop", evidence_hash: await guardRecordDigest(record) };
    expect(await readStops([{ service: "s", receipt: good, record }])).toEqual([{ service: "s", matches: true, effects: 2 }]);
    expect(await readStops([{ service: "s", receipt: good, record: { ...record, effects: 1 } }]))
      .toEqual([{ service: "s", matches: false }]);
    expect(await readStops([{ service: "s", receipt: { ...good, evidence_type: "commit-guard/effect" }, record }]))
      .toEqual([{ service: "s", matches: false }]);
    expect(await readStops([{ service: "s", why: "HTTPStatusError" }])).toEqual([{ service: "s", why: "HTTPStatusError" }]);
    expect(await readStops([{ receipt: good, record }, "x", null])).toEqual([]);
    expect(await readStops(undefined)).toEqual([]);
  });

  it("says nothing for a run with no guarded service, and counts the rest", () => {
    const plain = [{ id: "s", entries: [entry({ entry_type: "tool_call", call_id: "c" })], linked: true, closed: true }];
    expect(guardLines(plain, [])).toEqual([]);
    const sessions = [{ id: "s", linked: true, closed: true, entries: [
      entry({ entry_type: "tool_call", call_id: "c1", external_execution_evidence: receipt("commit-guard/effect", "c1") }),
      entry({ entry_type: "tool_call", call_id: "c2", external_execution_evidence: receipt("commit-guard/effect", "c1") }),
      entry({ entry_type: "tool_call", call_id: "c3", external_execution_evidence: receipt("commit-guard/refusal", "c3") }),
    ] }];
    const lines = guardLines(sessions, [{ service: "a", matches: true, effects: 1 }, { service: "b", why: "" },
                                        { service: "c", matches: false }]);
    expect(lines.map((l) => l.label)).toEqual(["receipts", "signatures", "stop", "stop", "stop"]);
    expect(lines[0]?.value).toBe("3 calls with a service's receipt: 1 done, 1 replayed (a retry given the first call's receipt), 1 refused");
    expect(lines[1]?.source).toBeNull(); // the signatures are not checked here
    expect(lines[2]?.value).toMatch(/^confirmed at a: 1 action committed before it/);
    expect(lines[3]?.value).toMatch(/^NOT confirmed at b \(no answer\)/);
    expect(lines[4]?.value).toMatch(/not a stop receipt for its record: not established$/);
  });
});
