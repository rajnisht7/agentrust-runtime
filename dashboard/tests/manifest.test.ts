import { describe as group, expect, it } from "vitest";
import { anchorKeys, b64url, cbor, checkSignature, manifestView, preImage, readManifest, sigStructure1, Tagged } from "../src/manifest";
import type { Block } from "../src/model";
import fixtures from "./fixtures/manifests.json";

// Two real runs, one with a v0.2 COSE manifest and one with a v0.1 JSON one,
// each signed by the SDK and bound by cMCP; reference values from the SDK.
type Fixture = { manifest: string; trust_anchor: any; blocks: Block[]; claim: any; preimage?: string; payload?: any };
const F = fixtures as unknown as Record<"0.1" | "0.2", Fixture>;
const enc = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

group("reading the manifest", () => {
  it("reads a v0.2 COSE envelope's payload as the SDK does", () => {
    const read = readManifest(b64url(F["0.2"].manifest))!;
    expect(read.format).toBe("COSE_Sign1");
    expect(read.manifest).toEqual(F["0.2"].payload);
    expect(read.signed?.alg).toBe("Ed25519");
  });

  it("builds the v0.1 pre-image byte for byte as the SDK does", () => {
    const read = readManifest(b64url(F["0.1"].manifest))!;
    expect(read.format).toBe("json (v0.1 signature)");
    expect(enc(read.signed!.message)).toBe(F["0.1"].preimage);
  });

  it("leaves nulls and unsigned fields out of the pre-image, and HITL approvals empty", () => {
    const text = new TextDecoder().decode(preImage({ manifest_id: "m", extra: 1, intent: { a: null, b: 1 },
                                                     hitl_record: { required: true, approvals: [{ x: 1 }] } }));
    expect(text).toBe('{"hitl_record":{"approvals":[],"required":true},"intent":{"b":1},"manifest_id":"m"}');
  });

  it("encodes the COSE Sig_structure as CBOR", () => {
    const sig = sigStructure1(Uint8Array.of(0xa1, 0x01, 0x32), Uint8Array.of(0x7b, 0x7d));
    expect(cbor(sig)).toEqual(["Signature1", Uint8Array.of(0xa1, 0x01, 0x32), new Uint8Array(), Uint8Array.of(0x7b, 0x7d)]);
    const long = new Uint8Array(70000);
    expect((cbor(sigStructure1(new Uint8Array(300), long)) as Uint8Array[])[3]!.length).toBe(70000);
  });

  it("refuses CBOR it does not fully understand", () => {
    expect(() => cbor(Uint8Array.of(0x9f, 0xff))).toThrow(); // indefinite length
    expect(() => cbor(Uint8Array.of(0x01, 0x02))).toThrow(); // trailing bytes
    expect(() => cbor(Uint8Array.of(0xa2, 0x01, 0x01, 0x01, 0x02))).toThrow(); // repeated key
    expect(cbor(Uint8Array.of(0xd2, 0x80))).toEqual(new Tagged(18, []));
  });

  it("reads only COSE_Sign1 and COSE_Sign, and no signature whose header is marked critical", () => {
    const real = b64url(F["0.2"].manifest);
    expect(real[0]).toBe(0xd2); // tag 18
    expect(readManifest(Uint8Array.from([0xd1, ...real.subarray(1)]))).toBeNull(); // tag 17: COSE_Mac0
    const payload = new TextEncoder().encode("{}");
    const critical = Uint8Array.of(0xa3, 0x01, 0x32, 0x02, 0x81, 0x01, 0x04, 0x41, 0x00); // {1:-19, 2:[1], 4:h'00'}
    const bytes = Uint8Array.from([0xd2, 0x84, 0x49, ...critical, 0xa0, 0x42, ...payload, 0x40]);
    const read = readManifest(bytes)!;
    expect(read.format).toBe("COSE_Sign1");
    expect(read.signed).toBeNull();
  });

  it("does not read a several-signer envelope's signature", async () => {
    const payload = new TextEncoder().encode('{"manifest_id":"m"}');
    const bytes = Uint8Array.from([0xd8, 0x62, 0x84, 0x40, 0xa0, 0x58, payload.length, ...payload, 0x80]);
    const read = readManifest(bytes)!;
    expect(read.format).toBe("COSE_Sign (several signers)");
    expect((await checkSignature(read, [])).signature).toBe("not checked here");
  });
});

group("the signature", () => {
  it.each(["0.1", "0.2"] as const)("of the v%s manifest verifies by the kept trust anchor", async (v) => {
    const result = await checkSignature(readManifest(b64url(F[v].manifest))!, await anchorKeys(F[v].trust_anchor));
    expect(result.signature).toBe("valid");
  });

  it("fails for a changed payload, and for a key not in the anchor", async () => {
    const read = readManifest(b64url(F["0.2"].manifest))!;
    const keys = await anchorKeys(F["0.2"].trust_anchor);
    const changed = { ...read, signed: { ...read.signed!, message: sigStructure1(new Uint8Array(), new TextEncoder().encode("{}")) } };
    expect((await checkSignature(changed, keys)).signature).toBe("invalid");
    expect((await checkSignature(read, await anchorKeys(F["0.1"].trust_anchor))).signature).toBe("invalid");
    const v1 = readManifest(b64url(F["0.1"].manifest))!;
    v1.signed!.message = preImage({ ...v1.manifest, expires_at: "2199-01-01T00:00:00Z" });
    expect((await checkSignature(v1, await anchorKeys(F["0.1"].trust_anchor))).signature).toBe("invalid");
  });

  it("picks the key the signature names from several in the anchor", async () => {
    const anchor = { keys: [...structuredClone(F["0.1"].trust_anchor).keys, ...structuredClone(F["0.2"].trust_anchor).keys] };
    const result = await checkSignature(readManifest(b64url(F["0.2"].manifest))!, await anchorKeys(anchor));
    expect(result.signature).toBe("valid");
  });

  it("names ML-DSA-65 as not checked here, never as valid", async () => {
    const read = readManifest(b64url(F["0.2"].manifest))!;
    const keys = await anchorKeys(F["0.2"].trust_anchor);
    expect((await checkSignature({ ...read, signed: { ...read.signed!, alg: "ML-DSA-65" } }, keys)).signature).toBe("not checked here");
  });
});

group("what the page may show", () => {
  it.each(["0.1", "0.2"] as const)("shows the v%s manifest, with every check agreeing", async (v) => {
    const view = await manifestView(F[v].manifest, F[v].trust_anchor, F[v].blocks, F[v].claim);
    expect(view.matches).toBe(true);
    expect(view.signature).toBe("valid");
    expect(view.checks.map((c) => [c.label, c.ok])).toEqual([
      ["issuer", true], ["policy bundle", true], ["tool catalog", true], ["in force", true], ["TRACE claim", true],
    ]);
  });

  it("shows nothing when the kept bytes are not the manifest cMCP stated", async () => {
    const view = await manifestView(F["0.1"].manifest, F["0.1"].trust_anchor, F["0.2"].blocks, F["0.2"].claim);
    expect(view).toMatchObject({ matches: false, read: null, signature: null, checks: [] });
    expect((await manifestView(null, null, F["0.2"].blocks, null)).kept).toBeNull();
  });

  it("finds a key that may not sign for the manifest's issuer", async () => {
    const anchor = structuredClone(F["0.2"].trust_anchor);
    anchor.keys[0].issuers = ["spiffe://elsewhere.example/ca"];
    const view = await manifestView(F["0.2"].manifest, anchor, F["0.2"].blocks, F["0.2"].claim);
    expect(view.checks.find((c) => c.label === "issuer")?.ok).toBe(false);
  });

  it("finds a claim that binds another manifest, and a run outside the manifest's dates", async () => {
    const claim = structuredClone(F["0.2"].claim);
    claim.gateway.agent_identity.manifest_id = "another";
    const blocks = structuredClone(F["0.2"].blocks);
    blocks.find((b) => b.kind === "run_start")!.t.observed_at = Date.parse("2026-01-01T00:00:00Z");
    const view = await manifestView(F["0.2"].manifest, F["0.2"].trust_anchor, blocks, claim);
    expect(view.checks.filter((c) => !c.ok).map((c) => c.label)).toEqual(["in force", "TRACE claim"]);
  });

  it.each(["policy_bundle_hash", "tool_catalog_hash"])("finds a claim whose %s is not the manifest's", async (field) => {
    const claim = structuredClone(F["0.2"].claim);
    claim.gateway.agent_identity[field] = "sha256:" + "0".repeat(64);
    const view = await manifestView(F["0.2"].manifest, F["0.2"].trust_anchor, F["0.2"].blocks, claim);
    expect(view.checks.find((c) => c.label === "TRACE claim")?.ok).toBe(false);
  });
});

group("the claim's agent identity", () => {
  it("states the manifest cMCP bound, as the claim has it", async () => {
    const { claimFacts } = await import("../src/audit");
    const lines = claimFacts(F["0.2"].claim).find((s) => s.title === "Agent identity")!.lines;
    const a = F["0.2"].claim.gateway.agent_identity;
    expect(lines.find((l) => l.label === "manifest")!.value).toBe(`${a.manifest_id}, agent ${a.agent_id}`);
    expect(a.subject_source).toBe("manifest-dev");
    expect(lines.find((l) => l.label === "subject")!.value).toBe(
      `${a.authenticated_subject} (from manifest-dev: dev mode copied it from the manifest; the agent was not authenticated)`);
  });
});
