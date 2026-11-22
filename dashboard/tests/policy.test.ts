import { describe as group, expect, it } from "vitest";
import type { Block } from "../src/model";
import { bundleHash, policiesFor, policiesOf, policyView, statedBundles } from "../src/policy";
import bundles from "./fixtures/policy-bundles.json";
import numbering from "./fixtures/policy-numbering.json";

// Hashes and numbering computed by cMCP's own code (bundle_hash_of_files,
// parse_policy_annotations, and cedarpy's decisions), so the page must agree.
const B = bundles as Record<string, { files: Record<string, string>; hash: string }>;
const N = numbering as { files: Record<string, string>; annotations: Record<string, { id?: string }>;
                         decided: Record<string, string[]> };

const beat = (seq: number, bundle?: string) =>
  ({ edge: "cmcp", seq, kind: "heartbeat", prev: null, parents: [], t: { observed_at: seq },
     body: { peers: {}, ...(bundle ? { ext: { policy_bundle: bundle } } : {}) } }) as unknown as Block;

group("the bundle hash, as cMCP computes it", () => {
  it.each(Object.keys(B))("agrees with cMCP on %s", async (name) => {
    expect(await bundleHash(B[name]!.files)).toBe(B[name]!.hash);
  });

  it("changes when any policy text changes", async () => {
    const files = { ...B.weather!.files, "allow.cedar": B.weather!.files["allow.cedar"] + "\n// edited" };
    expect(await bundleHash(files)).not.toBe(B.weather!.hash);
  });

  it("is null for files that are not a bundle", async () => {
    expect(await bundleHash({ "allow.cedar": "permit (principal, action, resource);" })).toBeNull();
    expect(await bundleHash({ ...B.weather!.files, "manifest.json": "not json" })).toBeNull();
  });
});

group("policy numbering, as cMCP and Cedar number them", () => {
  it("numbers statements as cMCP's parser does, skipping commented-out ones", () => {
    const policies = policiesOf(N.files);
    expect(policies.map((p) => p.position)).toEqual(["policy0", "policy1", "policy2"]);
    for (const [position, annotations] of Object.entries(N.annotations)) {
      expect(policies.find((p) => p.position === position)?.id).toBe(annotations.id ?? null);
    }
    expect(policies[1]).toMatchObject({ id: null, effect: "permit" });
    expect(policies[2]?.source).toBe('@id("no-wipe")\nforbid (principal, action == Action::"Wipe", resource);');
  });

  it("finds the policies a recorded rule names, by @id or by position", () => {
    const policies = policiesOf(N.files);
    // cMCP records Cedar's deciding policies by @id, else by position, sorted.
    expect(policiesFor("lookup-permitted+policy1", policies).map((p) => p?.position)).toEqual(["policy0", "policy1"]);
    expect(policiesFor("no-wipe", policies).map((p) => p?.position)).toEqual(N.decided.wipe);
    expect(policiesFor("policy0", policies)).toEqual([null]); // policy0 has an @id: a rule never names it so
    expect(policiesFor("unknown", policies)).toEqual([null]);
  });
});

group("what the page may show", () => {
  it("shows the text only when the kept copy matches a bundle cMCP stated", async () => {
    const view = await policyView(B.weather!.files, [beat(0, B.weather!.hash), beat(5, B.weather!.hash)]);
    expect(view).toMatchObject({ stated: [B.weather!.hash], kept: B.weather!.hash, matches: true });
    expect(view.policies.map((p) => p.id)).toEqual(["weather-permitted"]);
  });

  it("shows no text when the copy matches nothing cMCP stated", async () => {
    const view = await policyView(B.demo10!.files, [beat(0, B.weather!.hash)]);
    expect(view.matches).toBe(false);
    expect(view.policies).toEqual([]);
  });

  it("shows no text when cMCP stated no bundle, or no copy was kept", async () => {
    expect((await policyView(B.weather!.files, [beat(0)])).matches).toBe(false);
    expect(await policyView({}, [beat(0, B.weather!.hash)])).toMatchObject({ kept: null, matches: false });
  });

  it("lists every bundle cMCP stated, in order, once each (a reload shows as two)", () => {
    expect(statedBundles([beat(2, "sha256:b"), beat(0, "sha256:a"), beat(1, "sha256:a"), beat(3)]))
      .toEqual(["sha256:a", "sha256:b"]);
  });
});
