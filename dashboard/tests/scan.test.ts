import { describe as group, expect, it } from "vitest";
import type { Scan } from "../src/model";
import { agreement, disagree, findingWords, verdictWords } from "../src/scan";

const clean: Scan = { classification: "verified", codes: [], findings: [] };
const edited: Scan = { classification: "rejected", codes: ["signature_invalid"], findings: [
  { code: "signature_invalid", blocks: [6], edge: "cmcp", seq: 0, kind: "tool_call", digest: "sha256:" + "a".repeat(64) }] };

group("a run's scan, in words", () => {
  it("says first whether the run changed since it was recorded", () => {
    expect(verdictWords(clean)).toEqual({ title: "Nothing changed since it was recorded", tone: "good" });
    expect(verdictWords(edited).tone).toBe("bad");
    expect(verdictWords({ ...clean, classification: "truncated" }).tone).toBe("warn");
    expect(verdictWords(null).tone).toBe("bad");
  });
  it("says what is wrong and where", () => {
    expect(findingWords(edited.findings[0] as never)).toEqual({
      what: "does not match its signature: it was changed after it was signed", where: "cmcp #0 (tool_call)" });
    expect(findingWords({ code: "chain_gap", blocks: [], edge: "egress-proxy", missing: [[1, 1], [4, 6]] }).where)
      .toBe("egress-proxy: missing #1, #4 to #6");
    expect(findingWords({ code: "parent_missing", blocks: [9], edge: "wrapper", seq: 1, kind: "run_end",
                          missing: ["a", "b"] }).where).toBe("wrapper #1 (run_end): names 2 blocks not in the run");
    expect(findingWords({ code: "contract_signature_invalid", blocks: [] }).where).toBe("the contract");
  });
  it("the two verifiers agree only on the same verdict and the same findings", () => {
    expect(agreement(edited, { verifier: "python", result: structuredClone(edited) })).toBe("agree");
    expect(agreement(edited, { verifier: "python", result: clean })).toBe("disagree");
    expect(agreement(edited, { verifier: "python", error: "x" })).toBe("disagree");
    expect(agreement(null, { verifier: "python", result: clean })).toBe("unknown");
    const moved = { ...edited, findings: [{ ...edited.findings[0], blocks: [7] }] } as Scan;
    expect(agreement(edited, { verifier: "python", result: moved })).toBe("disagree");
  });
  it("the run list flags an ended run the two verifiers judge differently, not a live one", () => {
    const mine = { finished: true, verdict: { classification: "verified", codes: [] } };
    expect(disagree({ finished: true, scan: { classification: "verified", codes: [] } }, mine)).toBe(false);
    expect(disagree({ finished: true, scan: { classification: "rejected", codes: ["fork"] } }, mine)).toBe(true);
    expect(disagree({ finished: true, scan: { error: true } }, mine)).toBe(true);
    expect(disagree({ finished: false, scan: { classification: "rejected", codes: ["fork"] } }, mine)).toBe(false);
    expect(disagree({ finished: true }, mine)).toBe(false);
  });
});
