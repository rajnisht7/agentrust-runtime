import type { AttestationResult } from "@agentrust-io/trust-record-verify";
// A run's scan, in words: whether it changed since it was recorded and, if so,
// where. The page scans each run with the TypeScript verifier; the service
// scans it with the Python one. The two are separate implementations of the
// same rules (trace-spec, held to identical results on every vector): any
// difference between them is reported as an alarm of its own.

import type { Scan } from "./model";

/** The service's scan of a run (GET api/runs/<name>/scan). */
export interface ServiceScan {
  verifier: "python";
  result?: Scan;
  error?: string;
  /** The run's TPM quote checked by the service, when the run has one. */
  attestation?: AttestationResult | { error: string };
}

/** Whether the two scans of a run agree: the same verdict and the same findings. */
export function agreement(here: Scan | null, service: ServiceScan | null): "agree" | "disagree" | "unknown" {
  if (here === null || service === null) return "unknown";
  if (!service.result) return "disagree";  // the service could not read what this page did
  return sameJson(here, service.result) ? "agree" : "disagree";
}

function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => sameJson(x, b[i]));
  }
  if (a && b && typeof a === "object" && typeof b === "object") {
    const ka = Object.keys(a as object).sort();
    const kb = Object.keys(b as object).sort();
    return sameJson(ka, kb) && ka.every((k) => sameJson((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
  }
  return false;
}

/** The verdict, as one line a person reads first. */
export function verdictWords(scan: Scan | null): { title: string; tone: "good" | "warn" | "bad" } {
  if (scan === null) return { title: "This run could not be scanned", tone: "bad" };
  if (scan.classification === "verified") return { title: "Nothing changed since it was recorded", tone: "good" };
  if (scan.classification === "truncated") {
    return { title: "No change found, but the run has no end yet: what is there is genuine", tone: "warn" };
  }
  return { title: "Changed after it was recorded", tone: "bad" };
}

/** What a failure means, said plainly (one per trace-spec code). */
const MEANS: Record<string, string> = {
  schema_invalid: "is not a well-formed block",
  key_not_pinned: "was signed by a key the contract does not give that edge: that edge did not write it",
  signature_invalid: "does not match its signature: it was changed after it was signed",
  provenance_path_invalid: "names a part of itself that is not there",
  duplicate_block: "appears twice",
  run_start_invalid: "the run's start is missing, doubled, or not where it belongs",
  run_id_mismatch: "says it belongs to another run",
  fork: "two different blocks claim the same place in their edge's chain",
  chain_gap: "blocks are missing from this edge's chain",
  chain_link_broken: "does not follow the block before it in its chain",
  parent_missing: "names blocks that are not in the run: they were taken out",
  heartbeat_peer_unknown: "names a block of another edge that is not in the run",
  block_after_end: "comes after the run's end",
  contract_schema_invalid: "the contract is not well-formed",
  contract_signature_invalid: "the contract does not match its signature: it was changed after it was signed",
  requester_not_trusted: "the contract was signed by a requester key that is not trusted",
  contract_not_bound: "the run's start names another contract than this one",
  manifest_mismatch: "the run's start names another manifest than the contract",
};

/** A finding in words: what is wrong, and where. */
export function findingWords(f: { code: string; blocks: readonly number[]; edge?: string; seq?: number; kind?: string;
                                  missing?: readonly unknown[]; peer?: string }): { what: string; where: string } {
  const what = MEANS[f.code] ?? f.code;
  if (f.code === "chain_gap") {
    const ranges = (f.missing ?? []) as readonly (readonly [number, number])[];
    const said = ranges.map(([a, b]) => (a === b ? `#${a}` : `#${a} to #${b}`)).join(", ");
    return { what, where: `${f.edge ?? "an edge"}: missing ${said}` };
  }
  if (f.edge === undefined && f.blocks.length === 0) return { what, where: "the contract" };
  const place = `${f.edge ?? "a block"}${f.seq !== undefined ? ` #${f.seq}` : ""}${f.kind ? ` (${f.kind})` : ""}`;
  if (f.code === "parent_missing") {
    const n = (f.missing ?? []).length;
    return { what, where: `${place}: names ${n} block${n === 1 ? "" : "s"} not in the run` };
  }
  if (f.code === "heartbeat_peer_unknown" && f.peer) return { what, where: `${place}: about ${f.peer}` };
  if (f.code === "fork") return { what, where: `${place}: ${f.blocks.length} versions` };
  return { what, where: place };
}

/** Whether this browser's verdict on an ended run and the service's differ: two
 * separate verifiers of the same rules, which should never. A live run changes
 * between the two looks, so it is compared only once it has ended. */
export function disagree(
  summary: { finished: boolean; scan?: { classification: string; codes: readonly string[] } | { error: true } },
  checked: { finished: boolean; verdict: { classification: string; codes: readonly string[] } | null } | undefined,
): boolean {
  if (!summary.finished || !checked?.finished || !checked.verdict || !summary.scan) return false;
  if ("error" in summary.scan) return true;
  return summary.scan.classification !== checked.verdict.classification
    || summary.scan.codes.join(" ") !== [...checked.verdict.codes].join(" ");
}
