// A run's TPM attestation (trace-spec docs/rfcs/tpm-attestation.md), as this
// page checked it, said plainly.

import type { AttestationResult } from "@agentrust-io/trust-record-verify";

import type { Requesters } from "./origin";
import type { Approver } from "./passkeys";

const CODE_WORDS: Record<string, string> = {
  schema_invalid: "the attestation is not one this page can read",
  ek_chain_invalid: "the TPM's certificate does not chain to a TPM maker's root",
  ak_invalid: "the attestation key is not one that stays in the TPM",
  enrollment_signature_invalid: "the enrollment's signature does not hold",
  quote_signature_invalid: "the quote is not the TPM's",
  quote_not_for_run: "the quote is over another run's contract",
  pcrs_invalid: "the boot state given is not the one quoted",
};

export interface TpmWords {
  state: "attested" | "failed";
  headline: string;
  /** Who enrolled it, and what to know (boot state changed). */
  detail: string;
}

/** Whether a key (a JWK) is one of *approvers*' (your passkeys). */
function yours(key: unknown, approvers: readonly Approver[]): boolean {
  if (typeof key !== "object" || key === null) return false;
  const k = key as Record<string, unknown>;
  return approvers.some((a) => Object.keys(a.key).length === Object.keys(k).length
    && Object.entries(a.key).every(([name, value]) => k[name] === value));
}

/** Which of your requester keys (this machine's, or a machine you trust) an Ed25519 key is. */
function machine(key: unknown, requesters: Requesters | null): string {
  const x = (key as { x?: unknown } | null)?.x;
  const same = (k: Record<string, unknown> | null | undefined) => !!k && k.kty === "OKP" && k.x === x;
  if (typeof x !== "string" || requesters === null) return "enrolled by another machine";
  if (same(requesters.own)) return "enrolled by this machine (your requester key)";
  const trusted = requesters.trusted.find((r) => same(r.key));
  return trusted ? `enrolled by ${trusted.name}, a machine you trust`
    : "enrolled by another machine you have not trusted";
}

/** The banner's words for a run's TPM result; null when the run has none. */
export function tpmWords(result: AttestationResult | null, approvers: readonly Approver[],
                         requesters: Requesters | null = null): TpmWords | null {
  if (result === null) return null;
  if (result.classification === "rejected") {
    const failed = result.codes.filter((c) => c in CODE_WORDS).map((c) => CODE_WORDS[c]);
    return { state: "failed", headline: "TPM attestation failed",
             detail: failed.join("; ") || result.codes.join(", ") };
  }
  const by = result.enrolled_by;
  const who = by?.kind === "passkey"
    ? (yours(by.key, approvers) ? "enrolled with your passkey" : "enrolled with a passkey that is not one of yours")
    : by?.kind === "machine" ? machine(by.key, requesters)
    : "its enrollment was not signed by anyone";
  const changed = result.boot_state_changed ? "; the boot state changed since it was enrolled" : "";
  return { state: "attested", headline: "Hardware-attested: this machine's TPM quoted the run's contract",
           detail: who + changed };
}
