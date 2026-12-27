// Your passkeys: each answer you give is signed with one, on this device
// (docs/rfcs/signed-answers.md in trace-spec). Set up here; the service keeps
// only their public keys (approvers.json), which each run then pins.

import { answerChallenge, answerStatement, decodeBase64url, encodeBase64url } from "@agentrust-io/trust-record-verify";

/** *value* decoded from base64url, or empty bytes for something that is not. */
function decodeBase64urlSafe(value: string): Uint8Array {
  return decodeBase64url(value) ?? new Uint8Array();
}
const encodeBase64urlSafe = encodeBase64url;

/** The relying party a passkey belongs to: the dashboard's host (never an IP). */
export const RP_ID = "localhost";

export interface Approver {
  credential: string;
  key: Record<string, string>;
  rp_id: string;
  name?: string;
}

/** A passkey signature, as the service and the gateway take it. */
export interface PasskeySignature {
  credential: string;
  authenticator_data: string;
  client_data: string;
  signature: string;
}

/** Why passkeys cannot be used on this page, or null when they can. */
export function passkeysUnavailable(): string | null {
  if (typeof window === "undefined" || !window.PublicKeyCredential) {
    return "this browser has no passkeys (WebAuthn)";
  }
  if (location.hostname !== RP_ID) {
    return `passkeys work on http://${RP_ID}:${location.port}, not on ${location.hostname}`;
  }
  return null;
}

/** The page's own address on localhost: where passkeys work. */
export function localhostAddress(): string {
  return `${location.protocol}//${RP_ID}${location.port ? `:${location.port}` : ""}${location.pathname}${location.hash}`;
}

/** Your passkeys; null when this dashboard keeps none (or could not be asked). */
export async function listPasskeys(): Promise<Approver[] | null> {
  try {
    const r = await fetch("api/approvers", { cache: "no-store" });
    if (!r.ok) return null;
    const got = (await r.json()) as { approvers?: Approver[]; available?: boolean };
    return got.available === false ? null : got.approvers ?? [];
  } catch {
    return null;
  }
}

async function postPasskeys(body: unknown): Promise<string | null> {
  try {
    const r = await fetch("api/approvers", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    if (r.ok) return null;
    return ((await r.json().catch(() => null)) as { error?: string } | null)?.error ?? `HTTP ${r.status}`;
  } catch {
    return "the dashboard service could not be reached";
  }
}

/** A credential's public key (SPKI, as the browser gives it) as a JWK of only
 * the members a contract pins. */
async function publicJwk(spki: ArrayBuffer, algorithm: number): Promise<Record<string, string>> {
  const params: Record<number, AlgorithmIdentifier | EcKeyImportParams | RsaHashedImportParams> = {
    [-7]: { name: "ECDSA", namedCurve: "P-256" },
    [-8]: { name: "Ed25519" },
    [-257]: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
  };
  const how = params[algorithm];
  if (!how) throw new Error(`a passkey of algorithm ${algorithm} is not one a contract can pin`);
  const key = await crypto.subtle.importKey("spki", spki, how, true, ["verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (jwk.kty === "EC") return { kty: "EC", crv: "P-256", x: jwk.x as string, y: jwk.y as string };
  if (jwk.kty === "OKP") return { kty: "OKP", crv: "Ed25519", x: jwk.x as string };
  return { kty: "RSA", n: jwk.n as string, e: jwk.e as string };
}

/** Set up a passkey on this device (it asks you to unlock it) and keep its
 * public key. Returns an error, or null. */
export async function setUpPasskey(name: string, known: readonly Approver[]): Promise<string | null> {
  const why = passkeysUnavailable();
  if (why) return why;
  try {
    const made = (await navigator.credentials.create({
      publicKey: {
        rp: { id: RP_ID, name: "AgenTrust" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: name || "you", displayName: name || "You" },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 },
                           { type: "public-key", alg: -257 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        excludeCredentials: known.map((a) => ({ type: "public-key" as const,
                                                id: decodeBase64urlSafe(a.credential) as BufferSource })),
        attestation: "none",
        timeout: 120_000,
      },
    })) as PublicKeyCredential | null;
    if (!made) return "no passkey was made";
    const response = made.response as AuthenticatorAttestationResponse;
    const spki = response.getPublicKey();
    if (!spki) return "the browser did not give the passkey's public key";
    const key = await publicJwk(spki, response.getPublicKeyAlgorithm());
    return await postPasskeys({ add: { credential: encodeBase64urlSafe(new Uint8Array(made.rawId)), key,
                                       ...(name ? { name } : {}) } });
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

export async function removePasskey(credential: string): Promise<string | null> {
  return postPasskeys({ remove: credential });
}

/** The answer block's members a person signs (as the gateway records them). */
export type AnswerMembers = Record<string, unknown>;

/** Sign an answer of *kind* (approval, path_choice) with one of *approvers*:
 * the statement of the block the gateway will make, over *run_id* and *members*.
 * Returns the signature, or throws (cancelled, no such passkey here). */
export async function signAnswer(kind: "approval" | "path_choice" | "authority" | "held" | "rule" | "input" | "stop" | "rerun" | "secret",
                                 runId: string,
                                 members: AnswerMembers,
                                 approvers: readonly Approver[]): Promise<PasskeySignature> {
  const challenge = await answerChallenge(answerStatement({ run_id: runId, kind, body: members }));
  return signChallenge(challenge, approvers);
}

/** Sign *challenge* (base64url) with one of *approvers*: a WebAuthn assertion,
 * the person verified. Throws when cancelled or no such passkey is here. */
export async function signChallenge(challenge: string, approvers: readonly Approver[]): Promise<PasskeySignature> {
  const why = passkeysUnavailable();
  if (why) throw new Error(why);
  const got = (await navigator.credentials.get({
    publicKey: {
      challenge: decodeBase64urlSafe(challenge) as BufferSource,
      rpId: RP_ID,
      allowCredentials: approvers.map((a) => ({ type: "public-key" as const,
                                                id: decodeBase64urlSafe(a.credential) as BufferSource })),
      userVerification: "required",
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;
  if (!got) throw new Error("no passkey signed");
  const response = got.response as AuthenticatorAssertionResponse;
  return {
    credential: encodeBase64urlSafe(new Uint8Array(got.rawId)),
    authenticator_data: encodeBase64urlSafe(new Uint8Array(response.authenticatorData)),
    client_data: encodeBase64urlSafe(new Uint8Array(response.clientDataJSON)),
    signature: encodeBase64urlSafe(new Uint8Array(response.signature)),
  };
}
