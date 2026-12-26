// Who started a run: its contract carries its requester's public key, and is
// signed with it. A key that is this machine's own was this user's; one they
// added to their trusted requesters, someone they trust; any other key, someone
// they have not trusted, as a run made up elsewhere would be.

import { jwkThumbprint } from "@agentrust-io/trust-record-verify";

/** What the service says (GET api/requesters). */
export interface Requesters {
  own: Record<string, unknown> | null;
  trusted: { key: Record<string, unknown>; name: string; added: number }[];
  available: boolean;
}

export interface Origin {
  kind: "you" | "trusted" | "untrusted" | "unknown";
  /** The trusted requester's name. */
  name?: string;
  /** The requester key's thumbprint, and the key (to trust it). */
  kid?: string;
  key?: Record<string, unknown>;
}

/** Who started the run under *contract*: "unknown" when its signature does not
 * hold (*signed* false), or it names no key. */
export async function originOf(contract: unknown, signed: boolean, known: Requesters | null): Promise<Origin> {
  const key = (contract as { requester?: { key?: Record<string, unknown> } } | null)?.requester?.key;
  if (!signed || !key) return { kind: "unknown" };
  let kid: string;
  try {
    kid = await jwkThumbprint(key);
  } catch {
    return { kind: "unknown" };
  }
  const same = async (k: Record<string, unknown> | null) => {
    try {
      return k !== null && (await jwkThumbprint(k)) === kid;
    } catch {
      return false;
    }
  };
  if (known && (await same(known.own))) return { kind: "you", kid, key };
  for (const r of known?.trusted ?? []) {
    if (await same(r.key)) return { kind: "trusted", name: r.name, kid, key };
  }
  return { kind: "untrusted", kid, key };
}

/** Who started it, in words. */
export function originWords(o: Origin): string {
  switch (o.kind) {
    case "you": return "Started by you: this machine's requester key signed its contract";
    case "trusted": return `Started by ${o.name}, a requester you trust`;
    case "untrusted": return "Started by a requester key you have not trusted: not shown to be yours";
    default: return "Who started it is not known: its contract's signature does not hold";
  }
}

export async function trustRequester(key: Record<string, unknown>, name: string): Promise<string | null> {
  try {
    const r = await fetch("api/requesters", { method: "POST", headers: { "content-type": "application/json" },
                                              body: JSON.stringify({ add: { key, name } }) });
    if (r.ok) return null;
    const got = (await r.json().catch(() => null)) as { error?: string } | null;
    return got?.error ?? `refused (HTTP ${r.status})`;
  } catch {
    return "the dashboard service could not be reached";
  }
}
