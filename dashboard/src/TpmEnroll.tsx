import { useEffect, useRef, useState } from "react";
import { answerChallenge } from "@agentrust-io/trust-record-verify";

import { listPasskeys, signChallenge } from "./passkeys";

/**
 * An enrollment of this machine's TPM waiting for your passkey (`agentrust tpm
 * enroll`): its statement signed here, and sent to the service, which checks
 * the signature before it keeps it (trace-spec docs/rfcs/tpm-attestation.md).
 */
export function TpmEnroll() {
  const [pending, setPending] = useState<Record<string, unknown> | null>(null);
  const [state, setState] = useState<"idle" | "signing" | "done">("idle");
  const [problem, setProblem] = useState<string | null>(null);
  const seen = useRef(JSON.stringify(null));
  useEffect(() => {
    let current = true;
    const look = () => void fetch("api/tpm", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() as Promise<{ pending: Record<string, unknown> | null }> : null))
      // Set only when it changed: an update that changes nothing is not made.
      .then((got) => {
        if (!current || !got) return;
        const text = JSON.stringify(got.pending);
        if (text !== seen.current) {
          seen.current = text;
          setPending(got.pending);
        }
      })
      .catch(() => undefined);
    // On opening (`agentrust tpm enroll` opens the page), and on coming back to it.
    look();
    const back = () => { if (document.visibilityState === "visible") look(); };
    document.addEventListener("visibilitychange", back);
    return () => { current = false; document.removeEventListener("visibilitychange", back); };
  }, []);
  if (state === "done") {
    return (
      <p className="border-b border-emerald-300 bg-emerald-50 px-3 py-2 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
         data-testid="tpm-enrolled">This machine's TPM is enrolled: each run from now on is quoted by it.</p>
    );
  }
  if (!pending) return null;
  const sign = async () => {
    setState("signing");
    setProblem(null);
    try {
      const approvers = (await listPasskeys()) ?? [];
      if (!approvers.length) throw new Error("set up a passkey first");
      const signed = await signChallenge(await answerChallenge(pending), approvers);
      const sent = await fetch("api/tpm", { method: "POST", headers: { "content-type": "application/json" },
                                            body: JSON.stringify(signed) });
      const said = await sent.json().catch(() => ({})) as { error?: string };
      if (!sent.ok) throw new Error(said.error ?? `the dashboard answered ${sent.status}`);
      setState("done");
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e));
      setState("idle");
    }
  };
  return (
    <div className="border-b border-sky-300 bg-sky-50 px-3 py-2 text-xs text-sky-950 dark:border-sky-800 dark:bg-sky-950 dark:text-sky-100"
         role="region" aria-label="TPM enrollment" data-testid="tpm-pending">
      <p className="font-semibold">Confirm this machine's TPM enrollment</p>
      <p className="mt-1">Its attestation key was made in the TPM and checked there. Signing with your passkey
        says you saw it happen on this machine; each run will then show it was quoted by this TPM.</p>
      <button type="button" data-testid="tpm-sign" disabled={state === "signing"} onClick={() => void sign()}
              className="mt-1 rounded border border-sky-400 px-2 py-0.5 font-medium hover:bg-sky-100 disabled:opacity-60 dark:hover:bg-sky-900">
        {state === "signing" ? "Waiting for your passkey…" : "Sign with your passkey"}</button>
      {problem && <p className="mt-1 text-red-700 dark:text-red-400" role="alert">{problem}</p>}
    </div>
  );
}
