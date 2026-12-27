// A run's scan report: whether anything in it changed since it was recorded, and
// where, by two separate verifiers (this page's TypeScript, the service's
// Python), with the content kept beside it checked against its commitments.

import { useCallback, useEffect, useState } from "react";
import { checkRun, scanContractedRun, verifyAttestation, type AttestationResult, type RunInLedger } from "@agentrust-io/trust-record-verify";
import { TPM_ROOTS } from "./roots";
import { examineLedger, hostOf, keptHere, ledgerWords, type LedgerView, type ServedLedger, type Stamp } from "./ledger";
import { originWords, type Origin } from "./origin";
import type { Scan } from "./model";
import { agreement, findingWords, verdictWords, type ServiceScan } from "./scan";

const TONE = {
  good: "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-200",
  warn: "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200",
  bad: "border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950 dark:text-red-200",
};

export function ScanReport({ run, scan, served, kept, digests, onOpenStep, onClose, origin = null }: {
  run: string;
  /** Who started it (its requester key, against this user's own and trusted ones). */
  origin?: Origin | null;
  /** This page's scan of the run as it shows it (TypeScript). */
  scan: Scan | null;
  served: boolean;
  /** Kept content checked against its commitments: how many matched, how many did not; null if none. */
  kept: { matched: number; rejected: number } | null;
  /** The digests of the blocks this page shows, to open a finding's step. */
  digests: readonly string[];
  onOpenStep: (digest: string) => void;
  onClose: () => void;
}) {
  const [here, setHere] = useState<Scan | null>(scan);
  const [service, setService] = useState<ServiceScan | null>(null);
  const [scanning, setScanning] = useState(false);
  const [at, setAt] = useState<number>(() => Date.now());
  const [problem, setProblem] = useState<string | null>(null);
  const [tpm, setTpm] = useState<AttestationResult | null>(null);
  const [ledger, setLedger] = useState<{ view: LedgerView; run: RunInLedger | null; stamps: Stamp[] } | null>(null);

  // Both scans again, of the run as it is on disk now.
  const again = useCallback(async (fresh: boolean) => {
    if (!served) {
      setHere(scan);
      return;
    }
    setScanning(true);
    setProblem(null);
    try {
      const [runReply, scanReply, ledgerReply] = await Promise.all([
        fetch(`api/runs/${encodeURIComponent(run)}`, { cache: "no-store" }),
        fetch(`api/runs/${encodeURIComponent(run)}/scan${fresh ? "?fresh=1" : ""}`, { cache: "no-store" }),
        fetch("api/ledger", { cache: "no-store" }),
      ]);
      const data = runReply.ok ? (await runReply.json()) as { blocks: unknown; contract: unknown; attestation?: unknown } : null;
      setHere(data ? await scanContractedRun(data.blocks, data.contract).then((s) => s as Scan, () => null) : null);
      setTpm(data?.attestation == null ? null
        : await verifyAttestation(data.attestation, data.contract as Record<string, unknown>, TPM_ROOTS)
          .catch(() => null));
      setService(scanReply.ok ? (await scanReply.json()) as ServiceScan : null);
      // This machine's ledger, as the run list holds it (what this browser kept is
      // only read here), and how the run stands against it.
      const served = ledgerReply.ok ? (await ledgerReply.json()) as ServedLedger : null;
      if (served && data) {
        const { view } = await examineLedger(served, keptHere());
        const standing = view.state === "verified"
          ? await checkRun(view.entries, data.blocks).catch(() => null) : null;
        setLedger({ view, run: standing, stamps: served.timestamps ?? [] });
      } else {
        setLedger(null);
      }
      setAt(Date.now());
    } catch {
      setProblem("the dashboard service could not be reached");
    } finally {
      setScanning(false);
    }
  }, [served, run, scan]);

  // On opening, and as a live run grows (each new block): scanned again.
  useEffect(() => {
    void again(false);
  }, [again]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);

  const verdict = verdictWords(here);
  const agreed = served ? agreement(here, service) : "unknown";
  const findings = here?.findings ?? [];
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Scan report" data-testid="scan-report"
           className="max-h-full w-full max-w-2xl overflow-y-auto rounded-xl bg-white p-5 text-sm shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="mb-3 flex items-center gap-2">
          <h2 className="text-base font-semibold">Scan</h2>
          <span className="text-xs text-neutral-500" data-testid="scan-when">
            {scanning ? "scanning…" : `scanned ${new Date(at).toLocaleTimeString()}`}</span>
          <button type="button" onClick={() => void again(true)} disabled={scanning} data-testid="scan-again"
                  className="ml-auto rounded-md border border-neutral-300 px-2 py-1 text-xs disabled:opacity-50 dark:border-neutral-700">
            Scan again</button>
          <button type="button" onClick={onClose} data-testid="scan-close" aria-label="Close"
                  className="rounded px-2 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-800">✕</button>
        </div>

        <p className={`rounded-lg border px-3 py-2 font-semibold ${TONE[verdict.tone]}`} data-testid="scan-verdict"
           data-classification={here?.classification ?? "none"}>{verdict.title}</p>
        {problem && <p className="mt-2 text-red-700 dark:text-red-400">{problem}</p>}

        {findings.length > 0 && (
          <>
            <h3 className="mb-1 mt-4 font-semibold">What changed, and where</h3>
            <ul className="space-y-1" data-testid="scan-findings">
              {findings.map((f, n) => {
                const words = findingWords(f);
                const open = f.digest !== undefined && digests.includes(f.digest);
                return (
                  <li key={n} className="flex items-start gap-2 rounded border border-neutral-200 px-2 py-1 dark:border-neutral-800"
                      data-testid="scan-finding" data-code={f.code}>
                    <span className="min-w-0 flex-1">
                      <span className="font-medium">{words.where}</span>: {words.what}
                      <code className="ml-1 text-[11px] text-neutral-500">{f.code}</code>
                    </span>
                    {open && (
                      <button type="button" onClick={() => { onOpenStep(f.digest as string); onClose(); }}
                              data-testid="scan-open-step"
                              className="shrink-0 text-xs text-violet-700 underline decoration-dotted dark:text-violet-300">
                        Open the step</button>)}
                  </li>
                );
              })}
            </ul>
          </>
        )}

        <h3 className="mb-1 mt-4 font-semibold">Checked by</h3>
        <ul className="space-y-1 text-neutral-700 dark:text-neutral-300">
          <li data-testid="scan-verifiers" data-agreement={agreed}>
            {agreed === "agree" ? "This browser (TypeScript) and the dashboard service (Python), two separate verifiers: they agree."
              : agreed === "disagree"
              ? <span className="font-semibold text-red-700 dark:text-red-400">The two verifiers disagree: this page (TypeScript) and the
                  dashboard service (Python) did not find the same. Check the run with <code>agentrust verify</code> from a separately
                  installed copy before trusting either.</span>
              : served ? "This browser (TypeScript); the dashboard service's scan (Python) is not in yet."
              : "This browser (TypeScript) only: opened from a file, with no dashboard service to compare with."}
            {service?.error && <span className="block text-red-700 dark:text-red-400">The service could not read the run: {service.error}</span>}
          </li>
          {kept && (
            <li data-testid="scan-kept">
              Content kept beside the run: {kept.matched} value{kept.matched === 1 ? "" : "s"} match their signed commitments
              {kept.rejected > 0 ? <span className="font-semibold text-red-700 dark:text-red-400">; {kept.rejected} did not match: changed or swapped</span> : ""}.
            </li>)}
        </ul>

        {origin && (
          <>
            <h3 className="mb-1 mt-4 font-semibold">Who started it</h3>
            <p data-testid="scan-origin" data-kind={origin.kind}
               className={origin.kind === "you" || origin.kind === "trusted" ? "text-neutral-700 dark:text-neutral-300"
                 : "font-semibold text-amber-800 dark:text-amber-300"}>{originWords(origin)}.</p>
          </>
        )}
        {tpm && (
          <>
            <h3 className="mb-1 mt-4 font-semibold">Hardware (TPM)</h3>
            <div data-testid="scan-tpm" data-state={tpm.classification}
                 data-agree={tpmAgrees(tpm, service?.attestation) ? "yes" : "no"}
                 className="text-neutral-700 dark:text-neutral-300">
              <p className={tpm.classification === "attested" ? "" : "font-semibold text-red-700 dark:text-red-400"}>
                {tpm.classification === "attested"
                  ? "Quoted by this machine's TPM as the run started: its certificate chains to the TPM maker's root, and the quote is over this run's contract."
                  : `Not attested: ${tpm.codes.filter((c) => c !== "enrollment_unsigned" && c !== "boot_state_changed").join(", ")}.`}
                {tpm.codes.includes("enrollment_unsigned") ? " No one signed its enrollment." : ""}
                {tpm.boot_state_changed ? " The boot state changed since it was enrolled." : ""}
              </p>
              <p className="mt-0.5 text-[11px] opacity-80">
                {tpmAgrees(tpm, service?.attestation)
                  ? "This browser (TypeScript) and the dashboard service (Python) agree."
                  : "The dashboard service's check of it differs from this browser's: trust neither until you check with agentrust verify."}
              </p>
            </div>
          </>
        )}
        {ledger && (
          <>
            <h3 className="mb-1 mt-4 font-semibold">This machine's run ledger</h3>
            <div data-testid="scan-ledger" data-state={ledger.view.state}
                 data-codes={ledger.run ? ledger.run.codes.join(" ") : ""}
                 className="text-neutral-700 dark:text-neutral-300">
              {ledger.view.state === "none" ? <p>There is no run ledger here (runs before it, or from elsewhere).</p>
                : ledgerWords(ledger.view) ? <p className="font-semibold text-red-700 dark:text-red-400">{ledgerWords(ledger.view)}</p>
                : ledger.run && ledger.run.codes.length === 0
                ? <p>Entered in the ledger as it started{ledger.run.findings.length === 0 && ledgerEnded(ledger.view, ledger.run.run)
                    ? " and as it ended" : ""}; it matches what the ledger recorded.</p>
                : <ul className="space-y-1">{(ledger.run?.codes ?? []).map((code) => (
                    <li key={code} data-testid="scan-ledger-code" data-code={code}
                        className={code === "end_not_in_ledger" ? "" : "font-semibold text-red-700 dark:text-red-400"}>
                      {LEDGER_WORDS[code] ?? code}</li>))}</ul>}
              {ledger.stamps.length > 0 && (
                <ul className="mt-1 space-y-0.5" data-testid="scan-stamps">
                  {ledger.stamps.map((s, i) => (
                    <li key={i} data-testid="scan-stamp" data-state={s.state}
                        className={s.state === "verified" || s.state === "unchecked" ? "" : "font-semibold text-red-700 dark:text-red-400"}>
                      {STAMP_WORDS[s.state](s)}
                    </li>))}
                </ul>)}
            </div>
          </>
        )}

        <h3 className="mb-1 mt-4 font-semibold">What this shows</h3>
        <p className="text-neutral-600 dark:text-neutral-400">
          Every block is checked against the key the contract pins for its edge, and every link between blocks: an edited,
          removed, added or reordered block is found, and where. Who started it is as sure as the requester keys you trust
          are kept from others; that no run was deleted, as this machine's ledger and this browser's memory of it show;
          only a TPM proves a run was recorded by genuine AgenTrust. A page served by a
          tampered dashboard could say anything, so check important runs with
          <code className="mx-1">agentrust verify</code>, installed separately.
        </p>
      </div>
    </div>
  );
}

/** Whether the service's check of the TPM quote is the one made here. */
function tpmAgrees(here: AttestationResult, service: ServiceScan["attestation"]): boolean {
  return service !== undefined && !("error" in service)
    && service.classification === here.classification && service.codes.join() === here.codes.join();
}

/** Each timestamp of the ledger, said plainly. */
const STAMP_WORDS: Record<Stamp["state"], (s: Stamp) => string> = {
  verified: (s) => `Timestamped by ${hostOf(s.url)} at entry ${s.head?.seq}`
    + `${s.time ? `, ${new Date(s.time).toLocaleString()}` : ""}: the ledger still holds it.`,
  rewritten: (s) => `Rewritten after ${hostOf(s.url)} timestamped entry ${s.head?.seq}`
    + `${s.time ? ` (${new Date(s.time).toLocaleString()})` : ""}: the ledger no longer holds it.`,
  invalid: (s) => `A timestamp of entry ${s.head?.seq ?? "?"} does not verify${s.problem ? ` (${s.problem})` : ""}.`,
  unchecked: (s) => `A timestamp of entry ${s.head?.seq ?? "?"} from ${hostOf(s.url)}: not checked (timestamps are off here).`,
};

/** How a run differs from what the ledger recorded of it, said plainly. */
const LEDGER_WORDS: Record<string, string> = {
  not_in_ledger: "This run is not in this machine's run ledger: it came from another machine or from before the ledger, or it was made up.",
  contract_differs: "The ledger recorded it started under another contract than the one it names now.",
  block_missing: "Blocks the ledger recorded at a checkpoint or at its end are missing: they were taken out after.",
  end_missing: "The ledger recorded its end, and the run has none: its end was cut off.",
  end_differs: "Its end is not the one the ledger recorded: it was replaced.",
  end_not_in_ledger: "The ledger did not get its end: its writer stopped before entering it.",
};

function ledgerEnded(view: LedgerView, run: string): boolean {
  return view.runs.some((r) => r.run === run && r.ended);
}
