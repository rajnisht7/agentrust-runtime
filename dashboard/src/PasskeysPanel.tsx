import { useEffect, useState } from "react";
import { listPasskeys, localhostAddress, passkeysUnavailable, removePasskey, setUpPasskey, type Approver } from "./passkeys";

const KEY_WORD: Record<string, string> = { EC: "P-256", OKP: "Ed25519", RSA: "RSA" };

/** Your passkeys: set one up, see them, remove one. */
export function PasskeysPanel({ onClose, onChange }: { onClose: () => void; onChange?: (n: number) => void }) {
  const [known, setKnown] = useState<Approver[] | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const unavailable = passkeysUnavailable();
  const reload = () => void listPasskeys().then((found) => {
    setKnown(found);
    if (found) onChange?.(found.length);
  });
  useEffect(reload, []); // eslint-disable-line react-hooks/exhaustive-deps -- on opening
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose, busy]);
  const add = async () => {
    setBusy(true);
    setProblem(await setUpPasskey(name.trim(), known ?? []));
    setBusy(false);
    setName("");
    reload();
  };
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" onClick={() => !busy && onClose()}>
      <div role="dialog" aria-modal="true" aria-label="Your passkeys" data-testid="passkeys"
           className="w-full max-w-lg rounded-xl bg-white p-5 text-sm shadow-xl dark:bg-neutral-900"
           onClick={(e) => e.stopPropagation()}>
        <div className="mb-2 flex items-center">
          <h2 className="text-base font-semibold">Your passkeys</h2>
          <button type="button" onClick={onClose} aria-label="Close" data-testid="passkeys-close"
                  className="ml-auto rounded px-2 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-neutral-800">✕</button>
        </div>
        <p className="text-neutral-700 dark:text-neutral-300">
          With a passkey set up, every answer you give (allow, deny, a way chosen) is signed on this device, and the
          record carries your signature: no one else, the agent or a server included, can answer for you. Runs
          started from now on take only signed answers; your servers get the public key too.
        </p>
        {unavailable && (
          <p className="mt-3 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200"
             data-testid="passkeys-unavailable">
            {unavailable}.{" "}
            {location.hostname !== "localhost" && (
              <a className="font-medium underline" href={localhostAddress()}>Open this page on localhost</a>
            )}
          </p>
        )}
        <ul className="mt-3 divide-y divide-neutral-200 rounded-md border border-neutral-200 dark:divide-neutral-800 dark:border-neutral-800"
            data-testid="passkeys-list">
          {known === null ? (
            <li className="px-3 py-2 text-neutral-500">Reading…</li>
          ) : known.length === 0 ? (
            <li className="px-3 py-2 text-neutral-500" data-testid="passkeys-none">None set up: answers are not signed.</li>
          ) : known.map((a) => (
            <li key={a.credential} className="flex items-center gap-2 px-3 py-2" data-testid="passkey">
              <span aria-hidden>🔑</span>
              <span className="font-medium">{a.name ?? "Passkey"}</span>
              <span className="font-mono text-xs text-neutral-500" title={a.credential}>
                {KEY_WORD[a.key.kty ?? ""] ?? a.key.kty} · {a.credential.slice(0, 10)}…</span>
              <button type="button" disabled={busy} data-testid="passkey-remove"
                      onClick={() => void removePasskey(a.credential).then((why) => { setProblem(why); reload(); })}
                      className="ml-auto text-xs text-red-700 underline disabled:opacity-40 dark:text-red-400">Remove</button>
            </li>
          ))}
        </ul>
        <div className="mt-3 flex items-center gap-2">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="A name (this laptop, your phone)"
                 maxLength={128} aria-label="The passkey's name" data-testid="passkey-name"
                 className="min-w-0 flex-1 rounded-md border border-neutral-300 px-2 py-1 dark:border-neutral-700 dark:bg-neutral-950" />
          <button type="button" onClick={() => void add()} disabled={busy || unavailable !== null} data-testid="passkey-add"
                  className="rounded-md bg-violet-600 px-3 py-1 font-semibold text-white disabled:opacity-40">
            {busy ? "Waiting for your passkey…" : "Set up a passkey"}</button>
        </div>
        {problem && <p className="mt-2 text-red-700 dark:text-red-400" data-testid="passkeys-problem">{problem}</p>}
      </div>
    </div>
  );
}

/** What an ask says when the gateway did not take your last answer. */
export function unsignedWords(why: "missing" | "invalid"): string {
  return why === "missing"
    ? "Your last answer was not taken: this run takes only answers signed with your passkey."
    : "Your last answer was not taken: its passkey signature did not hold. Answer again.";
}
