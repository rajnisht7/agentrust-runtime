import { describe as group, expect, it } from "vitest";
import { examineLedger, goneRuns, hostOf, ledgerWords, stampWords, witnessWords } from "../src/ledger";
// trace-spec's run ledger vectors (the package beside this one).
import twoRuns from "../../../trace-spec/examples/run-ledger/02-two-runs.json";
import editedEntry from "../../../trace-spec/examples/run-ledger/03-entry-edited.json";
import rewrittenLedger from "../../../trace-spec/examples/run-ledger/10-rewritten-with-its-own-key.json";

type Vector = { entries: unknown[]; keys: unknown[]; expected: { head: { seq: number; digest: string } } };
const two = twoRuns as unknown as Vector;
const rewritten = rewrittenLedger as unknown as Vector;

group("this machine's run ledger, held to what this browser kept", () => {
  it("is verified the first time, and its head kept", async () => {
    const { view, keep } = await examineLedger({ entries: two.entries, keys: two.keys }, null);
    expect(view.state).toBe("verified");
    expect(keep?.head).toEqual(two.expected.head);
    expect(view.runs.map((r) => [r.name, r.ended])).toEqual([["run-a", true], ["run-b", true]]);
    expect(goneRuns(view, new Set(["run-a"])).map((r) => r.name)).toEqual(["run-b"]);
    expect(ledgerWords(view)).toBeNull();
  });
  it("a ledger rewritten since, even with its own key, does not hold the head kept", async () => {
    const { keep } = await examineLedger({ entries: two.entries, keys: two.keys }, null);
    const { view, keep: after } = await examineLedger({ entries: rewritten.entries, keys: rewritten.keys }, keep);
    expect(view.state).toBe("rewritten");
    expect(after).toBeNull();  // what was kept stays
    expect(ledgerWords(view)).toContain("rewritten");
  });
  it("one that grew since holds it, and its new head is kept", async () => {
    const first = { entries: two.entries.slice(0, 3), keys: two.keys };
    const { keep } = await examineLedger(first, null);
    const { view, keep: after } = await examineLedger({ entries: two.entries, keys: two.keys }, keep);
    expect(view.state).toBe("verified");
    expect(after?.head?.seq).toBe(4);
  });
  it("another key than the one seen first, or a ledger failing its checks, is said", async () => {
    const { keep } = await examineLedger({ entries: two.entries, keys: two.keys }, null);
    const other = { ...(keep as { kid: string }), kid: "someone-else" };
    expect((await examineLedger({ entries: two.entries, keys: two.keys }, other as never)).view.state).toBe("key-changed");
    const edited = editedEntry as unknown as Vector;
    expect((await examineLedger({ entries: edited.entries, keys: edited.keys }, null)).view.state).toBe("rejected");
    expect((await examineLedger({ entries: [], keys: [] }, null)).view.state).toBe("none");
  });
});

group("other machines witnessing, said plainly", () => {
  it("says which ledger was rewritten, and nothing when none was", () => {
    expect(witnessWords({ name: "srv", witness: { ledger: "verified", yours: "verified" } })).toBeNull();
    expect(witnessWords({ name: "srv" })).toBeNull();
    expect(witnessWords({ name: "srv", witness: { ledger: "rewritten", yours: null } }))
      .toBe("srv's run ledger was rewritten since this machine last saw it");
    expect(witnessWords({ name: "srv", witness: { ledger: "verified", yours: "rewritten" } }))
      .toContain("this machine's run ledger no longer holds what srv witnessed");
  });
});

group("timestamps, said plainly", () => {
  it("alarms only on a rewrite after a stamp, or a token that does not verify", () => {
    const head = { seq: 3, digest: "sha256:" + "0".repeat(64) };
    expect(stampWords(undefined)).toBeNull();
    expect(stampWords([{ head, url: "https://freetsa.org/tsr", state: "verified", time: 1 }])).toBeNull();
    expect(stampWords([{ head, url: null, state: "unchecked" }])).toBeNull();
    expect(stampWords([{ head, url: "https://freetsa.org/tsr", state: "rewritten" }]))
      .toBe("This machine's run ledger was rewritten after freetsa.org timestamped it (entry 3)");
    expect(stampWords([{ head, url: "x", state: "invalid" }])).toContain("does not verify");
    expect(hostOf("not a url")).toBe("not a url");
  });
});
