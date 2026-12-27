import { describe as group, expect, it } from "vitest";
import { tpmWords } from "../src/hardware";

const KEY = { kty: "EC", crv: "P-256", x: "x", y: "y" };
const MINE = [{ credential: "c", key: KEY, rp_id: "localhost" }];

group("a run's TPM attestation, said plainly", () => {
  it("says nothing for a run without one", () => {
    expect(tpmWords(null, MINE)).toBeNull();
  });
  it("names who enrolled it, and whether the passkey is yours", () => {
    const ok = { classification: "attested" as const, codes: [], boot_state_changed: false };
    expect(tpmWords({ ...ok, enrolled_by: { kind: "passkey", key: KEY } }, MINE)?.detail)
      .toBe("enrolled with your passkey");
    expect(tpmWords({ ...ok, enrolled_by: { kind: "passkey", key: { ...KEY, x: "other" } } }, MINE)?.detail)
      .toBe("enrolled with a passkey that is not one of yours");
    expect(tpmWords({ ...ok, enrolled_by: { kind: "machine", key: {} } }, MINE)?.detail)
      .toBe("enrolled by another machine");
    const laptop = { kty: "OKP", crv: "Ed25519", x: "laptop" };
    const machine = { ...ok, enrolled_by: { kind: "machine", key: laptop } };
    expect(tpmWords(machine, MINE, { own: laptop, trusted: [], available: true })?.detail)
      .toBe("enrolled by this machine (your requester key)");
    expect(tpmWords(machine, MINE, { own: null, trusted: [{ key: laptop, name: "my laptop", added: 0 }], available: true })?.detail)
      .toBe("enrolled by my laptop, a machine you trust");
    expect(tpmWords(machine, MINE, { own: null, trusted: [], available: true })?.detail)
      .toBe("enrolled by another machine you have not trusted");
    const unsigned = tpmWords({ ...ok, codes: ["enrollment_unsigned"], enrolled_by: { kind: "none", key: null },
                                boot_state_changed: true }, MINE);
    expect(unsigned?.state).toBe("attested");
    expect(unsigned?.detail).toBe("its enrollment was not signed by anyone; the boot state changed since it was enrolled");
  });
  it("says why it failed", () => {
    const failed = tpmWords({ classification: "rejected", codes: ["quote_not_for_run"], enrolled_by: null,
                              boot_state_changed: false }, MINE);
    expect(failed).toEqual({ state: "failed", headline: "TPM attestation failed",
                             detail: "the quote is over another run's contract" });
  });
});
