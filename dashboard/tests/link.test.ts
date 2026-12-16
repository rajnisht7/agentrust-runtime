import { describe as group, expect, it } from "vitest";
import { runInLink } from "../src/link";

group("a link that names a run", () => {
  it("reads #run=NAME", () => {
    expect(runInLink("#run=20261216T101010Z-abcd1234")).toBe("20261216T101010Z-abcd1234");
    expect(runInLink("#run=a%20b")).toBe("a b");
  });

  it("ignores anything else", () => {
    for (const hash of ["", "#", "#run=", "#other=x", "#run=a&x=1", "#run=..%2Fetc", "#run=%E0%A4%A"]) {
      expect(runInLink(hash)).toBeNull();
    }
  });
});
