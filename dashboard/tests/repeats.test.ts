import { describe as group, expect, it } from "vitest";
import { foldRepeats, type Segment } from "../src/repeats";

/** Each letter an item; upper case means flagged (never folded). */
const fold = (s: string, min = 3) =>
  foldRepeats([...s], (c) => (c === c.toUpperCase() ? null : c), { maxPeriod: 8, min })
    .map((seg: Segment<string>) => ("one" in seg ? seg.one : `[${seg.repeat[0]?.join("")}×${seg.repeat.length}]`)).join(" ");

group("repeats folded", () => {
  it("folds a sequence that comes three times or more in a row", () => {
    expect(fold("xabcdabcdabcdy")).toBe("x [abcd×3] y");
    expect(fold("abab")).toBe("a b a b");  // twice is not enough
    expect(fold("ababxyz")).toBe("a b a b x y z");  // even with room after it
    expect(fold("ababab")).toBe("[ab×3]");
  });

  it("takes the shortest sequence that covers the most", () => {
    expect(fold("aaaaaa")).toBe("[a×6]");          // not [aa×3]
    expect(fold("abababa")).toBe("[ab×3] a");
  });

  it("never folds what is flagged, and folds around it", () => {
    expect(fold("abAbab")).toBe("a b A b a b");
    expect(fold("aaaXaaa")).toBe("[a×3] X [a×3]");
  });

  it("keeps every item, in order", () => {
    const items = [..."qabcabcabcabcqzzzz"];
    const segs = foldRepeats(items, (c) => c);
    const back = segs.flatMap((s) => ("one" in s ? [s.one] : s.repeat.flat()));
    expect(back).toEqual(items);
  });

  it("looks for sequences up to the longest asked", () => {
    const nine = "abcdefghi".repeat(3);
    expect(fold(nine)).toBe([..."abcdefghi".repeat(3)].join(" "));
    expect(foldRepeats([...nine], (c) => c, { maxPeriod: 9, min: 3 })).toHaveLength(1);
  });
});

group("a sequence read from a good start", () => {
  const upperStarts = (s: string) =>
    foldRepeats([...s], (c) => c.toLowerCase(), { maxPeriod: 8, min: 3, startsWell: (c) => c === "M" })
      .map((seg) => ("one" in seg ? seg.one : `[${seg.repeat[0]?.join("")}×${seg.repeat.length}]`)).join(" ");

  it("starts at the good item when it repeats as often from there", () => {
    // r M a t, then (M a t r) seven times: read from the model call, not the result.
    expect(upperStarts("xrMatrMatrMatrMatrMatrMatrMatrd")).toBe("x r [Matr×7] d");
  });

  it("keeps the first start when a later one would fold too little", () => {
    // From the M it would come only twice (fewer than three): it stays as found.
    expect(upperStarts("ratMratMratM")).toBe("[ratM×3]");
    expect(upperStarts("abcabcabc")).toBe("[abc×3]"); // no good item at all
  });
});
