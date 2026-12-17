import { describe, expect, it } from "vitest";
import { lineRange } from "../src/controls";

describe("lineRange", () => {
  const text = "one\ntwo\n\nfour";
  it("selects a whole line, without its newline", () => {
    expect(lineRange(text, 1)).toEqual([0, 3]);
    expect(lineRange(text, 2)).toEqual([4, 7]);
    expect(lineRange(text, 3)).toEqual([8, 8]);
    expect(lineRange(text, 4)).toEqual([9, 13]);
  });
  it("a line past the end is the end", () => {
    expect(lineRange(text, 9)).toEqual([text.length, text.length]);
    expect(lineRange("a\n", 2)).toEqual([2, 2]);
  });
});
