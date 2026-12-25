import { describe as group, expect, it } from "vitest";
import { linkTo, placeInLink, runInLink } from "../src/link";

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

group("a link to a place in a run", () => {
  const step = `sha256:${"a".repeat(64)}`;
  it("reads the step, the tab and the view, in any order", () => {
    expect(placeInLink(`#run=r1&step=${step}&tab=incidents&view=list`))
      .toEqual({ run: "r1", step, tab: "incidents", view: "list" });
    expect(placeInLink("#run=r1&view=graph&step=ask:a1")).toEqual({ run: "r1", step: "ask:a1", tab: null, view: "graph" });
    expect(placeInLink("#run=r1")).toEqual({ run: "r1", step: null, tab: null, view: null });
  });

  it("names no place for anything it does not know, twice, or malformed", () => {
    for (const hash of [`#run=r1&step=sha256:bad`, "#run=r1&tab=Steps!", "#run=r1&view=map", "#run=r1&tab=a&tab=b",
                        "#step=x&run=r1", "#run=r1&step", "#run=r1&&tab=a"]) {
      expect(placeInLink(hash)).toBeNull();
    }
  });

  it("writes only what differs from how a run opens, and reads it back", () => {
    expect(linkTo({ run: "a b", step: null, tab: "steps", view: "graph" })).toBe("#run=a%20b");
    const place = { run: "r1", step, tab: "contract", view: "list" as const };
    expect(placeInLink(linkTo(place))).toEqual(place);
  });
});
