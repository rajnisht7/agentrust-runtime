import { describe as group, expect, it } from "vitest";
import { linkTo, placeInLink } from "../src/link";
import { delayAfter, LONGEST_MS, notYet, replayOrder, STEP_MS } from "../src/replay";

function node(digest: string, at: number | null, rank: number, edge = "wrapper", seq = 0,
              missing?: "prev") {
  return { digest, rank, lane: 0, signals: [], reasons: [], ...(missing ? { missing } : {}),
           block: { edge, seq, kind: "x", ...(at === null ? {} : { t: { observed_at: at } }) } };
}

group("replay order", () => {
  it("goes by observed time, then rank, edge and seq; leaves out missing blocks", () => {
    const nodes = [node("c", 300, 2), node("a", 100, 5), node("b", 300, 1), node("m", 50, 0, "x", 0, "prev"),
                   node("n", null, 0), node("d", 300, 1, "cmcp"), node("e", 300, 1, "cmcp", 1)];
    expect(replayOrder({ nodes } as never).map((m) => m.digest)).toEqual(["a", "d", "e", "b", "c", "n"]);
  });

  it("waits the real gap divided by the speed, at most LONGEST_MS; steadily step by step", () => {
    const order = [{ digest: "a", at: 0 }, { digest: "b", at: 2000 }, { digest: "c", at: 602_000 },
                   { digest: "d", at: null }];
    expect(delayAfter(order, 0, 1)).toBe(2000);
    expect(delayAfter(order, 0, 4)).toBe(500);
    expect(delayAfter(order, 1, 16)).toBe(LONGEST_MS); // a long wait replays short
    expect(delayAfter(order, 0, "steps")).toBe(STEP_MS);
    expect(delayAfter(order, 2, 4)).toBe(STEP_MS); // no time signed
    expect([...notYet(order, 1)]).toEqual(["c", "d"]);
  });

  it("keeps the replay in the link", () => {
    const step = "sha256:" + "a".repeat(64);
    const link = linkTo({ run: "r", step, tab: null, view: "list", replay: true });
    expect(link).toBe(`#run=r&step=${encodeURIComponent(step)}&view=list&replay=1`);
    expect(placeInLink(link)).toEqual({ run: "r", step, tab: null, view: "list", replay: true });
    expect(placeInLink("#run=r&replay=2")).toBeNull();
    expect(linkTo({ run: "r", step: null, tab: null, view: null })).toBe("#run=r");
  });
});
