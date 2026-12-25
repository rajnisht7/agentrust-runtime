import { describe as group, expect, it } from "vitest";
import { keepsReview, reviewCounts, type Reviews } from "../src/reviews";

const reviews: Reviews = {
  a: { mark: "fine", note: "", at: 1 },
  b: { mark: "follow_up", note: "ask", at: 2 },
  gone: { mark: "fine", note: "", at: 3 }, // a review of a step that is no incident
};

group("reviews of the incidents", () => {
  it("counts the incidents by review, not the reviews", () => {
    expect(reviewCounts(["a", "b", "c", "run"], reviews)).toEqual({ all: 4, new: 2, follow_up: 1, fine: 1 });
    expect(reviewCounts([], reviews)).toEqual({ all: 0, new: 0, follow_up: 0, fine: 0 });
  });

  it("shows each incident under its filter", () => {
    const under = (f: "all" | "new" | "follow_up" | "fine") =>
      ["a", "b", "c"].filter((k) => keepsReview(k, reviews, f));
    expect([under("all"), under("new"), under("follow_up"), under("fine")])
      .toEqual([["a", "b", "c"], ["c"], ["b"], ["a"]]);
  });
});
