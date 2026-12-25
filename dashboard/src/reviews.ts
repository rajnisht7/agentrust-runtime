// Your reviews of a run's steps: a mark (looked at and fine, or to follow up)
// and a note, kept beside the run by the dashboard. Never part of the record.

export type Mark = "fine" | "follow_up";

export interface Review {
  mark: Mark;
  note: string;
  /** When it was made (ms). */
  at: number;
}

/** Reviews by what each is on: a block's digest, or "run" for the record as a whole. */
export type Reviews = Record<string, Review>;

export const MARK_WORD: Record<Mark, string> = { fine: "Reviewed: fine", follow_up: "Follow up" };

export async function loadReviews(run: string): Promise<Reviews | null> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/reviews`);
    if (!r.ok) return null;
    const got = (await r.json()) as { reviews?: Reviews };
    return got.reviews ?? {};
  } catch {
    return null;
  }
}

/** Set (or, with a null mark, remove) the review on *on*: the review kept, or an error. */
export async function saveReview(run: string, on: string, mark: Mark | null,
                                 note: string): Promise<{ review: Review | null } | { error: string }> {
  try {
    const r = await fetch(`api/runs/${encodeURIComponent(run)}/reviews`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ on, mark, note }),
    });
    const got = (await r.json().catch(() => ({}))) as { review?: Review | null; error?: string };
    if (!r.ok) return { error: got.error ?? `HTTP ${r.status}` };
    return { review: got.review ?? null };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

export type ReviewFilter = "all" | "new" | "follow_up" | "fine";

/** The incidents' keys (block digest, or "run") counted by review. */
export function reviewCounts(keys: readonly string[], reviews: Reviews): Record<ReviewFilter, number> {
  const counts = { all: keys.length, new: 0, follow_up: 0, fine: 0 };
  for (const key of keys) {
    const mark = reviews[key]?.mark;
    if (mark) counts[mark] += 1;
    else counts.new += 1;
  }
  return counts;
}

/** Whether an incident with *key* shows under *filter*. */
export function keepsReview(key: string, reviews: Reviews, filter: ReviewFilter): boolean {
  const mark = reviews[key]?.mark;
  return filter === "all" || (filter === "new" ? !mark : mark === filter);
}
