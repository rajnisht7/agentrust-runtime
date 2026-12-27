// Links into the page.

/** A place in the page a link opens: a run, and in it, optionally, the step
 * chosen, the panel's tab and the graph or the list. */
export interface Place {
  run: string;
  step: string | null;
  tab: string | null;
  view: "graph" | "list" | "timeline" | null;
  /** Replaying the run, at the step chosen. */
  replay?: boolean;
}

const STEP = /^(sha256:[0-9a-f]{64}|ask:[A-Za-z0-9_-]{1,64}|ways:[A-Za-z0-9_-]{1,64})$/;
const TAB = /^[a-z]{1,20}$/;

/** The place a link names (`#run=NAME`, as `agentrust <agent>` opens the page,
 * optionally `&step=…&tab=…&view=list|graph|timeline&replay=1`), or null. A link with anything
 * else in it names no place. */
export function placeInLink(hash: string): Place | null {
  if (!hash.startsWith("#run=")) return null;
  const place: Place = { run: "", step: null, tab: null, view: null };
  for (const [i, part] of hash.slice(1).split("&").entries()) {
    const eq = part.indexOf("=");
    if (eq < 1) return null;
    const key = part.slice(0, eq);
    let value: string;
    try {
      value = decodeURIComponent(part.slice(eq + 1));
    } catch {
      return null;
    }
    if (i === 0) {
      if (key !== "run" || !value || value.includes("/")) return null;
      place.run = value;
    } else if (key === "step" && STEP.test(value) && place.step === null) {
      place.step = value;
    } else if (key === "tab" && TAB.test(value) && place.tab === null) {
      place.tab = value;
    } else if (key === "view" && (value === "graph" || value === "list" || value === "timeline")
               && place.view === null) {
      place.view = value;
    } else if (key === "replay" && value === "1" && !place.replay) {
      place.replay = true;
    } else {
      return null;
    }
  }
  return place;
}

/** The run a link names, or null. */
export function runInLink(hash: string): string | null {
  return placeInLink(hash)?.run ?? null;
}

/** The link to *place*: the run, and only what differs from how a run opens
 * (the graph, the steps tab, nothing chosen). */
export function linkTo(place: Place): string {
  const parts = [`run=${encodeURIComponent(place.run)}`];
  if (place.step) parts.push(`step=${encodeURIComponent(place.step)}`);
  if (place.tab && place.tab !== "steps") parts.push(`tab=${place.tab}`);
  if (place.view === "list" || place.view === "timeline") parts.push(`view=${place.view}`);
  if (place.replay) parts.push("replay=1");
  return `#${parts.join("&")}`;
}

/** The page a link opens: home, a run, searching every run, your answers, or
 * two runs compared. Each page has its own link, so the browser's Back and
 * Forward move between them. */
export type Page =
  | { kind: "home" }
  | { kind: "run"; run: string }
  | { kind: "find"; query: string }
  | { kind: "answers" }
  | { kind: "agents" }
  | { kind: "compare"; a: string; b: string | null };

function part(value: string): string | null {
  try {
    const decoded = decodeURIComponent(value);
    return decoded && !decoded.includes("/") ? decoded : null;
  } catch {
    return null;
  }
}

/** The page *hash* names (null: none this page knows; the home page for none at all). */
export function pageInLink(hash: string): Page | null {
  if (hash === "" || hash === "#") return { kind: "home" };
  const run = runInLink(hash);
  if (run) return { kind: "run", run };
  if (hash === "#answers") return { kind: "answers" };
  if (hash === "#agents") return { kind: "agents" };
  if (hash === "#find") return { kind: "find", query: "" };
  if (hash.startsWith("#find=")) {
    try {
      return { kind: "find", query: decodeURIComponent(hash.slice(6)) };
    } catch {
      return null;
    }
  }
  const compare = /^#compare=([^&]+)(?:&with=([^&]+))?$/.exec(hash);
  if (compare) {
    const a = part(compare[1] as string);
    const b = compare[2] === undefined ? null : part(compare[2]);
    if (a && (compare[2] === undefined || b)) return { kind: "compare", a, b };
  }
  return null;
}

/** The link to *page* ("" for the home page). */
export function linkToPage(page: Page): string {
  switch (page.kind) {
    case "home": return "";
    case "run": return `#run=${encodeURIComponent(page.run)}`;
    case "answers": return "#answers";
    case "agents": return "#agents";
    case "find": return page.query ? `#find=${encodeURIComponent(page.query)}` : "#find";
    case "compare":
      return `#compare=${encodeURIComponent(page.a)}${page.b ? `&with=${encodeURIComponent(page.b)}` : ""}`;
  }
}
