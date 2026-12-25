// The rules a person keeps for their agents (controls.md), as the dashboard
// service reads, saves and adds to them (dashboard.py, controls.py).

export interface ControlsProblem {
  line: number;
  message: string;
}

export interface ControlsSection {
  name: string;
  restrict: number;
  prefer: number;
  limit: number | null;
}

export interface ControlsState {
  path: string;
  exists: boolean;
  text: string;
  /** What a save names, so a file changed meanwhile is not overwritten; null before it exists. */
  version: string | null;
  problems: ControlsProblem[];
  sections: ControlsSection[];
  kinds: Record<string, string>;
  shared: string;
  default_limit: number;
  /** After adding a rule: whether it was new. */
  added?: boolean;
}

/** What a request to the service gave: the file now, or why not (and the problems found). */
export interface ControlsResult {
  state: ControlsState | null;
  error: string | null;
  problems: ControlsProblem[];
}

export async function loadControls(): Promise<ControlsResult> {
  return call(fetch("api/controls"));
}

export async function saveControls(text: string, version: string | null): Promise<ControlsResult> {
  return send({ text, version });
}

/** Add one rule line (e.g. "restrict tool WebSearch: why") to a section. */
export async function addRule(section: string, rule: string): Promise<ControlsResult> {
  return send({ section, rule });
}

function send(body: unknown): Promise<ControlsResult> {
  return call(fetch("api/controls", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }));
}

async function call(request: Promise<Response>): Promise<ControlsResult> {
  try {
    const r = await request;
    const got = (await r.json().catch(() => null)) as
      (ControlsState & { error?: string; problems?: ControlsProblem[] }) | null;
    if (r.ok && (got as { available?: unknown } | null)?.available === false) {
      return { state: null, error: "this dashboard has no rules file", problems: [] };
    }
    if (r.ok && got) return { state: got, error: null, problems: [] };
    return {
      state: null,
      error: got?.error ?? `the request was refused (HTTP ${r.status})`,
      problems: got?.problems ?? [],
    };
  } catch {
    return { state: null, error: "the dashboard service could not be reached", problems: [] };
  }
}

/** Where line *line* (1-based) starts and ends in *text*, to select it. */
export function lineRange(text: string, line: number): [number, number] {
  let start = 0;
  for (let i = 1; i < line; i++) {
    const next = text.indexOf("\n", start);
    if (next < 0) return [text.length, text.length];
    start = next + 1;
  }
  const end = text.indexOf("\n", start);
  return [start, end < 0 ? text.length : end];
}
