import { describe, expect, it } from "vitest";
import { batchSummary, machineView, type Block } from "../src/machine";

const c = (n: number) => `hmac-sha256:${String(n).padStart(64, "0")}`;
const bytes = (s: string) => new TextEncoder().encode(s);
const start: Block = { edge: "wrapper", kind: "run_start", body: { watch: { mechanism: "linux-seccomp", area: c(1) } } };
const batch = (...entries: Record<string, unknown>[]): Block => ({ edge: "watch", kind: "activity", body: { entries } });
const e = (op: string, target: number, place: string, more: Record<string, unknown> = {}) =>
  ({ op, target: c(target), place, process: 1, count: 1, at: target, ...more });

describe("machineView", () => {
  it("is nothing for a run that was not watched", () => {
    expect(machineView([{ edge: "wrapper", kind: "run_start", body: {} }], [], new Map())).toBeNull();
  });

  it("merges batches, builds the process tree, groups by place, shows kept text and flags", () => {
    const kept = new Map([[c(1), bytes("/home/a/project")], [c(10), bytes("/usr/bin/sh")],
                          [c(11), bytes(JSON.stringify(["sh", "-c", "ls"]))], [c(20), bytes("/home/a/.ssh/id")]]);
    const view = machineView([
      start,
      batch(e("exec", 10, "system", { argv: c(11) }),
            e("exec", 12, "system", { argv: c(13), process: 2, parent: 1 }),
            e("read", 20, "private"), e("read", 21, "system", { count: 5 }),
            e("connect", 30, "internet"), e("rename", 40, "work", { to: c(41), to_place: "home" })),
      batch(e("read", 21, "system", { count: 2 }), e("connect", 31, "edge")),
      { edge: "sandbox", kind: "activity", body: { entries: [e("read", 99, "private")] } },
    ], [{ signal: "private_read", target: c(20) }, { signal: "network_out", target: c(30) },
        { signal: "outside_change", target: c(40) }, { signal: "loop", target: c(21) }], kept);
    expect(view).not.toBeNull();
    const v = view!;
    expect(v.watched).toEqual({ mechanism: "linux-seccomp", area: c(1), areaText: "/home/a/project" });
    expect(v.calls).toBe(13);  // 1 + 1 + 1 + 5 + 1 + 1, then 2 + 1; the sandbox's left out
    expect(v.roots).toEqual([1]);
    const [one, two] = v.processes as [typeof v.processes[0], typeof v.processes[0]];
    expect(one.children).toEqual([2]);
    expect(two.parent).toBe(1);
    expect(one.runs[0]!.text).toBe("/usr/bin/sh");
    expect(one.runs[0]!.argv).toEqual(["sh", "-c", "ls"]);
    expect(two.runs[0]!.text).toBeNull();  // not kept
    expect(two.runs[0]!.argv).toBeNull();
    expect(v.files.map((g) => g.place)).toEqual(["private", "work", "system"]);
    const system = v.files.find((g) => g.place === "system")!;
    expect(system.entries).toHaveLength(1);
    expect(system.calls).toBe(7);  // one entry over both batches
    expect(system.entries[0]!.flags).toEqual([]);  // not a machine signal
    expect(v.files[0]!.entries[0]!.flags).toEqual(["private_read"]);
    expect(v.files[1]!.entries[0]).toMatchObject({ op: "rename", to: c(41), toPlace: "home", flags: ["outside_change"] });
    expect(v.network.map((g) => [g.place, g.entries.length])).toEqual([["internet", 1], ["edge", 1]]);
    expect(v.network[0]!.entries[0]!.flags).toEqual(["network_out"]);
  });

  it("shows activity in a run whose start names no watch", () => {
    const view = machineView([{ edge: "wrapper", kind: "run_start", body: {} }, batch(e("read", 2, "work"))],
                             [], new Map());
    expect(view?.watched).toBeNull();
    expect(view?.files[0]?.place).toBe("work");
  });
});

describe("batchSummary", () => {
  it("counts calls, programs, changes and connections", () => {
    expect(batchSummary({ entries: [e("exec", 1, "system", { argv: c(2) }), e("read", 3, "work", { count: 4 }),
                                     e("write", 5, "work"), e("delete", 6, "home"), e("send", 7, "dns")] }))
      .toBe("on the machine: 8 calls (1 program run, 2 file changes, 1 connection)");
    expect(batchSummary({ entries: [e("read", 3, "work")] })).toBe("on the machine: 1 call");
  });
});
