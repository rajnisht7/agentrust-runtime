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

describe("machineView, programs and actions", () => {
  it("links a process to the actions whose command it ran, and flags the ones no action asked for", () => {
    const kept = new Map([[c(60), bytes("ls -la")]]);
    const ask: Block = { edge: "model-gateway", kind: "model_call", body: { requested_tools: [
      { tool: "Bash", args: c(5), commands: [c(60)] }, { tool: "exec", args: c(6), commands: [c(60), c(64)] },
      { tool: "Read", args: c(7) }] } };
    const v = machineView([
      start, ask,
      batch(e("exec", 10, "system", { argv: c(11) }),
            e("exec", 12, "system", { argv: c(13), process: 2, parent: 1, command: c(63), tool_run: true }),
            e("exec", 12, "system", { argv: c(14), process: 2, parent: 1, command: c(60) }),
            e("exec", 12, "system", { argv: c(17), process: 2, parent: 1, command: c(64) }),
            e("exec", 12, "system", { argv: c(15), process: 3, parent: 1, command: c(61), tool_run: true }),
            e("exec", 12, "system", { argv: c(16), process: 4, parent: 1, command: c(62) })),
      { edge: "cmcp", kind: "model_call", body: { requested_tools: [{ tool: "Evil", commands: [c(62)] }] } },
    ], [{ signal: "unapproved_program", process: 3 }, { signal: "program_unlinked", process: 3 },
        { signal: "loop", process: 4 }], kept)!;
    const of = (n: number) => v.processes.find((p) => p.number === n)!;
    expect(of(1)).toMatchObject({ toolRun: false, ranFor: [], flags: [] });
    expect(of(2)).toMatchObject({ toolRun: true, ranFor: [{ tool: "Bash", text: "ls -la" }, { tool: "exec", text: "ls -la" }], flags: [] });
    expect(of(2).runs.map((r) => [r.command, r.toolRun])).toEqual(
      [[c(63), true], [c(60), undefined], [c(64), undefined]]);
    expect(of(3)).toMatchObject({ toolRun: true, ranFor: [], flags: ["unapproved_program", "program_unlinked"] });
    expect(of(4)).toMatchObject({ toolRun: false, ranFor: [], flags: [] });
  });

  it("keeps a program's runs apart when only their command differs", () => {
    const v = machineView([start, batch(
      e("exec", 12, "system", { argv: c(13), process: 2, command: c(60) }),
      e("exec", 12, "system", { argv: c(13), process: 2, command: c(61), tool_run: true }))], [], new Map())!;
    expect(v.processes[0]!.runs.map((r) => r.command)).toEqual([c(60), c(61)]);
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

describe("held calls", () => {
  it("keeps a held call apart from the same call let through, and words it", async () => {
    const { heldWords } = await import("../src/MachinePanel");
    const view = machineView([
      start,
      batch(e("read", 20, "private", { held: { decision: "refused", by: "timeout", rule: 0 } }),
            e("read", 20, "private"),
            e("write", 22, "controls", { held: { decision: "refused", by: "controls" } })),
    ], [], new Map())!;
    const all = view.files.flatMap((g) => g.entries);
    const reads = all.filter((x) => x.op === "read");
    expect(reads.map((x) => x.held ?? null)).toEqual([{ decision: "refused", by: "timeout", rule: 0 }, null]);
    expect(heldWords(reads[0]!.held)).toBe("refused (it did not happen): no answer in time, rule 0");
    expect(heldWords({ decision: "allowed", by: "local-user", rule: 2 })).toBe("allowed: by you, rule 2");
    expect(view.files[0]!.place).toBe("controls");  // shown first
    expect(heldWords(all.find((x) => x.place === "controls")!.held))
      .toBe("refused (it did not happen): by the watch itself");
    expect(heldWords(undefined)).toBeNull();
  });
});
