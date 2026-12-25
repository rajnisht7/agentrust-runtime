import { describe as group, expect, it } from "vitest";
import { checkedAdded, commitTo, committedText, restrictParts, ruleLine, ruleMembers } from "../src/added";

// What controls.one_rule (Python) reads of each line: the page must read the same.
const PYTHON: [string, [string, string]][] = [
  ["prefer:   say the date  ", ["prefer", "say the date"]], ["- prefer: x: y", ["prefer", "x: y"]],
  ["restrict command `git push --force*`: never", ["command", "git push --force*"]],
  ["restrict command rm*: why", ["command", "rm*"]], ["restrict command rm*", ["command", "rm*"]],
  ["restrict command ` spaced `", ["command", " spaced "]], ["restrict tool weather.get: no", ["tool", "weather.get"]],
  ["restrict model claude-opus-*", ["model", "claude-opus-*"]], ["restrict agent worker:", ["agent", "worker"]],
];

group("rules added during a run", () => {
  it("reads a rule line as controls.md does", () => {
    for (const [line, [kind, text]] of PYTHON) {
      if (kind === "prefer") expect(committedText(line)).toEqual({ kind: "prefer", text });
      else expect(restrictParts(line)).toEqual({ kind, pattern: text });
    }
  });

  it("writes the line the form makes", () => {
    expect(ruleLine("prefer", "  say the date ")).toBe("prefer: say the date");
    expect(ruleLine("tool", "admin.delete", "never")).toBe("restrict tool admin.delete: never");
    expect(ruleLine("command", "git push --force*")).toBe("restrict command `git push --force*`");
    expect(ruleLine("tool", "  ")).toBeNull();
    for (const line of [ruleLine("command", "rm -rf *", "no")!, ruleLine("prefer", "x: y")!]) {
      expect(committedText(line)?.text).toBe(line.startsWith("prefer") ? "x: y" : "rm -rf *");
    }
  });

  it("signs what the gateway will record, and checks the kept text against it", async () => {
    const salt = new Uint8Array(32).fill(5);
    const saltText = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";
    const prefer = await ruleMembers("prefer: be brief", salt);
    expect(prefer).toEqual({ prefer: await commitTo("be brief", salt) });
    expect(await ruleMembers("restrict tool rm: no", salt)).toEqual({ restrict: { kind: "tool", pattern: "rm" } });
    const command = await ruleMembers("restrict command `rm *`", salt) as { restrict: { commitment: string } };
    expect(command.restrict.commitment).toBe(await commitTo("rm *", salt));
    expect(await ruleMembers("limit 3", salt)).toBeNull();
    const blocks = new Map([["B1", { kind: "rule", body: prefer! }], ["B2", { kind: "rule", body: command }],
                            ["B3", { kind: "rule", body: prefer! }]]);
    const checked = await checkedAdded([
      { block: "B1", salt: saltText, rule: "prefer: be brief" },
      { block: "B2", salt: saltText, rule: "restrict command `rm *`" },
      { block: "B3", salt: saltText, rule: "prefer: something else" },  // not what B3 commits to
      { block: "B9", salt: saltText, rule: "prefer: be brief" }, "junk"], blocks);
    expect([...checked]).toEqual([["B1", "be brief"], ["B2", "rm *"]]);
  });
});
