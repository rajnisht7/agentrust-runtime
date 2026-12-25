import { describe as group, expect, it } from "vitest";
import { EVIDENCE_ID, evidencePage } from "../src/model";

group("evidence page", () => {
  it("carries the run in the page, where nothing in it can close the script", () => {
    const html = "<!doctype html><html><head><title>AgenTrust</title></head><body><div id=root></div></body></html>";
    const evidence = { run: "r", blocks: [{ body: { text: "</script><script>alert(1)</script>" } }] };
    const page = evidencePage(html, evidence, 'run <b>&"');
    expect(page.match(/<\/script>/g)).toHaveLength(1);
    expect(page).toContain("<title>run  b    · AgenTrust evidence</title>");
    const open = `<script type="application/json" id="${EVIDENCE_ID}">`;
    const inside = page.slice(page.indexOf(open) + open.length, page.lastIndexOf("</script>"));
    expect(JSON.parse(inside)).toEqual(evidence);
    expect(page.endsWith("</body></html>")).toBe(true);
    expect(() => evidencePage("<html></html>", evidence, "r")).toThrow("no body");
  });
});
