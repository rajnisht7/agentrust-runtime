import { describe as group, expect, it } from "vitest";
import { catalogHash, catalogView, pythonJson, statedCatalogs } from "../src/catalog";
import type { Block } from "../src/model";
import catalogs from "./fixtures/catalogs.json";

// Hashed by cMCP's own _catalog_hash, so the page must agree.
const C = catalogs as Record<string, { catalog: any[]; hash: string }>;
const beat = (seq: number, catalog?: string) =>
  ({ edge: "cmcp", seq, kind: "heartbeat", prev: null, parents: [], t: { observed_at: seq },
     body: { peers: {}, ...(catalog ? { ext: { catalog } } : {}) } }) as unknown as Block;

group("the catalog hash, as cMCP computes it", () => {
  it.each(Object.keys(C))("agrees with cMCP on %s", async (name) => {
    expect(await catalogHash(C[name]!.catalog)).toBe(C[name]!.hash);
  });

  it("writes JSON exactly as Python's json.dumps(sort_keys, compact, ensure_ascii)", () => {
    expect(pythonJson({ b: 1, a: [true, null, "é☀🌦\"\\\n\u0001"] }))
      .toBe('{"a":[true,null,"\\u00e9\\u2600\\ud83c\\udf26\\"\\\\\\n\\u0001"],"b":1}');
  });

  it("changes when any entry changes", async () => {
    const edited = structuredClone(C.weather!.catalog);
    edited[0].approved_by = "someone-else";
    expect(await catalogHash(edited)).not.toBe(C.weather!.hash);
  });

  it("is null for something that is not a catalog", async () => {
    expect(await catalogHash({ tools: [] })).toBeNull();
    expect(await catalogHash([{ name: "x" }])).toBeNull();
  });
});

group("what the page may show", () => {
  it("shows the entries only when the copy matches the catalog cMCP stated", async () => {
    const shown = await catalogView(C.weather!.catalog, [beat(0, C.weather!.hash)]);
    expect(shown).toMatchObject({ stated: [C.weather!.hash], kept: C.weather!.hash, matches: true });
    expect(shown.entries.map((e) => e.tool_name)).toEqual(["weather.current"]);
    const other = await catalogView(C.unicode_and_order!.catalog, [beat(0, C.weather!.hash)]);
    expect(other).toMatchObject({ matches: false, entries: [] });
    expect((await catalogView(null, [beat(0, C.weather!.hash)])).kept).toBeNull();
    expect((await catalogView(C.weather!.catalog, [beat(0)])).matches).toBe(false);
  });

  it("lists every catalog cMCP stated, once each", () => {
    expect(statedCatalogs([beat(1, "sha256:a"), beat(0, "sha256:a"), beat(2)])).toEqual(["sha256:a"]);
  });
});
