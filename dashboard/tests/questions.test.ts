import { describe as group, expect, it } from "vitest";
import { type Ask, questionFields, questionInput } from "../src/asks";

const base: Ask = { id: "q1", call: null, index: null, tool: "hotels.book", input: null, seconds_left: 60 };

group("a tool's form", () => {
  const ask: Ask = {
    ...base, question: "Where?", schema: {
      type: "object", required: ["city", "nights"],
      properties: {
        city: { type: "string", title: "City", description: "Where to stay" },
        nights: { type: "integer" }, budget: { type: "number" }, breakfast: { type: "boolean" },
        stars: { type: "string", enum: ["3", "4"] },
      },
    } as Ask["schema"],
  };

  it("is read from its schema", () => {
    expect(questionFields(ask)).toEqual([
      { name: "city", type: "text", label: "City", hint: "Where to stay" },
      { name: "nights", type: "number", integer: true },
      { name: "budget", type: "number", optional: true },
      { name: "breakfast", type: "yes_no", optional: true },
      { name: "stars", type: "choice", options: ["3", "4"], optional: true },
    ]);
  });

  it("leaves out what is optional and empty, and wants whole numbers where asked", () => {
    const fields = questionFields(ask) ?? [];
    expect(questionInput(fields, { city: "Lisbon", nights: "3" })).toEqual(
      { city: "Lisbon", nights: 3, breakfast: false });
    expect(questionInput(fields, { city: "Lisbon", nights: "3.5" })).toBe("nights: give a whole number");
    expect(questionInput(fields, { city: "Lisbon", nights: "" })).toBe("nights: give a number");
    expect(questionInput(fields, { city: "Lisbon", nights: "2", budget: "99.5", stars: "4" })).toEqual(
      { city: "Lisbon", nights: 2, budget: 99.5, breakfast: false, stars: "4" });
    expect(questionInput(fields, { city: "Lisbon", nights: "2", stars: "6" })).toBe("stars: choose one");
  });

  it("is not shown when it holds what the page cannot show", () => {
    for (const properties of [{ a: { type: "array" } }, { a: { type: "object" } }, {}]) {
      expect(questionFields({ ...base, question: "x", schema: { properties } })).toBeNull();
    }
    expect(questionFields({ ...base, question: "x" })).toBeNull();
  });

  it("the agent's own fields are used as they are", () => {
    const fields = [{ name: "answer", type: "text" as const }];
    expect(questionFields({ ...base, question: "x", fields })).toBe(fields);
  });
});
