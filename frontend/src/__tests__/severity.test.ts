import { describe, expect, it } from "vitest";
import { severityFromScore, severityStyle, tlpStyle } from "@/lib/severity";

describe("Severity and TLP helpers", () => {
  it("maps numeric scores to standard severity bands", () => {
    expect(severityFromScore(95)).toBe("critical");
    expect(severityFromScore(80)).toBe("critical");
    expect(severityFromScore(65)).toBe("high");
    expect(severityFromScore(40)).toBe("medium");
    expect(severityFromScore(10)).toBe("low");
  });

  it("returns distinct semantic Tailwind classes per severity and TLP", () => {
    expect(severityStyle("critical")).toContain("red");
    expect(severityStyle("high")).toContain("orange");
    expect(severityStyle("medium")).toContain("amber");
    expect(severityStyle("low")).toContain("emerald");

    expect(tlpStyle("red")).toContain("red");
    expect(tlpStyle("amber")).toContain("amber");
    expect(tlpStyle("green")).toContain("emerald");
    expect(tlpStyle("clear")).toContain("slate");
  });
});
