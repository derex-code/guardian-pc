import { describe, expect, it } from "vitest";
import {
  countBySeverity,
  formatTime,
  isLoopback,
  kindLabel,
  looksLikeIp,
  normalizeSeverity,
  severityLabel,
  sourceLabel,
  stateLabel,
} from "./format";

describe("normalizeSeverity", () => {
  it("keeps known severities", () => {
    for (const s of ["critical", "high", "medium", "low", "info"]) expect(normalizeSeverity(s)).toBe(s);
  });

  it("maps anything else to info, so arbitrary text never becomes a CSS class", () => {
    expect(normalizeSeverity('high" onmouseover="x')).toBe("info");
    expect(normalizeSeverity("")).toBe("info");
    expect(normalizeSeverity("HIGH")).toBe("info");
  });

  it("has a label for every severity and a safe fallback", () => {
    expect(severityLabel("high")).toBe("Alta");
    expect(severityLabel("<script>")).toBe("Info");
  });
});

describe("labels", () => {
  it("translates known ids and falls back safely", () => {
    expect(kindLabel("logon_failed")).toBe("Inicio de sesión fallido");
    expect(kindLabel("desconocido")).toBe("Evento");
    expect(sourceLabel("security")).toBe("Registro de seguridad");
    expect(sourceLabel("otra")).toBe("otra");
    expect(stateLabel("access_denied")).toBe("Sin permiso");
    expect(stateLabel("???")).toBe("Desconocido");
  });
});

describe("formatTime", () => {
  it("returns a dash for invalid timestamps", () => {
    expect(formatTime(0)).toBe("—");
    expect(formatTime(-5)).toBe("—");
    expect(formatTime(Number.NaN)).toBe("—");
    expect(formatTime(Number.POSITIVE_INFINITY)).toBe("—");
  });

  it("formats a valid timestamp", () => {
    expect(formatTime(1_797_969_712, "en-GB")).toMatch(/\d{2}\/\d{2}/);
  });
});

describe("countBySeverity", () => {
  it("counts only alerts since the cutoff and normalizes unknown severities", () => {
    const alerts = [
      { severity: "high", ts: 100 },
      { severity: "high", ts: 50 },
      { severity: "medium", ts: 200 },
      { severity: "bogus", ts: 300 },
    ];
    expect(countBySeverity(alerts, 100)).toEqual({ critical: 0, high: 1, medium: 1, low: 0, info: 1 });
  });

  it("handles an empty list", () => {
    expect(countBySeverity([], 0)).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  });
});

describe("looksLikeIp", () => {
  it.each(["203.0.113.7", "8.8.8.8", " 10.0.0.1 ", "2001:db8::1", "fe80::1", "::1"])("accepts %s", (ip) => {
    expect(looksLikeIp(ip)).toBe(true);
  });

  it.each([
    "",
    "   ",
    "example.com",
    "256.1.1.1",
    "1.2.3",
    "1.2.3.4/24",
    "1.2.3.4; calc",
    "<script>",
    "1".repeat(100),
    "abcdef",
  ])("rejects %s", (ip) => {
    expect(looksLikeIp(ip)).toBe(false);
  });
});

describe("isLoopback", () => {
  it("detects loopback addresses only", () => {
    expect(isLoopback("127.0.0.1")).toBe(true);
    expect(isLoopback("::1")).toBe(true);
    expect(isLoopback("0.0.0.0")).toBe(false);
    expect(isLoopback("192.168.1.5")).toBe(false);
  });
});
