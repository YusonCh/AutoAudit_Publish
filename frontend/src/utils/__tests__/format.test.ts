import { describe, it, expect } from "vitest";
import {
  formatDateTime,
  truncateText,
  stringifyJson,
  stripMarkdown,
  extractJsonSummary,
  translateError,
} from "../format";

describe("formatDateTime", () => {
  it("returns '-' for null/undefined/empty", () => {
    expect(formatDateTime(null)).toBe("-");
    expect(formatDateTime(undefined)).toBe("-");
    expect(formatDateTime("")).toBe("-");
  });

  it("returns original value for invalid date string", () => {
    expect(formatDateTime("not-a-date")).toBe("not-a-date");
  });

  it("returns localized string for valid ISO date", () => {
    const result = formatDateTime("2025-01-15T10:30:00Z");
    expect(result).not.toBe("-");
    expect(result).not.toBe("2025-01-15T10:30:00Z");
  });
});

describe("truncateText", () => {
  it("returns empty for null/undefined", () => {
    expect(truncateText(null)).toBe("");
    expect(truncateText(undefined)).toBe("");
  });

  it("returns original text when under max length", () => {
    expect(truncateText("hello", 10)).toBe("hello");
  });

  it("truncates text longer than max length with ellipsis", () => {
    const result = truncateText("hello world this is long", 10);
    expect(result).toHaveLength(13); // 10 + "..."
    expect(result).toMatch(/\.\.\.$/);
  });
});

describe("stringifyJson", () => {
  it("returns empty for null/undefined", () => {
    expect(stringifyJson(null)).toBe("");
    expect(stringifyJson(undefined)).toBe("");
  });

  it("returns string value as-is", () => {
    expect(stringifyJson("test")).toBe("test");
  });

  it("serializes objects with indentation", () => {
    expect(stringifyJson({ a: 1 })).toBe('{\n  "a": 1\n}');
  });

  it("falls back to String() for serialization errors", () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    const result = stringifyJson(circular);
    expect(typeof result).toBe("string");
    expect(result.length).toBeGreaterThan(0);
  });
});

describe("stripMarkdown", () => {
  it("returns empty for falsy input", () => {
    expect(stripMarkdown("")).toBe("");
  });

  it("strips bold markers", () => {
    expect(stripMarkdown("**bold** text")).toBe("bold text");
  });

  it("strips italic markers", () => {
    expect(stripMarkdown("*italic* text")).toBe("italic text");
  });

  it("strips inline code markers", () => {
    expect(stripMarkdown("use `code` here")).toBe("use code here");
  });

  it("replaces code blocks with placeholder", () => {
    const result = stripMarkdown("```\nconst x = 1;\n```");
    expect(result).toContain("(code block)");
  });

  it("strips links keeping text", () => {
    expect(stripMarkdown("[click here](https://example.com)")).toBe("click here");
  });

  it("removes heading markers", () => {
    expect(stripMarkdown("## Title")).toBe("Title");
  });

  it("removes blockquote markers", () => {
    expect(stripMarkdown("> quoted text")).toBe("quoted text");
  });
});

describe("extractJsonSummary", () => {
  it("returns empty for null/undefined", () => {
    expect(extractJsonSummary(null)).toBe("");
    expect(extractJsonSummary(undefined)).toBe("");
  });

  it("returns string values directly", () => {
    expect(extractJsonSummary("hello")).toBe("hello");
  });

  it("extracts object entries as key: value pairs", () => {
    const result = extractJsonSummary({ name: "Alice", age: 30 });
    expect(result).toContain("name: Alice");
    expect(result).toContain("age: 30");
  });

  it("joins array items", () => {
    const result = extractJsonSummary(["a", "b", "c"]);
    expect(result).toBe("a, b, c");
  });
});

describe("translateError", () => {
  it("returns empty for null/undefined/empty", () => {
    expect(translateError(null)).toBe("");
    expect(translateError(undefined)).toBe("");
    expect(translateError("")).toBe("");
  });

  it("detects quota exceeded patterns", () => {
    expect(translateError("quota exceeded for model v4-flash")).toBe("LLM quota exhausted");
    expect(translateError("rate limit reached")).toBe("LLM quota exhausted");
    expect(translateError("\u514d\u8d39\u6b21\u6570\u5df2\u7528\u5b8c")).toBe("LLM quota exhausted");
  });

  it("detects API key invalid patterns", () => {
    expect(translateError("Authentication Fails")).toBe("LLM API Key invalid");
    expect(translateError("api key is invalid")).toBe("LLM API Key invalid");
    expect(translateError("401 authentication error")).toBe("LLM API Key invalid");
  });

  it("detects connection refused", () => {
    expect(translateError("connection refused")).toBe("Connection timeout");
    expect(translateError("Connection refused to backend")).toBe("Connection timeout");
  });

  it("detects docker sandbox failures", () => {
    expect(translateError("docker not found")).toBe("Docker sandbox failed");
    expect(translateError("sandbox failed to start")).toBe("Docker sandbox failed");
  });

  it("detects internal server errors", () => {
    expect(translateError("HTTP Error 500 from server")).toBe("Internal server error");
  });

  it("returns first sentence of unknown errors (truncated)", () => {
    const long = "This is a very long error message that goes on and on about something bad that happened in the system.";
    const result = translateError(long);
    expect(result.length).toBeLessThanOrEqual(63); // 60 + "…"
  });
});
