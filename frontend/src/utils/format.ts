export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function truncateText(value: string | null | undefined, max = 120): string {
  const text = value ?? "";
  if (text.length <= max) return text;
  return `${text.slice(0, max)}...`;
}

export function stringifyJson(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

/** Remove markdown syntax while preserving plain text. */
export function stripMarkdown(md: string): string {
  if (!md) return "";
  let text = md;
  // Remove code blocks (```...```) and inline code `...`.
  text = text.replace(/```[\s\S]*?```/g, "(code block)");
  text = text.replace(/`{1,2}([^`]+?)`{1,2}/g, "$1");
  // Remove headings.
  text = text.replace(/^#{1,6}\s+/gm, "");
  // Remove bold markup.
  text = text.replace(/\*{2}([\s\S]*?)\*{2}/g, "$1");
  text = text.replace(/_{2}([\s\S]*?)_{2}/g, "$1");
  // Remove italic markup.
  text = text.replace(/\*([^*\n]+?)\*/g, "$1");
  text = text.replace(/_([^_\n]+?)_/g, "$1");
  // Remove block quotes.
  text = text.replace(/^>\s?/gm, "");
  // Remove unordered list markers.
  text = text.replace(/^[\s]*[-*+]\s+/gm, "");
  // Remove ordered list markers.
  text = text.replace(/^[\s]*\d+\.\s+/gm, "");
  // Remove horizontal rules.
  text = text.replace(/^[-*_]{3,}\s*$/gm, "");
  // Convert links from [text](url) to text.
  text = text.replace(/\[([^\]]+)\]\([^)]+\)/g, "$1");
  // Remove images.
  text = text.replace(/!\[([^\]]*)\]\([^)]+\)/g, "$1");
  // Collapse extra blank lines.
  text = text.replace(/\n{3,}/g, "\n\n");
  return text.trim();
}

/** Extract readable summaries from JSON objects to avoid raw dumps. */
export function extractJsonSummary(value: unknown, maxDepth = 1): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value
      .map((item) => extractJsonSummary(item, maxDepth))
      .filter(Boolean)
      .join(", ");
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    return entries
      .slice(0, 8)
      .map(([k, v]) => {
        const val = typeof v === "object" && v != null ? "..." : String(v);
        return `${k}: ${val}`;
      })
      .join("; ");
  }
  return String(value);
}

/** Translate backend error to simple message */
export function translateError(raw: string | null | undefined): string {
  if (!raw) return "";
  const patterns: [RegExp, string][] = [
    [/\u514d\u8d39\u6b21\u6570\u5df2\u7528\u5b8c|quota.*exceed|rate.*limit|too many requests/i, "LLM quota exhausted"],
    [/Authentication Fails|api key.*invalid|Invalid API Key|401.*authentication|api_key.*invalid/i, "LLM API Key invalid"],
    [/\u8f93\u51fa\u65e0\u6cd5\u89e3\u6790\u4e3a JSON|Expecting .* delimiter/i, "LLM response format error"],
    [/Could not connect to tenant|tenant.*not found|No such file.*chroma/i, "ChromaDB connection failed"],
    [/RustBindingsAPI|chromadb.*error/i, "ChromaDB error"],
    [/connection refused|Connection refused|timeout/i, "Connection timeout"],
    [/out of memory|OOM|MemoryError/i, "Out of memory"],
    [/docker.*not found|docker.*error|sandbox.*fail/i, "Docker sandbox failed"],
    [/HTTP Error 5\d\d|Internal Server Error/i, "Internal server error"],
  ];
  for (const [re, msg] of patterns) {
    if (re.test(raw)) return msg;
  }
  // Use the first sentence as a fallback display.
  const firstLine = raw.split(/[；;。.\n]/)[0].trim();
  return firstLine.length > 60 ? firstLine.slice(0, 60) + "…" : firstLine;
}
