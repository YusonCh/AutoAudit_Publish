import type { Tiktoken } from "js-tiktoken/lite";

let encoder: Tiktoken | null = null;
let encoderPromise: Promise<Tiktoken> | null = null;

async function getTokenizer() {
  if (!encoder) {
    encoderPromise ??= Promise.all([
      import("js-tiktoken/lite"),
      fetch("/tokenizers/cl100k_base.json").then((response) => {
        if (!response.ok) throw new Error("Tokenizer ranks failed to load");
        return response.json();
      }),
    ]).then(([{ Tiktoken }, cl100kBase]) => new Tiktoken(cl100kBase));
    encoder = await encoderPromise;
  }
  return encoder;
}

export function stringifyForTokenCount(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function estimateTokens(value: unknown): number {
  const text = stringifyForTokenCount(value);
  return text ? Math.ceil(text.length / 4) : 0;
}

export async function countTokens(value: unknown): Promise<number> {
  const text = stringifyForTokenCount(value);
  if (!text) return 0;
  try {
    return (await getTokenizer()).encode(text).length;
  } catch {
    return estimateTokens(text);
  }
}

export function formatTokenCount(value: number): string {
  return new Intl.NumberFormat("en-US").format(value);
}
