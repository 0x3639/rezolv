// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

/** Parses JSON, returning `undefined` when `raw` is missing or malformed. */
export function tryParseJson(raw: string | null | undefined): unknown {
  if (typeof raw !== "string") {
    return undefined;
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

/** Reads a JSON string array column; malformed JSON yields `[]` and non-string items are dropped. */
export function parseJsonStrings(raw: string | null | undefined): string[] {
  const parsed = tryParseJson(raw);
  return Array.isArray(parsed)
    ? parsed.filter((item): item is string => typeof item === "string" && item.length > 0)
    : [];
}

/** Reads a JSON object column; anything other than an object yields `null`. */
export function parseJsonObject(raw: string | null | undefined): Record<string, unknown> | null {
  const parsed = tryParseJson(raw);
  return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : null;
}
