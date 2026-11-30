// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CryptoIntegrityError } from "../shared/errors";
import { SEARCH_ENCRYPTION_MODES, type SearchEncryptionMode } from "../shared/types";
import { encodeBase32, utf8Encode } from "./encoding";
import type { Keyring } from "./keys";

export { SEARCH_ENCRYPTION_MODES, type SearchEncryptionMode };

export const DEFAULT_SEARCH_ENCRYPTION_MODE: SearchEncryptionMode = "blind_tokens";
export const MAX_SEARCH_INPUT_BYTES = 256 * 1024; // 256 KiB UTF-8 cap
export const MIN_SEARCH_WORD_LENGTH = 2;
export const MAX_SEARCH_WORD_LENGTH = 64;
export const MAX_SEARCH_UNIQUE_WORDS = 250;
export const MAX_SEARCH_QUERY_TERMS = 16;

const SEARCH_TOKEN_TRUNCATED_BYTES = 16; // 128 bits -> exact 26 unpadded RFC 4648 base32 chars
// Include Unicode combining marks (\p{M}) so Indic, Thai, and combining-diacritic words stay intact.
const UNICODE_WORD_REGEX = /[\p{L}\p{M}\p{N}]+/gu;
const HAS_LETTER_OR_NUMBER_REGEX = /[\p{L}\p{N}]/u;
const UTF8_ENCODER = new TextEncoder();

/**
 * Resolves `SEARCH_ENCRYPTION_MODE` fail-closed.
 * Any unset or unrecognized value strictly defaults to `"blind_tokens"`.
 */
export function resolveSearchEncryptionMode(raw: string | undefined | null): SearchEncryptionMode {
  if (raw === "blind_tokens" || raw === "metadata_only" || raw === "plaintext_fts") {
    return raw;
  }
  return DEFAULT_SEARCH_ENCRYPTION_MODE;
}

function truncateToUtf8Bytes(
  text: string,
  maxBytes: number,
): { readonly text: string; readonly bytesUsed: number } {
  if (maxBytes <= 0 || text.length === 0) {
    return { text: "", bytesUsed: 0 };
  }
  // Every UTF-16 code unit encodes to at most 3 UTF-8 bytes (surrogate pairs: 2 units -> 4 bytes).
  if (text.length <= Math.floor(maxBytes / 3)) {
    const encoded = UTF8_ENCODER.encode(text);
    return { text, bytesUsed: encoded.byteLength };
  }
  const scratch = new Uint8Array(maxBytes);
  const { read, written } = UTF8_ENCODER.encodeInto(text, scratch);
  return {
    text: read < text.length ? text.slice(0, read) : text,
    bytesUsed: written,
  };
}

function collectSearchWordsInto(
  text: string,
  remainingBytes: number,
  seen: Set<string>,
  maxUniqueWords: number,
): number {
  if (remainingBytes <= 0 || seen.size >= maxUniqueWords || text.length === 0) {
    return remainingBytes;
  }
  const { text: capped, bytesUsed } = truncateToUtf8Bytes(text, remainingBytes);
  const normalized = capped.normalize("NFKC").toLowerCase();

  for (const match of normalized.matchAll(UNICODE_WORD_REGEX)) {
    const word = match[0];
    if (
      word.length >= MIN_SEARCH_WORD_LENGTH &&
      word.length <= MAX_SEARCH_WORD_LENGTH &&
      HAS_LETTER_OR_NUMBER_REGEX.test(word)
    ) {
      seen.add(word);
      if (seen.size >= maxUniqueWords) {
        break;
      }
    }
  }

  return Math.max(0, remainingBytes - bytesUsed);
}

/**
 * Extracts normalized, deduplicated Unicode search words from text:
 * - Caps input at 256 KiB UTF-8 on a valid Unicode scalar boundary
 * - Normalizes with NFKC + lowercase
 * - Matches `[\p{L}\p{N}]+` words of length 2..64
 * - Deduplicates up to 250 unique words
 */
export function extractSearchWords(text: string): string[] {
  if (typeof text !== "string" || text.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  collectSearchWordsInto(text, MAX_SEARCH_INPUT_BYTES, seen, MAX_SEARCH_UNIQUE_WORDS);
  return [...seen];
}

function assertNonEmptyOrgId(organizationId: string): void {
  if (typeof organizationId !== "string" || organizationId.trim().length === 0) {
    throw new CryptoIntegrityError("Organization ID is required for search token operations.");
  }
}

/**
 * Computes a single 128-bit HMAC-SHA-256 search token encoded as 26-char unpadded lowercase RFC 4648 base32 (`[a-z2-7]{26}`).
 */
export async function computeSearchToken(
  keyring: Keyring,
  organizationId: string,
  normalizedWord: string,
  keyId: string = keyring.activeKeyId,
): Promise<string> {
  assertNonEmptyOrgId(organizationId);
  const key = await keyring.getSearchTokenKey(keyId);
  const payload = utf8Encode(JSON.stringify([organizationId, normalizedWord]));
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, payload));
  return encodeBase32(mac.subarray(0, SEARCH_TOKEN_TRUNCATED_BYTES));
}

/**
 * Transforms ticket subject/message text(s) into the FTS5 `content` string according to `SEARCH_ENCRYPTION_MODE`:
 * - `"blind_tokens"` (fail-closed default): space-joined 26-char base32 HMAC tokens (`[a-z2-7]{26}`)
 * - `"metadata_only"`: `""` (nothing from encrypted fields enters FTS5)
 * - `"plaintext_fts"`: space-joined normalized words (explicit opt-in only)
 */
export async function indexSearchContent(
  keyring: Keyring,
  mode: SearchEncryptionMode | string | undefined | null,
  organizationId: string,
  texts: string | readonly string[],
  keyId: string = keyring.activeKeyId,
): Promise<string> {
  assertNonEmptyOrgId(organizationId);
  const resolvedMode = resolveSearchEncryptionMode(mode);
  if (resolvedMode === "metadata_only") {
    return "";
  }

  const inputs = typeof texts === "string" ? [texts] : texts;
  const seen = new Set<string>();
  let remainingBytes = MAX_SEARCH_INPUT_BYTES;

  for (const text of inputs) {
    if (typeof text !== "string" || text.length === 0) {
      continue;
    }
    remainingBytes = collectSearchWordsInto(text, remainingBytes, seen, MAX_SEARCH_UNIQUE_WORDS);
    if (remainingBytes <= 0 || seen.size >= MAX_SEARCH_UNIQUE_WORDS) {
      break;
    }
  }

  if (seen.size === 0) {
    return "";
  }

  const words = [...seen];
  if (resolvedMode === "plaintext_fts") {
    return words.join(" ");
  }

  const key = await keyring.getSearchTokenKey(keyId);
  const tokens: string[] = [];
  for (const word of words) {
    const payload = utf8Encode(JSON.stringify([organizationId, word]));
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, payload));
    tokens.push(encodeBase32(mac.subarray(0, SEARCH_TOKEN_TRUNCATED_BYTES)));
  }

  return tokens.join(" ");
}

/**
 * Builds an FTS5 `MATCH` query string from a user search query according to `SEARCH_ENCRYPTION_MODE`:
 * - `"blind_tokens"` (fail-closed default): AND-s across query terms and OR-s across all `keyring.keyIds` per term
 *   (e.g. `(tok_k2 OR tok_k1) AND (tok2_k2 OR tok2_k1)`) for seamless search during key rotation
 * - `"metadata_only"`: returns `null` (caller skips FTS5)
 * - `"plaintext_fts"`: returns a safely escaped/quoted FTS5 token query
 */
export async function buildFtsQuery(
  keyring: Keyring,
  mode: SearchEncryptionMode | string | undefined | null,
  organizationId: string,
  userQuery: string,
): Promise<string | null> {
  assertNonEmptyOrgId(organizationId);
  const resolvedMode = resolveSearchEncryptionMode(mode);
  if (resolvedMode === "metadata_only") {
    return null;
  }

  const words = extractSearchWords(userQuery).slice(0, MAX_SEARCH_QUERY_TERMS);
  if (words.length === 0) {
    return null;
  }

  if (resolvedMode === "plaintext_fts") {
    return words.map((word) => `"${word.replace(/"/g, '""')}"`).join(" AND ");
  }

  const orderedKeyIds = [keyring.activeKeyId, ...keyring.retiredKeyIds()];
  const keys = await Promise.all(orderedKeyIds.map((id) => keyring.getSearchTokenKey(id)));

  const termClauses: string[] = [];
  for (const word of words) {
    const payload = utf8Encode(JSON.stringify([organizationId, word]));
    const tokenSet = new Set<string>();
    for (const key of keys) {
      const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, payload));
      tokenSet.add(encodeBase32(mac.subarray(0, SEARCH_TOKEN_TRUNCATED_BYTES)));
    }
    const tokens = [...tokenSet];
    if (tokens.length === 1) {
      termClauses.push(tokens[0]!);
    } else {
      termClauses.push(`(${tokens.join(" OR ")})`);
    }
  }

  return termClauses.join(" AND ");
}
