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
/** Per text, so that one long message cannot crowd out the others of its ticket. */
export const MAX_SEARCH_UNIQUE_WORDS = 250;
/** Per ticket: about 54 KB of blind tokens. */
const MAX_SEARCH_DOCUMENT_WORDS = 2_000;
export const MAX_SEARCH_QUERY_TERMS = 16;

/**
 * Precedes every indexed word of text that customers may see; words found in internal notes alone
 * go without, and so do documents from before this mark existed. The `unicode61` tokenizer takes the
 * private-use character as part of the word, and no query can name it: `extractSearchWords` drops it.
 */
const PUBLIC_WORD_MARK = "\uE000";

/** Text to index: a plain string may be seen by customers too, an internal note may not. */
export type SearchText = string | { readonly internalNote: string };

const SEARCH_TOKEN_TRUNCATED_BYTES = 16; // 128 bits -> exact 26 unpadded RFC 4648 base32 chars
// Include Unicode combining marks (\p{M}) so Indic, Thai, and combining-diacritic words stay intact.
const UNICODE_WORD_REGEX = /[\p{L}\p{M}\p{N}]+/gu;
const HAS_LETTER_OR_NUMBER_REGEX = /[\p{L}\p{N}]/u;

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

function truncateToUtf8Bytes(text: string, maxBytes: number): string {
  // Every UTF-16 code unit encodes to at most 3 UTF-8 bytes (surrogate pairs: 2 units -> 4 bytes).
  if (text.length <= Math.floor(maxBytes / 3)) {
    return text;
  }
  const { read } = new TextEncoder().encodeInto(text, new Uint8Array(maxBytes));
  return text.slice(0, read);
}

/**
 * Extracts normalized, deduplicated Unicode search words from text:
 * - Caps input at 256 KiB UTF-8 on a valid Unicode scalar boundary
 * - Normalizes with NFKC + lowercase
 * - Matches `[\p{L}\p{N}]+` words of length 2..64
 * - Deduplicates up to 250 unique words
 */
export function extractSearchWords(text: string): string[] {
  const seen = new Set<string>();
  const normalized = truncateToUtf8Bytes(text, MAX_SEARCH_INPUT_BYTES)
    .normalize("NFKC")
    .toLowerCase();
  for (const [word] of normalized.matchAll(UNICODE_WORD_REGEX)) {
    if (
      word.length >= MIN_SEARCH_WORD_LENGTH &&
      word.length <= MAX_SEARCH_WORD_LENGTH &&
      HAS_LETTER_OR_NUMBER_REGEX.test(word)
    ) {
      seen.add(word);
      if (seen.size >= MAX_SEARCH_UNIQUE_WORDS) {
        break;
      }
    }
  }
  return [...seen];
}

function assertNonEmptyOrgId(organizationId: string): void {
  if (typeof organizationId !== "string" || organizationId.trim().length === 0) {
    throw new CryptoIntegrityError("Organization ID is required for search token operations.");
  }
}

/**
 * 128-bit HMAC-SHA-256 search token of a normalized word, encoded as 26-char unpadded lowercase
 * RFC 4648 base32 (`[a-z2-7]{26}`). Bound to the organization so tenants never share a token.
 */
async function computeSearchToken(
  key: CryptoKey,
  organizationId: string,
  word: string,
): Promise<string> {
  const payload = utf8Encode(JSON.stringify([organizationId, word]));
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, payload));
  return encodeBase32(mac.subarray(0, SEARCH_TOKEN_TRUNCATED_BYTES));
}

/**
 * Transforms ticket subject/message text(s) into the FTS5 `content` string according to `SEARCH_ENCRYPTION_MODE`:
 * - `"blind_tokens"` (fail-closed default): space-joined 26-char base32 HMAC tokens (`[a-z2-7]{26}`)
 * - `"metadata_only"`: `""` (nothing from encrypted fields enters FTS5)
 * - `"plaintext_fts"`: space-joined normalized words (explicit opt-in only)
 *
 * When a document exceeds the overall word cap the last texts lose out, so pass the important ones first.
 */
export async function indexSearchContent(
  keyring: Keyring,
  mode: SearchEncryptionMode | string | undefined | null,
  organizationId: string,
  texts: string | readonly SearchText[],
  keyId: string = keyring.activeKeyId,
): Promise<string> {
  assertNonEmptyOrgId(organizationId);
  const resolvedMode = resolveSearchEncryptionMode(mode);
  if (resolvedMode === "metadata_only") {
    return "";
  }

  // Words in order of their first occurrence, each with its mark. A full document takes no more
  // words, but still learns from older texts which of its words customers may see.
  const marks = new Map<string, string>();
  for (const text of typeof texts === "string" ? [texts] : texts) {
    const isNote = typeof text !== "string";
    for (const word of extractSearchWords(isNote ? text.internalNote : text)) {
      if (marks.has(word) ? !isNote : marks.size < MAX_SEARCH_DOCUMENT_WORDS) {
        marks.set(word, isNote ? "" : PUBLIC_WORD_MARK);
      }
    }
  }
  const words = Array.from(marks, ([word, mark]) => mark + word);
  if (resolvedMode === "plaintext_fts") {
    return words.join(" ");
  }
  const key = await keyring.getSearchTokenKey(keyId);
  const tokens = await Promise.all(
    words.map((word) => computeSearchToken(key, organizationId, word)),
  );
  return tokens.join(" ");
}

/**
 * Builds an FTS5 `MATCH` query string from a user search query according to `SEARCH_ENCRYPTION_MODE`:
 * - `"blind_tokens"` (fail-closed default): AND-s across query terms and OR-s across all `keyring.keyIds` per term
 *   (e.g. `(tok_k2 OR tok_k1) AND (tok2_k2 OR tok2_k1)`) for seamless search during key rotation
 * - `"metadata_only"`: returns `null` (caller skips FTS5)
 * - `"plaintext_fts"`: returns a safely quoted FTS5 prefix query (words hold no quotes to escape)
 *
 * With `publicOnly`, words that only occur in internal notes do not match.
 */
export async function buildFtsQuery(
  keyring: Keyring,
  mode: SearchEncryptionMode | string | undefined | null,
  organizationId: string,
  userQuery: string,
  publicOnly = false,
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
  const marks = publicOnly ? [PUBLIC_WORD_MARK] : [PUBLIC_WORD_MARK, ""];
  const anyOf = (terms: readonly string[]) =>
    terms.length === 1 ? terms[0]! : `(${terms.join(" OR ")})`;
  if (resolvedMode === "plaintext_fts") {
    return words.map((word) => anyOf(marks.map((mark) => `"${mark}${word}"*`))).join(" AND ");
  }

  const keys = await Promise.all(
    [keyring.activeKeyId, ...keyring.retiredKeyIds()].map((id) => keyring.getSearchTokenKey(id)),
  );
  const terms = await Promise.all(
    words.map(async (word) => {
      const tokens = await Promise.all(
        keys.flatMap((key) =>
          marks.map((mark) => computeSearchToken(key, organizationId, mark + word)),
        ),
      );
      return anyOf([...new Set(tokens)]);
    }),
  );
  return terms.join(" AND ");
}
