// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

/**
 * Ensures a Uint8Array is backed by a concrete ArrayBuffer (for Web Crypto BufferSource compatibility).
 */
export function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

/**
 * Encodes a UTF-8 string into an ArrayBuffer-backed Uint8Array.
 */
export function utf8Encode(value: string): Uint8Array<ArrayBuffer> {
  return toArrayBufferBytes(UTF8_ENCODER.encode(value));
}

/**
 * Strictly decodes UTF-8 bytes into a string, throwing TypeError on invalid UTF-8 sequences.
 */
export function utf8Decode(bytes: Uint8Array): string {
  return UTF8_DECODER.decode(bytes);
}

/**
 * Concatenates multiple Uint8Array chunks into a single ArrayBuffer-backed Uint8Array.
 */
export function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const totalLength = chunks.reduce((total, chunk) => total + chunk.byteLength, 0);
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/** ES2026 `Uint8Array` base64 / hex methods: native in `workerd`, not yet in TypeScript's `lib`. */
interface NativeCodecs {
  toBase64(options: { alphabet: "base64url"; omitPadding: true }): string;
  toHex(): string;
}
interface NativeCodecsConstructor {
  fromBase64(
    input: string,
    options: { alphabet: "base64url"; lastChunkHandling: "strict" },
  ): Uint8Array<ArrayBuffer>;
  fromHex(input: string): Uint8Array<ArrayBuffer>;
}

/**
 * Encodes bytes as unpadded RFC 4648 §5 base64url (`[A-Za-z0-9_-]`).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  return (bytes as unknown as NativeCodecs).toBase64({ alphabet: "base64url", omitPadding: true });
}

/**
 * Strictly decodes unpadded RFC 4648 §5 base64url (`[A-Za-z0-9_-]`).
 * Rejects padding (`=`), standard base64 (`+`, `/`), whitespace, invalid lengths,
 * and non-canonical non-zero trailing padding bits.
 */
export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  // The native decoder skips ASCII whitespace and accepts `=`, so both are rejected up front.
  if (typeof input !== "string" || /[^A-Za-z0-9_-]/.test(input) || input.length % 4 === 1) {
    throw new RangeError("Invalid base64url input.");
  }
  try {
    return (Uint8Array as unknown as NativeCodecsConstructor).fromBase64(
      input.padEnd(Math.ceil(input.length / 4) * 4, "="),
      { alphabet: "base64url", lastChunkHandling: "strict" },
    );
  } catch {
    throw new RangeError("Non-canonical trailing bits in base64url input.");
  }
}

/**
 * Encodes bytes as unpadded lowercase RFC 4648 §6 base32 (`[a-z2-7]`).
 */
export function encodeBase32(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 31]!;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31]!;
  }
  return out;
}

/**
 * Encodes bytes as lowercase hexadecimal (`[0-9a-f]`).
 */
export function encodeHex(bytes: Uint8Array): string {
  return (bytes as unknown as NativeCodecs).toHex();
}

/**
 * Strictly decodes hexadecimal strings (even length, `[0-9a-fA-F]`).
 */
export function decodeHex(input: string): Uint8Array<ArrayBuffer> {
  try {
    return (Uint8Array as unknown as NativeCodecsConstructor).fromHex(input);
  } catch {
    throw new RangeError("Hex input must be an even-length string of hex digits.");
  }
}

/**
 * Length-safe constant-time byte-array equality. `timingSafeEqual` throws on a length mismatch, so
 * that case compares `a` with itself to take the same time before returning `false`.
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const sameLength = a.byteLength === b.byteLength;
  return crypto.subtle.timingSafeEqual(a, sameLength ? b : a) && sameLength;
}

/**
 * Length-safe constant-time UTF-8 string equality.
 */
export function timingSafeEqualStrings(a: string, b: string): boolean {
  return timingSafeEqualBytes(utf8Encode(a), utf8Encode(b));
}
