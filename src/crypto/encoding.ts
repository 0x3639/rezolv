// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i++) {
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE32_ALPHABET.length; i++) {
  BASE32_DECODE_TABLE[BASE32_ALPHABET.charCodeAt(i)] = i;
}

const HEX_CHARS = "0123456789abcdef";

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
  let totalLength = 0;
  for (const chunk of chunks) {
    totalLength += chunk.byteLength;
  }
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Encodes bytes as unpadded RFC 4648 §5 base64url (`[A-Za-z0-9_-]`).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]! +
      BASE64URL_ALPHABET[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += BASE64URL_ALPHABET[(n >>> 18) & 63]! + BASE64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

/**
 * Strictly decodes unpadded RFC 4648 §5 base64url (`[A-Za-z0-9_-]`).
 * Rejects padding (`=`), standard base64 (`+`, `/`), whitespace, invalid lengths,
 * and non-canonical non-zero trailing padding bits.
 */
export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string") {
    throw new RangeError("Base64url input must be a string.");
  }
  const len = input.length;
  const rem = len % 4;
  if (rem === 1) {
    throw new RangeError("Invalid base64url length.");
  }
  if (len === 0) {
    return new Uint8Array(0);
  }

  const fullGroups = (len - rem) / 4;
  const outLen = fullGroups * 3 + (rem === 0 ? 0 : rem - 1);
  const out = new Uint8Array(outLen);

  let inIdx = 0;
  let outIdx = 0;
  for (let g = 0; g < fullGroups; g++) {
    const c0 = decodeBase64UrlChar(input, inIdx++);
    const c1 = decodeBase64UrlChar(input, inIdx++);
    const c2 = decodeBase64UrlChar(input, inIdx++);
    const c3 = decodeBase64UrlChar(input, inIdx++);
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  if (rem === 2) {
    const c0 = decodeBase64UrlChar(input, inIdx++);
    const c1 = decodeBase64UrlChar(input, inIdx++);
    if ((c1 & 0x0f) !== 0) {
      throw new RangeError("Non-canonical trailing bits in base64url input.");
    }
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
  } else if (rem === 3) {
    const c0 = decodeBase64UrlChar(input, inIdx++);
    const c1 = decodeBase64UrlChar(input, inIdx++);
    const c2 = decodeBase64UrlChar(input, inIdx++);
    if ((c2 & 0x03) !== 0) {
      throw new RangeError("Non-canonical trailing bits in base64url input.");
    }
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
  }

  return out;
}

function decodeBase64UrlChar(input: string, index: number): number {
  const code = input.charCodeAt(index);
  if (code >= 128) {
    throw new RangeError("Invalid base64url character.");
  }
  const value = BASE64URL_DECODE_TABLE[code]!;
  if (value < 0) {
    throw new RangeError("Invalid base64url character.");
  }
  return value;
}

/**
 * Encodes bytes as unpadded lowercase RFC 4648 §6 base32 (`[a-z2-7]`).
 */
export function encodeBase32(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return "";
  }
  let out = "";
  let bits = 0;
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]!;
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
 * Strictly decodes unpadded lowercase RFC 4648 §6 base32 (`[a-z2-7]`).
 * Rejects uppercase letters, padding (`=`), invalid lengths, invalid characters,
 * and non-canonical non-zero trailing bits.
 */
export function decodeBase32(input: string): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string") {
    throw new RangeError("Base32 input must be a string.");
  }
  const len = input.length;
  const rem = len % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    throw new RangeError("Invalid base32 length.");
  }
  if (len === 0) {
    return new Uint8Array(0);
  }

  const outLen = Math.floor((len * 5) / 8);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  let bits = 0;
  let value = 0;

  for (let i = 0; i < len; i++) {
    const code = input.charCodeAt(i);
    if (code >= 128) {
      throw new RangeError("Invalid base32 character.");
    }
    const digit = BASE32_DECODE_TABLE[code]!;
    if (digit < 0) {
      throw new RangeError("Invalid base32 character.");
    }
    value = (value << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[outIdx++] = (value >>> bits) & 0xff;
      value &= (1 << bits) - 1;
    }
  }

  if (bits > 0 && value !== 0) {
    throw new RangeError("Non-canonical trailing bits in base32 input.");
  }

  return out;
}

/**
 * Encodes bytes as lowercase hexadecimal (`[0-9a-f]`).
 */
export function encodeHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    out += HEX_CHARS[(b >>> 4) & 0x0f]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

/**
 * Strictly decodes hexadecimal strings (even length, `[0-9a-fA-F]`).
 */
export function decodeHex(input: string): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string" || input.length % 2 !== 0) {
    throw new RangeError("Hex input must be an even-length string.");
  }
  const out = new Uint8Array(input.length / 2);
  for (let i = 0; i < input.length; i += 2) {
    const hi = hexNibble(input.charCodeAt(i));
    const lo = hexNibble(input.charCodeAt(i + 1));
    if (hi < 0 || lo < 0) {
      throw new RangeError("Invalid hex character.");
    }
    out[i / 2] = (hi << 4) | lo;
  }
  return out;
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48; // '0'-'9'
  if (code >= 97 && code <= 102) return code - 87; // 'a'-'f'
  if (code >= 65 && code <= 70) return code - 55; // 'A'-'F'
  return -1;
}

type SubtleWithTimingSafeEqual = SubtleCrypto & {
  timingSafeEqual?: (a: ArrayBufferView | ArrayBuffer, b: ArrayBufferView | ArrayBuffer) => boolean;
};

function nativeOrFallbackTimingSafeEqual(
  a: Uint8Array<ArrayBuffer>,
  b: Uint8Array<ArrayBuffer>,
): boolean {
  const subtle = crypto.subtle as SubtleWithTimingSafeEqual;
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Length-safe constant-time byte-array equality.
 * Uses native `crypto.subtle.timingSafeEqual` on Cloudflare Workers (`workerd`),
 * and performs a dummy comparison when lengths differ to avoid fast-return leaks or RangeError.
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const aBuf = toArrayBufferBytes(a);
  const bBuf = toArrayBufferBytes(b);
  if (aBuf.byteLength !== bBuf.byteLength) {
    const dummy = aBuf.byteLength >= bBuf.byteLength ? aBuf : bBuf;
    nativeOrFallbackTimingSafeEqual(dummy, dummy);
    return false;
  }
  if (aBuf.byteLength === 0) {
    return true;
  }
  return nativeOrFallbackTimingSafeEqual(aBuf, bBuf);
}

/**
 * Length-safe constant-time UTF-8 string equality.
 */
export function timingSafeEqualStrings(a: string, b: string): boolean {
  return timingSafeEqualBytes(utf8Encode(a), utf8Encode(b));
}
