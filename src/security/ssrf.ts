// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  checkDestination,
  isBlockedIpv4,
  isBlockedIpv6,
  stripTrailingDots,
  type Ipv4Octets,
  type Ipv6Hextets,
  type SsrfHostInput,
  type SsrfScheme,
} from "../core/adapters/ssrf";
import { AppError, ERROR_CODES, ValidationError } from "../shared/errors";

export const MAX_URL_LENGTH = 4_096;
export const DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query";
export const DEFAULT_DOH_TIMEOUT_MS = 3_000;

export const CLOUD_METADATA_HOSTS = new Set<string>([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "metadata.azure.internal",
  "metadata.aws.internal",
]);

export const PRIVATE_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".lan",
  ".corp",
  ".intranet",
  ".arpa",
  ".invalid",
] as const;

export const TEST_RESERVED_SUFFIXES = [".test", ".example"] as const;

export const SLACK_WEBHOOK_HOSTS = new Set<string>(["hooks.slack.com", "hooks.slack-gov.com"]);

export const SLACK_WEBHOOK_PATH_REGEX = /^\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+$/;
export const TELEGRAM_BOT_TOKEN_REGEX = /^\d{5,15}:[A-Za-z0-9_-]{30,64}$/;
export const TELEGRAM_NUMERIC_CHAT_ID_REGEX = /^-?\d{1,20}$/;
export const TELEGRAM_CHAT_ID_REGEX = /^-?\d{1,20}$|^@[A-Za-z0-9_]{5,32}$/;

export type SsrfBlockReason =
  | "invalid_url"
  | "disallowed_scheme"
  | "embedded_credentials"
  | "disallowed_port"
  | "empty_host"
  | "obfuscated_ip"
  | "invalid_ipv6"
  | "missing_self_hosts"
  | "self_host"
  | "metadata_host"
  | "private_or_reserved_host"
  | "blocked_ip"
  | "dns_resolution_failed"
  | "dns_blocked_ip"
  | "dns_blocked_cname";

export interface SsrfSelfHostSources {
  readonly selfHosts?: readonly string[];
  readonly appUrl?: string;
  readonly additionalSelfHosts?: string | readonly string[];
  readonly deploymentHosts?: string | readonly string[];
}

export interface SsrfClassifyOptions extends SsrfSelfHostSources {
  readonly appEnv?: string;
  readonly allowLocalWebhooks?: boolean;
  readonly allowTestDomains?: boolean;
}

export interface AssertSafeWebhookOptions extends SsrfClassifyOptions {
  readonly fetchFn?: typeof fetch;
  readonly dohUrl?: string;
  readonly dnsTimeoutMs?: number;
}

export type SsrfClassification =
  | {
      readonly allowed: true;
      readonly normalizedUrl: string;
      readonly hostname: string;
      readonly scheme: "https" | "http";
      readonly hostKind: "ipv4" | "ipv6" | "domain";
      readonly allowLocal: boolean;
    }
  | {
      readonly allowed: false;
      readonly reason: SsrfBlockReason;
      readonly message: string;
    };

export interface VerifiedWebhookDestination {
  readonly normalizedUrl: string;
  readonly hostname: string;
  readonly scheme: "https" | "http";
  readonly hostKind: "ipv4" | "ipv6" | "domain";
  readonly resolvedIps: readonly string[];
}

export class SsrfBlockedError extends AppError {
  readonly reason: SsrfBlockReason;

  constructor(reason: SsrfBlockReason, message: string) {
    super(ERROR_CODES.SSRF_BLOCKED, message, 400, { reason });
    this.reason = reason;
  }
}

/**
 * O(n) linear trailing-dot stripper (replaces backtracking `/\.+$/` regex).
 */
export function stripTrailingDotsLinear(input: string): string {
  let end = input.length;
  while (end > 0 && input.charCodeAt(end - 1) === 46) {
    end -= 1;
  }
  return end === input.length ? input : input.slice(0, end);
}

/**
 * Defense-in-depth check for RFC 6890 IPv4 6to4 relay anycast (`192.88.99.0/24`),
 * synchronized with `formal/net_html/Ssrf.bend`.
 */
function isExtraReservedIpv4(ip: Ipv4Octets): boolean {
  return ip.a === 192 && ip.b === 88 && ip.c === 99;
}

/**
 * Defense-in-depth check for RFC 6890 IPv6 special blocks (`2001:2::/48`
 * benchmarking, `2001:10::/28` ORCHID, `3fff::/20` RFC 9637 documentation),
 * synchronized with `formal/net_html/Ssrf.bend`.
 */
function isExtraReservedIpv6(ip: Ipv6Hextets): boolean {
  const [h0, h1, h2] = ip;
  const isBenchmarking = h0 === 0x2001 && h1 === 0x0002 && h2 === 0x0000;
  const isOrchid = h0 === 0x2001 && (h1 & 0xfff0) === 0x0010;
  const isDoc3fff = h0 === 0x3fff && (h1 & 0xf000) === 0x0000;
  return isBenchmarking || isOrchid || isDoc3fff;
}

export function ipv4OctetsToU32(ip: Ipv4Octets): number {
  return (((ip.a << 24) >>> 0) | (ip.b << 16) | (ip.c << 8) | ip.d) >>> 0;
}

export function u32ToIpv4Octets(value: number): Ipv4Octets {
  const u = value >>> 0;
  return {
    a: (u >>> 24) & 0xff,
    b: (u >>> 16) & 0xff,
    c: (u >>> 8) & 0xff,
    d: u & 0xff,
  };
}

/**
 * Strictly parses a canonical dotted-quad IPv4 literal (`a.b.c.d`, each octet
 * decimal `0..255` with no leading zeros like `0177`, no hex, no shorthand).
 */
export function parseIpv4Strict(raw: string): Ipv4Octets | null {
  const parts = raw.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) {
      return null;
    }
    if (part.length > 1 && part.charCodeAt(0) === 48) {
      return null;
    }
    for (let i = 0; i < part.length; i++) {
      const c = part.charCodeAt(i);
      if (c < 48 || c > 57) {
        return null;
      }
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return null;
    }
    octets.push(n);
  }
  return {
    a: octets[0] as number,
    b: octets[1] as number,
    c: octets[2] as number,
    d: octets[3] as number,
  };
}

/**
 * Detects non-canonical / obfuscated IPv4 notations (hex `0x7f000001`, octal
 * `0177.0.0.1`, integer `2130706433`, shorthand `127.1`, or leading-zero
 * octets `127.0.0.01`) that WHATWG `new URL()` silently normalizes.
 */
export function isObfuscatedIpv4Literal(rawHost: string): boolean {
  const trimmed = stripTrailingDotsLinear(rawHost);
  if (trimmed.length === 0 || trimmed.startsWith("[") || trimmed.includes(":")) {
    return false;
  }
  const parts = trimmed.split(".");
  if (parts.length < 1 || parts.length > 4) {
    return false;
  }
  const numericPartPattern = /^(?:0x[0-9a-f]+|\d+)$/i;
  for (const part of parts) {
    if (!numericPartPattern.test(part)) {
      return false;
    }
  }
  // All 1..4 labels are numeric/octal/hex: obfuscated unless it is strict canonical 4-octet decimal.
  return parseIpv4Strict(trimmed) === null;
}

/**
 * Strictly parses an IPv6 literal (with or without enclosing `[...]`) into 8
 * unsigned 16-bit hextets. Supports `::` compression and IPv4-embedded tails
 * (e.g. `::ffff:169.254.169.254`, `::127.0.0.1`). Rejects zone IDs (`%...`),
 * non-canonical embedded IPv4, multiple `::`, and malformed hextets.
 */
export function parseIpv6Strict(raw: string): Ipv6Hextets | null {
  let inner = raw;
  if (inner.startsWith("[") || inner.endsWith("]")) {
    if (!inner.startsWith("[") || !inner.endsWith("]")) {
      return null;
    }
    inner = inner.slice(1, -1);
  }
  if (inner.length === 0 || inner.includes("%") || inner.includes(":::")) {
    return null;
  }

  const doubleColonParts = inner.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const hasCompression = doubleColonParts.length === 2;
  const leftRaw = doubleColonParts[0] ?? "";
  const rightRaw = hasCompression ? (doubleColonParts[1] ?? "") : "";

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (side.length === 0) {
      return [];
    }
    if (side.startsWith(":") || side.endsWith(":")) {
      return null;
    }
    const tokens = side.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i] as string;
      if (tok.length === 0) {
        return null;
      }
      if (tok.includes(".")) {
        if (!allowIpv4Tail || i !== tokens.length - 1) {
          return null;
        }
        const v4 = parseIpv4Strict(tok);
        if (v4 === null) {
          return null;
        }
        hextets.push(((v4.a << 8) | v4.b) & 0xffff);
        hextets.push(((v4.c << 8) | v4.d) & 0xffff);
      } else {
        if (tok.length > 4 || !/^[0-9a-fA-F]{1,4}$/.test(tok)) {
          return null;
        }
        hextets.push(Number.parseInt(tok, 16));
      }
    }
    return hextets;
  };

  const left = parseSide(leftRaw, !hasCompression);
  if (left === null) {
    return null;
  }
  const right = hasCompression ? parseSide(rightRaw, true) : [];
  if (right === null) {
    return null;
  }

  if (hasCompression) {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    const full = [...left, ...new Array<number>(missing).fill(0), ...right];
    if (full.length !== 8) {
      return null;
    }
    return [
      full[0] as number,
      full[1] as number,
      full[2] as number,
      full[3] as number,
      full[4] as number,
      full[5] as number,
      full[6] as number,
      full[7] as number,
    ];
  }

  if (left.length !== 8) {
    return null;
  }
  return [
    left[0] as number,
    left[1] as number,
    left[2] as number,
    left[3] as number,
    left[4] as number,
    left[5] as number,
    left[6] as number,
    left[7] as number,
  ];
}

function normalizeHostEntry(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
    return null;
  }
  let host = trimmed;
  if (trimmed.includes("://")) {
    try {
      host = new URL(trimmed).hostname;
    } catch {
      return null;
    }
  } else {
    const slashIdx = host.indexOf("/");
    if (slashIdx !== -1) {
      host = host.slice(0, slashIdx);
    }
    if (!host.startsWith("[")) {
      const colonIdx = host.indexOf(":");
      if (colonIdx !== -1) {
        host = host.slice(0, colonIdx);
      }
    }
  }
  host = host.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    return host;
  }
  const stripped = host.length <= 512 ? stripTrailingDots(host) : stripTrailingDotsLinear(host);
  return stripped.length > 0 ? stripped : null;
}

/**
 * Builds the canonical lowercase, trailing-dot-stripped set of deployment self-hosts
 * from `APP_URL`, `ADDITIONAL_SELF_HOSTS`, `system_state.deployment_hosts`, and explicit entries.
 */
export function buildSelfHosts(sources: SsrfSelfHostSources): Set<string> {
  const set = new Set<string>();
  const addEntry = (value: string): void => {
    const normalized = normalizeHostEntry(value);
    if (normalized !== null) {
      set.add(normalized);
    }
  };

  if (sources.appUrl) {
    addEntry(sources.appUrl);
  }
  if (sources.selfHosts) {
    for (const h of sources.selfHosts) {
      addEntry(h);
    }
  }
  if (typeof sources.additionalSelfHosts === "string") {
    for (const part of sources.additionalSelfHosts.split(/[,\s]+/)) {
      addEntry(part);
    }
  } else if (Array.isArray(sources.additionalSelfHosts)) {
    for (const part of sources.additionalSelfHosts) {
      addEntry(part);
    }
  }
  if (typeof sources.deploymentHosts === "string") {
    const trimmed = sources.deploymentHosts.trim();
    if (trimmed.startsWith("[")) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (typeof item === "string") {
              addEntry(item);
            }
          }
        }
      } catch {
        // Ignore malformed JSON list; other self-host sources still apply.
      }
    } else if (trimmed.length > 0) {
      for (const part of trimmed.split(/[,\s]+/)) {
        addEntry(part);
      }
    }
  } else if (Array.isArray(sources.deploymentHosts)) {
    for (const part of sources.deploymentHosts) {
      addEntry(part);
    }
  }

  return set;
}

function extractRawAuthorityHost(rawUrl: string): string | null {
  const schemeEnd = rawUrl.indexOf("://");
  if (schemeEnd === -1) {
    return null;
  }
  const rest = rawUrl.slice(schemeEnd + 3);
  let end = rest.length;
  for (let i = 0; i < rest.length; i++) {
    const c = rest.charCodeAt(i);
    // '/', '?', '#', '\\'
    if (c === 47 || c === 63 || c === 35 || c === 92) {
      end = i;
      break;
    }
  }
  const authority = rest.slice(0, end);
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]");
    return closeIdx === -1 ? hostPort : hostPort.slice(0, closeIdx + 1);
  }
  const colonIdx = hostPort.indexOf(":");
  return colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx);
}

function isCloudMetadataHostname(host: string): boolean {
  return (
    CLOUD_METADATA_HOSTS.has(host) ||
    host.endsWith(".metadata.google.internal") ||
    host.endsWith(".metadata.goog")
  );
}

function hasDisallowedPrivateSuffix(host: string, allowTestDomains: boolean): boolean {
  for (const suffix of PRIVATE_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return true;
    }
  }
  if (!allowTestDomains) {
    for (const suffix of TEST_RESERVED_SUFFIXES) {
      if (host.endsWith(suffix)) {
        return true;
      }
    }
  }
  return false;
}

function classifyDomainHost(
  host: string,
  selfHosts: ReadonlySet<string>,
  allowLocal: boolean,
  allowTestDomains: boolean,
): { ok: true; input: SsrfHostInput } | { ok: false; reason: SsrfBlockReason; message: string } {
  const isMeta = isCloudMetadataHostname(host);
  const matchesSelf = selfHosts.has(host);

  if (isMeta) {
    return {
      ok: false,
      reason: "metadata_host",
      message: "Cloud metadata hostnames are unconditionally blocked.",
    };
  }
  if (matchesSelf) {
    return {
      ok: false,
      reason: "self_host",
      message: "Webhook destination cannot target this deployment's own hostname.",
    };
  }

  const isLocalhost = host === "localhost" || host.endsWith(".localhost");
  const isSingleLabel = !host.includes(".");
  const hasPrivateSuffix = hasDisallowedPrivateSuffix(host, allowTestDomains);

  // Even in dev mode with allowLocal, non-localhost private suffixes (.internal, .local, .arpa, etc.)
  // remain blocked; only localhost / *.localhost are relaxed in dev.
  if (hasPrivateSuffix && !isLocalhost) {
    return {
      ok: false,
      reason: "private_or_reserved_host",
      message: "Private or reserved DNS suffix is not allowed.",
    };
  }

  const isLocalhostOrLocal = isLocalhost || isSingleLabel || hasPrivateSuffix;
  const domainInput: SsrfHostInput = {
    kind: "domain",
    isLocalhostOrLocal,
    isCloudMetadataHost: isMeta,
    matchesSelfHost: matchesSelf,
  };

  if (!allowLocal && isLocalhostOrLocal) {
    return {
      ok: false,
      reason: "private_or_reserved_host",
      message: "Localhost, single-label, and private-suffix hosts are not allowed.",
    };
  }

  return { ok: true, input: domainInput };
}

/**
 * Pure synchronous URL + host + IP SSRF classifier backed by the formally
 * verified Bend kernel (`src/core/adapters/ssrf.ts`).
 */
export function classifyDestinationUrl(
  rawUrl: string,
  options: SsrfClassifyOptions = {},
): SsrfClassification {
  if (typeof rawUrl !== "string") {
    return { allowed: false, reason: "invalid_url", message: "Destination URL is empty." };
  }
  if (rawUrl.length > MAX_URL_LENGTH) {
    return {
      allowed: false,
      reason: "invalid_url",
      message: `Destination URL exceeds maximum length of ${MAX_URL_LENGTH} characters.`,
    };
  }

  const trimmedInput = rawUrl.trim();
  if (trimmedInput.length === 0) {
    return { allowed: false, reason: "invalid_url", message: "Destination URL is empty." };
  }

  const allowLocal = options.appEnv === "development" && options.allowLocalWebhooks === true;
  const allowTestDomains = options.allowTestDomains === true;
  const selfHosts = buildSelfHosts(options);

  // Fail closed whenever appEnv !== "development" and selfHosts is unconfigured
  // (covers production, staging, omitted appEnv, or env typos).
  if (options.appEnv !== "development" && selfHosts.size === 0) {
    return {
      allowed: false,
      reason: "missing_self_hosts",
      message:
        "At least one deployment self-host (appUrl, selfHosts, or deploymentHosts) is required outside development.",
    };
  }

  // Check raw authority BEFORE WHATWG URL normalization to catch hex/octal/integer IPv4 and IPv6 zone IDs.
  const rawAuthHost = extractRawAuthorityHost(trimmedInput);
  if (rawAuthHost !== null) {
    if (rawAuthHost.startsWith("[")) {
      if (rawAuthHost.includes("%") || parseIpv6Strict(rawAuthHost) === null) {
        return {
          allowed: false,
          reason: "invalid_ipv6",
          message: "Malformed or zone-scoped IPv6 literal is not allowed.",
        };
      }
    } else if (isObfuscatedIpv4Literal(rawAuthHost)) {
      return {
        allowed: false,
        reason: "obfuscated_ip",
        message: "Non-canonical (hex, octal, integer, or shorthand) IPv4 literals are not allowed.",
      };
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmedInput);
  } catch {
    return { allowed: false, reason: "invalid_url", message: "Destination URL is malformed." };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return {
      allowed: false,
      reason: "embedded_credentials",
      message: "Embedded URL credentials are not allowed.",
    };
  }

  const scheme: SsrfScheme =
    parsed.protocol === "https:" ? "https" : parsed.protocol === "http:" ? "http" : "other";
  if (scheme === "other" || (scheme === "http" && !allowLocal)) {
    return {
      allowed: false,
      reason: "disallowed_scheme",
      message: allowLocal
        ? "Only https: and http: schemes are allowed."
        : "Only https: URLs are allowed in production.",
    };
  }

  if (!allowLocal && parsed.port !== "" && parsed.port !== "443") {
    return {
      allowed: false,
      reason: "disallowed_port",
      message: "Only default HTTPS port 443 is allowed in production.",
    };
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (rawHostname.length === 0) {
    return { allowed: false, reason: "empty_host", message: "URL hostname is empty." };
  }

  if (rawHostname.startsWith("[") || rawHostname.includes(":")) {
    const hextets = parseIpv6Strict(rawHostname);
    if (hextets === null) {
      return {
        allowed: false,
        reason: "invalid_ipv6",
        message: "Invalid IPv6 host literal.",
      };
    }
    if (selfHosts.has(rawHostname)) {
      return {
        allowed: false,
        reason: "self_host",
        message: "Webhook destination cannot target this deployment's own address.",
      };
    }
    const verdict = checkDestination(scheme, { kind: "ipv6", ip: hextets }, allowLocal);
    if (verdict !== "allowed" || isExtraReservedIpv6(hextets)) {
      return {
        allowed: false,
        reason: "blocked_ip",
        message: "Target IPv6 address is in a blocked or non-public range.",
      };
    }
    return {
      allowed: true,
      normalizedUrl: parsed.toString(),
      hostname: rawHostname,
      scheme,
      hostKind: "ipv6",
      allowLocal,
    };
  }

  if (rawHostname.length > 512) {
    return {
      allowed: false,
      reason: "invalid_url",
      message: "Hostname exceeds maximum allowed length.",
    };
  }

  const canonicalHost = stripTrailingDots(rawHostname);
  if (canonicalHost.length === 0) {
    return { allowed: false, reason: "empty_host", message: "Canonical hostname is empty." };
  }

  const ipv4 = parseIpv4Strict(canonicalHost);
  if (ipv4 !== null) {
    if (selfHosts.has(canonicalHost)) {
      return {
        allowed: false,
        reason: "self_host",
        message: "Webhook destination cannot target this deployment's own address.",
      };
    }
    const verdict = checkDestination(scheme, { kind: "ipv4", ip: ipv4 }, allowLocal);
    if (verdict !== "allowed" || isExtraReservedIpv4(ipv4)) {
      return {
        allowed: false,
        reason: "blocked_ip",
        message: "Target IPv4 address is in a blocked or non-public range.",
      };
    }
    return {
      allowed: true,
      normalizedUrl: parsed.toString(),
      hostname: canonicalHost,
      scheme,
      hostKind: "ipv4",
      allowLocal,
    };
  }

  const domainCheck = classifyDomainHost(canonicalHost, selfHosts, allowLocal, allowTestDomains);
  if (!domainCheck.ok) {
    return {
      allowed: false,
      reason: domainCheck.reason,
      message: domainCheck.message,
    };
  }

  const verdict = checkDestination(scheme, domainCheck.input, allowLocal);
  if (verdict !== "allowed") {
    return {
      allowed: false,
      reason: "private_or_reserved_host",
      message: "Target domain failed SSRF host policy check.",
    };
  }

  return {
    allowed: true,
    normalizedUrl: parsed.toString(),
    hostname: canonicalHost,
    scheme,
    hostKind: "domain",
    allowLocal,
  };
}

interface DohAnswer {
  readonly type?: number;
  readonly data?: string;
}

interface DohResponse {
  readonly Status?: number;
  readonly Answer?: readonly DohAnswer[];
}

const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

async function queryDohRecord(
  hostname: string,
  recordType: "A" | "AAAA",
  fetchFn: typeof fetch,
  dohUrl: string,
  timeoutMs: number,
): Promise<DohResponse> {
  const queryUrl = `${dohUrl}?name=${encodeURIComponent(hostname)}&type=${recordType}`;
  const response = await fetchFn(queryUrl, {
    method: "GET",
    headers: { Accept: "application/dns-json" },
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel().catch(() => undefined);
    throw new SsrfBlockedError(
      "dns_resolution_failed",
      `DoH ${recordType} lookup returned redirect HTTP ${response.status}.`,
    );
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new SsrfBlockedError(
      "dns_resolution_failed",
      `DoH ${recordType} lookup returned HTTP ${response.status}.`,
    );
  }
  const body: unknown = await response.json();
  if (typeof body !== "object" || body === null) {
    throw new SsrfBlockedError("dns_resolution_failed", `Invalid DoH ${recordType} JSON response.`);
  }
  return body as DohResponse;
}

/**
 * Full pre-send SSRF guard combining `classifyDestinationUrl` (Bend kernel) with
 * pre-send DoH `A` + `AAAA` resolution (`https://cloudflare-dns.com/dns-query`,
 * 3s timeout, fail-closed in production). Throws `SsrfBlockedError` on any violation.
 */
export async function assertSafeWebhookDestination(
  rawUrl: string,
  options: AssertSafeWebhookOptions = {},
): Promise<VerifiedWebhookDestination> {
  const classification = classifyDestinationUrl(rawUrl, options);
  if (!classification.allowed) {
    throw new SsrfBlockedError(classification.reason, classification.message);
  }

  // IP literals already verified by Bend kernel; localhost in dev mode skips external DoH.
  if (
    classification.hostKind === "ipv4" ||
    classification.hostKind === "ipv6" ||
    (classification.allowLocal &&
      (classification.hostname === "localhost" || classification.hostname.endsWith(".localhost")))
  ) {
    return {
      normalizedUrl: classification.normalizedUrl,
      hostname: classification.hostname,
      scheme: classification.scheme,
      hostKind: classification.hostKind,
      resolvedIps: classification.hostKind === "domain" ? [] : [classification.hostname],
    };
  }

  const fetchFn = options.fetchFn ?? defaultFetch;
  const dohUrl = options.dohUrl ?? DEFAULT_DOH_URL;
  const timeoutMs = options.dnsTimeoutMs ?? DEFAULT_DOH_TIMEOUT_MS;
  const selfHosts = buildSelfHosts(options);
  const allowTestDomains = options.allowTestDomains === true;

  let aResp: DohResponse;
  let aaaaResp: DohResponse;
  try {
    [aResp, aaaaResp] = await Promise.all([
      queryDohRecord(classification.hostname, "A", fetchFn, dohUrl, timeoutMs),
      queryDohRecord(classification.hostname, "AAAA", fetchFn, dohUrl, timeoutMs),
    ]);
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      throw err;
    }
    throw new SsrfBlockedError("dns_resolution_failed", "DNS-over-HTTPS resolution failed.");
  }

  if (
    (aResp.Status !== undefined && aResp.Status !== 0) ||
    (aaaaResp.Status !== undefined && aaaaResp.Status !== 0)
  ) {
    throw new SsrfBlockedError(
      "dns_resolution_failed",
      "DNS resolution returned a non-NOERROR status.",
    );
  }

  const answers: readonly DohAnswer[] = [...(aResp.Answer ?? []), ...(aaaaResp.Answer ?? [])];
  const resolvedIps: string[] = [];

  for (const answer of answers) {
    if (typeof answer.data !== "string") {
      continue;
    }
    const data = answer.data.trim();
    if (answer.type === 5) {
      // CNAME target validation (strictly linear trailing-dot normalization)
      const lower = data.toLowerCase();
      const cnameHost =
        lower.length <= 512 ? stripTrailingDots(lower) : stripTrailingDotsLinear(lower);
      if (cnameHost.length === 0) {
        throw new SsrfBlockedError("dns_blocked_cname", "DNS CNAME resolved to empty host.");
      }
      const cnameCheck = classifyDomainHost(
        cnameHost,
        selfHosts,
        classification.allowLocal,
        allowTestDomains,
      );
      if (!cnameCheck.ok) {
        throw new SsrfBlockedError(
          "dns_blocked_cname",
          `DNS CNAME target blocked: ${cnameCheck.message}`,
        );
      }
    } else if (answer.type === 1) {
      const v4 = parseIpv4Strict(data);
      if (v4 === null || isBlockedIpv4(v4, classification.allowLocal) || isExtraReservedIpv4(v4)) {
        throw new SsrfBlockedError(
          "dns_blocked_ip",
          "DNS A record resolved to a blocked or invalid IPv4 address.",
        );
      }
      resolvedIps.push(data);
    } else if (answer.type === 28) {
      const v6 = parseIpv6Strict(data);
      if (v6 === null || isBlockedIpv6(v6, classification.allowLocal) || isExtraReservedIpv6(v6)) {
        throw new SsrfBlockedError(
          "dns_blocked_ip",
          "DNS AAAA record resolved to a blocked or invalid IPv6 address.",
        );
      }
      resolvedIps.push(data);
    }
  }

  if (resolvedIps.length === 0) {
    throw new SsrfBlockedError(
      "dns_resolution_failed",
      "DNS lookup returned no usable A or AAAA records.",
    );
  }

  return {
    normalizedUrl: classification.normalizedUrl,
    hostname: classification.hostname,
    scheme: classification.scheme,
    hostKind: classification.hostKind,
    resolvedIps,
  };
}

export type SlackWebhookValidationResult =
  | { readonly valid: true; readonly normalizedUrl: string }
  | { readonly valid: false; readonly reason: string };

/**
 * Validates Slack Incoming Webhook URLs (`https://hooks.slack.com/services/T.../B.../...`
 * or `hooks.slack-gov.com`), pinning scheme, port, hostname, and path structure.
 */
export function validateSlackWebhookUrl(rawUrl: string): SlackWebhookValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.length > MAX_URL_LENGTH || rawUrl.trim().length === 0) {
    return { valid: false, reason: "Slack webhook URL is required." };
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: "Slack webhook URL is malformed." };
  }
  if (parsed.protocol !== "https:") {
    return { valid: false, reason: "Slack webhook URL must use https:." };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { valid: false, reason: "Slack webhook URL must not contain credentials." };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { valid: false, reason: "Slack webhook URL must use default HTTPS port 443." };
  }
  if (parsed.hostname.length > 512) {
    return { valid: false, reason: "Slack webhook hostname is invalid." };
  }
  const host = stripTrailingDots(parsed.hostname.toLowerCase());
  if (!SLACK_WEBHOOK_HOSTS.has(host)) {
    return {
      valid: false,
      reason: "Slack webhook host must be hooks.slack.com or hooks.slack-gov.com.",
    };
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return { valid: false, reason: "Slack webhook URL must not contain query or fragment." };
  }
  if (!SLACK_WEBHOOK_PATH_REGEX.test(parsed.pathname)) {
    return {
      valid: false,
      reason: "Slack webhook path must match /services/T.../B.../<token>.",
    };
  }
  return { valid: true, normalizedUrl: `https://${host}${parsed.pathname}` };
}

export function assertValidSlackWebhookUrl(rawUrl: string): string {
  const result = validateSlackWebhookUrl(rawUrl);
  if (!result.valid) {
    throw new ValidationError(result.reason);
  }
  return result.normalizedUrl;
}

export interface TelegramConfigInput {
  readonly botToken: string;
  readonly chatId: string | number;
  readonly numericChatIdOnly?: boolean;
}

export type TelegramConfigValidationResult =
  | {
      readonly valid: true;
      readonly botToken: string;
      readonly chatId: string;
      readonly apiUrl: string;
    }
  | { readonly valid: false; readonly reason: string };

/**
 * Builds the Telegram Bot `sendMessage` API URL using `encodeURIComponent`
 * after strictly validating `botToken`.
 */
export function buildTelegramSendMessageUrl(botToken: string): string {
  if (typeof botToken !== "string" || !TELEGRAM_BOT_TOKEN_REGEX.test(botToken)) {
    throw new ValidationError("Invalid Telegram botToken format.");
  }
  return `https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`;
}

/**
 * Validates Telegram Bot webhook configuration (`botToken` regex + numeric or
 * optional `@channel` `chatId`) and returns the safely constructed API URL.
 */
export function validateTelegramConfig(
  config: TelegramConfigInput,
): TelegramConfigValidationResult {
  if (typeof config !== "object" || config === null) {
    return { valid: false, reason: "Telegram config must be an object." };
  }
  if (typeof config.botToken !== "string" || !TELEGRAM_BOT_TOKEN_REGEX.test(config.botToken)) {
    return {
      valid: false,
      reason: "Telegram botToken must match <5-15 digits>:<30-64 token chars>.",
    };
  }

  let chatIdStr: string;
  if (typeof config.chatId === "number") {
    if (!Number.isSafeInteger(config.chatId)) {
      return { valid: false, reason: "Numeric Telegram chatId must be a safe integer." };
    }
    chatIdStr = String(config.chatId);
  } else if (typeof config.chatId === "string") {
    chatIdStr = config.chatId;
  } else {
    return { valid: false, reason: "Telegram chatId must be a string or integer." };
  }

  const chatPattern = config.numericChatIdOnly
    ? TELEGRAM_NUMERIC_CHAT_ID_REGEX
    : TELEGRAM_CHAT_ID_REGEX;
  if (!chatPattern.test(chatIdStr)) {
    return {
      valid: false,
      reason: config.numericChatIdOnly
        ? "Telegram chatId must be a numeric ID."
        : "Telegram chatId must be a numeric ID or @channel username.",
    };
  }

  return {
    valid: true,
    botToken: config.botToken,
    chatId: chatIdStr,
    apiUrl: `https://api.telegram.org/bot${encodeURIComponent(config.botToken)}/sendMessage`,
  };
}

export function assertValidTelegramConfig(config: TelegramConfigInput): {
  readonly botToken: string;
  readonly chatId: string;
  readonly apiUrl: string;
} {
  const result = validateTelegramConfig(config);
  if (!result.valid) {
    throw new ValidationError(result.reason);
  }
  return { botToken: result.botToken, chatId: result.chatId, apiUrl: result.apiUrl };
}
