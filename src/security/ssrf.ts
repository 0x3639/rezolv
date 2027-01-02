// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  checkDestination,
  isBlockedIpv4,
  isBlockedIpv6,
  stripTrailingDots,
  type Ipv4Octets,
  type Ipv6Hextets,
  type SsrfScheme,
} from "../core/adapters/ssrf";
import type { Env } from "../env";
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

interface AllowedDestination {
  readonly normalizedUrl: string;
  readonly hostname: string;
  readonly scheme: "https" | "http";
  readonly hostKind: "ipv4" | "ipv6" | "domain";
}

export type SsrfClassification =
  | (AllowedDestination & { readonly allowed: true; readonly allowLocal: boolean })
  | {
      readonly allowed: false;
      readonly reason: SsrfBlockReason;
      readonly message: string;
    };

export interface VerifiedWebhookDestination extends AllowedDestination {
  readonly resolvedIps: readonly string[];
}

export class SsrfBlockedError extends AppError {
  readonly reason: SsrfBlockReason;

  constructor(reason: SsrfBlockReason, message: string) {
    super(ERROR_CODES.SSRF_BLOCKED, message, 400, { reason });
    this.reason = reason;
  }
}

function block(reason: SsrfBlockReason, message: string): never {
  throw new SsrfBlockedError(reason, message);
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

/**
 * Strictly parses a canonical dotted-quad IPv4 literal (`a.b.c.d`, each octet
 * decimal `0..255` with no leading zeros like `0177`, no hex, no shorthand).
 */
export function parseIpv4Strict(raw: string): Ipv4Octets | null {
  const octets = raw
    .split(".")
    .map((part) => (/^(?:0|[1-9]\d{0,2})$/.test(part) ? Number(part) : Number.NaN));
  if (octets.length !== 4 || !octets.every((octet) => octet <= 255)) {
    return null;
  }
  const [a, b, c, d] = octets as [number, number, number, number];
  return { a, b, c, d };
}

/**
 * Detects non-canonical / obfuscated IPv4 notations (hex `0x7f000001`, octal
 * `0177.0.0.1`, integer `2130706433`, shorthand `127.1`, or leading-zero
 * octets `127.0.0.01`) that WHATWG `new URL()` silently normalizes.
 */
export function isObfuscatedIpv4Literal(rawHost: string): boolean {
  const host = stripTrailingDotsLinear(rawHost);
  const labels = host.split(".");
  // All 1..4 labels are numeric/octal/hex: obfuscated unless it is strict canonical 4-octet decimal.
  return (
    labels.length <= 4 &&
    labels.every((label) => /^(?:0x[0-9a-f]+|\d+)$/i.test(label)) &&
    parseIpv4Strict(host) === null
  );
}

/** Parses the hextets on one side of `::`; only the last group may be an embedded IPv4 address. */
function parseHextets(side: string, allowIpv4Tail: boolean): number[] | null {
  const hextets: number[] = [];
  const groups = side === "" ? [] : side.split(":");
  for (const [i, group] of groups.entries()) {
    if (/^[0-9a-fA-F]{1,4}$/.test(group)) {
      hextets.push(Number.parseInt(group, 16));
      continue;
    }
    const v4 = allowIpv4Tail && i === groups.length - 1 ? parseIpv4Strict(group) : null;
    if (v4 === null) {
      return null;
    }
    hextets.push((v4.a << 8) | v4.b, (v4.c << 8) | v4.d);
  }
  return hextets;
}

/**
 * Strictly parses an IPv6 literal (with or without enclosing `[...]`) into 8
 * unsigned 16-bit hextets. Supports `::` compression and IPv4-embedded tails
 * (e.g. `::ffff:169.254.169.254`, `::127.0.0.1`). Rejects zone IDs (`%...`),
 * non-canonical embedded IPv4, multiple `::`, and malformed hextets.
 */
export function parseIpv6Strict(raw: string): Ipv6Hextets | null {
  const isBracketed = raw.startsWith("[");
  if (isBracketed !== raw.endsWith("]")) {
    return null;
  }
  const inner = isBracketed ? raw.slice(1, -1) : raw;
  const sides = inner.split("::");
  const [left, right = []] = sides.map((side, i) => parseHextets(side, i === sides.length - 1));
  if (!left || !right || sides.length > 2) {
    return null;
  }
  const missing = 8 - left.length - right.length;
  if (sides.length === 2 ? missing < 1 : missing !== 0) {
    return null;
  }
  const hextets: number[] = [...left, ...new Array<number>(missing).fill(0), ...right];
  return hextets as unknown as Ipv6Hextets;
}

function normalizeHostEntry(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
    return null;
  }
  let host: string;
  if (trimmed.includes("://")) {
    try {
      host = new URL(trimmed).hostname;
    } catch {
      return null;
    }
  } else {
    host = trimmed.replace(/\/.*$/s, "");
    if (!host.startsWith("[")) {
      host = host.replace(/:.*$/s, "");
    }
  }
  host = host.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    return host;
  }
  return canonicalizeHost(host) || null;
}

function canonicalizeHost(host: string): string {
  // The verified kernel only takes hostnames up to 512 characters.
  return host.length <= 512 ? stripTrailingDots(host) : stripTrailingDotsLinear(host);
}

/** `system_state.deployment_hosts` holds either a JSON array or a comma / space separated list. */
function parseDeploymentHosts(raw: string): readonly string[] {
  if (!raw.trim().startsWith("[")) {
    return raw.split(/[,\s]+/);
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((item) => typeof item === "string") : [];
  } catch {
    // Ignore a malformed JSON list; other self-host sources still apply.
    return [];
  }
}

/**
 * Builds the canonical lowercase, trailing-dot-stripped set of deployment self-hosts
 * from `APP_URL`, `ADDITIONAL_SELF_HOSTS`, `system_state.deployment_hosts`, and explicit entries.
 */
export function buildSelfHosts(sources: SsrfSelfHostSources): Set<string> {
  const { appUrl = "", selfHosts = [], additionalSelfHosts = [], deploymentHosts = [] } = sources;
  const entries = [
    appUrl,
    ...selfHosts,
    ...(typeof additionalSelfHosts === "string"
      ? additionalSelfHosts.split(/[,\s]+/)
      : additionalSelfHosts),
    ...(typeof deploymentHosts === "string"
      ? parseDeploymentHosts(deploymentHosts)
      : deploymentHosts),
  ];
  return new Set(entries.map(normalizeHostEntry).filter((host) => host !== null));
}

/** Host part of a URL exactly as written, before WHATWG parsing rewrites it. */
function extractRawAuthorityHost(rawUrl: string): string | null {
  const authority = /:\/\/([^/?#\\]*)/.exec(rawUrl)?.[1];
  if (authority === undefined) {
    return null;
  }
  const hostPort = authority.slice(authority.lastIndexOf("@") + 1);
  return /^(?:\[[^\]]*\]?|[^:]*)/.exec(hostPort)![0];
}

function isCloudMetadataHostname(host: string): boolean {
  return (
    CLOUD_METADATA_HOSTS.has(host) ||
    host.endsWith(".metadata.google.internal") ||
    host.endsWith(".metadata.goog")
  );
}

/** Applies the host policy to a canonical domain name, throwing when it is not allowed. */
function assertAllowedDomain(
  host: string,
  scheme: SsrfScheme,
  { selfHosts, allowLocal, allowTestDomains }: HostPolicy,
): void {
  const isCloudMetadataHost = isCloudMetadataHostname(host);
  const matchesSelfHost = selfHosts.has(host);
  if (isCloudMetadataHost) {
    block("metadata_host", "Cloud metadata hostnames are unconditionally blocked.");
  }
  if (matchesSelfHost) {
    block("self_host", "Webhook destination cannot target this deployment's own hostname.");
  }

  const isLocalhost = host === "localhost" || host.endsWith(".localhost");
  const blockedSuffixes = [
    ...PRIVATE_HOST_SUFFIXES,
    ...(allowTestDomains ? [] : TEST_RESERVED_SUFFIXES),
  ];
  const hasPrivateSuffix = blockedSuffixes.some((suffix) => host.endsWith(suffix));

  // Even in dev mode with allowLocal, non-localhost private suffixes (.internal, .local, .arpa, etc.)
  // remain blocked; only localhost / *.localhost are relaxed in dev.
  if (hasPrivateSuffix && !isLocalhost) {
    block("private_or_reserved_host", "Private or reserved DNS suffix is not allowed.");
  }
  const isLocalhostOrLocal = isLocalhost || !host.includes(".");
  if (!allowLocal && isLocalhostOrLocal) {
    block(
      "private_or_reserved_host",
      "Localhost, single-label, and private-suffix hosts are not allowed.",
    );
  }

  const verdict = checkDestination(
    scheme,
    { kind: "domain", isLocalhostOrLocal, isCloudMetadataHost, matchesSelfHost },
    allowLocal,
  );
  if (verdict !== "allowed") {
    block("private_or_reserved_host", "Target domain failed SSRF host policy check.");
  }
}

interface HostPolicy {
  readonly selfHosts: ReadonlySet<string>;
  readonly allowLocal: boolean;
  readonly allowTestDomains: boolean;
}

function buildHostPolicy(options: SsrfClassifyOptions): HostPolicy {
  return {
    selfHosts: buildSelfHosts(options),
    allowLocal: options.appEnv === "development" && options.allowLocalWebhooks === true,
    allowTestDomains: options.allowTestDomains === true,
  };
}

/**
 * Pure synchronous URL + host + IP SSRF check backed by the formally verified Bend kernel
 * (`src/core/adapters/ssrf.ts`). Throws `SsrfBlockedError` unless the destination is allowed.
 */
function inspectDestinationUrl(
  rawUrl: string,
  appEnv: string | undefined,
  policy: HostPolicy,
): AllowedDestination {
  const { selfHosts, allowLocal } = policy;
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    block("invalid_url", "Destination URL is empty.");
  }
  if (rawUrl.length > MAX_URL_LENGTH) {
    block("invalid_url", `Destination URL exceeds maximum length of ${MAX_URL_LENGTH} characters.`);
  }

  // Fail closed whenever appEnv !== "development" and selfHosts is unconfigured
  // (covers production, staging, omitted appEnv, or env typos).
  if (appEnv !== "development" && selfHosts.size === 0) {
    block(
      "missing_self_hosts",
      "At least one deployment self-host (appUrl, selfHosts, or deploymentHosts) is required outside development.",
    );
  }

  // Check raw authority BEFORE WHATWG URL normalization to catch hex/octal/integer IPv4 and IPv6 zone IDs.
  const url = rawUrl.trim();
  const rawAuthHost = extractRawAuthorityHost(url);
  if (rawAuthHost?.startsWith("[") && parseIpv6Strict(rawAuthHost) === null) {
    block("invalid_ipv6", "Malformed or zone-scoped IPv6 literal is not allowed.");
  }
  if (rawAuthHost !== null && isObfuscatedIpv4Literal(rawAuthHost)) {
    block(
      "obfuscated_ip",
      "Non-canonical (hex, octal, integer, or shorthand) IPv4 literals are not allowed.",
    );
  }

  const parsed = URL.parse(url);
  if (parsed === null) {
    block("invalid_url", "Destination URL is malformed.");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    block("embedded_credentials", "Embedded URL credentials are not allowed.");
  }
  const scheme = parsed.protocol === "https:" ? "https" : "http";
  if (parsed.protocol !== `${scheme}:` || (scheme === "http" && !allowLocal)) {
    block(
      "disallowed_scheme",
      allowLocal
        ? "Only https: and http: schemes are allowed."
        : "Only https: URLs are allowed in production.",
    );
  }
  if (!allowLocal && parsed.port !== "" && parsed.port !== "443") {
    block("disallowed_port", "Only default HTTPS port 443 is allowed in production.");
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (rawHostname.length > 512) {
    block("invalid_url", "Hostname exceeds maximum allowed length.");
  }
  const isIpv6 = rawHostname.startsWith("[") || rawHostname.includes(":");
  const hostname = isIpv6 ? rawHostname : stripTrailingDots(rawHostname);
  if (hostname.length === 0) {
    block("empty_host", "URL hostname is empty.");
  }

  const ipv6 = isIpv6 ? parseIpv6Strict(hostname) : null;
  const ipv4 = isIpv6 ? null : parseIpv4Strict(hostname);
  if (isIpv6 && ipv6 === null) {
    block("invalid_ipv6", "Invalid IPv6 host literal.");
  }
  if (ipv6 === null && ipv4 === null) {
    assertAllowedDomain(hostname, scheme, policy);
    return { normalizedUrl: parsed.toString(), hostname, scheme, hostKind: "domain" };
  }

  if (selfHosts.has(hostname)) {
    block("self_host", "Webhook destination cannot target this deployment's own address.");
  }
  const hostKind = ipv6 !== null ? "ipv6" : "ipv4";
  const isPublic =
    ipv6 !== null
      ? checkDestination(scheme, { kind: "ipv6", ip: ipv6 }, allowLocal) === "allowed" &&
        !isExtraReservedIpv6(ipv6)
      : checkDestination(scheme, { kind: "ipv4", ip: ipv4! }, allowLocal) === "allowed" &&
        !isExtraReservedIpv4(ipv4!);
  if (!isPublic) {
    block(
      "blocked_ip",
      `Target ${ipv6 !== null ? "IPv6" : "IPv4"} address is in a blocked or non-public range.`,
    );
  }
  return { normalizedUrl: parsed.toString(), hostname, scheme, hostKind };
}

/** Non-throwing form of the synchronous SSRF check. */
export function classifyDestinationUrl(
  rawUrl: string,
  options: SsrfClassifyOptions = {},
): SsrfClassification {
  const policy = buildHostPolicy(options);
  try {
    const destination = inspectDestinationUrl(rawUrl, options.appEnv, policy);
    return { allowed: true, ...destination, allowLocal: policy.allowLocal };
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      return { allowed: false, reason: err.reason, message: err.message };
    }
    throw err;
  }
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
  // Also rejects 3xx: redirects are never followed.
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    block("dns_resolution_failed", `DoH ${recordType} lookup returned HTTP ${response.status}.`);
  }
  const body: unknown = await response.json();
  if (typeof body !== "object" || body === null) {
    block("dns_resolution_failed", `Invalid DoH ${recordType} JSON response.`);
  }
  return body as DohResponse;
}

/** Checks one DoH answer; returns the address it contributes, if any. */
function verifyDnsAnswer(
  { type, data }: DohAnswer,
  scheme: SsrfScheme,
  policy: HostPolicy,
): string | null {
  const value = typeof data === "string" ? data.trim() : null;
  if (value !== null && type === 5) {
    const cname = canonicalizeHost(value.toLowerCase());
    if (cname.length === 0) {
      block("dns_blocked_cname", "DNS CNAME resolved to empty host.");
    }
    try {
      assertAllowedDomain(cname, scheme, policy);
    } catch (err) {
      const detail = err instanceof SsrfBlockedError ? err.message : "invalid hostname";
      block("dns_blocked_cname", `DNS CNAME target blocked: ${detail}`);
    }
  }
  if (value !== null && type === 1) {
    const v4 = parseIpv4Strict(value);
    if (v4 === null || isBlockedIpv4(v4, policy.allowLocal) || isExtraReservedIpv4(v4)) {
      block("dns_blocked_ip", "DNS A record resolved to a blocked or invalid IPv4 address.");
    }
    return value;
  }
  if (value !== null && type === 28) {
    const v6 = parseIpv6Strict(value);
    if (v6 === null || isBlockedIpv6(v6, policy.allowLocal) || isExtraReservedIpv6(v6)) {
      block("dns_blocked_ip", "DNS AAAA record resolved to a blocked or invalid IPv6 address.");
    }
    return value;
  }
  return null;
}

/**
 * Full pre-send SSRF guard combining the synchronous check (Bend kernel) with
 * pre-send DoH `A` + `AAAA` resolution (`https://cloudflare-dns.com/dns-query`,
 * 3s timeout, fail-closed in production). Throws `SsrfBlockedError` on any violation.
 */
export async function assertSafeWebhookDestination(
  rawUrl: string,
  options: AssertSafeWebhookOptions = {},
): Promise<VerifiedWebhookDestination> {
  const policy = buildHostPolicy(options);
  const destination = inspectDestinationUrl(rawUrl, options.appEnv, policy);
  const { hostname, hostKind, scheme } = destination;

  // IP literals are already verified; localhost in dev mode skips external DoH.
  if (hostKind !== "domain") {
    return { ...destination, resolvedIps: [hostname] };
  }
  if (policy.allowLocal && (hostname === "localhost" || hostname.endsWith(".localhost"))) {
    return { ...destination, resolvedIps: [] };
  }

  const {
    fetchFn = defaultFetch,
    dohUrl = DEFAULT_DOH_URL,
    dnsTimeoutMs = DEFAULT_DOH_TIMEOUT_MS,
  } = options;
  const responses = await Promise.all([
    queryDohRecord(hostname, "A", fetchFn, dohUrl, dnsTimeoutMs),
    queryDohRecord(hostname, "AAAA", fetchFn, dohUrl, dnsTimeoutMs),
  ]).catch((err: unknown) => {
    if (err instanceof SsrfBlockedError) {
      throw err;
    }
    return block("dns_resolution_failed", "DNS-over-HTTPS resolution failed.");
  });
  if (responses.some(({ Status }) => Status !== undefined && Status !== 0)) {
    block("dns_resolution_failed", "DNS resolution returned a non-NOERROR status.");
  }

  const resolvedIps = responses
    .flatMap(({ Answer }) => Answer ?? [])
    .map((answer) => verifyDnsAnswer(answer, scheme, policy))
    .filter((ip) => ip !== null);
  if (resolvedIps.length === 0) {
    block("dns_resolution_failed", "DNS lookup returned no usable A or AAAA records.");
  }
  return { ...destination, resolvedIps };
}

/**
 * Validates Slack Incoming Webhook URLs (`https://hooks.slack.com/services/T.../B.../...`
 * or `hooks.slack-gov.com`), pinning scheme, port, hostname, and path structure.
 * Returns the normalized URL.
 */
export function assertValidSlackWebhookUrl(rawUrl: string): string {
  const fail = (reason: string): never => {
    throw new ValidationError(reason);
  };
  if (typeof rawUrl !== "string" || rawUrl.length > MAX_URL_LENGTH || rawUrl.trim().length === 0) {
    return fail("Slack webhook URL is required.");
  }
  const parsed = URL.parse(rawUrl.trim());
  if (parsed === null) {
    return fail("Slack webhook URL is malformed.");
  }
  if (parsed.protocol !== "https:") {
    return fail("Slack webhook URL must use https:.");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return fail("Slack webhook URL must not contain credentials.");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return fail("Slack webhook URL must use default HTTPS port 443.");
  }
  const host = canonicalizeHost(parsed.hostname.toLowerCase());
  if (!SLACK_WEBHOOK_HOSTS.has(host)) {
    return fail("Slack webhook host must be hooks.slack.com or hooks.slack-gov.com.");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return fail("Slack webhook URL must not contain query or fragment.");
  }
  if (!SLACK_WEBHOOK_PATH_REGEX.test(parsed.pathname)) {
    return fail("Slack webhook path must match /services/T.../B.../<token>.");
  }
  return `https://${host}${parsed.pathname}`;
}

export interface TelegramConfigInput {
  readonly botToken: string;
  readonly chatId: string | number;
}

/**
 * Validates Telegram Bot webhook configuration (`botToken` regex + numeric or
 * `@channel` `chatId`) and returns it with the safely constructed API URL.
 */
export function assertValidTelegramConfig({ botToken, chatId }: TelegramConfigInput): {
  readonly botToken: string;
  readonly chatId: string;
  readonly apiUrl: string;
} {
  if (typeof botToken !== "string" || !TELEGRAM_BOT_TOKEN_REGEX.test(botToken)) {
    throw new ValidationError("Telegram botToken must match <5-15 digits>:<30-64 token chars>.");
  }
  if (typeof chatId === "number" && !Number.isSafeInteger(chatId)) {
    throw new ValidationError("Numeric Telegram chatId must be a safe integer.");
  }
  const chatIdText = String(chatId);
  if (!TELEGRAM_CHAT_ID_REGEX.test(chatIdText)) {
    throw new ValidationError("Telegram chatId must be a numeric ID or @channel username.");
  }
  return {
    botToken,
    chatId: chatIdText,
    apiUrl: `https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendMessage`,
  };
}

/** Replacements for network access and host policy that tests inject into outbound requests. */
export interface OutboundFetchOverrides {
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

/** `assertSafeWebhookDestination` options of this deployment, from its environment and request. */
export function deploymentSsrfOptions(
  env: Pick<Env, "APP_URL" | "APP_ENV" | "ADDITIONAL_SELF_HOSTS" | "ALLOW_LOCAL_WEBHOOKS">,
  ctx: OutboundFetchOverrides & { readonly selfHosts: Iterable<string> },
): AssertSafeWebhookOptions {
  return {
    selfHosts: [...ctx.selfHosts],
    appUrl: env.APP_URL,
    additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
    appEnv: env.APP_ENV,
    allowLocalWebhooks: env.ALLOW_LOCAL_WEBHOOKS === "true",
    allowTestDomains: ctx.allowTestDomains === true,
    fetchFn: ctx.dohFetchFn ?? ctx.fetchFn ?? ((input, init) => fetch(input, init)),
  };
}
