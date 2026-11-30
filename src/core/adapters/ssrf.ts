// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import ssrfKernel from "../generated/ssrf.mjs";
import type {
  SsrfHost as BendSsrfHost,
  SsrfIPv4 as BendSsrfIPv4,
  SsrfIPv6 as BendSsrfIPv6,
  SsrfScheme as BendSsrfScheme,
} from "../generated/types.d.ts";
import {
  MAX_HOSTNAME_LENGTH,
  MAX_REDIRECT_PATH_LENGTH,
  parseStrict,
  u16Schema,
  u8Schema,
} from "./marshal";

export const SSRF_SCHEMES = ["https", "http", "other"] as const;
export type SsrfScheme = (typeof SSRF_SCHEMES)[number];

export interface Ipv4Octets {
  readonly a: number;
  readonly b: number;
  readonly c: number;
  readonly d: number;
}

export type Ipv6Hextets = readonly [number, number, number, number, number, number, number, number];

export type SsrfHostInput =
  | { readonly kind: "ipv4"; readonly ip: Ipv4Octets }
  | { readonly kind: "ipv6"; readonly ip: Ipv6Hextets }
  | {
      readonly kind: "domain";
      readonly isLocalhostOrLocal: boolean;
      readonly isCloudMetadataHost: boolean;
      readonly matchesSelfHost: boolean;
    };

export type SsrfVerdict = "allowed" | "rejected";
export type RedirectVerdict = "safe" | "unsafe";

const ssrfSchemeSchema = z.enum(SSRF_SCHEMES);

const ipv4OctetsSchema: z.ZodType<Ipv4Octets> = z
  .object({
    a: u8Schema,
    b: u8Schema,
    c: u8Schema,
    d: u8Schema,
  })
  .strict();

const ipv6HextetsSchema: z.ZodType<Ipv6Hextets> = z.tuple([
  u16Schema,
  u16Schema,
  u16Schema,
  u16Schema,
  u16Schema,
  u16Schema,
  u16Schema,
  u16Schema,
]);

const ssrfHostSchema: z.ZodType<SsrfHostInput> = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("ipv4"), ip: ipv4OctetsSchema }).strict(),
  z.object({ kind: z.literal("ipv6"), ip: ipv6HextetsSchema }).strict(),
  z
    .object({
      kind: z.literal("domain"),
      isLocalhostOrLocal: z.boolean(),
      isCloudMetadataHost: z.boolean(),
      matchesSelfHost: z.boolean(),
    })
    .strict(),
]);

function toBendScheme(scheme: SsrfScheme): BendSsrfScheme {
  switch (scheme) {
    case "https":
      return { $: "SchemeHttps" };
    case "http":
      return { $: "SchemeHttp" };
    case "other":
      return { $: "SchemeOther" };
  }
}

function toBendIpv4(ip: Ipv4Octets): BendSsrfIPv4 {
  return { $: "V4", a: ip.a, b: ip.b, c: ip.c, d: ip.d };
}

function toBendIpv6(ip: Ipv6Hextets): BendSsrfIPv6 {
  return {
    $: "V6",
    h0: ip[0],
    h1: ip[1],
    h2: ip[2],
    h3: ip[3],
    h4: ip[4],
    h5: ip[5],
    h6: ip[6],
    h7: ip[7],
  };
}

function toBendHost(host: SsrfHostInput): BendSsrfHost {
  switch (host.kind) {
    case "ipv4":
      return { $: "HostV4", ip: toBendIpv4(host.ip) };
    case "ipv6":
      return { $: "HostV6", ip: toBendIpv6(host.ip) };
    case "domain":
      return {
        $: "HostDomain",
        is_localhost_or_local: host.isLocalhostOrLocal,
        is_cloud_metadata_host: host.isCloudMetadataHost,
        matches_self_host: host.matchesSelfHost,
      };
  }
}

export function isNonPublicIpv4(ip: Ipv4Octets): boolean {
  const validIp = parseStrict(ipv4OctetsSchema, ip, "ssrf.ipv4");
  return ssrfKernel.is_non_public_v4(toBendIpv4(validIp));
}

export function ipv4FromHextets(hi: number, lo: number): Ipv4Octets {
  const validHi = parseStrict(u16Schema, hi, "ssrf.hi");
  const validLo = parseStrict(u16Schema, lo, "ssrf.lo");
  const v4 = ssrfKernel.ipv4_from_hextets(validHi, validLo);
  return { a: v4.a, b: v4.b, c: v4.c, d: v4.d };
}

export function isBlockedIpv4(ip: Ipv4Octets, allowLocal: boolean): boolean {
  const validIp = parseStrict(ipv4OctetsSchema, ip, "ssrf.ipv4");
  const validAllowLocal = parseStrict(z.boolean(), allowLocal, "ssrf.allowLocal");
  return ssrfKernel.is_blocked_v4(toBendIpv4(validIp), validAllowLocal);
}

export function isBlockedIpv6(ip: Ipv6Hextets, allowLocal: boolean): boolean {
  const validIp = parseStrict(ipv6HextetsSchema, ip, "ssrf.ipv6");
  const validAllowLocal = parseStrict(z.boolean(), allowLocal, "ssrf.allowLocal");
  return ssrfKernel.is_blocked_v6(toBendIpv6(validIp), validAllowLocal);
}

export function checkHost(host: SsrfHostInput, allowLocal: boolean): SsrfVerdict {
  const validHost = parseStrict(ssrfHostSchema, host, "ssrf.host");
  const validAllowLocal = parseStrict(z.boolean(), allowLocal, "ssrf.allowLocal");
  const verdict = ssrfKernel.check_host(toBendHost(validHost), validAllowLocal);
  return verdict.$ === "UrlAllowed" ? "allowed" : "rejected";
}

export function checkDestination(
  scheme: SsrfScheme,
  host: SsrfHostInput,
  allowLocal: boolean,
): SsrfVerdict {
  const validScheme = parseStrict(ssrfSchemeSchema, scheme, "ssrf.scheme");
  const validHost = parseStrict(ssrfHostSchema, host, "ssrf.host");
  const validAllowLocal = parseStrict(z.boolean(), allowLocal, "ssrf.allowLocal");
  const verdict = ssrfKernel.check_destination(
    toBendScheme(validScheme),
    toBendHost(validHost),
    validAllowLocal,
  );
  return verdict.$ === "UrlAllowed" ? "allowed" : "rejected";
}

export function stripTrailingDots(hostname: string): string {
  const validHost = parseStrict(z.string().max(MAX_HOSTNAME_LENGTH), hostname, "ssrf.hostname");
  return ssrfKernel.strip_trailing_dots_str(validHost);
}

export function classifyRedirectPath(path: string): RedirectVerdict {
  const validPath = parseStrict(z.string(), path, "ssrf.redirectPath");
  if (validPath.length > MAX_REDIRECT_PATH_LENGTH) {
    return "unsafe";
  }
  const verdict = ssrfKernel.classify_redirect_path_str(validPath);
  return verdict.$ === "RedirectSafe" ? "safe" : "unsafe";
}
