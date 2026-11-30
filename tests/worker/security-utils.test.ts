// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { describe, expect, it, vi } from "vitest";
import {
  assertSafeWebhookDestination,
  assertValidSlackWebhookUrl,
  assertValidTelegramConfig,
  BINARY_REDACTED_VALUE,
  buildSelfHosts,
  buildTelegramSendMessageUrl,
  classifyDestinationUrl,
  createCsvReadableStream,
  escapeCsvCell,
  formatCsvRow,
  ipv4OctetsToU32,
  isDeniedPiiKey,
  isObfuscatedIpv4Literal,
  isSafeRedirectPath,
  MAX_URL_LENGTH,
  parseIpv4Strict,
  parseIpv6Strict,
  PII_DENYLIST_KEYS,
  REDACTED_API_KEY_VALUE,
  REDACTED_EMAIL_VALUE,
  REDACTED_VALUE,
  redactSensitiveText,
  safeRedirectPath,
  sanitizeAuditMetadata,
  sanitizeLogPayload,
  SsrfBlockedError,
  stripTrailingDotsLinear,
  u32ToIpv4Octets,
  validateSlackWebhookUrl,
  validateTelegramConfig,
} from "../../src/security";
import { ValidationError } from "../../src/shared/errors";

function mockDohFetch(
  handler: (name: string, type: string, init?: RequestInit) => Response | Promise<Response>,
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const urlStr =
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const parsed = new URL(urlStr);
    return handler(
      parsed.searchParams.get("name") ?? "",
      parsed.searchParams.get("type") ?? "",
      init,
    );
  }) as typeof fetch;
}

function dnsJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/dns-json" },
  });
}

describe("Security Utilities on workerd — SSRF Classifier & DoH Webhook Guard", () => {
  it("parses strict IPv4/IPv6 literals, enforces linear trailing-dot & URL length cap, and detects obfuscated IPv4", () => {
    expect(MAX_URL_LENGTH).toBe(4_096);
    expect(stripTrailingDotsLinear("hooks.rezolv.help....")).toBe("hooks.rezolv.help");
    expect(stripTrailingDotsLinear(`a${".".repeat(20_000)}`)).toBe("a");
    // G2-M3 & G2-M11: 80,000-dot pathological URL must fail fast in O(n) (< 20 ms)
    const dotAttackUrl = `https://${".".repeat(80_000)}a/`;
    const dotT0 = performance.now();
    const dotRes = classifyDestinationUrl(dotAttackUrl, { appUrl: "https://rezolv.help" });
    const dotElapsedMs = performance.now() - dotT0;
    expect(dotRes).toMatchObject({ allowed: false, reason: "invalid_url" });
    expect(dotElapsedMs).toBeLessThan(20);

    expect(
      classifyDestinationUrl(`https://hooks.partner.org/${"a".repeat(MAX_URL_LENGTH)}`, {
        appUrl: "https://rezolv.help",
      }),
    ).toMatchObject({ allowed: false, reason: "invalid_url" });

    expect(parseIpv4Strict("93.184.216.34")).toEqual({ a: 93, b: 184, c: 216, d: 34 });
    expect(parseIpv4Strict("0177.0.0.1")).toBeNull();
    expect(parseIpv4Strict("127.1")).toBeNull();
    expect(parseIpv4Strict("256.0.0.1")).toBeNull();

    const u32 = ipv4OctetsToU32({ a: 169, b: 254, c: 169, d: 254 });
    expect(u32ToIpv4Octets(u32)).toEqual({ a: 169, b: 254, c: 169, d: 254 });

    for (const obf of [
      "0x7f000001",
      "0X7F000001",
      "0177.0.0.1",
      "2130706433",
      "127.1",
      "0x7f.0.0.1",
      "127.0.0.01",
      "0177.0.0.1.",
    ]) {
      expect(isObfuscatedIpv4Literal(obf), `expected obfuscated: ${obf}`).toBe(true);
      const res = classifyDestinationUrl(`https://${obf}/hook`, { appUrl: "https://rezolv.help" });
      expect(res.allowed).toBe(false);
      if (!res.allowed) {
        expect(res.reason).toBe("obfuscated_ip");
      }
    }
    expect(isObfuscatedIpv4Literal("93.184.216.34")).toBe(false);
    expect(isObfuscatedIpv4Literal("hooks.example.com")).toBe(false);

    expect(parseIpv6Strict("[::1]")).toEqual([0, 0, 0, 0, 0, 0, 0, 1]);
    expect(parseIpv6Strict("::ffff:169.254.169.254")).toEqual([
      0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe,
    ]);
    expect(parseIpv6Strict("2606:4700:4700::1111")).toEqual([
      0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
    ]);
    expect(parseIpv6Strict("[fe80::1%eth0]")).toBeNull();
    expect(parseIpv6Strict("1::2::3")).toBeNull();
    expect(parseIpv6Strict("::ffff:0177.0.0.1")).toBeNull();
  });

  it("enforces scheme, credentials, port, non-dev selfHosts requirement, RFC 6890/9637 ranges & dev-mode metadata blocks", () => {
    // G2-M3 Re-Check: empty selfHosts MUST fail closed whenever appEnv !== "development"
    for (const nonDevOpts of [
      {},
      { appEnv: "production" },
      { appEnv: "staging" },
      { appEnv: "dev" },
      { appEnv: "unknown" },
    ]) {
      expect(
        classifyDestinationUrl("https://hooks.partner.org/rezolv", nonDevOpts),
        `expected missing_self_hosts for ${JSON.stringify(nonDevOpts)}`,
      ).toMatchObject({ allowed: false, reason: "missing_self_hosts" });
    }
    // Only explicit appEnv === "development" permits omitted selfHosts
    expect(
      classifyDestinationUrl("https://hooks.partner.org/rezolv", { appEnv: "development" }).allowed,
    ).toBe(true);

    const prodOpts = { appEnv: "production", appUrl: "https://rezolv.help" };
    const pub = classifyDestinationUrl("https://hooks.partner.org/rezolv", prodOpts);
    expect(pub).toEqual({
      allowed: true,
      normalizedUrl: "https://hooks.partner.org/rezolv",
      hostname: "hooks.partner.org",
      scheme: "https",
      hostKind: "domain",
      allowLocal: false,
    });

    expect(classifyDestinationUrl("https://93.184.216.34/hook", prodOpts).allowed).toBe(true);
    expect(classifyDestinationUrl("https://[2606:4700:4700::1111]/hook", prodOpts).allowed).toBe(
      true,
    );

    expect(classifyDestinationUrl("http://hooks.partner.org/hook", prodOpts)).toMatchObject({
      allowed: false,
      reason: "disallowed_scheme",
    });
    expect(classifyDestinationUrl("ftp://hooks.partner.org/hook", prodOpts)).toMatchObject({
      allowed: false,
      reason: "disallowed_scheme",
    });
    expect(
      classifyDestinationUrl("https://user:pass@hooks.partner.org/hook", prodOpts),
    ).toMatchObject({ allowed: false, reason: "embedded_credentials" });
    expect(classifyDestinationUrl("https://hooks.partner.org:8443/hook", prodOpts)).toMatchObject({
      allowed: false,
      reason: "disallowed_port",
    });

    const selfHosts = buildSelfHosts({
      appUrl: "https://rezolv.help./",
      additionalSelfHosts: "api.rezolv.help..., status.rezolv.help",
      deploymentHosts: JSON.stringify(["edge.rezolv.help."]),
    });
    expect(selfHosts.has("rezolv.help")).toBe(true);
    expect(selfHosts.has("api.rezolv.help")).toBe(true);
    expect(selfHosts.has("edge.rezolv.help")).toBe(true);

    for (const target of [
      "https://rezolv.help/api/webhooks",
      "https://REZOLV.HELP./api/webhooks",
      "https://rezolv.help.../api/webhooks",
      "https://edge.rezolv.help../hook",
    ]) {
      expect(
        classifyDestinationUrl(target, {
          appUrl: "https://rezolv.help",
          deploymentHosts: '["edge.rezolv.help."]',
        }),
      ).toMatchObject({ allowed: false, reason: "self_host" });
    }

    // Compressed, IPv4-embedded & G2-M3 newly blocked RFC 6890/9637 literals
    for (const badIp of [
      "https://192.88.99.1/",
      "https://[::1]/",
      "https://[::]/",
      "https://[fe80::1]/",
      "https://[::ffff:169.254.169.254]/",
      "https://[::ffff:127.0.0.1]/",
      "https://[::127.0.0.1]/",
      "https://[64:ff9b::169.254.169.254]/",
      "https://[2002:a9fe:a9fe::1]/",
      "https://[2001:2::1]/",
      "https://[2001:10::1]/",
      "https://[3fff::1]/",
      "https://[fc00::1]/",
    ]) {
      expect(classifyDestinationUrl(badIp, prodOpts), `expected blocked: ${badIp}`).toMatchObject({
        allowed: false,
        reason: "blocked_ip",
      });
    }
    expect(classifyDestinationUrl("https://[fe80::1%25eth0]/", prodOpts)).toMatchObject({
      allowed: false,
      reason: "invalid_ipv6",
    });

    expect(classifyDestinationUrl("https://hooks.partner.test/cb", prodOpts)).toMatchObject({
      allowed: false,
      reason: "private_or_reserved_host",
    });
    expect(
      classifyDestinationUrl("https://hooks.partner.test/cb", {
        ...prodOpts,
        allowTestDomains: true,
      }).allowed,
    ).toBe(true);

    const devOpts = {
      appEnv: "development",
      allowLocalWebhooks: true,
      appUrl: "https://rezolv.help",
    };
    expect(classifyDestinationUrl("http://localhost:8787/hook", devOpts).allowed).toBe(true);
    expect(classifyDestinationUrl("http://127.0.0.1:8787/hook", devOpts).allowed).toBe(true);
    expect(classifyDestinationUrl("http://[::1]:8787/hook", devOpts).allowed).toBe(true);

    expect(
      classifyDestinationUrl("http://169.254.169.254/latest/meta-data/", devOpts),
    ).toMatchObject({ allowed: false, reason: "blocked_ip" });
    expect(classifyDestinationUrl("http://169.254.0.1/", devOpts)).toMatchObject({
      allowed: false,
      reason: "blocked_ip",
    });
    expect(classifyDestinationUrl("http://[fe80::1]/", devOpts)).toMatchObject({
      allowed: false,
      reason: "blocked_ip",
    });
    expect(classifyDestinationUrl("http://[::ffff:169.254.169.254]/", devOpts)).toMatchObject({
      allowed: false,
      reason: "blocked_ip",
    });
    expect(classifyDestinationUrl("http://metadata.google.internal/", devOpts)).toMatchObject({
      allowed: false,
      reason: "metadata_host",
    });
    expect(classifyDestinationUrl("http://service.internal/", devOpts)).toMatchObject({
      allowed: false,
      reason: "private_or_reserved_host",
    });
    expect(classifyDestinationUrl("https://rezolv.help/hook", devOpts)).toMatchObject({
      allowed: false,
      reason: "self_host",
    });

    expect(
      classifyDestinationUrl("http://127.0.0.1:8787/hook", {
        appEnv: "production",
        allowLocalWebhooks: true,
        appUrl: "https://rezolv.help",
      }),
    ).toMatchObject({ allowed: false, reason: "disallowed_scheme" });
  });

  it("verifies pre-send DoH A/AAAA/CNAME responses and fails closed on DoH errors, timeouts & private/RFC 9637 answers", async () => {
    const seenInits: Array<RequestInit | undefined> = [];
    const ok = await assertSafeWebhookDestination("https://hooks.partner.org/events", {
      appUrl: "https://rezolv.help",
      fetchFn: mockDohFetch((_name, type, init) => {
        seenInits.push(init);
        return type === "A"
          ? dnsJson({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] })
          : dnsJson({
              Status: 0,
              Answer: [{ type: 28, data: "2606:2800:220:1:248:1893:25c8:1946" }],
            });
      }),
    });
    expect(ok.resolvedIps).toEqual(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]);
    // G2-M11 / N2: verify DoH fetch strictly receives AbortSignal timeout and workerd-safe redirect: "manual"
    expect(seenInits).toHaveLength(2);
    for (const init of seenInits) {
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      expect(init?.redirect).toBe("manual");
    }

    // N2: DoH 3xx redirect MUST be rejected without following redirects
    await expect(
      assertSafeWebhookDestination("https://redirect-doh.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch(
          () =>
            new Response(null, {
              status: 302,
              headers: { Location: "https://evil.partner.org/dns" },
            }),
        ),
      }),
    ).rejects.toMatchObject({ name: "SsrfBlockedError", reason: "dns_resolution_failed" });

    // N1/N2: Real workerd default-fetch path (NO injected fetchFn).
    // Sanity-check that real workerd Request rejects redirect: "error" with TypeError, then spy on
    // globalThis.fetch and run EVERY call through real native workerd `fetch` (pre-aborted so zero
    // network I/O occurs) so any N1 (`Illegal invocation`) or N2 (`redirect: "error"`) regression
    // throws directly from workerd's native fetch binding.
    expect(
      () => new Request("https://cloudflare-dns.com/dns-query", { redirect: "error" }),
    ).toThrow(TypeError);

    const nativeFetch = globalThis.fetch;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async function (
      this: unknown,
      input: RequestInfo | URL,
      init?: RequestInit,
    ) {
      try {
        await Reflect.apply(nativeFetch, this, [
          input,
          { ...init, signal: AbortSignal.abort(new DOMException("test-probe", "AbortError")) },
        ]);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          throw err;
        }
      }
      const req = new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === "https://cloudflare-dns.com" && url.pathname === "/dns-query") {
        const qName = url.searchParams.get("name");
        const qType = url.searchParams.get("type");
        if (qName === "real-default-fetch.partner.org" && qType === "A") {
          return dnsJson({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] });
        }
        if (qName === "real-default-fetch.partner.org" && qType === "AAAA") {
          return dnsJson({ Status: 0, Answer: [] });
        }
      }
      return new Response("unexpected outbound fetch", { status: 500 });
    });
    try {
      const realDefaultOk = await assertSafeWebhookDestination(
        "https://real-default-fetch.partner.org/hook",
        { appUrl: "https://rezolv.help" },
      );
      expect(realDefaultOk.resolvedIps).toEqual(["93.184.216.34"]);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    } finally {
      fetchSpy.mockRestore();
    }

    await expect(
      assertSafeWebhookDestination("https://rebind.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch((_name, type) =>
          type === "A"
            ? dnsJson({ Status: 0, Answer: [{ type: 1, data: "169.254.169.254" }] })
            : dnsJson({ Status: 0, Answer: [] }),
        ),
      }),
    ).rejects.toMatchObject({ name: "SsrfBlockedError", reason: "dns_blocked_ip" });

    // G2-M3: DoH resolving to 192.88.99.1 or 3fff::1 is blocked
    await expect(
      assertSafeWebhookDestination("https://relay.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch((_name, type) =>
          type === "A"
            ? dnsJson({ Status: 0, Answer: [{ type: 1, data: "192.88.99.1" }] })
            : dnsJson({ Status: 0, Answer: [] }),
        ),
      }),
    ).rejects.toMatchObject({ reason: "dns_blocked_ip" });

    await expect(
      assertSafeWebhookDestination("https://docs6.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch((_name, type) =>
          type === "A"
            ? dnsJson({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] })
            : dnsJson({ Status: 0, Answer: [{ type: 28, data: "3fff::1" }] }),
        ),
      }),
    ).rejects.toMatchObject({ reason: "dns_blocked_ip" });

    await expect(
      assertSafeWebhookDestination("https://dual.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch((_name, type) =>
          type === "A"
            ? dnsJson({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] })
            : dnsJson({ Status: 0, Answer: [{ type: 28, data: "fe80::1" }] }),
        ),
      }),
    ).rejects.toMatchObject({ reason: "dns_blocked_ip" });

    await expect(
      assertSafeWebhookDestination("https://alias.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch((_name, type) =>
          type === "A"
            ? dnsJson({
                Status: 0,
                Answer: [
                  { type: 5, data: "rezolv.help." },
                  { type: 1, data: "93.184.216.34" },
                ],
              })
            : dnsJson({ Status: 0, Answer: [] }),
        ),
      }),
    ).rejects.toMatchObject({ reason: "dns_blocked_cname" });

    await expect(
      assertSafeWebhookDestination("https://err.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch(() => dnsJson({ error: "boom" }, 503)),
      }),
    ).rejects.toMatchObject({ reason: "dns_resolution_failed" });

    await expect(
      assertSafeWebhookDestination("https://timeout.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: (async () => {
          throw new DOMException("Timed out", "TimeoutError");
        }) as typeof fetch,
      }),
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      assertSafeWebhookDestination("https://nxdomain.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch(() => dnsJson({ Status: 3 })),
      }),
    ).rejects.toMatchObject({ reason: "dns_resolution_failed" });

    await expect(
      assertSafeWebhookDestination("https://empty.partner.org/events", {
        appUrl: "https://rezolv.help",
        fetchFn: mockDohFetch(() => dnsJson({ Status: 0, Answer: [] })),
      }),
    ).rejects.toMatchObject({ reason: "dns_resolution_failed" });

    let dohCalled = false;
    const devLocal = await assertSafeWebhookDestination("http://localhost:8787/hook", {
      appEnv: "development",
      allowLocalWebhooks: true,
      fetchFn: (async () => {
        dohCalled = true;
        throw new Error("DoH should not be called for dev localhost");
      }) as typeof fetch,
    });
    expect(dohCalled).toBe(false);
    expect(devLocal.hostname).toBe("localhost");
  });
});

describe("Security Utilities on workerd — Slack, Telegram & Safe Redirects", () => {
  it("pins Slack webhook hostnames and path structure", () => {
    expect(
      validateSlackWebhookUrl(
        "https://hooks.slack.com/services/T01234567/B89ABCDEF/secretToken123",
      ),
    ).toEqual({
      valid: true,
      normalizedUrl: "https://hooks.slack.com/services/T01234567/B89ABCDEF/secretToken123",
    });
    expect(
      assertValidSlackWebhookUrl("https://hooks.slack-gov.com./services/T1A/B2B/abcXYZ987"),
    ).toBe("https://hooks.slack-gov.com/services/T1A/B2B/abcXYZ987");

    const invalidSlackUrls = [
      "http://hooks.slack.com/services/T1/B2/abc",
      "https://hooks.slack.com.evil.org/services/T1/B2/abc",
      "https://user:pass@hooks.slack.com/services/T1/B2/abc",
      "https://hooks.slack.com:8443/services/T1/B2/abc",
      "https://hooks.slack.com/services/T1/B2/abc?foo=bar",
      "https://hooks.slack.com/services/T1/B2/abc#frag",
      "https://hooks.slack.com/api/chat.postMessage",
      "https://hooks.slack.com/services/X1/B2/abc",
    ];
    for (const url of invalidSlackUrls) {
      expect(validateSlackWebhookUrl(url).valid, `expected invalid: ${url}`).toBe(false);
      expect(() => assertValidSlackWebhookUrl(url)).toThrow(ValidationError);
    }
  });

  it("validates Telegram botToken & chatId and builds URL with encodeURIComponent", () => {
    const validToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234";
    const built = buildTelegramSendMessageUrl(validToken);
    expect(built).toBe(`https://api.telegram.org/bot${encodeURIComponent(validToken)}/sendMessage`);
    expect(built).toContain("123456789%3A");

    expect(validateTelegramConfig({ botToken: validToken, chatId: -1001234567890 })).toEqual({
      valid: true,
      botToken: validToken,
      chatId: "-1001234567890",
      apiUrl: built,
    });
    expect(
      assertValidTelegramConfig({ botToken: validToken, chatId: "@rezolv_alerts" }).chatId,
    ).toBe("@rezolv_alerts");
    expect(
      validateTelegramConfig({
        botToken: validToken,
        chatId: "@rezolv_alerts",
        numericChatIdOnly: true,
      }).valid,
    ).toBe(false);

    for (const badToken of [
      "123456789:short",
      "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234/getMe?x=1",
      "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234#frag",
      "../admin:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234",
      "abc:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234",
    ]) {
      expect(() => buildTelegramSendMessageUrl(badToken)).toThrow(ValidationError);
      expect(validateTelegramConfig({ botToken: badToken, chatId: "12345" }).valid).toBe(false);
    }

    expect(
      validateTelegramConfig({ botToken: validToken, chatId: Number.MAX_SAFE_INTEGER + 1 }).valid,
    ).toBe(false);
    expect(validateTelegramConfig({ botToken: validToken, chatId: "@ab" }).valid).toBe(false);
    expect(() =>
      assertValidTelegramConfig({ botToken: validToken, chatId: "123;DROP TABLE" }),
    ).toThrow(ValidationError);
  });

  it("validates safeRedirectPath against open-redirect, protocol-relative, backslash, CRLF & encoded tricks", () => {
    expect(isSafeRedirectPath("/")).toBe(true);
    expect(isSafeRedirectPath("/tickets/tkt_123?tab=messages#latest")).toBe(true);
    expect(safeRedirectPath("/settings/security")).toBe("/settings/security");

    const unsafeRedirects: readonly unknown[] = [
      "",
      null,
      undefined,
      123,
      "https://evil.example/phish",
      "//evil.example/phish",
      "/\\evil.example",
      "/%2fevil.example",
      "/%5cevil.example",
      "/inbox%0d%0aSet-Cookie:a=1",
      "/inbox%00admin",
      "/inbox\r\nLocation: https://evil.example",
      "/inbox\u2028evil",
      "javascript:alert(1)",
      `/${"a".repeat(2_049)}`,
    ];
    for (const bad of unsafeRedirects) {
      expect(isSafeRedirectPath(bad), `expected unsafe: ${String(bad)}`).toBe(false);
      expect(safeRedirectPath(bad)).toBe("/inbox");
      expect(safeRedirectPath(bad, "/dashboard")).toBe("/dashboard");
    }

    expect(safeRedirectPath("//evil.example", "//also-evil.example")).toBe("/inbox");
  });
});

describe("Security Utilities on workerd — CSV Neutralization & PII Denylist Sanitization", () => {
  it("neutralizes string formula triggers (= + - @ \\t \\r \\n), preserves genuine negative numbers & streams RFC 4180 CSV", async () => {
    expect(escapeCsvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(escapeCsvCell("+1+1")).toBe("'+1+1");
    expect(escapeCsvCell("-5")).toBe("'-5");
    expect(escapeCsvCell("-2+3")).toBe("'-2+3");
    expect(escapeCsvCell("@SUM(1:2)")).toBe("'@SUM(1:2)");
    expect(escapeCsvCell("@SUM(1,2)")).toBe(`"'@SUM(1,2)"`);
    expect(escapeCsvCell("\t=1+1")).toBe("'\t=1+1");
    expect(escapeCsvCell("\r=1+1")).toBe(`"'\r=1+1"`);
    expect(escapeCsvCell("\n=1+1")).toBe(`"'\n=1+1"`);
    expect(escapeCsvCell('   =HYPERLINK("https://evil.test")')).toBe(
      `"'   =HYPERLINK(""https://evil.test"")"`,
    );
    expect(escapeCsvCell('a,"b"')).toBe(`"a,""b"""`);
    expect(escapeCsvCell(null)).toBe("");
    expect(escapeCsvCell(undefined)).toBe("");
    expect(escapeCsvCell(42)).toBe("42");
    // Genuine negative numbers & bigints remain unprefixed
    expect(escapeCsvCell(-5)).toBe("-5");
    expect(escapeCsvCell(-3.14)).toBe("-3.14");
    expect(escapeCsvCell(-42n)).toBe("-42");
    expect(escapeCsvCell(true)).toBe("true");
    expect(escapeCsvCell(new Date("2026-01-02T03:04:05.000Z"))).toBe("2026-01-02T03:04:05.000Z");

    expect(formatCsvRow(["id", -5, "=1+1", 'hello, "world"'])).toBe(
      `id,-5,'=1+1,"hello, ""world"""`,
    );

    async function* generateRows() {
      yield ["tkt_1", "=SUM(A1:A2)", -10, "open"];
      yield ["tkt_2", "Normal subject", 5, "closed"];
    }
    const stream = createCsvReadableStream(
      ["ticket_id", "subject", "delta", "status"],
      generateRows(),
    );
    const csvText = await new Response(stream).text();
    expect(csvText).toBe(
      "ticket_id,subject,delta,status\r\ntkt_1,'=SUM(A1:A2),-10,open\r\ntkt_2,Normal subject,5,closed\r\n",
    );

    let iteratorClosed = false;
    const cancelableRows: AsyncIterable<readonly unknown[]> = {
      [Symbol.asyncIterator]() {
        let idx = 0;
        return {
          async next() {
            idx += 1;
            return { value: [`row_${idx}`], done: false as const };
          },
          async return() {
            iteratorClosed = true;
            return { value: undefined, done: true as const };
          },
        };
      },
    };
    const reader = createCsvReadableStream(["col"], cancelableRows).getReader();
    await reader.read();
    await reader.read();
    await reader.cancel();
    expect(iteratorClosed).toBe(true);
  });

  it("enforces expanded G2-M10 PII denylist, binary redaction, audit stripping vs log redaction & inline scrubbing", () => {
    for (const key of PII_DENYLIST_KEYS) {
      expect(isDeniedPiiKey(key), `expected denied: ${key}`).toBe(true);
    }
    for (const deniedVariant of [
      "customer_email",
      "customerName",
      "billing_address",
      "webhook_url",
      "ssec_key",
      "backupDek",
      "key_hash",
      "x-rezolv-signature",
      "telegram_bot_token",
      "chat_id",
      "X-CSRF-Token",
      "webhookSecret",
      "password_hash",
      "raw_mime",
      "csrfTokenHash",
      "sessionId",
      "session_id",
      "otp",
      "plaintext",
      "html",
      "text",
      "bodyPreview",
      "body_preview",
    ]) {
      expect(isDeniedPiiKey(deniedVariant), `expected denied: ${deniedVariant}`).toBe(true);
    }

    // Benign operational IDs & counters remain allowed
    for (const allowed of [
      "ticketId",
      "requestId",
      "tokenCount",
      "tokenId",
      "tokenTtl",
      "keyId",
      "apiKeyId",
      "encKeyVersion",
    ]) {
      expect(isDeniedPiiKey(allowed), `expected allowed: ${allowed}`).toBe(false);
    }

    const rawMsg =
      "User alice@example.com used rzv_live_abcdef1234567890 with Bearer superSecretToken12345 and enc:v1:k1:1234567890ab:1234567890abcdef1234";
    const scrubbed = redactSensitiveText(rawMsg);
    expect(scrubbed).toContain(REDACTED_EMAIL_VALUE);
    expect(scrubbed).toContain(REDACTED_API_KEY_VALUE);
    expect(scrubbed).toContain(`Bearer ${REDACTED_VALUE}`);
    expect(scrubbed).not.toContain("alice@example.com");
    expect(scrubbed).not.toContain("rzv_live_abcdef");
    expect(scrubbed).not.toContain("superSecretToken");
    expect(scrubbed).not.toContain("enc:v1:k1:");

    expect(redactSensitiveText("x".repeat(3_000))).toContain("...[truncated]");

    const circular: Record<string, unknown> = {
      ticketId: "tkt_42",
      keyId: "k2",
      email: "customer@example.com",
      name: "Alice Example",
      webhookUrl: "https://hooks.slack.com/services/T1/B2/secret",
      bodyText: "Confidential ticket text",
      sessionId: "sess_secret_123",
      otp: "123456",
      plaintext: "decrypted body",
      html: "<p>secret html</p>",
      text: "secret text",
      bodyPreview: "secret preview",
      rawBytes: new Uint8Array([1, 2, 3, 4]),
      rawBuf: new ArrayBuffer(8),
      nested: {
        authorization: "Bearer secret_header_token_12345",
        note: "private staff note",
        summary: "Handled request for bob@example.org",
      },
      err: new Error("Failed for carol@example.net with rzv_live_1234567890abcdef"),
    };
    circular.self = circular;

    // Audit metadata STRIPS denied keys & redacts binary buffers cleanly
    const audit = sanitizeAuditMetadata(circular);
    expect(audit.ticketId).toBe("tkt_42");
    expect(audit.keyId).toBe("k2");
    expect(audit.rawBytes).toBe(BINARY_REDACTED_VALUE);
    expect(audit.rawBuf).toBe(BINARY_REDACTED_VALUE);
    expect("email" in audit).toBe(false);
    expect("name" in audit).toBe(false);
    expect("webhookUrl" in audit).toBe(false);
    expect("bodyText" in audit).toBe(false);
    expect("sessionId" in audit).toBe(false);
    expect("otp" in audit).toBe(false);
    expect("plaintext" in audit).toBe(false);
    expect("html" in audit).toBe(false);
    expect("text" in audit).toBe(false);
    expect("bodyPreview" in audit).toBe(false);
    expect(audit.self).toBe("[Circular]");
    const auditNested = audit.nested as Record<string, unknown>;
    expect("authorization" in auditNested).toBe(false);
    expect("note" in auditNested).toBe(false);
    expect(auditNested.summary).toBe(`Handled request for ${REDACTED_EMAIL_VALUE}`);
    expect((audit.err as { message: string }).message).toBe(
      `Failed for ${REDACTED_EMAIL_VALUE} with ${REDACTED_API_KEY_VALUE}`,
    );

    // Structured log payload REDACTS denied keys to "[REDACTED]" and binary to "[BINARY_REDACTED]"
    const log = sanitizeLogPayload(circular);
    expect(log.ticketId).toBe("tkt_42");
    expect(log.keyId).toBe("k2");
    expect(log.rawBytes).toBe(BINARY_REDACTED_VALUE);
    expect(log.rawBuf).toBe(BINARY_REDACTED_VALUE);
    expect(log.email).toBe(REDACTED_VALUE);
    expect(log.name).toBe(REDACTED_VALUE);
    expect(log.webhookUrl).toBe(REDACTED_VALUE);
    expect(log.bodyText).toBe(REDACTED_VALUE);
    expect(log.sessionId).toBe(REDACTED_VALUE);
    expect(log.otp).toBe(REDACTED_VALUE);
    expect(log.plaintext).toBe(REDACTED_VALUE);
    expect(log.html).toBe(REDACTED_VALUE);
    expect(log.text).toBe(REDACTED_VALUE);
    expect(log.bodyPreview).toBe(REDACTED_VALUE);
    const logNested = log.nested as Record<string, unknown>;
    expect(logNested.authorization).toBe(REDACTED_VALUE);
    expect(logNested.note).toBe(REDACTED_VALUE);
    expect(logNested.summary).toBe(`Handled request for ${REDACTED_EMAIL_VALUE}`);
  });
});
