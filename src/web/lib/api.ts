// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const UNAUTHENTICATED_EVENT = "app:unauthenticated";

const SAFE_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const CSRF_COOKIE_NAMES = ["__Host-rezolv_csrf", "rezolv_csrf"] as const;

interface ApiErrorOptions {
  readonly status: number;
  readonly code: string;
  readonly message: string;
  readonly requestId?: string | null;
  readonly details?: Record<string, unknown>;
  readonly retryAfterSeconds?: number;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly details?: Record<string, unknown>;
  readonly retryAfterSeconds?: number;

  constructor(options: ApiErrorOptions) {
    super(options.message);
    this.name = "ApiError";
    this.status = options.status;
    this.code = options.code;
    this.requestId = options.requestId ?? null;
    this.details = options.details;
    this.retryAfterSeconds = options.retryAfterSeconds;
  }
}

export function getErrorMessage(
  error: unknown,
  fallback = "An unexpected error occurred.",
): string {
  return error instanceof Error && error.message.trim().length > 0 ? error.message : fallback;
}

export function encodePathSegment(segment: string): string {
  return encodeURIComponent(segment);
}

/** Appends the non-empty `params` to `path`. */
export function withQuery(
  path: string,
  params: Readonly<Record<string, string | null | undefined>>,
): string {
  const search = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value) {
      search.set(name, value);
    }
  }
  return search.size > 0 ? `${path}?${search.toString()}` : path;
}

/**
 * Reads the SPA-readable CSRF cookie (`__Host-rezolv_csrf` or localhost dev `rezolv_csrf`),
 * wrapping `decodeURIComponent` in `try/catch` so malformed cookie values never crash requests.
 */
export function readCsrfCookie(cookieSource?: string): string | null {
  const rawCookies =
    cookieSource !== undefined
      ? cookieSource
      : typeof document !== "undefined"
        ? document.cookie
        : "";

  if (!rawCookies) {
    return null;
  }

  const parsed = new Map<string, string>();
  for (const part of rawCookies.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    if (!name || parsed.has(name)) {
      continue;
    }
    const rawVal = part.slice(eqIdx + 1).trim();
    try {
      parsed.set(name, decodeURIComponent(rawVal));
    } catch {
      parsed.set(name, rawVal);
    }
  }

  for (const candidate of CSRF_COOKIE_NAMES) {
    const token = parsed.get(candidate);
    if (token && token.length > 0) {
      return token;
    }
  }
  return null;
}

interface ApiRequestInit extends Omit<RequestInit, "body"> {
  readonly body?: unknown;
  /** Suppresses dispatching `app:unauthenticated` on `401 unauthenticated` (e.g., initial session probe). */
  readonly skipUnauthEvent?: boolean;
}

function isRawBodyInit(body: unknown): body is BodyInit {
  if (typeof body === "string") return true;
  if (typeof Blob !== "undefined" && body instanceof Blob) return true;
  if (typeof FormData !== "undefined" && body instanceof FormData) return true;
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) return true;
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return true;
  if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream) return true;
  return false;
}

interface ParsedEnvelope {
  readonly code?: string;
  readonly message?: string;
  readonly requestId?: string;
  readonly details?: Record<string, unknown>;
}

function extractErrorEnvelope(payload: unknown): ParsedEnvelope | null {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return null;
  }
  const root = payload as Record<string, unknown>;
  const errObj =
    root.error !== null && typeof root.error === "object" && !Array.isArray(root.error)
      ? (root.error as Record<string, unknown>)
      : root;
  return {
    code: typeof errObj.code === "string" ? errObj.code : undefined,
    message: typeof errObj.message === "string" ? errObj.message : undefined,
    requestId: typeof errObj.requestId === "string" ? errObj.requestId : undefined,
    details:
      errObj.details !== null &&
      typeof errObj.details === "object" &&
      !Array.isArray(errObj.details)
        ? (errObj.details as Record<string, unknown>)
        : undefined,
  };
}

function parseRetryAfter(headerValue: string | null): number | undefined {
  if (!headerValue) {
    return undefined;
  }
  const seconds = Number(headerValue.trim());
  return Number.isFinite(seconds) && seconds > 0 ? seconds : undefined;
}

/**
 * Hardened same-origin API client (Spec 03 §3.2):
 * - Normalizes HTTP method case before attaching `x-csrf-token` on mutating calls.
 * - Handles `204 No Content`, empty bodies, and non-JSON `502`/`503` HTML responses cleanly.
 * - Dispatches `app:unauthenticated` ONLY when `status === 401 && code === "unauthenticated"`
 *   and `!init.skipUnauthEvent`.
 */
export async function api<T = void>(path: string, init: ApiRequestInit = {}): Promise<T> {
  const { body, headers: inputHeaders, method: rawMethod, skipUnauthEvent, ...rest } = init;
  const method = (rawMethod ?? "GET").toUpperCase();
  const headers = new Headers(inputHeaders);

  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }

  let preparedBody: BodyInit | undefined;
  if (body !== undefined && body !== null) {
    if (isRawBodyInit(body)) {
      preparedBody = body;
    } else {
      if (!headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      preparedBody = JSON.stringify(body);
    }
  }

  if (!SAFE_HTTP_METHODS.has(method) && !headers.has("x-csrf-token")) {
    const csrfToken = readCsrfCookie();
    if (csrfToken) {
      headers.set("x-csrf-token", csrfToken);
    }
  }

  const response = await fetch(path, {
    ...rest,
    method,
    headers,
    credentials: "same-origin",
    ...(preparedBody !== undefined ? { body: preparedBody } : {}),
  });

  if (response.status === 204 || response.status === 205) {
    return undefined as T;
  }

  const contentLength = response.headers.get("content-length");
  if (contentLength === "0") {
    if (response.ok) {
      return undefined as T;
    }
    throw new ApiError({
      status: response.status,
      code: "http_error",
      message: response.statusText || `Request failed with status ${response.status}.`,
      retryAfterSeconds: parseRetryAfter(response.headers.get("retry-after")),
    });
  }

  const rawText = await response.text();
  const trimmed = rawText.trim();

  let parsedPayload: unknown = undefined;
  if (trimmed.length > 0) {
    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    if (contentType.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        parsedPayload = JSON.parse(trimmed);
      } catch {
        parsedPayload = undefined;
      }
    }
  }

  if (!response.ok) {
    const envelope = extractErrorEnvelope(parsedPayload);
    const code =
      envelope?.code ??
      (response.status === 401
        ? "unauthorized"
        : response.status >= 500
          ? "server_error"
          : "http_error");
    const fallbackMessage =
      response.status >= 500
        ? `Server error (${response.status}). Please try again.`
        : response.statusText || `Request failed (${response.status}).`;

    const error = new ApiError({
      status: response.status,
      code,
      message: envelope?.message ?? fallbackMessage,
      requestId: envelope?.requestId ?? response.headers.get("x-request-id"),
      details: envelope?.details,
      retryAfterSeconds: parseRetryAfter(response.headers.get("retry-after")),
    });

    if (
      response.status === 401 &&
      code === "unauthenticated" &&
      !skipUnauthEvent &&
      typeof window !== "undefined"
    ) {
      window.dispatchEvent(
        new CustomEvent(UNAUTHENTICATED_EVENT, {
          detail: { path, status: 401, code },
        }),
      );
    }

    throw error;
  }

  if (trimmed.length === 0) {
    return undefined as T;
  }

  if (parsedPayload !== undefined) {
    return parsedPayload as T;
  }

  return rawText as unknown as T;
}

interface ListPage<T> {
  readonly items: readonly T[];
  readonly hasMore?: boolean;
  readonly nextCursor?: string | null;
}

/**
 * Loads every page of a cursor-paginated list. For lists the UI needs whole (pickers, name
 * lookups, management tables); long feeds use `useInfiniteQuery` instead.
 */
export async function fetchAllPages<T>(path: string, signal?: AbortSignal): Promise<T[]> {
  const items: T[] = [];
  const base = `${path}${path.includes("?") ? "&" : "?"}limit=100`;
  let cursor: string | null = null;
  do {
    const url: string = cursor ? `${base}&cursor=${encodeURIComponent(cursor)}` : base;
    const page: ListPage<T> = await api<ListPage<T>>(url, { signal });
    items.push(...page.items);
    cursor = page.hasMore && page.nextCursor !== cursor ? (page.nextCursor ?? null) : null;
  } while (cursor);
  return items;
}
