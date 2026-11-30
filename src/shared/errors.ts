// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const ERROR_CODES = {
  SERVICE_MISCONFIGURED: "service_misconfigured",
  AUTH_MISCONFIGURED: "auth_misconfigured",
  REGISTRATION_CLOSED: "registration_closed",
  UNAUTHENTICATED: "unauthenticated",
  INVALID_CREDENTIALS: "invalid_credentials",
  INVALID_API_KEY: "invalid_api_key",
  AMBIGUOUS_CREDENTIALS: "ambiguous_credentials",
  INVALID_ORIGIN: "invalid_origin",
  INVALID_CSRF: "invalid_csrf",
  TURNSTILE_FAILED: "turnstile_failed",
  FORBIDDEN: "forbidden",
  NOT_FOUND: "not_found",
  VALIDATION_ERROR: "validation_error",
  RATE_LIMITED: "rate_limited",
  PAYLOAD_TOO_LARGE: "payload_too_large",
  TICKET_VERSION_CONFLICT: "ticket_version_conflict",
  DRAFT_REVISION_CONFLICT: "draft_revision_conflict",
  KB_VERSION_CONFLICT: "kb_version_conflict",
  IDENTITY_IN_USE: "identity_in_use",
  ACCOUNT_EXISTS: "account_exists",
  INBOX_DOMAIN_NOT_ALLOWED: "inbox_domain_not_allowed",
  INVALID_INBOX_ID: "invalid_inbox_id",
  RULE_LIMIT_REACHED: "rule_limit_reached",
  PROVIDER_MISCONFIGURED: "provider_misconfigured",
  ATTACHMENTS_TOO_LARGE: "attachments_too_large",
  CRYPTO_INTEGRITY_ERROR: "crypto_integrity_error",
  SSRF_BLOCKED: "ssrf_blocked",
  AI_DISABLED: "ai_disabled",
  CONFLICT: "conflict",
  INTERNAL_ERROR: "internal_error",
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export interface ApiErrorEnvelope {
  error: {
    code: ErrorCode;
    message: string;
    requestId: string;
    details?: Record<string, unknown>;
  };
}

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly details?: Record<string, unknown>;

  constructor(code: ErrorCode, message: string, status: number, details?: Record<string, unknown>) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.status = status;
    this.details = details;
  }

  toEnvelope(requestId: string): ApiErrorEnvelope {
    return {
      error: {
        code: this.code,
        message: this.message,
        requestId,
        ...(this.details ? { details: this.details } : {}),
      },
    };
  }
}

export class ValidationError extends AppError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(ERROR_CODES.VALIDATION_ERROR, message, 400, details);
  }
}

export class UnauthorizedError extends AppError {
  constructor(message = "Authentication required.", code: ErrorCode = ERROR_CODES.UNAUTHENTICATED) {
    super(code, message, 401);
  }
}

export class ForbiddenError extends AppError {
  constructor(message = "Forbidden.", code: ErrorCode = ERROR_CODES.FORBIDDEN) {
    super(code, message, 403);
  }
}

export class NotFoundError extends AppError {
  constructor(message = "Resource not found.") {
    super(ERROR_CODES.NOT_FOUND, message, 404);
  }
}

export class ConflictError extends AppError {
  constructor(
    code: ErrorCode = ERROR_CODES.CONFLICT,
    message = "Resource conflict.",
    details?: Record<string, unknown>,
  ) {
    super(code, message, 409, details);
  }
}

export class PayloadTooLargeError extends AppError {
  constructor(
    message = "Request payload exceeds the allowed limit.",
    code: ErrorCode = ERROR_CODES.PAYLOAD_TOO_LARGE,
  ) {
    super(code, message, 413);
  }
}

export class RateLimitedError extends AppError {
  readonly retryAfterSeconds?: number;

  constructor(message = "Too many requests.", retryAfterSeconds?: number) {
    super(ERROR_CODES.RATE_LIMITED, message, 429);
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export class ServiceMisconfiguredError extends AppError {
  constructor(
    message = "Service is not configured securely.",
    code: ErrorCode = ERROR_CODES.SERVICE_MISCONFIGURED,
  ) {
    super(code, message, 503);
  }
}

export class CryptoIntegrityError extends AppError {
  constructor(message = "Cryptographic integrity verification failed.") {
    super(ERROR_CODES.CRYPTO_INTEGRITY_ERROR, message, 500);
  }
}
