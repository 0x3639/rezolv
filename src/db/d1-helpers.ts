// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { AppError, ConflictError, ERROR_CODES } from "../shared/errors";

export interface D1ChangesResult {
  readonly meta?: { readonly changes?: number };
  readonly changes?: number;
}

/**
 * Enables SQLite foreign key enforcement (`PRAGMA foreign_keys = ON`) on the D1 connection.
 */
export async function enableForeignKeys(d1: D1Database): Promise<void> {
  await d1.exec("PRAGMA foreign_keys = ON;");
}

/**
 * Extracts a combined diagnostic message across an error and its nested `.cause` chain
 * (Drizzle wraps D1 SQLite errors inside `DrizzleQueryError` with the SQLite reason in `.cause`).
 */
export function collectErrorMessages(err: unknown, maxDepth = 6): string {
  const parts: string[] = [];
  let current: unknown = err;
  let depth = 0;

  while (current !== null && current !== undefined && depth < maxDepth) {
    if (typeof current === "string") {
      parts.push(current);
      break;
    }
    if (current instanceof Error) {
      if (current.message.length > 0) {
        parts.push(current.message);
      }
      current = (current as { cause?: unknown }).cause;
      depth += 1;
      continue;
    }
    if (typeof current === "object") {
      const maybeMsg = (current as { message?: unknown }).message;
      if (typeof maybeMsg === "string" && maybeMsg.length > 0) {
        parts.push(maybeMsg);
      }
      current = (current as { cause?: unknown }).cause;
      depth += 1;
      continue;
    }
    break;
  }

  return parts.join(" | ");
}

/**
 * Returns `true` when `err` represents a SQLite/D1 `UNIQUE` or `PRIMARY KEY` constraint violation.
 * Optionally narrows to a specific table/column or constraint fragment (case-insensitive).
 */
export function isUniqueConstraintError(err: unknown, columnOrConstraint?: string): boolean {
  const message = collectErrorMessages(err);
  if (
    !/(?:UNIQUE|PRIMARY KEY)\s+constraint\s+failed|SQLITE_CONSTRAINT_(?:UNIQUE|PRIMARYKEY)/i.test(
      message,
    )
  ) {
    return false;
  }
  if (columnOrConstraint === undefined || columnOrConstraint.length === 0) {
    return true;
  }
  return message.toLowerCase().includes(columnOrConstraint.toLowerCase());
}

/**
 * Returns `true` when `err` represents a SQLite/D1 `FOREIGN KEY` constraint violation.
 */
export function isForeignKeyConstraintError(err: unknown): boolean {
  const message = collectErrorMessages(err);
  return /FOREIGN KEY\s+constraint\s+failed|SQLITE_CONSTRAINT_FOREIGNKEY/i.test(message);
}

/**
 * Reads the affected row count (`meta.changes` or `changes`) from a D1 / Drizzle write result.
 */
export function getChangedRowCount(result: D1ChangesResult | null | undefined): number {
  if (!result) {
    return 0;
  }
  if (typeof result.meta?.changes === "number" && Number.isFinite(result.meta.changes)) {
    return result.meta.changes;
  }
  if (typeof result.changes === "number" && Number.isFinite(result.changes)) {
    return result.changes;
  }
  return 0;
}

/**
 * Asserts that a D1 / Drizzle write mutated exactly one row (`meta.changes === 1`).
 * Used for optimistic concurrency (`version`, `revision`, `generation`) and atomic single-row claims.
 */
export function assertSingleRowChanged(
  result: D1ChangesResult | null | undefined,
  conflictError?: AppError | (() => AppError),
): void {
  if (getChangedRowCount(result) !== 1) {
    if (typeof conflictError === "function") {
      throw conflictError();
    }
    if (conflictError instanceof AppError) {
      throw conflictError;
    }
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Expected exactly one row to be updated; resource may have changed concurrently.",
    );
  }
}

/**
 * Asserts that a D1 / Drizzle write mutated at least one row (`meta.changes >= 1`) and returns the count.
 */
export function assertAtLeastOneRowChanged(
  result: D1ChangesResult | null | undefined,
  error?: AppError | (() => AppError),
): number {
  const changes = getChangedRowCount(result);
  if (changes < 1) {
    if (typeof error === "function") {
      throw error();
    }
    if (error instanceof AppError) {
      throw error;
    }
    throw new ConflictError(ERROR_CODES.CONFLICT, "No rows were affected by the write.");
  }
  return changes;
}
