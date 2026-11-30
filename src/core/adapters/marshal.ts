// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import { ValidationError } from "../../shared/errors";
import type { BendList, BendMaybe } from "../generated/types.d.ts";

/** Unsigned 32-bit integer ceiling matching Bend 2 `U32`. */
export const U32_MAX = 0xffff_ffff;

/** Maximum immediate `Nat` accepted by Bend 2.0.40 JS runtime (`2^48 - 1`). */
export const BEND_NAT_MAX = 281_474_976_710_655;

/** Bounded Tier 1 list caps (Spec 04 §2.4) to bound Cloudflare Workers CPU <200 us. */
export const MAX_INBOX_IDS = 128;
export const MAX_RULES = 50;
export const MAX_RULE_RUNS = 2_000;
export const MAX_REFERENCES = 20;
export const MAX_D1_PARAMS = 50;
export const MAX_ACTIVE_KEYS = 32;
export const MAX_PRIVACY_ROWS = 1_000;
export const MAX_D1_CHUNK_INPUT = 10_000;
export const MAX_HOSTNAME_LENGTH = 512;
export const MAX_REDIRECT_PATH_LENGTH = 2_048;

export class AdapterValidationError extends ValidationError {
  constructor(message: string, details?: Record<string, unknown>) {
    super(message, details);
  }
}

export const u32Schema = z
  .number()
  .int()
  .min(0)
  .max(U32_MAX)
  .refine((n) => Number.isFinite(n), { message: "Expected finite U32 integer." });

export const natSchema = z
  .number()
  .int()
  .min(0)
  .max(BEND_NAT_MAX)
  .refine((n) => Number.isFinite(n), { message: "Expected finite Bend Nat integer." });

export const u8Schema = z
  .number()
  .int()
  .min(0)
  .max(255)
  .refine((n) => Number.isFinite(n), { message: "Expected finite U8 integer (0..255)." });

export const u16Schema = z
  .number()
  .int()
  .min(0)
  .max(65_535)
  .refine((n) => Number.isFinite(n), { message: "Expected finite U16 integer (0..65535)." });

export const nonEmptyStringSchema = z.string().min(1);

export function boundedArraySchema<T extends z.ZodTypeAny>(
  itemSchema: T,
  maxLength: number,
): z.ZodArray<T> {
  return z.array(itemSchema).max(maxLength);
}

export function parseStrict<T>(schema: z.ZodType<T>, input: unknown, context: string): T {
  const result = schema.safeParse(input);
  if (!result.success) {
    const issues = result.error.issues.slice(0, 8).map((issue) => ({
      path: issue.path.join("."),
      code: issue.code,
      message: issue.message,
    }));
    throw new AdapterValidationError(`Invalid ${context} input.`, { context, issues });
  }
  return result.data;
}

export function assertU32(value: number, label = "value"): number {
  if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
    throw new AdapterValidationError(`${label} must be an integer in 0..${U32_MAX}.`, { label });
  }
  return value;
}

export function assertNat(value: number, label = "value"): number {
  if (!Number.isInteger(value) || value < 0 || value > BEND_NAT_MAX) {
    throw new AdapterValidationError(`${label} must be an integer in 0..${BEND_NAT_MAX}.`, {
      label,
    });
  }
  return value;
}

export function toBendList<T>(items: readonly T[], maxLength?: number): BendList<T> {
  if (maxLength !== undefined && items.length > maxLength) {
    throw new AdapterValidationError(
      `List length ${items.length} exceeds maximum bound ${maxLength}.`,
      { length: items.length, maxLength },
    );
  }
  let acc: BendList<T> = { $: "Nil" };
  for (let i = items.length - 1; i >= 0; i--) {
    acc = { $: "Con", head: items[i] as T, tail: acc };
  }
  return acc;
}

export function fromBendList<T>(list: BendList<T>, maxLength = 100_000): T[] {
  const out: T[] = [];
  let cur: BendList<T> = list;
  while (cur.$ === "Con") {
    if (out.length >= maxLength) {
      throw new AdapterValidationError(
        `Decoded Bend list exceeded safety bound of ${maxLength} elements.`,
        { maxLength },
      );
    }
    out.push(cur.head);
    cur = cur.tail;
  }
  return out;
}

export function toBendMaybe<T>(value: T | null | undefined): BendMaybe<T> {
  if (value === null || value === undefined) {
    return { $: "None" };
  }
  return { $: "Some", value };
}

export function fromBendMaybe<T>(maybe: BendMaybe<T>): T | null {
  return maybe.$ === "Some" ? maybe.value : null;
}

/**
 * Per-request injective string-to-U32 canonicalizer (starting at 1).
 * Avoids marshalling arbitrary UUID/opaque strings into Bend linked-list Strings
 * while preserving exact equality semantics over a request's finite domain.
 */
export class IdCanonicalizer {
  private readonly forward = new Map<string, number>();
  private readonly reverse = new Map<number, string>();
  private readonly maxCapacity: number;
  private nextId = 1;

  constructor(maxCapacity: number = U32_MAX) {
    if (!Number.isInteger(maxCapacity) || maxCapacity < 1 || maxCapacity > U32_MAX) {
      throw new AdapterValidationError(`maxCapacity must be an integer in 1..${U32_MAX}.`, {
        maxCapacity,
      });
    }
    this.maxCapacity = maxCapacity;
  }

  intern(raw: string): number {
    if (typeof raw !== "string") {
      throw new AdapterValidationError("IdCanonicalizer.intern requires a string.");
    }
    const existing = this.forward.get(raw);
    if (existing !== undefined) {
      return existing;
    }
    if (this.nextId > this.maxCapacity || this.nextId > U32_MAX) {
      throw new AdapterValidationError("IdCanonicalizer U32 capacity overflow.", {
        maxCapacity: this.maxCapacity,
      });
    }
    const id = this.nextId;
    this.nextId += 1;
    this.forward.set(raw, id);
    this.reverse.set(id, raw);
    return id;
  }

  internAll(values: readonly string[], maxLength?: number): number[] {
    if (maxLength !== undefined && values.length > maxLength) {
      throw new AdapterValidationError(
        `Input list length ${values.length} exceeds maximum bound ${maxLength}.`,
        { length: values.length, maxLength },
      );
    }
    return values.map((v) => this.intern(v));
  }

  toBendList(values: readonly string[], maxLength?: number): BendList<number> {
    return toBendList(this.internAll(values, maxLength), maxLength);
  }

  resolve(id: number): string | undefined {
    return this.reverse.get(id);
  }

  requireResolve(id: number): string {
    const value = this.reverse.get(id);
    if (value === undefined) {
      throw new AdapterValidationError(`Unknown canonical ID ${id}.`, { id });
    }
    return value;
  }

  has(raw: string): boolean {
    return this.forward.has(raw);
  }

  get size(): number {
    return this.forward.size;
  }
}
