// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

type SnakeCase<S extends string> = S extends `${infer C}${infer Rest}`
  ? `${C extends Lowercase<C> ? C : `_${Lowercase<C>}`}${SnakeCase<Rest>}`
  : S;

type CamelCase<S extends string> = S extends `${infer Head}_${infer Rest}`
  ? `${Head}${Capitalize<CamelCase<Rest>>}`
  : S;

/** D1 row shape (snake_case columns, 0/1 booleans) of a camelCase record type. */
export type DbRow<T> = {
  readonly [K in keyof T & string as SnakeCase<K>]: T[K] extends boolean ? number : T[K];
};

export type CamelRow<R> = { [K in keyof R & string as CamelCase<K>]: R[K] };

const camelNames = new Map<string, string>();

function camelName(column: string): string {
  let name = camelNames.get(column);
  if (name === undefined) {
    name = column.replace(/_([a-z0-9])/g, (_, c: string) => c.toUpperCase());
    camelNames.set(column, name);
  }
  return name;
}

/**
 * Converts a D1 row to its camelCase record. Every selected column is copied, so select only
 * columns that may leave the repo layer; convert 0/1 booleans at the call site.
 */
export function camelRow<R extends object>(row: R): CamelRow<R> {
  const out: Record<string, unknown> = {};
  for (const [column, value] of Object.entries(row)) {
    out[camelName(column)] = value;
  }
  return out as CamelRow<R>;
}
