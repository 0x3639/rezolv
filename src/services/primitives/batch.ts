// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export type SqlValue = string | number | null;

export interface SqlCondition {
  readonly sql: string;
  readonly params: readonly SqlValue[];
}

/** A bound statement that remembers the row type it returns. */
export type Query<R> = D1PreparedStatement & { readonly rowType?: R };

type QueryRows<Q> = {
  [K in keyof Q]-?: NonNullable<Q[K]> extends Query<infer R> ? R[] : never;
};

export function query<R>(d1: D1Database, sql: string, ...params: readonly SqlValue[]): Query<R> {
  return d1.prepare(sql).bind(...params);
}

/**
 * Runs all given queries in one D1 round trip and returns their rows under the same names.
 * A query that is not needed for this call can be `null`; it yields no rows.
 */
export async function queryAll<Q extends Readonly<Record<string, Query<unknown> | null>>>(
  d1: D1Database,
  queries: Q,
): Promise<QueryRows<Q>> {
  const rows: Record<string, unknown[]> = {};
  const active: [string, D1PreparedStatement][] = [];
  for (const [name, statement] of Object.entries(queries)) {
    rows[name] = [];
    if (statement) {
      active.push([name, statement]);
    }
  }
  if (active.length > 0) {
    const results = await d1.batch(active.map(([, statement]) => statement));
    active.forEach(([name], i) => {
      rows[name] = results[i]?.results ?? [];
    });
  }
  return rows as QueryRows<Q>;
}

/** `firstResponseDueAt` -> `first_response_due_at` */
export function columnName(field: string): string {
  return field.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

/** A ticket in the state a write was planned on. */
export interface TicketVersion {
  readonly id: string;
  readonly version: number;
}

/** Guard for `insertRows`: the row's ticket is still in the state the write was planned on. */
export const TICKET_UNCHANGED: SqlCondition = {
  sql: `EXISTS (
    SELECT 1 FROM tickets g WHERE g.id = r.value ->> 0 AND g.version = r.value ->> 1
  )`,
  params: [],
};

/**
 * Inserts any number of camelCase rows with one statement. The rows travel as one JSON parameter, so
 * their number never meets D1's 100-parameter cap. `guard` decides per row and can refer to the
 * ticket the row belongs to (`tickets`, parallel to `rows`) as `r.value ->> 0` and its version as
 * `r.value ->> 1`.
 */
export function insertRows<R>(
  d1: D1Database,
  table: string,
  rows: readonly object[],
  options: {
    readonly tickets?: readonly TicketVersion[];
    readonly guard?: SqlCondition;
    readonly suffix?: string;
  } = {},
): Query<R> {
  const fields = Object.keys(rows[0] ?? {});
  const { tickets, guard = { sql: "1 = 1", params: [] }, suffix = "" } = options;
  const payload = (rows as readonly Readonly<Record<string, SqlValue>>[]).map((row, i) => [
    tickets?.[i]?.id ?? null,
    tickets?.[i]?.version ?? null,
    ...fields.map((field) => {
      const value = row[field] ?? null;
      // SQLite would store a lone surrogate from JSON as invalid UTF-8.
      return typeof value === "string" ? value.toWellFormed() : value;
    }),
  ]);
  return query<R>(
    d1,
    `INSERT INTO ${table} (${fields.map(columnName).join(", ")})
     SELECT ${fields.map((_, i) => `r.value ->> ${i + 2}`).join(", ")}
     FROM json_each(?) r
     WHERE ${guard.sql} ${suffix}`,
    JSON.stringify(payload),
    ...guard.params,
  );
}

/** Keeps one JSON parameter far below D1's 2 MB limit however many webhooks a bulk update emits. */
const MAX_ROWS_PER_INSERT = 200;

/** Rows to write along with a ticket change, grouped so that every table costs one statement. */
export class TicketRows {
  private readonly tables = new Map<string, { tickets: TicketVersion[]; rows: object[] }>();

  add(table: string, ticket: TicketVersion, row: object): void {
    const entry = this.tables.get(table) ?? { tickets: [], rows: [] };
    entry.tickets.push({ id: ticket.id, version: ticket.version });
    entry.rows.push(row);
    this.tables.set(table, entry);
  }

  /** Set-based INSERTs in the order the tables were first used (parents before children). */
  inserts(d1: D1Database, guard?: SqlCondition): D1PreparedStatement[] {
    const statements: D1PreparedStatement[] = [];
    for (const [table, { tickets, rows }] of this.tables) {
      for (let i = 0; i < rows.length; i += MAX_ROWS_PER_INSERT) {
        statements.push(
          insertRows(d1, table, rows.slice(i, i + MAX_ROWS_PER_INSERT), {
            tickets: tickets.slice(i, i + MAX_ROWS_PER_INSERT),
            guard,
            // All rows carry fresh ids: the only possible conflict is a tag that is already attached.
            suffix: "ON CONFLICT DO NOTHING",
          }),
        );
      }
    }
    return statements;
  }
}
