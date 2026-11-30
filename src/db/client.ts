// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { drizzle, type DrizzleD1Database } from "drizzle-orm/d1";
import * as schema from "./schema";

export type RezolvDb = DrizzleD1Database<typeof schema>;

export { schema };
export {
  assertAtLeastOneRowChanged,
  assertSingleRowChanged,
  collectErrorMessages,
  enableForeignKeys,
  getChangedRowCount,
  isForeignKeyConstraintError,
  isUniqueConstraintError,
  type D1ChangesResult,
} from "./d1-helpers";

/**
 * Creates a typed Drizzle ORM client bound to a Cloudflare D1 database over Rezolv's 46-table schema.
 * Intended for tests, migrations, and tooling; Worker runtime routes/repos should import pure
 * helpers from `src/db/d1-helpers.ts` so Drizzle ORM and `schema.ts` stay out of the runtime bundle.
 */
export function createDb(d1: D1Database): RezolvDb {
  return drizzle(d1, { schema });
}
