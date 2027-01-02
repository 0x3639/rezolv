// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const MAX_CRON_D1_STATEMENTS = 35;

/**
 * Thrown by `createBudgetedD1` BEFORE executing any D1 statement that would exceed the
 * hard per-tick statement ceiling (`<= 35`). Caught cleanly by `runStep` so statement #36
 * can NEVER execute on D1.
 */
export class CronBudgetExhaustedError extends Error {
  constructor(used: number, attemptedCost: number, limit: number) {
    super(`Cron D1 statement budget exhausted (${used} + ${attemptedCost} > ${limit}).`);
    this.name = "CronBudgetExhaustedError";
  }
}

export interface BudgetedD1Handle {
  readonly db: D1Database;
  readonly getCount: () => number;
  readonly remaining: () => number;
}

const EXECUTING_METHODS: ReadonlySet<string | symbol> = new Set(["first", "run", "all", "raw"]);

/**
 * Wraps a `D1Database` with a HARD statement budget. Counts every individual statement, including
 * every entry inside `batch([...])`, and unwraps native `D1PreparedStatement` instances before
 * invoking `rawDb.batch(...)` on workerd.
 */
export function createBudgetedD1(
  rawDb: D1Database,
  maxStatements: number = MAX_CRON_D1_STATEMENTS,
): BudgetedD1Handle {
  let count = 0;
  const rawStatements = new WeakMap<object, D1PreparedStatement>();

  function consume(cost: number): void {
    if (count + cost > maxStatements) {
      throw new CronBudgetExhaustedError(count, cost, maxStatements);
    }
    count += cost;
  }

  function wrapStatement(statement: D1PreparedStatement): D1PreparedStatement {
    const wrapped = new Proxy(statement, {
      get(target, prop) {
        const value: unknown = Reflect.get(target, prop, target);
        if (typeof value !== "function") {
          return value;
        }
        return (...args: unknown[]): unknown => {
          if (EXECUTING_METHODS.has(prop)) {
            consume(1);
          }
          const result: unknown = value.apply(target, args);
          return prop === "bind" ? wrapStatement(result as D1PreparedStatement) : result;
        };
      },
    });
    rawStatements.set(wrapped, statement);
    return wrapped;
  }

  const db = new Proxy(rawDb, {
    get(target, prop) {
      if (prop === "prepare") {
        return (query: string) => wrapStatement(target.prepare(query));
      }
      if (prop === "batch") {
        return (statements: D1PreparedStatement[]) => {
          consume(statements.length);
          return target.batch(statements.map((stmt) => rawStatements.get(stmt) ?? stmt));
        };
      }
      if (prop === "exec") {
        return (query: string) => {
          consume(1);
          return target.exec(query);
        };
      }
      const value: unknown = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });

  return { db, getCount: () => count, remaining: () => maxStatements - count };
}
