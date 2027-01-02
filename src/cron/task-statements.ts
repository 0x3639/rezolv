// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { generateId, ID_PREFIXES } from "../shared/ids";

/**
 * Records the outcome of one successful slice of a `maintenance_tasks` row and releases its lease.
 * `attempts` counts consecutive failures: it must go back to 0 here, because the queue consumer
 * abandons a task after a fixed number of them and a long task has many successful slices.
 */
export function buildFinishTaskStatement(
  d1: D1Database,
  taskId: string,
  status: "pending" | "completed" | "failed",
  nowMs: number,
  cursor: string | null = null,
): D1PreparedStatement {
  return d1
    .prepare(
      `UPDATE maintenance_tasks
       SET status = ?1, cursor = ?2, attempts = 0, lease_until = 0, dispatch_until = 0,
           next_attempt_at = ?3, updated_at = ?3
       WHERE id = ?4`,
    )
    .bind(status, cursor, nowMs, taskId);
}

/**
 * Queues `search` index rebuilds for whole organizations, or for the tickets of one customer.
 * A rebuild that is already pending is reused, unless it is a customer rebuild that has started and
 * may be past the changed ticket.
 */
export function buildSearchRebuildStatement(
  d1: D1Database,
  targets: readonly { readonly organizationId: string; readonly customerId?: string }[],
  nowMs: number,
): D1PreparedStatement {
  const entries = targets.map((target) => ({
    id: generateId(ID_PREFIXES.maintenanceTask),
    ...target,
  }));
  return d1
    .prepare(
      `INSERT INTO maintenance_tasks (
         id, kind, organization_id, customer_id, generation, status, attempts,
         lease_until, dispatch_until, next_attempt_at, created_at, updated_at
       )
       SELECT json_extract(j.value, '$.id'), 'search', json_extract(j.value, '$.organizationId'),
              json_extract(j.value, '$.customerId'), 1, 'pending', 0, 0, 0, ?1, ?1, ?1
       FROM json_each(?2) AS j
       WHERE NOT EXISTS (
         SELECT 1 FROM maintenance_tasks mt
         WHERE mt.organization_id = json_extract(j.value, '$.organizationId')
           AND mt.kind = 'search'
           AND mt.status = 'pending'
           AND mt.customer_id IS json_extract(j.value, '$.customerId')
           AND (mt.customer_id IS NULL OR mt.cursor IS NULL)
       )`,
    )
    .bind(nowMs, JSON.stringify(entries));
}
