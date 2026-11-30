// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { redactSensitiveText, sanitizeAuditMetadata } from "../../security";
import { generateId, ID_PREFIXES } from "../../shared/ids";
import type { ActivityActorType } from "../../shared/types";

const MAX_ACTOR_LABEL_LENGTH = 120;

export interface ActivityLogInput {
  readonly id?: string;
  readonly organizationId: string;
  readonly ticketId?: string | null;
  readonly actorUserId?: string | null;
  readonly actorType: ActivityActorType;
  readonly actorLabel: string;
  readonly eventType: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly metadata?: Record<string, unknown> | null;
  readonly requestId?: string | null;
  readonly createdAt?: number;
}

export interface ActivityLogInsertValues {
  readonly id: string;
  readonly organizationId: string;
  readonly ticketId: string | null;
  readonly actorUserId: string | null;
  readonly actorType: ActivityActorType;
  readonly actorLabel: string;
  readonly eventType: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly metadata: string;
  readonly requestId: string | null;
  readonly createdAt: number;
}

/**
 * Builds PII-sanitized `activity_logs` insert values matching `schema.activityLogs.$inferInsert`.
 * Always scrubs `metadata` via `sanitizeAuditMetadata` and redacts sensitive patterns from `actorLabel`.
 */
export function buildActivityLogValues(input: ActivityLogInput): ActivityLogInsertValues {
  const id = input.id ?? generateId(ID_PREFIXES.activityLog);
  const sanitizedMetadata = sanitizeAuditMetadata(input.metadata ?? {});
  const cleanedLabel = redactSensitiveText(input.actorLabel).slice(0, MAX_ACTOR_LABEL_LENGTH);

  return {
    id,
    organizationId: input.organizationId,
    ticketId: input.ticketId ?? null,
    actorUserId: input.actorUserId ?? null,
    actorType: input.actorType,
    actorLabel: cleanedLabel,
    eventType: input.eventType,
    entityType: input.entityType,
    entityId: input.entityId,
    metadata: JSON.stringify(sanitizedMetadata),
    requestId: input.requestId ?? null,
    createdAt: input.createdAt ?? Date.now(),
  };
}

/**
 * Prepares a D1 statement inserting a sanitized `activity_logs` row for inclusion in atomic `DB.batch()` calls.
 */
export function buildActivityLogStatement(
  d1: D1Database,
  input: ActivityLogInput,
): {
  readonly id: string;
  readonly statement: D1PreparedStatement;
  readonly values: ActivityLogInsertValues;
} {
  const values = buildActivityLogValues(input);
  const statement = d1
    .prepare(
      `INSERT INTO activity_logs (
         id, organization_id, ticket_id, actor_user_id, actor_type, actor_label,
         event_type, entity_type, entity_id, metadata, request_id, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      values.id,
      values.organizationId,
      values.ticketId,
      values.actorUserId,
      values.actorType,
      values.actorLabel,
      values.eventType,
      values.entityType,
      values.entityId,
      values.metadata,
      values.requestId,
      values.createdAt,
    );

  return { id: values.id, statement, values };
}

/**
 * Persists a sanitized audit activity log entry into `activity_logs` and returns its `act_` ID.
 */
export async function recordActivity(d1: D1Database, input: ActivityLogInput): Promise<string> {
  const { id, statement } = buildActivityLogStatement(d1, input);
  await statement.run();
  return id;
}
