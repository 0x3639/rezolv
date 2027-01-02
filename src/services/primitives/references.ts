// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { generateId, ID_PREFIXES } from "../../shared/ids";
import { insertRows, query, queryAll, type Query } from "./batch";

// Lookups validating what a ticket change refers to. Each takes any number of candidates, answers
// only with those that exist in the organization, and is null (not sent) when there are none.

type Lookup<R> = Query<R> | null;

/** Users who can be assigned tickets: active accounts with an active membership. */
export function activeMembersQuery(
  d1: D1Database,
  organizationId: string,
  userIds: readonly string[],
): Lookup<{ id: string }> {
  if (userIds.length === 0) {
    return null;
  }
  return query(
    d1,
    `SELECT m.user_id AS id
     FROM organization_memberships m
     INNER JOIN users u ON u.id = m.user_id
     WHERE m.organization_id = ?
       AND m.user_id IN (SELECT value FROM json_each(?))
       AND m.disabled_at IS NULL
       AND u.disabled_at IS NULL`,
    organizationId,
    JSON.stringify(userIds),
  );
}

export function teamsQuery(
  d1: D1Database,
  organizationId: string,
  teamIds: readonly string[],
): Lookup<{ id: string }> {
  if (teamIds.length === 0) {
    return null;
  }
  return query(
    d1,
    `SELECT id FROM teams
     WHERE organization_id = ? AND id IN (SELECT value FROM json_each(?))`,
    organizationId,
    JSON.stringify(teamIds),
  );
}

export interface TagRef {
  readonly id: string;
  readonly name: string;
  readonly color: string;
}

export const DEFAULT_TAG_COLOR = "#696569";

/** Tags by id or by normalized (lowercase) name. */
export function tagsQuery(
  d1: D1Database,
  organizationId: string,
  idsOrNames: readonly string[],
): Lookup<TagRef> {
  if (idsOrNames.length === 0) {
    return null;
  }
  const candidates = JSON.stringify(idsOrNames);
  return query(
    d1,
    `SELECT id, name, color FROM tags
     WHERE organization_id = ? AND id IN (SELECT value FROM json_each(?))
     UNION
     SELECT id, name, color FROM tags
     WHERE organization_id = ? AND name IN (SELECT value FROM json_each(?))`,
    organizationId,
    candidates,
    organizationId,
    candidates,
  );
}

/** Creates the tag with this normalized name, or returns the one that already has it. */
export async function ensureTag(
  d1: D1Database,
  organizationId: string,
  name: string,
  color: string,
  nowMs: number,
): Promise<TagRef> {
  const tag = { id: generateId(ID_PREFIXES.tag), organizationId, name, color, createdAt: nowMs };
  const { tags } = await queryAll(d1, {
    created: insertRows(d1, "tags", [tag], {
      suffix: "ON CONFLICT(organization_id, name) DO NOTHING",
    }),
    tags: tagsQuery(d1, organizationId, [name]),
  });
  return tags[0] ?? tag;
}
