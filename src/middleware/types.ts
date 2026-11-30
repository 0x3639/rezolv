// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { LiveMembershipState } from "../core";
import type { Keyring } from "../crypto";
import type { Env } from "../env";
import type { Principal, Role } from "../shared/types";

export type RequestWaitUntil = (promise: Promise<unknown>) => void;

export interface SessionRecord {
  readonly id: string;
  readonly userId: string;
  readonly organizationId: string;
  readonly csrfTokenHash: string;
  readonly expiresAt: number;
  readonly lastSeenAt: number;
  readonly createdAt: number;
  readonly userEmail: string;
  readonly userName: string;
  readonly userAvatarUrl: string | null;
  readonly role: Role;
}

export interface AppVariables {
  requestId: string;
  keyring: Keyring;
  selfHosts: ReadonlySet<string>;
  clientIp: string;
  waitUntil: RequestWaitUntil;
  principal?: Principal;
  liveMembership?: LiveMembershipState;
  session?: SessionRecord;
  publicCacheable?: boolean;
}

export interface AppEnv {
  Bindings: Env;
  Variables: AppVariables;
}
