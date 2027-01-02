// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { LiveMembershipState } from "../core";
import type { Keyring } from "../crypto";
import type { Env } from "../env";
import type { Principal } from "../shared/types";

export type RequestWaitUntil = (promise: Promise<unknown>) => void;

export interface SessionRecord {
  readonly id: string;
  readonly userId: string;
  readonly organizationId: string;
  readonly userEmail: string;
  readonly userName: string;
  readonly userAvatarUrl: string | null;
}

export interface AppVariables {
  requestId: string;
  keyring: Keyring;
  /**
   * Hosts of this deployment, refused as outbound fetch targets. Set by the auth guards and by
   * `selfHostsMiddleware`; unset elsewhere, where the SSRF guard therefore fails closed.
   */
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
