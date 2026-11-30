// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import type { ApiScope, InboxLattice, Principal } from "../../shared/types";
import authzKernel from "../generated/authz.mjs";
import type {
  AuthHeaderCheck,
  AuthSessionEvent,
  AuthSessionState,
  AuthTokenClaimOutcome,
  AuthTokenState,
  AuthzApiKeyScopes as BendAuthzApiKeyScopes,
  AuthzDecision as BendAuthzDecision,
  AuthzInboxScope as BendInboxScope,
  AuthzOp as BendAuthzOp,
  AuthzPrincipal as BendAuthzPrincipal,
  AuthzRole as BendAuthzRole,
} from "../generated/types.d.ts";
import {
  IdCanonicalizer,
  MAX_INBOX_IDS,
  nonEmptyStringSchema,
  parseStrict,
  u32Schema,
} from "./marshal";

export type { ApiScope, InboxLattice, Principal };

export const AUTHZ_ROLES = ["disabled", "agent", "admin", "owner"] as const;
export type AuthzRole = (typeof AUTHZ_ROLES)[number];

export const AUTHZ_OPS = [
  "ticket_read",
  "ticket_write",
  "customer_tickets_read",
  "customer_write",
  "report_read",
  "report_export",
  "mcp_read",
  "internal_note_external_sink",
] as const;
export type AuthzOp = (typeof AUTHZ_OPS)[number];

export type AuthzDecision = "allow" | "deny";

export interface AuthzApiKeyScopes {
  readonly ticketsRead: boolean;
  readonly ticketsWrite: boolean;
  readonly customersRead: boolean;
  readonly customersWrite: boolean;
  readonly reportsRead: boolean;
  readonly mcpRead: boolean;
}

export type AuthzPrincipal =
  | {
      readonly authMethod: "session";
      readonly organizationId: string;
      readonly liveRole: AuthzRole;
    }
  | {
      readonly authMethod: "api_key";
      readonly organizationId: string;
      readonly keyRole: AuthzRole;
      readonly liveMemberRole: AuthzRole;
      readonly scopes: AuthzApiKeyScopes;
      readonly inboxes: InboxLattice;
    };

export interface LiveMembershipState {
  readonly liveRole: AuthzRole;
  readonly isDisabled: boolean;
}

export interface AuthzResource {
  readonly organizationId: string;
  readonly inboxId: string;
  readonly isInternalNote: boolean;
}

export type DualAuthResult = "no_credentials" | "session_only" | "bearer_only" | "ambiguous";

export type SingleUseTokenState =
  | { readonly state: "unused"; readonly expiresAt: number }
  | { readonly state: "consumed" }
  | { readonly state: "revoked" };

export interface SingleUseTokenClaimResult {
  readonly accepted: boolean;
  readonly next: SingleUseTokenState;
}

export type SessionState =
  | {
      readonly state: "active";
      readonly gen: number;
      readonly userDisabled: boolean;
      readonly memberDisabled: boolean;
    }
  | { readonly state: "invalidated"; readonly gen: number };

export const SESSION_EVENTS = [
  "password_reset",
  "member_disabled",
  "user_disabled",
  "logout",
] as const;
export type SessionEvent = (typeof SESSION_EVENTS)[number];

const authzRoleSchema = z.enum(AUTHZ_ROLES);
const authzOpSchema = z.enum(AUTHZ_OPS);

const authzApiKeyScopesSchema: z.ZodType<AuthzApiKeyScopes> = z
  .object({
    ticketsRead: z.boolean(),
    ticketsWrite: z.boolean(),
    customersRead: z.boolean(),
    customersWrite: z.boolean(),
    reportsRead: z.boolean(),
    mcpRead: z.boolean(),
  })
  .strict();

const inboxLatticeSchema: z.ZodType<InboxLattice> = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("all") }).strict(),
  z
    .object({
      kind: z.literal("restricted"),
      inboxIds: z.array(nonEmptyStringSchema).max(MAX_INBOX_IDS),
    })
    .strict(),
]);

const authzPrincipalSchema: z.ZodType<AuthzPrincipal> = z.discriminatedUnion("authMethod", [
  z
    .object({
      authMethod: z.literal("session"),
      organizationId: nonEmptyStringSchema,
      liveRole: authzRoleSchema,
    })
    .strict(),
  z
    .object({
      authMethod: z.literal("api_key"),
      organizationId: nonEmptyStringSchema,
      keyRole: authzRoleSchema,
      liveMemberRole: authzRoleSchema,
      scopes: authzApiKeyScopesSchema,
      inboxes: inboxLatticeSchema,
    })
    .strict(),
]);

const liveMembershipStateSchema: z.ZodType<LiveMembershipState> = z
  .object({
    liveRole: authzRoleSchema,
    isDisabled: z.boolean(),
  })
  .strict();

const authzResourceSchema: z.ZodType<AuthzResource> = z
  .object({
    organizationId: nonEmptyStringSchema,
    inboxId: nonEmptyStringSchema,
    isInternalNote: z.boolean(),
  })
  .strict();

const singleUseTokenStateSchema: z.ZodType<SingleUseTokenState> = z.discriminatedUnion("state", [
  z.object({ state: z.literal("unused"), expiresAt: u32Schema }).strict(),
  z.object({ state: z.literal("consumed") }).strict(),
  z.object({ state: z.literal("revoked") }).strict(),
]);

const sessionStateSchema: z.ZodType<SessionState> = z.discriminatedUnion("state", [
  z
    .object({
      state: z.literal("active"),
      gen: u32Schema,
      userDisabled: z.boolean(),
      memberDisabled: z.boolean(),
    })
    .strict(),
  z.object({ state: z.literal("invalidated"), gen: u32Schema }).strict(),
]);

const sessionEventSchema = z.enum(SESSION_EVENTS);

function toBendRole(role: AuthzRole): BendAuthzRole {
  switch (role) {
    case "disabled":
      return { $: "Disabled" };
    case "agent":
      return { $: "Agent" };
    case "admin":
      return { $: "Admin" };
    case "owner":
      return { $: "Owner" };
  }
}

function fromBendRole(role: BendAuthzRole): AuthzRole {
  switch (role.$) {
    case "Disabled":
      return "disabled";
    case "Agent":
      return "agent";
    case "Admin":
      return "admin";
    case "Owner":
      return "owner";
  }
}

function toBendScopes(scopes: AuthzApiKeyScopes): BendAuthzApiKeyScopes {
  return {
    $: "KeyScopes",
    tickets_read: scopes.ticketsRead,
    tickets_write: scopes.ticketsWrite,
    customers_read: scopes.customersRead,
    customers_write: scopes.customersWrite,
    reports_read: scopes.reportsRead,
    mcp_read: scopes.mcpRead,
  };
}

function toBendOp(op: AuthzOp): BendAuthzOp {
  switch (op) {
    case "ticket_read":
      return { $: "TicketRead" };
    case "ticket_write":
      return { $: "TicketWrite" };
    case "customer_tickets_read":
      return { $: "CustomerTicketsRead" };
    case "customer_write":
      return { $: "CustomerWrite" };
    case "report_read":
      return { $: "ReportRead" };
    case "report_export":
      return { $: "ReportExport" };
    case "mcp_read":
      return { $: "McpRead" };
    case "internal_note_external_sink":
      return { $: "InternalNoteExternalSink" };
  }
}

function fromBendDecision(decision: BendAuthzDecision): AuthzDecision {
  return decision.$ === "Allow" ? "allow" : "deny";
}

function toBendInboxScope(lattice: InboxLattice, inboxIds: IdCanonicalizer): BendInboxScope {
  if (lattice.kind === "all") {
    return { $: "AllInboxes" };
  }
  return {
    $: "RestrictedInboxes",
    allowed: inboxIds.toBendList(lattice.inboxIds, MAX_INBOX_IDS),
  };
}

function toBendTokenState(st: SingleUseTokenState): AuthTokenState {
  switch (st.state) {
    case "unused":
      return { $: "TokenUnused", expires_at: st.expiresAt };
    case "consumed":
      return { $: "TokenConsumed" };
    case "revoked":
      return { $: "TokenRevoked" };
  }
}

function fromBendTokenState(st: AuthTokenState): SingleUseTokenState {
  switch (st.$) {
    case "TokenUnused":
      return { state: "unused", expiresAt: st.expires_at };
    case "TokenConsumed":
      return { state: "consumed" };
    case "TokenRevoked":
      return { state: "revoked" };
  }
}

function fromBendTokenClaimOutcome(outcome: AuthTokenClaimOutcome): SingleUseTokenClaimResult {
  return {
    accepted: outcome.$ === "ClaimAccepted",
    next: fromBendTokenState(outcome.next),
  };
}

function toBendSessionState(st: SessionState): AuthSessionState {
  if (st.state === "active") {
    return {
      $: "SessionActive",
      gen: st.gen,
      user_disabled: st.userDisabled,
      member_disabled: st.memberDisabled,
    };
  }
  return { $: "SessionInvalidated", gen: st.gen };
}

function fromBendSessionState(st: AuthSessionState): SessionState {
  if (st.$ === "SessionActive") {
    return {
      state: "active",
      gen: st.gen,
      userDisabled: st.user_disabled,
      memberDisabled: st.member_disabled,
    };
  }
  return { state: "invalidated", gen: st.gen };
}

function toBendSessionEvent(ev: SessionEvent): AuthSessionEvent {
  switch (ev) {
    case "password_reset":
      return { $: "EvPasswordReset" };
    case "member_disabled":
      return { $: "EvMemberDisabled" };
    case "user_disabled":
      return { $: "EvUserDisabled" };
    case "logout":
      return { $: "EvLogout" };
  }
}

function fromBendDualAuth(check: AuthHeaderCheck): DualAuthResult {
  switch (check.$) {
    case "AuthNoCredentials":
      return "no_credentials";
    case "AuthSessionOnly":
      return "session_only";
    case "AuthBearerOnly":
      return "bearer_only";
    case "AuthAmbiguous":
      return "ambiguous";
  }
}

/**
 * Converts a runtime `Principal.scopes` set into the explicit 6-scope
 * `AuthzApiKeyScopes` record consumed by `authz.mjs`.
 */
export function apiScopesToAuthzScopes(
  scopes: ReadonlySet<ApiScope> | "session_full",
): AuthzApiKeyScopes {
  if (scopes === "session_full") {
    return {
      ticketsRead: true,
      ticketsWrite: true,
      customersRead: true,
      customersWrite: true,
      reportsRead: true,
      mcpRead: true,
    };
  }
  return {
    ticketsRead: scopes.has("tickets:read"),
    ticketsWrite: scopes.has("tickets:write"),
    customersRead: scopes.has("customers:read"),
    customersWrite: scopes.has("customers:write"),
    reportsRead: scopes.has("reports:read"),
    mcpRead: scopes.has("mcp:read"),
  };
}

/**
 * Fail-closed conversion from runtime `Principal` to kernel `AuthzPrincipal`.
 * Callers MUST explicitly supply live DB-checked `{ liveRole, isDisabled }`
 * (never defaulting to the credential's claimed `principal.role` or `false`).
 */
export function principalToAuthzPrincipal(
  principal: Principal,
  live: LiveMembershipState,
): AuthzPrincipal {
  const validLive = parseStrict(liveMembershipStateSchema, live, "authz.live");
  const validOrgId = parseStrict(nonEmptyStringSchema, principal.organizationId, "authz.orgId");
  const validKeyRole = parseStrict(authzRoleSchema, principal.role, "authz.principalRole");

  const effectiveLiveRole: AuthzRole = validLive.isDisabled ? "disabled" : validLive.liveRole;

  if (principal.authMethod === "session") {
    return {
      authMethod: "session",
      organizationId: validOrgId,
      liveRole: effectiveLiveRole,
    };
  }

  const validInboxes = parseStrict(inboxLatticeSchema, principal.inboxes, "authz.inboxes");
  return {
    authMethod: "api_key",
    organizationId: validOrgId,
    keyRole: validKeyRole,
    liveMemberRole: effectiveLiveRole,
    scopes: apiScopesToAuthzScopes(principal.scopes),
    inboxes: validInboxes,
  };
}

export function authorize(
  principal: AuthzPrincipal,
  op: AuthzOp,
  resource: AuthzResource,
): AuthzDecision {
  const validPrincipal = parseStrict(authzPrincipalSchema, principal, "authz.principal");
  const validOp = parseStrict(authzOpSchema, op, "authz.op");
  const validResource = parseStrict(authzResourceSchema, resource, "authz.resource");

  const tenantIds = new IdCanonicalizer();
  const inboxIds = new IdCanonicalizer();

  const bendPrincipal: BendAuthzPrincipal =
    validPrincipal.authMethod === "session"
      ? {
          $: "SessionPrincipal",
          tenant: tenantIds.intern(validPrincipal.organizationId),
          live_role: toBendRole(validPrincipal.liveRole),
        }
      : {
          $: "ApiKeyPrincipal",
          tenant: tenantIds.intern(validPrincipal.organizationId),
          key_role: toBendRole(validPrincipal.keyRole),
          live_member_role: toBendRole(validPrincipal.liveMemberRole),
          scopes: toBendScopes(validPrincipal.scopes),
          inbox_scope: toBendInboxScope(validPrincipal.inboxes, inboxIds),
        };

  const bendResource = {
    $: "Res" as const,
    tenant: tenantIds.intern(validResource.organizationId),
    inbox: inboxIds.intern(validResource.inboxId),
    is_internal_note: validResource.isInternalNote,
  };

  return fromBendDecision(authzKernel.authorize(bendPrincipal, toBendOp(validOp), bendResource));
}

export function scopePermitsOp(scopes: AuthzApiKeyScopes, op: AuthzOp): boolean {
  const validScopes = parseStrict(authzApiKeyScopesSchema, scopes, "authz.scopes");
  const validOp = parseStrict(authzOpSchema, op, "authz.op");
  return authzKernel.scope_permits_op(toBendScopes(validScopes), toBendOp(validOp));
}

export function canManageMember(actorRole: AuthzRole, targetRole: AuthzRole): AuthzDecision {
  const actor = parseStrict(authzRoleSchema, actorRole, "authz.actorRole");
  const target = parseStrict(authzRoleSchema, targetRole, "authz.targetRole");
  return fromBendDecision(authzKernel.can_manage_member(toBendRole(actor), toBendRole(target)));
}

export function getRoleRank(role: AuthzRole): number {
  const validRole = parseStrict(authzRoleSchema, role, "authz.role");
  return authzKernel.role_rank(toBendRole(validRole));
}

export function intersectRoles(a: AuthzRole, b: AuthzRole): AuthzRole {
  const validA = parseStrict(authzRoleSchema, a, "authz.roleA");
  const validB = parseStrict(authzRoleSchema, b, "authz.roleB");
  return fromBendRole(authzKernel.intersect_role(toBendRole(validA), toBendRole(validB)));
}

export function isInboxAllowed(inboxes: InboxLattice, inboxId: string): boolean {
  const validInboxes = parseStrict(inboxLatticeSchema, inboxes, "authz.inboxes");
  const validInboxId = parseStrict(nonEmptyStringSchema, inboxId, "authz.inboxId");
  const inboxIds = new IdCanonicalizer();
  const bendScope = toBendInboxScope(validInboxes, inboxIds);
  return authzKernel.inbox_allowed(bendScope, inboxIds.intern(validInboxId));
}

export function checkDualAuth(hasSessionCookie: boolean, hasBearerHeader: boolean): DualAuthResult {
  const cookie = parseStrict(z.boolean(), hasSessionCookie, "authz.hasSessionCookie");
  const bearer = parseStrict(z.boolean(), hasBearerHeader, "authz.hasBearerHeader");
  return fromBendDualAuth(authzKernel.check_dual_auth(cookie, bearer));
}

export function claimSingleUseToken(
  state: SingleUseTokenState,
  nowSeconds: number,
): SingleUseTokenClaimResult {
  const validState = parseStrict(singleUseTokenStateSchema, state, "authz.tokenState");
  const validNow = parseStrict(u32Schema, nowSeconds, "authz.nowSeconds");
  return fromBendTokenClaimOutcome(
    authzKernel.claim_single_use_token(toBendTokenState(validState), validNow),
  );
}

export function stepSession(state: SessionState, event: SessionEvent): SessionState {
  const validState = parseStrict(sessionStateSchema, state, "authz.sessionState");
  const validEvent = parseStrict(sessionEventSchema, event, "authz.sessionEvent");
  return fromBendSessionState(
    authzKernel.step_session(toBendSessionState(validState), toBendSessionEvent(validEvent)),
  );
}

export function isSessionValid(state: SessionState): boolean {
  const validState = parseStrict(sessionStateSchema, state, "authz.sessionState");
  return authzKernel.is_session_valid(toBendSessionState(validState));
}
