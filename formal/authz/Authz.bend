# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 1: Authorization, Tenant/Inbox Isolation, API Key Scopes & Auth State Kernel (Tier 1)
import Base
import ../Prelude.bend as P

# --- Core Authorization Types ---

type Decision is Data:
  Allow{}
  Deny{}

type Role is Data:
  Disabled{}
  Agent{}
  Admin{}
  Owner{}

type InboxScope is Data:
  AllInboxes{}
  RestrictedInboxes{allowed: +List<U32>}

type ApiKeyScopes is Data:
  KeyScopes{
    tickets_read: Bool,
    tickets_write: Bool,
    customers_read: Bool,
    customers_write: Bool,
    reports_read: Bool,
    mcp_read: Bool
  }

type Op is Data:
  TicketRead{}
  TicketWrite{}
  CustomerTicketsRead{}
  CustomerWrite{}
  ReportRead{}
  ReportExport{}
  McpRead{}
  InternalNoteExternalSink{}

type Principal is Data:
  SessionPrincipal{tenant: U32, live_role: Role}
  ApiKeyPrincipal{
    tenant: U32,
    key_role: Role,
    live_member_role: Role,
    scopes: ApiKeyScopes,
    inbox_scope: InboxScope
  }

type Resource is Data:
  Res{
    tenant: U32,
    inbox: U32,
    is_internal_note: Bool
  }

# --- Auth State Types (M7: Dual-Auth XOR, Single-Use Tokens, Session Lifecycle) ---

type AuthHeaderCheck is Data:
  AuthNoCredentials{}
  AuthSessionOnly{}
  AuthBearerOnly{}
  AuthAmbiguous{}

type TokenState is Data:
  TokenUnused{expires_at: U32}
  TokenConsumed{}
  TokenRevoked{}

type TokenClaimOutcome is Data:
  ClaimAccepted{next: TokenState}
  ClaimRejected{next: TokenState}

type SessionState is Data:
  SessionActive{gen: U32, user_disabled: Bool, member_disabled: Bool}
  SessionInvalidated{gen: U32}

type SessionEvent is Data:
  EvPasswordReset{}
  EvMemberDisabled{}
  EvUserDisabled{}
  EvLogout{}

# --- Role Hierarchy & Policy Helpers ---

# Role lattice rank: Disabled=0 < Agent=1 < Admin=2 < Owner=3
def role_rank(r: Role) -> Nat:
  match r:
    case Disabled{}:
      0n
    case Agent{}:
      1n
    case Admin{}:
      2n
    case Owner{}:
      3n

# Strict owner > admin > agent management check (non-escalation)
def can_manage_member(actor: Role, target: Role) -> Decision:
  match actor target:
    case Owner{} Admin{}:
      Allow{}
    case Owner{} Agent{}:
      Allow{}
    case Owner{} Disabled{}:
      Allow{}
    case Admin{} Agent{}:
      Allow{}
    case Admin{} Disabled{}:
      Allow{}
    case _ _:
      Deny{}

# Live role intersection: fails closed whenever either side is Disabled{}
def intersect_role(a: Role, b: Role) -> Role:
  match a:
    case Disabled{}:
      Disabled{}
    case Agent{}:
      match b:
        case Disabled{}:
          Disabled{}
        case Agent{}:
          Agent{}
        case Admin{}:
          Agent{}
        case Owner{}:
          Agent{}
    case Admin{}:
      match b:
        case Disabled{}:
          Disabled{}
        case Agent{}:
          Agent{}
        case Admin{}:
          Admin{}
        case Owner{}:
          Admin{}
    case Owner{}:
      b

def if_decision(cond: Bool, when_true: Decision, when_false: Decision) -> Decision:
  match cond:
    case True{}:
      when_true
    case False{}:
      when_false

def u32_mem(+target: U32, xs: +List<U32>) -> Bool:
  P.u32_mem(xs, target)

def inbox_allowed(scope: InboxScope, inbox: U32) -> Bool:
  match scope:
    case AllInboxes{}:
      True{}
    case RestrictedInboxes{allowed}:
      u32_mem(inbox, allowed)

def role_permits_op(role: Role, op: Op) -> Bool:
  match role:
    case Disabled{}:
      False{}
    case Agent{}:
      match op:
        case TicketRead{}:
          True{}
        case TicketWrite{}:
          True{}
        case CustomerTicketsRead{}:
          True{}
        case CustomerWrite{}:
          True{}
        case ReportRead{}:
          False{}
        case ReportExport{}:
          False{}
        case McpRead{}:
          True{}
        case InternalNoteExternalSink{}:
          True{}
    case Admin{}:
      match op:
        case TicketRead{}:
          True{}
        case TicketWrite{}:
          True{}
        case CustomerTicketsRead{}:
          True{}
        case CustomerWrite{}:
          True{}
        case ReportRead{}:
          True{}
        case ReportExport{}:
          True{}
        case McpRead{}:
          True{}
        case InternalNoteExternalSink{}:
          True{}
    case Owner{}:
      match op:
        case TicketRead{}:
          True{}
        case TicketWrite{}:
          True{}
        case CustomerTicketsRead{}:
          True{}
        case CustomerWrite{}:
          True{}
        case ReportRead{}:
          True{}
        case ReportExport{}:
          True{}
        case McpRead{}:
          True{}
        case InternalNoteExternalSink{}:
          True{}

def scope_permits_op(scopes: ApiKeyScopes, op: Op) -> Bool:
  match scopes op:
    case KeyScopes{tr, _, _, _, _, _} TicketRead{}:
      tr
    case KeyScopes{_, tw, _, _, _, _} TicketWrite{}:
      tw
    case KeyScopes{_, _, cr, _, _, _} CustomerTicketsRead{}:
      cr
    case KeyScopes{_, _, _, cw, _, _} CustomerWrite{}:
      cw
    case KeyScopes{_, _, _, _, rr, _} ReportRead{}:
      rr
    case KeyScopes{_, _, _, _, rr, _} ReportExport{}:
      rr
    case KeyScopes{_, _, _, _, _, mr} McpRead{}:
      mr
    case KeyScopes{tr, _, _, _, _, _} InternalNoteExternalSink{}:
      tr

def op_perm_for_key(+op: Op, scopes: ApiKeyScopes, eff_role: Role) -> Bool:
  Bool.and(scope_permits_op(scopes, op), role_permits_op(eff_role, op))

def check_external_sink(is_internal: Bool, op: Op) -> Bool:
  match is_internal op:
    case True{} InternalNoteExternalSink{}:
      False{}
    case _ _:
      True{}

def principal_tenant(p: Principal) -> U32:
  match p:
    case SessionPrincipal{t, _}:
      t
    case ApiKeyPrincipal{t, _, _, _, _}:
      t

def resource_tenant(r: Resource) -> U32:
  match r:
    case Res{t, _, _}:
      t

def same_tenant_of(p: Principal, r: Resource) -> Bool:
  P.u32_eq(principal_tenant(p), resource_tenant(r))

def authorize_after_checks(
  same_tenant: Bool,
  in_inbox: Bool,
  role_ok: Bool,
  sink_ok: Bool
) -> Decision:
  if_decision(
    Bool.and(same_tenant, Bool.and(in_inbox, Bool.and(role_ok, sink_ok))),
    Allow{},
    Deny{}
  )

def authorize(p: Principal, +op: Op, r: Resource) -> Decision:
  match p r:
    case SessionPrincipal{p_tenant, live_role} Res{r_tenant, _, is_internal}:
      authorize_after_checks(
        P.u32_eq(p_tenant, r_tenant),
        True{},
        role_permits_op(live_role, op),
        check_external_sink(is_internal, op)
      )
    case ApiKeyPrincipal{p_tenant, key_role, live_member_role, scopes, inbox_scope} Res{r_tenant, r_inbox, is_internal}:
      authorize_after_checks(
        P.u32_eq(p_tenant, r_tenant),
        inbox_allowed(inbox_scope, r_inbox),
        op_perm_for_key(op, scopes, intersect_role(key_role, live_member_role)),
        check_external_sink(is_internal, op)
      )

# --- Auth State Machine Functions (M7) ---

def check_dual_auth(has_session_cookie: Bool, has_bearer_header: Bool) -> AuthHeaderCheck:
  match has_session_cookie has_bearer_header:
    case False{} False{}:
      AuthNoCredentials{}
    case True{} False{}:
      AuthSessionOnly{}
    case False{} True{}:
      AuthBearerOnly{}
    case True{} True{}:
      AuthAmbiguous{}

def claim_if_unexpired(not_expired: Bool) -> TokenClaimOutcome:
  match not_expired:
    case True{}:
      ClaimAccepted{TokenConsumed{}}
    case False{}:
      ClaimRejected{TokenRevoked{}}

def claim_single_use_token(st: TokenState, now: U32) -> TokenClaimOutcome:
  match st:
    case TokenUnused{expires_at}:
      claim_if_unexpired(P.u32_lt(now, expires_at))
    case TokenConsumed{}:
      ClaimRejected{TokenConsumed{}}
    case TokenRevoked{}:
      ClaimRejected{TokenRevoked{}}

def claim_next_state(outcome: TokenClaimOutcome) -> TokenState:
  match outcome:
    case ClaimAccepted{next}:
      next
    case ClaimRejected{next}:
      next

def step_session(st: SessionState, ev: SessionEvent) -> SessionState:
  match st:
    case SessionActive{gen, _, _}:
      match ev:
        case EvPasswordReset{}:
          SessionInvalidated{U32.inc(gen)}
        case EvMemberDisabled{}:
          SessionInvalidated{U32.inc(gen)}
        case EvUserDisabled{}:
          SessionInvalidated{U32.inc(gen)}
        case EvLogout{}:
          SessionInvalidated{U32.inc(gen)}
    case SessionInvalidated{gen}:
      match ev:
        case EvPasswordReset{}:
          SessionInvalidated{gen}
        case EvMemberDisabled{}:
          SessionInvalidated{gen}
        case EvUserDisabled{}:
          SessionInvalidated{gen}
        case EvLogout{}:
          SessionInvalidated{gen}

def is_session_valid(st: SessionState) -> Bool:
  match st:
    case SessionActive{_, user_disabled, member_disabled}:
      match user_disabled member_disabled:
        case False{} False{}:
          True{}
        case _ _:
          False{}
    case SessionInvalidated{_}:
      False{}
