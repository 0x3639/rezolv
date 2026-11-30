# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 1 Proofs
import Base
import ../Prelude.bend as P
import ../ProofLemmas.bend as Lem
import ./Authz.bend as A
import ./LAWS.bend as L

def intersect_disabled_r(r: A.Role) -> {A.intersect_role(r, A.Disabled{}) == A.Disabled{} : A.Role}:
  match r:
    case A.Disabled{}:
      {==}
    case A.Agent{}:
      {==}
    case A.Admin{}:
      {==}
    case A.Owner{}:
      {==}

def op_perm_disabled(op: A.Op, scopes: A.ApiKeyScopes) -> {A.op_perm_for_key(op, scopes, A.Disabled{}) == False{} : Bool}:
  Lem.bool_and_false_r(A.scope_permits_op(scopes, op))

def intersect_agent_no_report_read(r: A.Role) -> {A.role_permits_op(A.intersect_role(r, A.Agent{}), A.ReportRead{}) == False{} : Bool}:
  match r:
    case A.Disabled{}:
      {==}
    case A.Agent{}:
      {==}
    case A.Admin{}:
      {==}
    case A.Owner{}:
      {==}

def intersect_agent_no_report_export(r: A.Role) -> {A.role_permits_op(A.intersect_role(r, A.Agent{}), A.ReportExport{}) == False{} : Bool}:
  match r:
    case A.Disabled{}:
      {==}
    case A.Agent{}:
      {==}
    case A.Admin{}:
      {==}
    case A.Owner{}:
      {==}

def auth_after_checks_false_inbox(
  same_tenant: Bool,
  role_ok: Bool,
  sink_ok: Bool
) -> {A.authorize_after_checks(same_tenant, False{}, role_ok, sink_ok) == A.Deny{} : A.Decision}:
  match same_tenant:
    case False{}:
      {==}
    case True{}:
      {==}

def auth_after_checks_false_role(
  same_tenant: Bool,
  in_inbox: Bool,
  sink_ok: Bool
) -> {A.authorize_after_checks(same_tenant, in_inbox, False{}, sink_ok) == A.Deny{} : A.Decision}:
  match same_tenant in_inbox:
    case False{} _:
      {==}
    case True{} False{}:
      {==}
    case True{} True{}:
      {==}

def auth_after_checks_false_sink(
  same_tenant: Bool,
  in_inbox: Bool,
  role_ok: Bool
) -> {A.authorize_after_checks(same_tenant, in_inbox, role_ok, False{}) == A.Deny{} : A.Decision}:
  match same_tenant in_inbox role_ok:
    case False{} _ _:
      {==}
    case True{} False{} _:
      {==}
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}

def L.cross_tenant_denied(p, op, r, diff):
  match p r:
    case A.SessionPrincipal{p_tenant, live_role} A.Res{r_tenant, _, is_internal}:
      %Equal.sym(Bool, P.u32_eq(p_tenant, r_tenant), False{}, diff) : {
        A.authorize_after_checks(
          _,
          True{},
          A.role_permits_op(live_role, op),
          A.check_external_sink(is_internal, op)
        ) == A.Deny{} : A.Decision
      }
      {==}
    case A.ApiKeyPrincipal{p_tenant, key_role, live_member_role, scopes, inbox_scope} A.Res{r_tenant, r_inbox, is_internal}:
      %Equal.sym(Bool, P.u32_eq(p_tenant, r_tenant), False{}, diff) : {
        A.authorize_after_checks(
          _,
          A.inbox_allowed(inbox_scope, r_inbox),
          A.op_perm_for_key(op, scopes, A.intersect_role(key_role, live_member_role)),
          A.check_external_sink(is_internal, op)
        ) == A.Deny{} : A.Decision
      }
      {==}

def L.api_key_inbox_confinement(p_tenant, key_role, live_role, scopes, allowed, op, r_tenant, r_inbox, is_internal, not_in):
  %Equal.sym(Bool, A.u32_mem(r_inbox, allowed), False{}, not_in) : {
    A.authorize_after_checks(
      P.u32_eq(p_tenant, r_tenant),
      _,
      A.op_perm_for_key(op, scopes, A.intersect_role(key_role, live_role)),
      A.check_external_sink(is_internal, op)
    ) == A.Deny{} : A.Decision
  }
  auth_after_checks_false_inbox(
    P.u32_eq(p_tenant, r_tenant),
    A.op_perm_for_key(op, scopes, A.intersect_role(key_role, live_role)),
    A.check_external_sink(is_internal, op)
  )

def L.api_key_scope_confinement(p_tenant, key_role, live_role, scopes, inbox_scope, op, r, no_scope):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      %Equal.sym(Bool, A.scope_permits_op(scopes, op), False{}, no_scope) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(inbox_scope, r_inbox),
          Bool.and(_, A.role_permits_op(A.intersect_role(key_role, live_role), op)),
          A.check_external_sink(is_internal, op)
        ) == A.Deny{} : A.Decision
      }
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, op)
      )

def L.api_key_tickets_read_only_denies_write(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.TicketWrite{})
      )

def L.api_key_customers_read_only_denies_customer_write(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.CustomerWrite{})
      )

def L.api_key_zero_scopes_denies_mcp_read(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.McpRead{})
      )

def L.api_key_tickets_write_only_denies_customer_write(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.CustomerWrite{})
      )

def L.api_key_customers_write_only_denies_ticket_write(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.TicketWrite{})
      )

def L.api_key_reports_read_only_denies_ticket_write(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.TicketWrite{})
      )

def L.api_key_mcp_read_only_denies_ticket_read(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.TicketRead{})
      )

def L.api_key_mcp_read_only_denies_customer_tickets_read(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.CustomerTicketsRead{})
      )

def L.api_key_mcp_read_only_denies_report_read(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.ReportRead{})
      )

def L.api_key_mcp_read_only_denies_report_export(p_tenant, key_role, live_role, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.ReportExport{})
      )

def L.api_key_scope_tickets_read_allows():
  {==}

def L.api_key_scope_tickets_write_allows():
  {==}

def L.api_key_scope_customers_read_allows():
  {==}

def L.api_key_scope_customers_write_allows():
  {==}

def L.api_key_scope_reports_read_allows_read():
  {==}

def L.api_key_scope_reports_read_allows_export():
  {==}

def L.api_key_scope_mcp_read_allows():
  {==}

def L.live_role_monotonicity_r(a, b):
  match a b:
    case A.Disabled{} A.Disabled{}:
      {==}
    case A.Disabled{} A.Agent{}:
      {==}
    case A.Disabled{} A.Admin{}:
      {==}
    case A.Disabled{} A.Owner{}:
      {==}
    case A.Agent{} A.Disabled{}:
      {==}
    case A.Agent{} A.Agent{}:
      {==}
    case A.Agent{} A.Admin{}:
      {==}
    case A.Agent{} A.Owner{}:
      {==}
    case A.Admin{} A.Disabled{}:
      {==}
    case A.Admin{} A.Agent{}:
      {==}
    case A.Admin{} A.Admin{}:
      {==}
    case A.Admin{} A.Owner{}:
      {==}
    case A.Owner{} A.Disabled{}:
      {==}
    case A.Owner{} A.Agent{}:
      {==}
    case A.Owner{} A.Admin{}:
      {==}
    case A.Owner{} A.Owner{}:
      {==}

def L.live_role_monotonicity_l(a, b):
  match a b:
    case A.Disabled{} A.Disabled{}:
      {==}
    case A.Disabled{} A.Agent{}:
      {==}
    case A.Disabled{} A.Admin{}:
      {==}
    case A.Disabled{} A.Owner{}:
      {==}
    case A.Agent{} A.Disabled{}:
      {==}
    case A.Agent{} A.Agent{}:
      {==}
    case A.Agent{} A.Admin{}:
      {==}
    case A.Agent{} A.Owner{}:
      {==}
    case A.Admin{} A.Disabled{}:
      {==}
    case A.Admin{} A.Agent{}:
      {==}
    case A.Admin{} A.Admin{}:
      {==}
    case A.Admin{} A.Owner{}:
      {==}
    case A.Owner{} A.Disabled{}:
      {==}
    case A.Owner{} A.Agent{}:
      {==}
    case A.Owner{} A.Admin{}:
      {==}
    case A.Owner{} A.Owner{}:
      {==}

def L.demoted_agent_cannot_retain_admin_report_read(p_tenant, key_role, scopes, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      %Equal.sym(Bool, A.role_permits_op(A.intersect_role(key_role, A.Agent{}), A.ReportRead{}), False{}, intersect_agent_no_report_read(key_role)) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(inbox_scope, r_inbox),
          Bool.and(A.scope_permits_op(scopes, A.ReportRead{}), _),
          A.check_external_sink(is_internal, A.ReportRead{})
        ) == A.Deny{} : A.Decision
      }
      %Equal.sym(Bool, Bool.and(A.scope_permits_op(scopes, A.ReportRead{}), False{}), False{}, Lem.bool_and_false_r(A.scope_permits_op(scopes, A.ReportRead{}))) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(inbox_scope, r_inbox),
          _,
          A.check_external_sink(is_internal, A.ReportRead{})
        ) == A.Deny{} : A.Decision
      }
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.ReportRead{})
      )

def L.demoted_agent_cannot_retain_admin_report_export(p_tenant, key_role, scopes, inbox_scope, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      %Equal.sym(Bool, A.role_permits_op(A.intersect_role(key_role, A.Agent{}), A.ReportExport{}), False{}, intersect_agent_no_report_export(key_role)) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(inbox_scope, r_inbox),
          Bool.and(A.scope_permits_op(scopes, A.ReportExport{}), _),
          A.check_external_sink(is_internal, A.ReportExport{})
        ) == A.Deny{} : A.Decision
      }
      %Equal.sym(Bool, Bool.and(A.scope_permits_op(scopes, A.ReportExport{}), False{}), False{}, Lem.bool_and_false_r(A.scope_permits_op(scopes, A.ReportExport{}))) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(inbox_scope, r_inbox),
          _,
          A.check_external_sink(is_internal, A.ReportExport{})
        ) == A.Deny{} : A.Decision
      }
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.check_external_sink(is_internal, A.ReportExport{})
      )

def L.disabled_live_member_fails_closed(p_tenant, key_role, scopes, scope, op, r):
  match r:
    case A.Res{+r_tenant, +r_inbox, +is_internal}:
      %Equal.sym(A.Role, A.intersect_role(key_role, A.Disabled{}), A.Disabled{}, intersect_disabled_r(key_role)) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(scope, r_inbox),
          A.op_perm_for_key(op, scopes, _),
          A.check_external_sink(is_internal, op)
        ) == A.Deny{} : A.Decision
      }
      %Equal.sym(Bool, A.op_perm_for_key(op, scopes, A.Disabled{}), False{}, op_perm_disabled(op, scopes)) : {
        A.authorize_after_checks(
          P.u32_eq(p_tenant, r_tenant),
          A.inbox_allowed(scope, r_inbox),
          _,
          A.check_external_sink(is_internal, op)
        ) == A.Deny{} : A.Decision
      }
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(scope, r_inbox),
        A.check_external_sink(is_internal, op)
      )

def L.disabled_session_fails_closed(p_tenant, op, r):
  match r:
    case A.Res{+r_tenant, _, +is_internal}:
      auth_after_checks_false_role(
        P.u32_eq(p_tenant, r_tenant),
        True{},
        A.check_external_sink(is_internal, op)
      )

def L.internal_note_blocked_on_external_sink(p, r_tenant, r_inbox):
  match p:
    case A.SessionPrincipal{p_tenant, live_role}:
      auth_after_checks_false_sink(
        P.u32_eq(p_tenant, r_tenant),
        True{},
        A.role_permits_op(live_role, A.InternalNoteExternalSink{})
      )
    case A.ApiKeyPrincipal{p_tenant, key_role, live_member_role, scopes, inbox_scope}:
      auth_after_checks_false_sink(
        P.u32_eq(p_tenant, r_tenant),
        A.inbox_allowed(inbox_scope, r_inbox),
        A.op_perm_for_key(A.InternalNoteExternalSink{}, scopes, A.intersect_role(key_role, live_member_role))
      )

def L.dual_auth_ambiguous_rejected():
  {==}

def claim_next_second(b: Bool, now2: U32) -> {
  A.claim_single_use_token(A.claim_next_state(A.claim_if_unexpired(b)), now2)
    == A.ClaimRejected{A.claim_next_state(A.claim_if_unexpired(b))} : A.TokenClaimOutcome
}:
  match b:
    case True{}:
      {==}
    case False{}:
      {==}

def L.single_use_token_never_reclaimed(st, now1, now2):
  match st:
    case A.TokenUnused{exp}:
      claim_next_second(P.u32_lt(now1, exp), now2)
    case A.TokenConsumed{}:
      {==}
    case A.TokenRevoked{}:
      {==}

def L.expired_token_rejected(now, exp, expired):
  %Equal.sym(Bool, P.u32_lt(now, exp), False{}, expired) : {
    A.claim_if_unexpired(_) == A.ClaimRejected{A.TokenRevoked{}} : A.TokenClaimOutcome
  }
  {==}

def L.token_at_exact_expiry_rejected():
  {==}

def L.token_before_expiry_accepted():
  {==}

def L.session_invalidated_on_security_event(st, ev):
  match st ev:
    case A.SessionActive{_, _, _} A.EvPasswordReset{}:
      {==}
    case A.SessionActive{_, _, _} A.EvMemberDisabled{}:
      {==}
    case A.SessionActive{_, _, _} A.EvUserDisabled{}:
      {==}
    case A.SessionActive{_, _, _} A.EvLogout{}:
      {==}
    case A.SessionInvalidated{_} A.EvPasswordReset{}:
      {==}
    case A.SessionInvalidated{_} A.EvMemberDisabled{}:
      {==}
    case A.SessionInvalidated{_} A.EvUserDisabled{}:
      {==}
    case A.SessionInvalidated{_} A.EvLogout{}:
      {==}

def L.session_user_disabled_invalid(gen, mem_dis):
  match mem_dis:
    case True{}:
      {==}
    case False{}:
      {==}

def L.session_member_disabled_invalid(gen, usr_dis):
  match usr_dis:
    case True{}:
      {==}
    case False{}:
      {==}

def L.session_active_enabled_valid(gen):
  {==}

def L.role_hierarchy_strict_non_escalation(actor, target, not_higher):
  match actor target:
    case A.Disabled{} _:
      {==}
    case A.Agent{} _:
      {==}
    case A.Admin{} A.Disabled{}:
      Empty.absurd({A.Allow{} == A.Deny{} : A.Decision}, Lem.false_eq_true_absurd(not_higher))
    case A.Admin{} A.Agent{}:
      Empty.absurd({A.Allow{} == A.Deny{} : A.Decision}, Lem.false_eq_true_absurd(not_higher))
    case A.Admin{} A.Admin{}:
      {==}
    case A.Admin{} A.Owner{}:
      {==}
    case A.Owner{} A.Disabled{}:
      Empty.absurd({A.Allow{} == A.Deny{} : A.Decision}, Lem.false_eq_true_absurd(not_higher))
    case A.Owner{} A.Agent{}:
      Empty.absurd({A.Allow{} == A.Deny{} : A.Decision}, Lem.false_eq_true_absurd(not_higher))
    case A.Owner{} A.Admin{}:
      Empty.absurd({A.Allow{} == A.Deny{} : A.Decision}, Lem.false_eq_true_absurd(not_higher))
    case A.Owner{} A.Owner{}:
      {==}
