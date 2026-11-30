# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 1 Laws: Authorization, Tenant/Inbox Isolation, Scopes & Auth State (M7)
import Base
import ./Authz.bend as A

# Law 1: Strict cross-tenant isolation
law cross_tenant_denied:
  for p: A.Principal
  for op: A.Op
  for r: A.Resource
  for diff: {A.same_tenant_of(p, r) == False{} : Bool}
  {A.authorize(p, op, r) == A.Deny{} : A.Decision}

# Law 2: Inbox-scoped API key confinement across EVERY operation
law api_key_inbox_confinement:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +scopes: A.ApiKeyScopes
  for +allowed: +List<U32>
  for +op: A.Op
  for +r_tenant: U32
  for +r_inbox: U32
  for +is_internal: Bool
  for not_in: {A.u32_mem(r_inbox, allowed) == False{} : Bool}
  {A.authorize(
    A.ApiKeyPrincipal{p_tenant, key_role, live_role, scopes, A.RestrictedInboxes{allowed}},
    op,
    A.Res{r_tenant, r_inbox, is_internal}
  ) == A.Deny{} : A.Decision}

# Law 3: API key scope confinement (missing required scope ALWAYS yields Deny)
law api_key_scope_confinement:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +scopes: A.ApiKeyScopes
  for +inbox_scope: A.InboxScope
  for +op: A.Op
  for r: A.Resource
  for no_scope: {A.scope_permits_op(scopes, op) == False{} : Bool}
  {A.authorize(
    A.ApiKeyPrincipal{p_tenant, key_role, live_role, scopes, inbox_scope},
    op,
    r
  ) == A.Deny{} : A.Decision}

law api_key_tickets_read_only_denies_write:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{True{}, False{}, False{}, False{}, False{}, False{}},
      inbox_scope
    },
    A.TicketWrite{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_customers_read_only_denies_customer_write:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, True{}, False{}, False{}, False{}},
      inbox_scope
    },
    A.CustomerWrite{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_zero_scopes_denies_mcp_read:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, False{}, False{}, False{}},
      inbox_scope
    },
    A.McpRead{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_tickets_write_only_denies_customer_write:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, True{}, False{}, False{}, False{}, False{}},
      inbox_scope
    },
    A.CustomerWrite{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_customers_write_only_denies_ticket_write:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, True{}, False{}, False{}},
      inbox_scope
    },
    A.TicketWrite{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_reports_read_only_denies_ticket_write:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, False{}, True{}, False{}},
      inbox_scope
    },
    A.TicketWrite{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_mcp_read_only_denies_ticket_read:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, False{}, False{}, True{}},
      inbox_scope
    },
    A.TicketRead{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_mcp_read_only_denies_customer_tickets_read:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, False{}, False{}, True{}},
      inbox_scope
    },
    A.CustomerTicketsRead{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_mcp_read_only_denies_report_read:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, False{}, False{}, True{}},
      inbox_scope
    },
    A.ReportRead{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_mcp_read_only_denies_report_export:
  for +p_tenant: U32
  for +key_role: A.Role
  for +live_role: A.Role
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{
      p_tenant,
      key_role,
      live_role,
      A.KeyScopes{False{}, False{}, False{}, False{}, False{}, True{}},
      inbox_scope
    },
    A.ReportExport{},
    r
  ) == A.Deny{} : A.Decision}

law api_key_scope_tickets_read_allows:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Agent{}, A.Agent{}, A.KeyScopes{True{}, False{}, False{}, False{}, False{}, False{}}, A.AllInboxes{}},
    A.TicketRead{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

law api_key_scope_tickets_write_allows:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Agent{}, A.Agent{}, A.KeyScopes{False{}, True{}, False{}, False{}, False{}, False{}}, A.AllInboxes{}},
    A.TicketWrite{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

law api_key_scope_customers_read_allows:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Agent{}, A.Agent{}, A.KeyScopes{False{}, False{}, True{}, False{}, False{}, False{}}, A.AllInboxes{}},
    A.CustomerTicketsRead{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

law api_key_scope_customers_write_allows:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Agent{}, A.Agent{}, A.KeyScopes{False{}, False{}, False{}, True{}, False{}, False{}}, A.AllInboxes{}},
    A.CustomerWrite{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

law api_key_scope_reports_read_allows_read:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Admin{}, A.Admin{}, A.KeyScopes{False{}, False{}, False{}, False{}, True{}, False{}}, A.AllInboxes{}},
    A.ReportRead{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

law api_key_scope_reports_read_allows_export:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Admin{}, A.Admin{}, A.KeyScopes{False{}, False{}, False{}, False{}, True{}, False{}}, A.AllInboxes{}},
    A.ReportExport{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

law api_key_scope_mcp_read_allows:
  {A.authorize(
    A.ApiKeyPrincipal{1, A.Agent{}, A.Agent{}, A.KeyScopes{False{}, False{}, False{}, False{}, False{}, True{}}, A.AllInboxes{}},
    A.McpRead{},
    A.Res{1, 1, False{}}
  ) == A.Allow{} : A.Decision}

# Law 4: Live-role monotonicity & demoted agent confinement
law live_role_monotonicity_r:
  for +a: A.Role
  for +b: A.Role
  {Nat.is_le(A.role_rank(A.intersect_role(a, b)), A.role_rank(b)) == True{} : Bool}

law live_role_monotonicity_l:
  for +a: A.Role
  for +b: A.Role
  {Nat.is_le(A.role_rank(A.intersect_role(a, b)), A.role_rank(a)) == True{} : Bool}

law demoted_agent_cannot_retain_admin_report_read:
  for +p_tenant: U32
  for +key_role: A.Role
  for +scopes: A.ApiKeyScopes
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{p_tenant, key_role, A.Agent{}, scopes, inbox_scope},
    A.ReportRead{},
    r
  ) == A.Deny{} : A.Decision}

law demoted_agent_cannot_retain_admin_report_export:
  for +p_tenant: U32
  for +key_role: A.Role
  for +scopes: A.ApiKeyScopes
  for +inbox_scope: A.InboxScope
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{p_tenant, key_role, A.Agent{}, scopes, inbox_scope},
    A.ReportExport{},
    r
  ) == A.Deny{} : A.Decision}

# Law 5: Disabled live membership fails closed on API keys and sessions
law disabled_live_member_fails_closed:
  for +p_tenant: U32
  for +key_role: A.Role
  for +scopes: A.ApiKeyScopes
  for +scope: A.InboxScope
  for +op: A.Op
  for r: A.Resource
  {A.authorize(
    A.ApiKeyPrincipal{p_tenant, key_role, A.Disabled{}, scopes, scope},
    op,
    r
  ) == A.Deny{} : A.Decision}

law disabled_session_fails_closed:
  for +p_tenant: U32
  for +op: A.Op
  for r: A.Resource
  {A.authorize(
    A.SessionPrincipal{p_tenant, A.Disabled{}},
    op,
    r
  ) == A.Deny{} : A.Decision}

# Law 6: Internal notes NEVER cross an external sink
law internal_note_blocked_on_external_sink:
  for p: A.Principal
  for r_tenant: U32
  for r_inbox: U32
  {A.authorize(p, A.InternalNoteExternalSink{}, A.Res{r_tenant, r_inbox, True{}}) == A.Deny{} : A.Decision}

# Law 7 (M7): Dual-auth ambiguity (session cookie + bearer header) is always rejected
law dual_auth_ambiguous_rejected:
  {A.check_dual_auth(True{}, True{}) == A.AuthAmbiguous{} : A.AuthHeaderCheck}

# Law 8 (M7): Single-use invite/reset token can NEVER be reclaimed once consumed, and rejects expired tokens
law single_use_token_never_reclaimed:
  for st: A.TokenState
  for now1: U32
  for now2: U32
  {A.claim_single_use_token(A.claim_next_state(A.claim_single_use_token(st, now1)), now2)
    == A.ClaimRejected{A.claim_next_state(A.claim_single_use_token(st, now1))} : A.TokenClaimOutcome}

law expired_token_rejected:
  for now: U32
  for exp: U32
  for expired: {U32.is_lt(now, exp) == False{} : Bool}
  {A.claim_single_use_token(A.TokenUnused{exp}, now) == A.ClaimRejected{A.TokenRevoked{}} : A.TokenClaimOutcome}

law token_at_exact_expiry_rejected:
  {A.claim_single_use_token(A.TokenUnused{100}, 100) == A.ClaimRejected{A.TokenRevoked{}} : A.TokenClaimOutcome}

law token_before_expiry_accepted:
  {A.claim_single_use_token(A.TokenUnused{100}, 99) == A.ClaimAccepted{A.TokenConsumed{}} : A.TokenClaimOutcome}

# Law 9 (M7): Security events and disabled user/member flags always invalidate session
law session_invalidated_on_security_event:
  for st: A.SessionState
  for ev: A.SessionEvent
  {A.is_session_valid(A.step_session(st, ev)) == False{} : Bool}

law session_user_disabled_invalid:
  for gen: U32
  for mem_dis: Bool
  {A.is_session_valid(A.SessionActive{gen, True{}, mem_dis}) == False{} : Bool}

law session_member_disabled_invalid:
  for gen: U32
  for usr_dis: Bool
  {A.is_session_valid(A.SessionActive{gen, usr_dis, True{}}) == False{} : Bool}

law session_active_enabled_valid:
  for gen: U32
  {A.is_session_valid(A.SessionActive{gen, False{}, False{}}) == True{} : Bool}

# Law 10 (M7): Strict owner > admin > agent role hierarchy non-escalation
law role_hierarchy_strict_non_escalation:
  for actor: A.Role
  for target: A.Role
  for not_higher: {Nat.is_le(A.role_rank(actor), A.role_rank(target)) == True{} : Bool}
  {A.can_manage_member(actor, target) == A.Deny{} : A.Decision}
