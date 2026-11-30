// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import ticketSlaKernel from "../../src/core/generated/ticket_sla.mjs";
import {
  aadEquals,
  AdapterValidationError,
  addBusinessMinutes,
  addBusinessMinutesFast,
  addBusinessMinutesZoned,
  allowsAutoReply,
  apiScopesToAuthzScopes,
  applySnooze,
  applyWake,
  assertNat,
  assertU32,
  AUTHZ_OPS,
  AUTHZ_ROLES,
  authorize,
  AUTO_SUBMITTED_HEADERS,
  BEND_NAT_MAX,
  buildThreadReferences,
  businessMinutesBetween,
  canDecryptWithKeyring,
  canManageMember,
  checkDestination,
  checkDualAuth,
  checkFleWrite,
  checkHost,
  chunkD1Params,
  claimSingleUseToken,
  classifyInboundMail,
  classifyRedirectPath,
  countPrimaryIdentities,
  evaluateSla,
  filterDsarMessages,
  filterUnexecutedRules,
  FLE_BLIND_KINDS,
  FLE_ENCRYPTED_COLUMNS,
  FLE_MSG_VISIBILITIES,
  FLE_SEARCH_MODES,
  fromBendList,
  getRoleRank,
  IdCanonicalizer,
  intersectRoles,
  ipv4FromHextets,
  isBlockedIpv4,
  isBlockedIpv6,
  isFleEncryptedColumn,
  isInboxAllowed,
  isKeyInRing,
  isNonPublicIpv4,
  isOpenForCounts,
  isRfc3834Automated,
  isRuleExecuted,
  isScheduleOpen,
  isSessionValid,
  matchesQueue,
  MAX_ACTIVE_KEYS,
  MAX_BUSINESS_MINUTES,
  MAX_D1_CHUNK_INPUT,
  MAX_D1_PARAMS,
  MAX_HOSTNAME_LENGTH,
  MAX_INBOX_IDS,
  MAX_PRIVACY_ROWS,
  MAX_REFERENCES,
  MAX_RULE_RUNS,
  MAX_RULES,
  planCustomerMerge,
  planSafeIdentityDelete,
  planTicketErasure,
  PRECEDENCE_HEADERS,
  principalToAuthzPrincipal,
  processInboundChunk,
  projectDsarAttachments,
  projectDsarCustomer,
  QUEUE_KINDS,
  queueCountIncrement,
  redactOutboundJobs,
  rotatePrimaryIdentity,
  scopePermitsOp,
  SESSION_EVENTS,
  stepMailDelivery,
  stepSession,
  stripTrailingDots,
  TICKET_LIFECYCLE_STATUSES,
  toBendList,
  transitionTicket,
  triggersReopen,
  U32_MAX,
  type AuthzApiKeyScopes,
  type AuthzOp,
  type AuthzPrincipal,
  type AuthzRole,
  type BusinessHoursSchedule,
  type DeliveryJobStatus,
  type FleAadTuple,
  type FleConfig,
  type InboundMailSignals,
  type Ipv4Octets,
  type Ipv6Hextets,
  type LiveMembershipState,
  type PrivacyIdentityRow,
  type PrivacyWorkspaceDb,
  type QueueKind,
  type QueueTicketView,
  type TicketLifecycleStatus,
  type TicketSlaState,
  type WeekSchedule,
} from "../../src/core/adapters";

const FC_SEED = process.env.FC_SEED ? Number.parseInt(process.env.FC_SEED, 10) : undefined;

function fcParams(numRuns: number): fc.Parameters<unknown> {
  return FC_SEED !== undefined && Number.isFinite(FC_SEED)
    ? { numRuns, seed: FC_SEED }
    : { numRuns };
}

/** Independent TypeScript reference specification for Spec 01 §3.1 queue filtering. */
function referenceMatchesQueue(
  queue: QueueKind,
  ticket: QueueTicketView,
  actorId: string,
): boolean {
  if (ticket.isSnoozed || !ticket.inboxAllowed) {
    return false;
  }
  const activeWorking =
    ticket.status === "open" || ticket.status === "pending" || ticket.status === "waiting_customer";
  switch (queue) {
    case "open":
      return ticket.status === "open";
    case "pending":
      return ticket.status === "pending";
    case "unassigned":
      return activeWorking && ticket.assigneeId === null;
    case "mine":
      return activeWorking && ticket.assigneeId === actorId;
    case "overdue":
      return activeWorking && ticket.slaOverdue;
    case "due_soon":
      return activeWorking && ticket.slaDueSoon;
  }
}

const roleArb = fc.constantFrom<AuthzRole>(...AUTHZ_ROLES);
const opArb = fc.constantFrom<AuthzOp>(...AUTHZ_OPS);
const statusArb = fc.constantFrom<TicketLifecycleStatus>(...TICKET_LIFECYCLE_STATUSES);
const queueArb = fc.constantFrom<QueueKind>(...QUEUE_KINDS);

const FULL_SCOPES: AuthzApiKeyScopes = {
  ticketsRead: true,
  ticketsWrite: true,
  customersRead: true,
  customersWrite: true,
  reportsRead: true,
  mcpRead: true,
};

const TICKETS_READ_ONLY_SCOPES: AuthzApiKeyScopes = {
  ticketsRead: true,
  ticketsWrite: false,
  customersRead: false,
  customersWrite: false,
  reportsRead: false,
  mcpRead: false,
};

describe("Tier 1 Adapter 1 — authz (Tenant, Inbox, Scopes, RBAC, Dual-Auth, Token & Session)", () => {
  it("enforces cross-tenant isolation, inbox confinement, scope confinement, disabled fail-closed & internal-note external sink block", () => {
    const scopesArb: fc.Arbitrary<AuthzApiKeyScopes> = fc.record({
      ticketsRead: fc.boolean(),
      ticketsWrite: fc.boolean(),
      customersRead: fc.boolean(),
      customersWrite: fc.boolean(),
      reportsRead: fc.boolean(),
      mcpRead: fc.boolean(),
    });

    fc.assert(
      fc.property(
        fc.boolean(),
        roleArb,
        roleArb,
        scopesArb,
        opArb,
        fc.boolean(),
        (isSession, r1, r2, scopes, op, isInternal) => {
          const principal: AuthzPrincipal = isSession
            ? { authMethod: "session", organizationId: "org_a", liveRole: r1 }
            : {
                authMethod: "api_key",
                organizationId: "org_a",
                keyRole: r1,
                liveMemberRole: r2,
                scopes,
                inboxes: { kind: "all" },
              };

          // Cross-tenant is ALWAYS denied
          expect(
            authorize(principal, op, {
              organizationId: "org_b",
              inboxId: "inb_1",
              isInternalNote: isInternal,
            }),
          ).toBe("deny");

          // Internal note crossing external sink is ALWAYS denied
          expect(
            authorize(principal, "internal_note_external_sink", {
              organizationId: "org_a",
              inboxId: "inb_1",
              isInternalNote: true,
            }),
          ).toBe("deny");
        },
      ),
      fcParams(200),
    );

    // G2-M5 Scope confinement: key holding ONLY tickets:read can read tickets and is DENIED write/customer/report/mcp
    const readOnlyOwnerKey: AuthzPrincipal = {
      authMethod: "api_key",
      organizationId: "org_1",
      keyRole: "owner",
      liveMemberRole: "owner",
      scopes: TICKETS_READ_ONLY_SCOPES,
      inboxes: { kind: "all" },
    };
    const res = { organizationId: "org_1", inboxId: "inb_1", isInternalNote: false };
    expect(authorize(readOnlyOwnerKey, "ticket_read", res)).toBe("allow");
    expect(authorize(readOnlyOwnerKey, "ticket_write", res)).toBe("deny");
    expect(authorize(readOnlyOwnerKey, "customer_tickets_read", res)).toBe("deny");
    expect(authorize(readOnlyOwnerKey, "customer_write", res)).toBe("deny");
    expect(authorize(readOnlyOwnerKey, "report_read", res)).toBe("deny");
    expect(authorize(readOnlyOwnerKey, "report_export", res)).toBe("deny");
    expect(authorize(readOnlyOwnerKey, "mcp_read", res)).toBe("deny");

    expect(scopePermitsOp(TICKETS_READ_ONLY_SCOPES, "ticket_read")).toBe(true);
    expect(scopePermitsOp(TICKETS_READ_ONLY_SCOPES, "ticket_write")).toBe(false);
    expect(scopePermitsOp(FULL_SCOPES, "mcp_read")).toBe(true);
    expect(apiScopesToAuthzScopes(new Set(["tickets:read", "mcp:read"]))).toEqual({
      ticketsRead: true,
      ticketsWrite: false,
      customersRead: false,
      customersWrite: false,
      reportsRead: false,
      mcpRead: true,
    });

    // Live-role demotion: Admin key whose creator was demoted to Agent is DENIED admin report ops
    const demotedAdminKey: AuthzPrincipal = {
      authMethod: "api_key",
      organizationId: "org_1",
      keyRole: "admin",
      liveMemberRole: "agent",
      scopes: FULL_SCOPES,
      inboxes: { kind: "all" },
    };
    expect(authorize(demotedAdminKey, "report_read", res)).toBe("deny");
    expect(authorize(demotedAdminKey, "report_export", res)).toBe("deny");
    expect(authorize(demotedAdminKey, "ticket_write", res)).toBe("allow");

    // Restricted inbox confinement (including empty [] denying all)
    for (const op of AUTHZ_OPS) {
      expect(
        authorize(
          {
            authMethod: "api_key",
            organizationId: "org_1",
            keyRole: "owner",
            liveMemberRole: "owner",
            scopes: FULL_SCOPES,
            inboxes: { kind: "restricted", inboxIds: [] },
          },
          op,
          res,
        ),
      ).toBe("deny");

      expect(
        authorize(
          {
            authMethod: "api_key",
            organizationId: "org_1",
            keyRole: "owner",
            liveMemberRole: "owner",
            scopes: FULL_SCOPES,
            inboxes: { kind: "restricted", inboxIds: ["inb_a", "inb_b"] },
          },
          op,
          { organizationId: "org_1", inboxId: "inb_c", isInternalNote: false },
        ),
      ).toBe("deny");

      // Disabled live membership fails closed on API keys and sessions
      expect(
        authorize(
          {
            authMethod: "api_key",
            organizationId: "org_1",
            keyRole: "owner",
            liveMemberRole: "disabled",
            scopes: FULL_SCOPES,
            inboxes: { kind: "all" },
          },
          op,
          res,
        ),
      ).toBe("deny");
      expect(
        authorize(
          { authMethod: "session", organizationId: "org_1", liveRole: "disabled" },
          op,
          res,
        ),
      ).toBe("deny");
    }

    expect(isInboxAllowed({ kind: "all" }, "inb_any")).toBe(true);
    expect(isInboxAllowed({ kind: "restricted", inboxIds: ["inb_1", "inb_2"] }, "inb_2")).toBe(
      true,
    );
    expect(isInboxAllowed({ kind: "restricted", inboxIds: ["inb_1", "inb_2"] }, "inb_3")).toBe(
      false,
    );
  });

  it("enforces role hierarchy, live-role intersection, fail-closed principal conversion, dual-auth XOR, token & session lifecycles", () => {
    expect(getRoleRank("disabled")).toBe(0);
    expect(getRoleRank("agent")).toBe(1);
    expect(getRoleRank("admin")).toBe(2);
    expect(getRoleRank("owner")).toBe(3);

    expect(canManageMember("owner", "admin")).toBe("allow");
    expect(canManageMember("owner", "agent")).toBe("allow");
    expect(canManageMember("owner", "owner")).toBe("deny");
    expect(canManageMember("admin", "agent")).toBe("allow");
    expect(canManageMember("admin", "admin")).toBe("deny");
    expect(canManageMember("admin", "owner")).toBe("deny");
    expect(canManageMember("agent", "agent")).toBe("deny");
    expect(canManageMember("disabled", "agent")).toBe("deny");

    for (const a of AUTHZ_ROLES) {
      for (const b of AUTHZ_ROLES) {
        const eff = intersectRoles(a, b);
        expect(getRoleRank(eff)).toBe(Math.min(getRoleRank(a), getRoleRank(b)));
      }
    }

    // G2-M5 Fail-closed principalToAuthzPrincipal (requires explicit live state)
    const apiPrincipal = principalToAuthzPrincipal(
      {
        authMethod: "api_key",
        organizationId: "org_1",
        userId: "usr_1",
        role: "admin",
        scopes: new Set(["tickets:read", "reports:read"]),
        inboxes: { kind: "restricted", inboxIds: ["inb_1"] },
        apiKeyId: "key_1",
      },
      { liveRole: "admin", isDisabled: true },
    );
    expect(apiPrincipal).toEqual({
      authMethod: "api_key",
      organizationId: "org_1",
      keyRole: "admin",
      liveMemberRole: "disabled",
      scopes: {
        ticketsRead: true,
        ticketsWrite: false,
        customersRead: false,
        customersWrite: false,
        reportsRead: true,
        mcpRead: false,
      },
      inboxes: { kind: "restricted", inboxIds: ["inb_1"] },
    });

    const sessPrincipal = principalToAuthzPrincipal(
      {
        authMethod: "session",
        organizationId: "org_1",
        userId: "usr_1",
        role: "owner",
        scopes: "session_full",
        inboxes: { kind: "all" },
      },
      { liveRole: "admin", isDisabled: false },
    );
    expect(sessPrincipal).toEqual({
      authMethod: "session",
      organizationId: "org_1",
      liveRole: "admin",
    });

    expect(() =>
      principalToAuthzPrincipal(
        {
          authMethod: "session",
          organizationId: "org_1",
          userId: "usr_1",
          role: "owner",
          scopes: "session_full",
          inboxes: { kind: "all" },
        },
        undefined as unknown as LiveMembershipState,
      ),
    ).toThrow(AdapterValidationError);

    expect(checkDualAuth(false, false)).toBe("no_credentials");
    expect(checkDualAuth(true, false)).toBe("session_only");
    expect(checkDualAuth(false, true)).toBe("bearer_only");
    expect(checkDualAuth(true, true)).toBe("ambiguous");

    // Single-use token non-reclaim & expiry (expired transitions permanently to revoked)
    expect(claimSingleUseToken({ state: "unused", expiresAt: 100 }, 100)).toEqual({
      accepted: false,
      next: { state: "revoked" },
    });
    const first = claimSingleUseToken({ state: "unused", expiresAt: 200 }, 100);
    expect(first).toEqual({ accepted: true, next: { state: "consumed" } });
    expect(claimSingleUseToken(first.next, 101)).toEqual({
      accepted: false,
      next: { state: "consumed" },
    });
    expect(claimSingleUseToken({ state: "revoked" }, 50)).toEqual({
      accepted: false,
      next: { state: "revoked" },
    });

    const active = { state: "active" as const, gen: 1, userDisabled: false, memberDisabled: false };
    expect(isSessionValid(active)).toBe(true);
    expect(isSessionValid({ ...active, userDisabled: true })).toBe(false);
    expect(isSessionValid({ ...active, memberDisabled: true })).toBe(false);
    for (const ev of SESSION_EVENTS) {
      const next = stepSession(active, ev);
      expect(next.state).toBe("invalidated");
      expect(isSessionValid(next)).toBe(false);
    }
  });
});

describe("Tier 1 Adapter 2 — ticket-sla (Lifecycle, Snooze, Business Hours, DST/Zoned, Dedup & Queues)", () => {
  const baseTicket: TicketSlaState = {
    status: "open",
    snoozedUntil: null,
    firstResponseAt: null,
    resolvedAt: null,
    firstResponseDueAt: 100,
    resolutionDueAt: 200,
    breachNotified: true,
  };

  it("enforces ticket lifecycle, snooze orthogonality, SLA dual-target & snooze clock math", () => {
    const afterNote = transitionTicket(baseTicket, {
      type: "message",
      kind: "internal_note",
      now: 50,
    });
    expect(afterNote).toEqual(baseTicket);

    for (const status of TICKET_LIFECYCLE_STATUSES) {
      const st: TicketSlaState = { ...baseTicket, status };
      const snoozed = transitionTicket(st, { type: "snooze", wakeAt: 500 });
      expect(snoozed.status).toBe(status);
      expect(snoozed.snoozedUntil).toBe(500);
      expect(isOpenForCounts(snoozed)).toBe(false);
      expect(evaluateSla(snoozed, 999)).toBe("ok");

      expect(transitionTicket(snoozed, { type: "wake_tick", now: 499 }).snoozedUntil).toBe(500);
      const woken = transitionTicket(snoozed, { type: "wake_tick", now: 500 });
      expect(woken.snoozedUntil).toBeNull();
      expect(woken.status).toBe(status);

      const reopened = transitionTicket(snoozed, {
        type: "message",
        kind: "customer_msg",
        now: 300,
      });
      expect(reopened.status).toBe("open");
      expect(reopened.snoozedUntil).toBeNull();
    }

    const resolved = transitionTicket(baseTicket, { type: "resolve", now: 120 });
    const closedPreserved = transitionTicket(resolved, { type: "close", now: 180 });
    expect(closedPreserved.resolvedAt).toBe(120);
    const closedDirect = transitionTicket(baseTicket, { type: "close", now: 180 });
    expect(closedDirect.resolvedAt).toBe(180);

    const refreshed = transitionTicket(baseTicket, {
      type: "targets_refreshed",
      firstResponseDueAt: 300,
      resolutionDueAt: 600,
    });
    expect(refreshed.breachNotified).toBe(false);

    expect(evaluateSla(baseTicket, 50)).toBe("ok");
    expect(evaluateSla(baseTicket, 150)).toBe("first_response_breached");
    expect(evaluateSla(baseTicket, 250)).toBe("both_breached");
    const replied = transitionTicket(baseTicket, {
      type: "message",
      kind: "agent_public_reply",
      now: 60,
    });
    expect(replied.firstResponseAt).toBe(60);
    expect(evaluateSla(replied, 250)).toBe("resolution_breached");

    const c0 = { snoozeStartedAt: null, snoozedTotalMin: 15 };
    const c1 = applySnooze(c0, 100);
    expect(c1).toEqual({ snoozeStartedAt: 100, snoozedTotalMin: 15 });
    expect(applySnooze(c1, 140)).toEqual({ snoozeStartedAt: 100, snoozedTotalMin: 15 });
    const c2 = applyWake(c1, 160);
    expect(c2).toEqual({ snoozeStartedAt: null, snoozedTotalMin: 75 });
    expect(applyWake(c2, 200)).toEqual(c2);

    // G2-M11 fast-check property: snooze clock monotonicity, pause-duration conservation & idempotency
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 1_000_000 }),
        fc.integer({ min: 0, max: 1_000_000 }),
        fc.integer({ min: 0, max: 500_000 }),
        fc.integer({ min: 0, max: 500_000 }),
        (initialTotal, tStart, extDelta, wakeDelta) => {
          const base = { snoozeStartedAt: null, snoozedTotalMin: initialTotal };
          // Waking when unsnoozed is an identity no-op
          expect(applyWake(base, tStart)).toEqual(base);

          const snoozed = applySnooze(base, tStart);
          expect(snoozed).toEqual({ snoozeStartedAt: tStart, snoozedTotalMin: initialTotal });

          // Re-snoozing / extending preserves original snoozeStartedAt
          const extended = applySnooze(snoozed, tStart + extDelta);
          expect(extended).toEqual(snoozed);

          // Waking at tStart + wakeDelta adds exact wakeDelta and clears snoozeStartedAt
          const woken = applyWake(extended, tStart + wakeDelta);
          expect(woken.snoozeStartedAt).toBeNull();
          expect(woken.snoozedTotalMin).toBe(initialTotal + wakeDelta);
          expect(woken.snoozedTotalMin).toBeGreaterThanOrEqual(initialTotal);

          // Clock-skew wake (now < snoozeStartedAt) saturates delta at 0 (never decreases)
          if (tStart > 0) {
            const skewed = applyWake(snoozed, tStart - 1);
            expect(skewed.snoozeStartedAt).toBeNull();
            expect(skewed.snoozedTotalMin).toBe(initialTotal);
          }
        },
      ),
      fcParams(250),
    );
  });

  it("proves 100% parity between addBusinessMinutesFast, addBusinessMinutes, and raw ticket_sla.mjs kernel across fast-check schedules", () => {
    const scheduleArb: fc.Arbitrary<WeekSchedule> = fc
      .tuple(
        fc.integer({ min: 1, max: 0x7f }),
        fc.integer({ min: 0, max: 1439 }),
        fc.integer({ min: 1, max: 1440 }),
      )
      .filter(([, start, end]) => end > start)
      .map(([dayMask, openStartMin, openEndMin]) => ({ dayMask, openStartMin, openEndMin }));

    // G2-M11: direct parity against raw Bend 2 generated kernel (`ticketSlaKernel.add_business_minutes`)
    fc.assert(
      fc.property(
        scheduleArb,
        fc.integer({ min: 0, max: 50_000 }),
        fc.integer({ min: 0, max: 2_500 }),
        fc.integer({ min: 0, max: 15_000 }),
        (schedule, startMin, budgetMinutes, maxScanSteps) => {
          const bendSched = {
            $: "Sched" as const,
            day_mask: schedule.dayMask,
            open_start_min: schedule.openStartMin,
            open_end_min: schedule.openEndMin,
          };
          const rawKernelOut = ticketSlaKernel.add_business_minutes(
            maxScanSteps,
            budgetMinutes,
            bendSched,
            startMin,
          );
          const viaFast = addBusinessMinutesFast(schedule, startMin, budgetMinutes, maxScanSteps);
          const viaAdapter = addBusinessMinutes(schedule, startMin, budgetMinutes, maxScanSteps);
          expect(viaFast).toBe(rawKernelOut);
          expect(viaAdapter).toBe(rawKernelOut);
          expect(viaFast).toBeGreaterThanOrEqual(startMin);
        },
      ),
      fcParams(200),
    );

    // Multi-week algebraic skip parity (up to 40,000 open minutes)
    fc.assert(
      fc.property(
        scheduleArb,
        fc.integer({ min: 0, max: 100_000 }),
        fc.integer({ min: 0, max: 40_000 }),
        (schedule, startMin, budgetMinutes) => {
          const viaBend = addBusinessMinutes(schedule, startMin, budgetMinutes);
          const viaFast = addBusinessMinutesFast(schedule, startMin, budgetMinutes);
          expect(viaFast).toBe(viaBend);
          expect(viaFast).toBeGreaterThanOrEqual(startMin);

          const nextFast = addBusinessMinutesFast(schedule, startMin, budgetMinutes + 1);
          expect(nextFast).toBeGreaterThanOrEqual(viaFast);
          if (budgetMinutes > 0) {
            expect(isScheduleOpen(schedule, viaFast)).toBe(true);
          }
        },
      ),
      fcParams(300),
    );

    const emptySched: WeekSchedule = { dayMask: 0, openStartMin: 540, openEndMin: 1020 };
    expect(addBusinessMinutes(emptySched, 1000, 30, 50)).toBe(1050);
    expect(addBusinessMinutesFast(emptySched, 1000, 30, 50)).toBe(1050);
    expect(addBusinessMinutes(emptySched, 1000, 0)).toBe(1000);
    expect(addBusinessMinutesFast(emptySched, 1000, 0)).toBe(1000);

    const mF: WeekSchedule = { dayMask: 0b0011111, openStartMin: 540, openEndMin: 1020 };
    expect(addBusinessMinutesFast(mF, 0, 500, 120)).toBe(addBusinessMinutes(mF, 0, 500, 120));
  });

  it("verifies G2-M8 IANA-zoned business hours (DST spring-forward/fall-back, overnight shifts, holidays & 525,600-min ceiling)", () => {
    expect(MAX_BUSINESS_MINUTES).toBe(525_600);

    const nyBusiness: BusinessHoursSchedule = {
      timeZone: "America/New_York",
      days: [
        { dayOfWeek: 0, enabled: false, startMinute: 0, endMinute: 0 },
        { dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1020 }, // Mon 09:00-17:00
        { dayOfWeek: 2, enabled: true, startMinute: 540, endMinute: 1020 },
        { dayOfWeek: 3, enabled: true, startMinute: 540, endMinute: 1020 },
        { dayOfWeek: 4, enabled: true, startMinute: 540, endMinute: 1020 },
        { dayOfWeek: 5, enabled: true, startMinute: 540, endMinute: 1020 },
        { dayOfWeek: 6, enabled: false, startMinute: 0, endMinute: 0 },
      ],
      holidays: ["2026-03-09"], // Monday right after spring-forward DST
    };

    // Friday 2026-03-06 16:00 EST (21:00Z): 60m left Friday + skip Sat/Sun + skip Mon holiday -> Tue 2026-03-10 10:00 EDT (14:00Z)
    const friStart = Date.parse("2026-03-06T21:00:00Z");
    const deadline = addBusinessMinutesZoned(nyBusiness, friStart, 120);
    expect(new Date(deadline).toISOString()).toBe("2026-03-10T14:00:00.000Z");
    expect(businessMinutesBetween(nyBusiness, friStart, deadline)).toBe(120);

    // DST spring-forward Sunday 2026-03-08 (02:00 jumps to 03:00) on 24h schedule: 01:30 EST -> +60m = 03:30 EDT (07:30Z)
    const ny24x7: BusinessHoursSchedule = {
      timeZone: "America/New_York",
      days: Array.from({ length: 7 }, (_, d) => ({
        dayOfWeek: d as 0 | 1 | 2 | 3 | 4 | 5 | 6,
        enabled: true,
        startMinute: 0,
        endMinute: 1440,
      })),
    };
    const springStart = Date.parse("2026-03-08T06:30:00Z"); // 01:30 EST
    const springEnd = addBusinessMinutesZoned(ny24x7, springStart, 60);
    expect(new Date(springEnd).toISOString()).toBe("2026-03-08T07:30:00.000Z");
    expect(businessMinutesBetween(ny24x7, springStart, springEnd)).toBe(60);

    // DST fall-back Sunday 2026-11-01 (02:00 repeats as 01:00 EST): 00:30 EDT (04:30Z) + 120m = 01:30 EST (06:30Z)
    const fallStart = Date.parse("2026-11-01T04:30:00Z");
    const fallEnd = addBusinessMinutesZoned(ny24x7, fallStart, 120);
    expect(new Date(fallEnd).toISOString()).toBe("2026-11-01T06:30:00.000Z");
    expect(businessMinutesBetween(ny24x7, fallStart, fallEnd)).toBe(120);

    // Overnight shift crossing midnight (22:00-02:00 UTC Mon)
    const overnight: BusinessHoursSchedule = {
      timeZone: "UTC",
      days: [{ dayOfWeek: 1, enabled: true, startMinute: 22 * 60, endMinute: 2 * 60 }],
    };
    const monNight = Date.parse("2026-01-05T23:00:00Z"); // Monday 23:00 UTC
    const tueMorning = addBusinessMinutesZoned(overnight, monNight, 120);
    expect(new Date(tueMorning).toISOString()).toBe("2026-01-06T01:00:00.000Z");
    expect(businessMinutesBetween(overnight, monNight, tueMorning)).toBe(120);

    // Large multi-week round-trip up to 525,600 minutes
    const yearStart = Date.parse("2026-01-01T00:00:00Z");
    const yearEnd = addBusinessMinutesZoned(ny24x7, yearStart, MAX_BUSINESS_MINUTES);
    expect(businessMinutesBetween(ny24x7, yearStart, yearEnd)).toBe(MAX_BUSINESS_MINUTES);

    // Fail-closed: empty schedule, invalid timezone, budget > 525,600, or horizon exhaustion throws AdapterValidationError (never wall-clock fallback)
    expect(() =>
      addBusinessMinutesZoned(
        { timeZone: "UTC", days: [{ dayOfWeek: 1, enabled: false, startMinute: 0, endMinute: 0 }] },
        yearStart,
        10,
      ),
    ).toThrow(AdapterValidationError);
    expect(() =>
      addBusinessMinutesZoned({ ...ny24x7, timeZone: "Not/A_Real_Zone" }, yearStart, 10),
    ).toThrow(AdapterValidationError);
    expect(() => addBusinessMinutesZoned(ny24x7, yearStart, MAX_BUSINESS_MINUTES + 1)).toThrow(
      AdapterValidationError,
    );
    // 1 minute open per week cannot satisfy 10,000 business minutes within scan horizon -> throws (no wall-clock fallback!)
    const sparseSched: BusinessHoursSchedule = {
      timeZone: "UTC",
      days: [{ dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 541 }],
    };
    expect(() => addBusinessMinutesZoned(sparseSched, yearStart, 10_000)).toThrow(
      AdapterValidationError,
    );
  });

  it("matches a minute-by-minute brute-force oracle across midnight-boundary & unusual DST timezones (G2-M8)", () => {
    const make24x7 = (timeZone: string): BusinessHoursSchedule => ({
      timeZone,
      days: Array.from({ length: 7 }, (_, d) => ({
        dayOfWeek: d as 0 | 1 | 2 | 3 | 4 | 5 | 6,
        enabled: true,
        startMinute: 0,
        endMinute: 1440,
      })),
    });

    const makeWorkday = (timeZone: string): BusinessHoursSchedule => ({
      timeZone,
      days: Array.from({ length: 7 }, (_, d) => ({
        dayOfWeek: d as 0 | 1 | 2 | 3 | 4 | 5 | 6,
        enabled: true,
        startMinute: 540,
        endMinute: 1020,
      })),
    });

    // Independent minute-by-minute brute-force oracle using Intl.DateTimeFormat directly
    const isLocalMinuteOpen = (
      fmt: Intl.DateTimeFormat,
      sched: BusinessHoursSchedule,
      utcMs: number,
    ): boolean => {
      const parts = fmt.formatToParts(new Date(utcMs));
      let year = 0;
      let month = 0;
      let day = 0;
      let hour = 0;
      let minute = 0;
      for (const p of parts) {
        if (p.type === "year") year = Number(p.value);
        else if (p.type === "month") month = Number(p.value);
        else if (p.type === "day") day = Number(p.value);
        else if (p.type === "hour") hour = Number(p.value) % 24;
        else if (p.type === "minute") minute = Number(p.value);
      }
      const dow = new Date(Date.UTC(year, month - 1, day)).getUTCDay();
      const minOfDay = hour * 60 + minute;
      const entry = sched.days.find((d) => d.dayOfWeek === dow);
      return (
        entry !== undefined &&
        entry.enabled &&
        minOfDay >= entry.startMinute &&
        minOfDay < entry.endMinute
      );
    };

    const bruteBetween = (sched: BusinessHoursSchedule, startMs: number, endMs: number): number => {
      const fmt = new Intl.DateTimeFormat("en-US", {
        timeZone: sched.timeZone,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
      });
      let count = 0;
      for (let t = startMs; t < endMs; t += 60_000) {
        if (isLocalMinuteOpen(fmt, sched, t)) {
          count += 1;
        }
      }
      return count;
    };

    const bruteAdd = (sched: BusinessHoursSchedule, startMs: number, budget: number): number => {
      const fmt = new Intl.DateTimeFormat("en-US", {
        timeZone: sched.timeZone,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hourCycle: "h23",
      });
      let rem = budget;
      let t = startMs;
      while (rem > 0) {
        if (isLocalMinuteOpen(fmt, sched, t)) {
          rem -= 1;
        }
        t += 60_000;
      }
      return t;
    };

    // Midnight-boundary & unusual-offset DST transition windows
    const cases: ReadonlyArray<{
      readonly tz: string;
      readonly startIso: string;
      readonly hours: number;
      readonly budget: number;
    }> = [
      { tz: "Africa/Cairo", startIso: "2024-04-25T18:00:00Z", hours: 24, budget: 1_440 },
      { tz: "America/Havana", startIso: "2024-03-10T00:00:00Z", hours: 24, budget: 1_440 },
      { tz: "America/Santiago", startIso: "2024-09-07T20:00:00Z", hours: 24, budget: 1_440 },
      { tz: "America/Nuuk", startIso: "2024-03-30T18:00:00Z", hours: 24, budget: 1_440 },
      { tz: "Asia/Beirut", startIso: "2024-03-30T18:00:00Z", hours: 24, budget: 1_440 },
      { tz: "America/Asuncion", startIso: "2024-10-05T20:00:00Z", hours: 24, budget: 1_440 },
      { tz: "Australia/Lord_Howe", startIso: "2024-10-05T12:00:00Z", hours: 24, budget: 1_440 },
      { tz: "Pacific/Chatham", startIso: "2024-09-28T10:00:00Z", hours: 24, budget: 1_440 },
    ];

    for (const c of cases) {
      const startMs = Date.parse(c.startIso);
      const endMs = startMs + c.hours * 3_600_000;

      // 24x7 schedule across a 24h wall window MUST equal exact 1,440 wall minutes!
      const s24 = make24x7(c.tz);
      expect(businessMinutesBetween(s24, startMs, endMs), `24x7 between (${c.tz})`).toBe(1_440);
      expect(addBusinessMinutesZoned(s24, startMs, c.budget), `24x7 add (${c.tz})`).toBe(endMs);

      // Daytime 09:00-17:00 schedule matches brute-force oracle minute-for-minute
      const sWork = makeWorkday(c.tz);
      const expectedBetween = bruteBetween(sWork, startMs, endMs);
      expect(businessMinutesBetween(sWork, startMs, endMs), `work between (${c.tz})`).toBe(
        expectedBetween,
      );
      expect(addBusinessMinutesZoned(sWork, startMs, 300), `work add (${c.tz})`).toBe(
        bruteAdd(sWork, startMs, 300),
      );
    }
  });

  it("enforces automation rule deduplication and independent-spec queue/count parity with snooze & inbox exclusion", () => {
    const runs = [
      { eventKey: "ev_1", ruleId: "rule_a" },
      { eventKey: "ev_1", ruleId: "rule_c" },
      { eventKey: "ev_2", ruleId: "rule_b" },
    ];
    expect(isRuleExecuted(runs, "ev_1", "rule_a")).toBe(true);
    expect(isRuleExecuted(runs, "ev_1", "rule_b")).toBe(false);
    expect(filterUnexecutedRules(["rule_a", "rule_b", "rule_c", "rule_d"], runs, "ev_1")).toEqual([
      "rule_b",
      "rule_d",
    ]);

    // G2-M11 fast-check property: automation rule dedup over arbitrary multi-rule lists & executed sets
    const ruleIdArb = fc.integer({ min: 1, max: 25 }).map((n) => `rule_${n}`);
    const eventKeyArb = fc.constantFrom("ev_a", "ev_b", "ev_c");
    fc.assert(
      fc.property(
        fc.array(ruleIdArb, { minLength: 0, maxLength: MAX_RULES }),
        fc.array(fc.record({ eventKey: eventKeyArb, ruleId: ruleIdArb }), {
          minLength: 0,
          maxLength: 80,
        }),
        eventKeyArb,
        (ruleIds, executedRuns, targetEvent) => {
          const executedForEvent = new Set(
            executedRuns.filter((r) => r.eventKey === targetEvent).map((r) => r.ruleId),
          );
          const expected = ruleIds.filter((rid) => !executedForEvent.has(rid));
          const actual = filterUnexecutedRules(ruleIds, executedRuns, targetEvent);
          expect(actual).toEqual(expected);
          for (const rid of executedForEvent) {
            expect(actual).not.toContain(rid);
            expect(isRuleExecuted(executedRuns, targetEvent, rid)).toBe(true);
          }
        },
      ),
      fcParams(200),
    );

    // G2-M11: compare matchesQueue & queueCountIncrement against INDEPENDENT TS reference spec
    fc.assert(
      fc.property(
        queueArb,
        statusArb,
        fc.boolean(),
        fc.option(fc.constantFrom("usr_1", "usr_2"), { nil: null }),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        (queue, status, isSnoozed, assigneeId, inboxAllowed, slaOverdue, slaDueSoon) => {
          const view: QueueTicketView = {
            status,
            isSnoozed,
            assigneeId,
            inboxAllowed,
            slaOverdue,
            slaDueSoon,
          };
          const refMatched = referenceMatchesQueue(queue, view, "usr_1");
          const matched = matchesQueue(queue, view, "usr_1");
          const inc = queueCountIncrement(queue, view, "usr_1");
          expect(matched).toBe(refMatched);
          expect(inc).toBe(refMatched ? 1 : 0);

          if (isSnoozed || !inboxAllowed) {
            expect(matched).toBe(false);
          }
        },
      ),
      fcParams(300),
    );

    const baseView: QueueTicketView = {
      status: "open",
      isSnoozed: false,
      assigneeId: null,
      inboxAllowed: true,
      slaOverdue: true,
      slaDueSoon: true,
    };
    expect(matchesQueue("open", baseView, "usr_1")).toBe(true);
    expect(matchesQueue("pending", { ...baseView, status: "pending" }, "usr_1")).toBe(true);
    expect(matchesQueue("unassigned", baseView, "usr_1")).toBe(true);
    expect(matchesQueue("mine", { ...baseView, assigneeId: "usr_1" }, "usr_1")).toBe(true);
    expect(matchesQueue("overdue", baseView, "usr_1")).toBe(true);
    expect(matchesQueue("due_soon", baseView, "usr_1")).toBe(true);
  });
});

describe("Tier 1 Adapter 3 — mail-delivery (Fencing, SendUncertain Barrier, G2-M2 Bypass Closure & Suppression)", () => {
  it("enforces generation fencing, SendUncertain safety barrier, G2-M2 EvStagingFailed absorption, throttle & absorbing states", () => {
    expect(
      stepMailDelivery(
        { status: "queued" },
        {
          type: "acquire_and_precheck",
          reqGen: 1,
          isComplained: true,
          isSuppressed: false,
          wantsCsat: true,
        },
      ),
    ).toEqual({
      next: { status: "failed_terminal", reason: "complained" },
      effect: { type: "none" },
    });

    expect(
      stepMailDelivery(
        { status: "queued" },
        {
          type: "acquire_and_precheck",
          reqGen: 1,
          isComplained: false,
          isSuppressed: true,
          wantsCsat: true,
        },
      ),
    ).toEqual({
      next: { status: "failed_terminal", reason: "suppressed" },
      effect: { type: "none" },
    });

    const leased = stepMailDelivery(
      { status: "queued" },
      {
        type: "acquire_and_precheck",
        reqGen: 7,
        isComplained: false,
        isSuppressed: false,
        wantsCsat: true,
      },
    );
    expect(leased).toEqual({
      next: { status: "leased", gen: 7, sendAttempted: false },
      effect: { type: "claim_csat_and_dispatch", gen: 7 },
    });

    // Pre-attempt lease still allows explicit staging_failed transition
    expect(stepMailDelivery(leased.next, { type: "staging_failed" })).toEqual({
      next: { status: "failed_terminal", reason: "staging_failed" },
      effect: { type: "none" },
    });

    const attempted = stepMailDelivery(leased.next, { type: "mark_send_attempted", reqGen: 7 });
    expect(attempted.next).toEqual({ status: "leased", gen: 7, sendAttempted: true });

    // G2-M2: Post-attempt Leased{sendAttempted: true} MUST absorb staging_failed
    expect(stepMailDelivery(attempted.next, { type: "staging_failed" })).toEqual({
      next: attempted.next,
      effect: { type: "none" },
    });

    const staleEvents = [
      { type: "mark_send_attempted" as const, reqGen: 6 },
      { type: "provider_ack" as const, reqGen: 6 },
      { type: "provider_pre_send_throttle" as const, reqGen: 6, retriesLeft: true },
      {
        type: "provider_transient_err" as const,
        reqGen: 6,
        provider: "non_idempotent" as const,
        retriesLeft: true,
      },
      { type: "provider_permanent_err" as const, reqGen: 6 },
    ];
    for (const ev of staleEvents) {
      expect(stepMailDelivery(attempted.next, ev)).toEqual({
        next: attempted.next,
        effect: { type: "none" },
      });
    }

    const uncertainErr = stepMailDelivery(attempted.next, {
      type: "provider_transient_err",
      reqGen: 7,
      provider: "non_idempotent",
      retriesLeft: true,
    });
    expect(uncertainErr).toEqual({
      next: { status: "send_uncertain", gen: 7 },
      effect: { type: "alert_operator_uncertain", gen: 7 },
    });

    // G2-M2: 2-step bypass closed: SendUncertain -> staging_failed -> manualRetry(ack=false) NEVER reaches queued
    const afterStaging = stepMailDelivery(uncertainErr.next, { type: "staging_failed" });
    expect(afterStaging).toEqual({
      next: { status: "send_uncertain", gen: 7 },
      effect: { type: "none" },
    });
    expect(
      stepMailDelivery(afterStaging.next, {
        type: "operator_manual_retry",
        ackDuplicateRisk: false,
      }).next,
    ).toEqual({ status: "send_uncertain", gen: 7 });

    const uncertainExpiry = stepMailDelivery(attempted.next, {
      type: "lease_expired",
      provider: "non_idempotent",
      retriesLeft: true,
    });
    expect(uncertainExpiry).toEqual({
      next: { status: "send_uncertain", gen: 7 },
      effect: { type: "alert_operator_uncertain", gen: 7 },
    });

    expect(
      stepMailDelivery(attempted.next, {
        type: "provider_transient_err",
        reqGen: 7,
        provider: "idempotent",
        retriesLeft: true,
      }).next,
    ).toEqual({ status: "retry_wait", attempts: 1 });

    expect(
      stepMailDelivery(attempted.next, {
        type: "provider_pre_send_throttle",
        reqGen: 7,
        retriesLeft: true,
      }).next,
    ).toEqual({ status: "retry_wait", attempts: 1 });
    expect(
      stepMailDelivery(attempted.next, {
        type: "provider_pre_send_throttle",
        reqGen: 7,
        retriesLeft: false,
      }).next,
    ).toEqual({ status: "failed_terminal", reason: "max_retries_exhausted" });

    expect(
      stepMailDelivery(uncertainErr.next, {
        type: "acquire_and_precheck",
        reqGen: 8,
        isComplained: false,
        isSuppressed: false,
        wantsCsat: false,
      }),
    ).toEqual({ next: uncertainErr.next, effect: { type: "none" } });

    expect(
      stepMailDelivery(uncertainErr.next, {
        type: "operator_manual_retry",
        ackDuplicateRisk: false,
      }).next,
    ).toEqual({ status: "send_uncertain", gen: 7 });
    expect(
      stepMailDelivery(uncertainErr.next, {
        type: "operator_manual_retry",
        ackDuplicateRisk: true,
      }).next,
    ).toEqual({ status: "queued" });

    const absorbingStates: readonly DeliveryJobStatus[] = [
      { status: "sent" },
      { status: "failed_terminal", reason: "complained" },
      { status: "failed_terminal", reason: "suppressed" },
    ];
    for (const st of absorbingStates) {
      expect(
        stepMailDelivery(st, { type: "operator_manual_retry", ackDuplicateRisk: true }),
      ).toEqual({ next: st, effect: { type: "none" } });
      expect(stepMailDelivery(st, { type: "staging_failed" })).toEqual({
        next: st,
        effect: { type: "none" },
      });
    }

    expect(stepMailDelivery({ status: "queued" }, { type: "staging_failed" })).toEqual({
      next: { status: "failed_terminal", reason: "staging_failed" },
      effect: { type: "none" },
    });
  });
});

describe("Tier 1 Adapter 4 — mail-inbound (RFC 3834, Chunk-1 Gate & <=20 References)", () => {
  const humanBase: InboundMailSignals = {
    autoSubmitted: "no",
    precedence: "normal",
    returnPathNull: false,
    isMultipartReport: false,
    isMailerDaemon: false,
    senderIsOwnInbox: false,
    xAutoResponseSuppress: false,
    hasListId: false,
    existingTicketClosed: true,
  };

  it("enforces RFC 3834 auto-reply suppression, self-inbox silent drop, Chunk-1 single-emission & <=20 references", () => {
    expect(isRfc3834Automated(humanBase)).toBe(false);
    const humanDisp = classifyInboundMail(humanBase);
    expect(humanDisp.disposition).toBe("deliver_human");
    expect(allowsAutoReply(humanDisp)).toBe(true);
    expect(triggersReopen(humanDisp)).toBe(true);

    const selfDisp = classifyInboundMail({ ...humanBase, senderIsOwnInbox: true });
    expect(selfDisp).toEqual({ disposition: "drop_silent" });
    expect(allowsAutoReply(selfDisp)).toBe(false);
    expect(triggersReopen(selfDisp)).toBe(false);

    fc.assert(
      fc.property(
        fc.constantFrom(...AUTO_SUBMITTED_HEADERS),
        fc.constantFrom(...PRECEDENCE_HEADERS),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        (autoSubmitted, precedence, retNull, multiRep, daemon, xSuppress, listId, closed) => {
          const sig: InboundMailSignals = {
            autoSubmitted,
            precedence,
            returnPathNull: retNull,
            isMultipartReport: multiRep,
            isMailerDaemon: daemon,
            senderIsOwnInbox: false,
            xAutoResponseSuppress: xSuppress,
            hasListId: listId,
            existingTicketClosed: closed,
          };
          const auto = isRfc3834Automated(sig);
          const disp = classifyInboundMail(sig);
          if (auto) {
            expect(disp.disposition).toBe("record_automated");
            expect(allowsAutoReply(disp)).toBe(false);
            if (closed) {
              expect(triggersReopen(disp)).toBe(false);
            }
          } else {
            expect(disp.disposition).toBe("deliver_human");
            expect(allowsAutoReply(disp)).toBe(true);
          }
        },
      ),
      fcParams(200),
    );

    for (const isNewTicket of [true, false]) {
      let state = { state: "awaiting_first_chunk" as const, isNewTicket };
      const effects: string[] = [];
      for (let k = 0; k < 10; k++) {
        const step = processInboundChunk(state);
        effects.push(step.effect);
        state = step.state as typeof state;
      }
      expect(effects[0]).toBe(
        isNewTicket ? "emit_ticket_created_and_notify" : "emit_reply_and_notify",
      );
      expect(effects.slice(1).every((e) => e === "none")).toBe(true);
    }

    fc.assert(
      fc.property(
        fc.array(
          fc.integer({ min: 1, max: 1000 }).map((n) => `<m${n}@rezolv.help>`),
          { minLength: 0, maxLength: 60 },
        ),
        (prev) => {
          const last = "<latest@rezolv.help>";
          const res = buildThreadReferences(prev, last);
          expect(res.inReplyTo).toBe(last);
          expect(res.references.length).toBeLessThanOrEqual(MAX_REFERENCES);
          expect(res.references[res.references.length - 1]).toBe(last);
          if (prev.length > 0) {
            expect(res.references[0]).toBe(prev[0]);
          }
        },
      ),
      fcParams(150),
    );
  });
});

describe("Tier 1 Adapter 5 — ssrf (RFC 6890/9637 IPv4/IPv6, Transitional, Trailing Dots & Redirects)", () => {
  it("blocks all RFC 6890/9637 non-public IPv4 & IPv6 ranges, transitional encodings, and unconditionally blocks metadata", () => {
    const blockedV4Samples: readonly Ipv4Octets[] = [
      { a: 0, b: 0, c: 0, d: 0 },
      { a: 0, b: 255, c: 255, d: 255 },
      { a: 10, b: 0, c: 0, d: 1 },
      { a: 100, b: 64, c: 0, d: 1 },
      { a: 100, b: 127, c: 255, d: 254 },
      { a: 127, b: 0, c: 0, d: 1 },
      { a: 169, b: 254, c: 169, d: 254 },
      { a: 172, b: 16, c: 0, d: 1 },
      { a: 172, b: 31, c: 255, d: 254 },
      { a: 192, b: 0, c: 0, d: 1 },
      { a: 192, b: 0, c: 2, d: 1 },
      { a: 192, b: 88, c: 99, d: 1 }, // G2-M1/M3 192.88.99.0/24 (6to4 relay anycast)
      { a: 192, b: 168, c: 1, d: 1 },
      { a: 198, b: 18, c: 0, d: 1 },
      { a: 198, b: 19, c: 255, d: 254 },
      { a: 198, b: 51, c: 100, d: 1 },
      { a: 203, b: 0, c: 113, d: 1 },
      { a: 224, b: 0, c: 0, d: 1 },
      { a: 240, b: 0, c: 0, d: 1 },
      { a: 255, b: 255, c: 255, d: 255 },
    ];
    for (const ip of blockedV4Samples) {
      expect(isNonPublicIpv4(ip)).toBe(true);
      expect(isBlockedIpv4(ip, false)).toBe(true);
      expect(checkDestination("https", { kind: "ipv4", ip }, false)).toBe("rejected");
    }

    expect(isBlockedIpv4({ a: 169, b: 254, c: 169, d: 254 }, true)).toBe(true);
    expect(
      checkDestination("http", { kind: "ipv4", ip: { a: 169, b: 254, c: 169, d: 254 } }, true),
    ).toBe("rejected");
    expect(isBlockedIpv4({ a: 127, b: 0, c: 0, d: 1 }, true)).toBe(false);
    expect(checkDestination("http", { kind: "ipv4", ip: { a: 127, b: 0, c: 0, d: 1 } }, true)).toBe(
      "allowed",
    );

    const publicV4Samples: readonly Ipv4Octets[] = [
      { a: 1, b: 1, c: 1, d: 1 },
      { a: 8, b: 8, c: 8, d: 8 },
      { a: 93, b: 184, c: 216, d: 34 },
      { a: 100, b: 63, c: 255, d: 255 },
      { a: 100, b: 128, c: 0, d: 0 },
      { a: 172, b: 15, c: 255, d: 255 },
      { a: 172, b: 32, c: 0, d: 0 },
      { a: 198, b: 20, c: 0, d: 1 },
    ];
    for (const ip of publicV4Samples) {
      expect(isNonPublicIpv4(ip)).toBe(false);
      expect(checkDestination("https", { kind: "ipv4", ip }, false)).toBe("allowed");
      expect(checkDestination("http", { kind: "ipv4", ip }, false)).toBe("rejected");
      expect(checkDestination("other", { kind: "ipv4", ip }, true)).toBe("rejected");
    }

    const blockedV6Always: readonly Ipv6Hextets[] = [
      [0, 0, 0, 0, 0, 0, 0, 0],
      [0, 0, 0, 0, 0, 0, 0x7f00, 1],
      [0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe],
      [0, 0, 0, 0, 0xffff, 0, 0xa9fe, 0xa9fe],
      [0x0064, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe],
      [0x0064, 0xff9b, 1, 0, 0, 0, 0, 1],
      [0x2002, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1],
      [0x2001, 0x0000, 0, 0, 0, 0, 0, 1],
      [0x2001, 0x0002, 0, 0, 0, 0, 0, 1], // G2-M1/M3 2001:2::/48 (Benchmarking)
      [0x2001, 0x0010, 0, 0, 0, 0, 0, 1], // G2-M1/M3 2001:10::/28 (ORCHID)
      [0x2001, 0x001f, 0xffff, 0, 0, 0, 0, 1], // G2-M1/M3 2001:10::/28 upper edge
      [0x2001, 0x0db8, 0, 0, 0, 0, 0, 1],
      [0x3fff, 0x0000, 0, 0, 0, 0, 0, 1], // G2-M1/M3 3fff::/20 (RFC 9637 Docs)
      [0x3fff, 0x0fff, 0xffff, 0, 0, 0, 0, 1], // G2-M1/M3 3fff::/20 upper edge
      [0x0100, 0, 0, 0, 0, 0, 0, 1],
      [0xfc00, 0, 0, 0, 0, 0, 0, 1],
      [0xfd12, 0x3456, 0, 0, 0, 0, 0, 1],
      [0xfe80, 0, 0, 0, 0, 0, 0, 1],
      [0xfebf, 0xffff, 0, 0, 0, 0, 0, 1],
      [0xfec0, 0, 0, 0, 0, 0, 0, 1],
      [0xff02, 0, 0, 0, 0, 0, 0, 1],
    ];
    for (const ip of blockedV6Always) {
      expect(isBlockedIpv6(ip, false)).toBe(true);
      expect(isBlockedIpv6(ip, true)).toBe(true);
    }

    const loopbackV6: Ipv6Hextets = [0, 0, 0, 0, 0, 0, 0, 1];
    expect(isBlockedIpv6(loopbackV6, false)).toBe(true);
    expect(isBlockedIpv6(loopbackV6, true)).toBe(false);

    expect(isBlockedIpv6([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111], false)).toBe(false);

    expect(ipv4FromHextets(0xa9fe, 0xa9fe)).toEqual({ a: 169, b: 254, c: 169, d: 254 });
    expect(
      checkHost(
        {
          kind: "domain",
          isLocalhostOrLocal: false,
          isCloudMetadataHost: true,
          matchesSelfHost: false,
        },
        true,
      ),
    ).toBe("rejected");
    expect(
      checkHost(
        {
          kind: "domain",
          isLocalhostOrLocal: false,
          isCloudMetadataHost: false,
          matchesSelfHost: true,
        },
        true,
      ),
    ).toBe("rejected");
  });

  it("fuzzes stripTrailingDots idempotence and classifyRedirectPath safety invariants", () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 0, maxLength: 64 }),
        fc.integer({ min: 0, max: 5 }),
        (base, dots) => {
          const withDots = `${base}${".".repeat(dots)}`;
          const once = stripTrailingDots(withDots);
          expect(stripTrailingDots(once)).toBe(once);
          expect(once.endsWith(".")).toBe(false);
        },
      ),
      fcParams(300),
    );

    fc.assert(
      fc.property(
        fc.oneof(
          fc.string({ unit: "binary", minLength: 0, maxLength: 64 }),
          fc.constantFrom(
            "/",
            "/inbox",
            "/tickets/123?a=1#top",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example",
            "/foo\r\nbar",
            "/foo\x00bar",
            "/foo\x7fbar",
            "",
          ),
        ),
        (candidate) => {
          const verdict = classifyRedirectPath(candidate);
          if (verdict === "safe") {
            expect(candidate.startsWith("/")).toBe(true);
            expect(candidate.startsWith("//")).toBe(false);
            expect(candidate.includes("\\")).toBe(false);
            for (let i = 0; i < candidate.length; i++) {
              const c = candidate.charCodeAt(i);
              expect(c >= 32 && c !== 127).toBe(true);
            }
          }
        },
      ),
      fcParams(500),
    );

    expect(classifyRedirectPath(`/${"a".repeat(2_049)}`)).toBe("unsafe");
  });
});

describe("Tier 1 Adapter 6 — privacy-graph (Merge CSAT, Erasure, DSAR, D1 Chunks & Fail-Closed Rotation)", () => {
  const sampleDb: PrivacyWorkspaceDb = {
    customers: [
      { id: "cust_src", email: "src@example.com", internalNotes: "VIP src note" },
      { id: "cust_dst", email: "dst@example.com", internalNotes: "Internal dst note" },
      { id: "cust_other", email: "other@example.com", internalNotes: null },
    ],
    identities: [
      { id: "id_1", customerId: "cust_src", addressIdx: "idx_1", isPrimary: true },
      { id: "id_2", customerId: "cust_src", addressIdx: "idx_2", isPrimary: false },
      { id: "id_3", customerId: "cust_dst", addressIdx: "idx_3", isPrimary: true },
      { id: "id_4", customerId: "cust_other", addressIdx: "idx_4", isPrimary: true },
    ],
    tickets: [
      { id: "tkt_1", customerId: "cust_src" },
      { id: "tkt_2", customerId: "cust_dst" },
    ],
    messages: [
      { id: "msg_1", ticketId: "tkt_1", isInternalNote: false, body: "hello" },
      { id: "msg_2", ticketId: "tkt_1", isInternalNote: true, body: "secret staff note" },
      { id: "msg_3", ticketId: "tkt_2", isInternalNote: false, body: "other ticket" },
    ],
    csatSurveys: [
      { id: "csat_1", ticketId: "tkt_1", customerId: "cust_src", score: 5 },
      { id: "csat_2", ticketId: "tkt_2", customerId: "cust_dst", score: 4 },
    ],
    automationRuns: [
      { id: "run_1", ticketId: "tkt_1" },
      { id: "run_2", ticketId: "tkt_2" },
    ],
    attachments: [
      { id: "att_1", messageId: "msg_1", ticketId: "tkt_1", r2ObjectKey: "org/att_1.png" },
      { id: "att_2", messageId: "msg_3", ticketId: "tkt_2", r2ObjectKey: "org/att_2.png" },
    ],
    outboundJobs: [
      { id: "job_1", signedEnvelope: "signed_reply_token_1" },
      { id: "job_2", signedEnvelope: null },
    ],
  };

  it("preserves CSAT surveys on merge, fails closed on invalid merge targets, erases tickets, strips DSAR & redacts jobs", () => {
    // G2-M6: self-merge and missing source/target fail closed with AdapterValidationError
    expect(() => planCustomerMerge(sampleDb, "cust_src", "cust_src")).toThrow(
      AdapterValidationError,
    );
    expect(() => planCustomerMerge(sampleDb, "cust_missing", "cust_dst")).toThrow(
      AdapterValidationError,
    );
    expect(() => planCustomerMerge(sampleDb, "cust_src", "cust_missing")).toThrow(
      AdapterValidationError,
    );

    const mergePlan = planCustomerMerge(sampleDb, "cust_src", "cust_dst");
    expect(mergePlan.remainingSourceRefs).toBe(0);
    expect(mergePlan.targetPrimaryIdentityCount).toBe(1);
    expect(mergePlan.db.csatSurveys).toHaveLength(sampleDb.csatSurveys.length);
    expect(mergePlan.db.csatSurveys.every((c) => c.customerId === "cust_dst")).toBe(true);
    expect(mergePlan.db.tickets.every((t) => t.customerId === "cust_dst")).toBe(true);
    expect(mergePlan.db.customers.some((c) => c.id === "cust_src")).toBe(false);

    const erasurePlan = planTicketErasure(mergePlan.db, "tkt_1");
    expect(erasurePlan.remainingTicketRefs).toBe(0);
    expect(erasurePlan.db.tickets.map((t) => t.id)).toEqual(["tkt_2"]);
    expect(erasurePlan.db.messages.map((m) => m.id)).toEqual(["msg_3"]);
    expect(erasurePlan.db.csatSurveys.map((c) => c.id)).toEqual(["csat_2"]);
    expect(erasurePlan.db.automationRuns.map((r) => r.id)).toEqual(["run_2"]);
    expect(erasurePlan.db.attachments.map((a) => a.id)).toEqual(["att_2"]);

    const dsarCust = projectDsarCustomer(sampleDb.customers[0]!);
    expect(dsarCust).toEqual({ id: "cust_src", email: "src@example.com" });
    expect("internalNotes" in dsarCust).toBe(false);

    const dsarMsgs = filterDsarMessages(sampleDb.messages);
    expect(dsarMsgs.map((m) => m.id)).toEqual(["msg_1", "msg_3"]);

    const dsarAtts = projectDsarAttachments(sampleDb.attachments);
    expect(dsarAtts).toEqual([
      { id: "att_1", messageId: "msg_1", ticketId: "tkt_1" },
      { id: "att_2", messageId: "msg_3", ticketId: "tkt_2" },
    ]);
    expect(dsarAtts.every((a) => !("r2ObjectKey" in a))).toBe(true);

    const redacted = redactOutboundJobs(sampleDb.outboundJobs);
    expect(redacted.every((j) => j.signedEnvelope === null)).toBe(true);
  });

  it("enforces lossless <= 50 D1 parameter chunking and fail-closed primary identity rotation/safe delete", () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.integer({ min: 1, max: 10_000 }).map((n) => `id_${n}`),
          {
            minLength: 0,
            maxLength: 750,
          },
        ),
        fc.integer({ min: 1, max: MAX_D1_PARAMS }),
        (items, cap) => {
          const chunks = chunkD1Params(items, cap);
          for (const chunk of chunks) {
            expect(chunk.length).toBeGreaterThan(0);
            expect(chunk.length).toBeLessThanOrEqual(cap);
          }
          expect(chunks.flat()).toEqual(items);
        },
      ),
      fcParams(100),
    );

    const big = Array.from({ length: 1_234 }, (_, i) => i + 1);
    const bigChunks = chunkD1Params(big);
    expect(bigChunks.every((c) => c.length <= 50)).toBe(true);
    expect(bigChunks.flat()).toEqual(big);

    const idents: readonly PrivacyIdentityRow[] = [
      { id: "i1", customerId: "c1", addressIdx: "a1", isPrimary: true },
      { id: "i2", customerId: "c1", addressIdx: "a2", isPrimary: false },
      { id: "i3", customerId: "c2", addressIdx: "a3", isPrimary: true },
    ];
    expect(countPrimaryIdentities(idents, "c1")).toBe(1);

    // G2-M6: rotatePrimaryIdentity fails closed if target identity does not belong to customerId
    expect(() => rotatePrimaryIdentity(idents, "c1", "i3")).toThrow(AdapterValidationError);
    expect(() => rotatePrimaryIdentity(idents, "c1", "i_nonexistent")).toThrow(
      AdapterValidationError,
    );

    const rotated = rotatePrimaryIdentity(idents, "c1", "i2");
    expect(countPrimaryIdentities(rotated, "c1")).toBe(1);
    expect(rotated.find((r) => r.id === "i2")?.isPrimary).toBe(true);
    expect(rotated.find((r) => r.id === "i1")?.isPrimary).toBe(false);
    expect(rotated.find((r) => r.id === "i3")?.isPrimary).toBe(true);

    const afterAttemptPrimary = planSafeIdentityDelete(rotated, "c1", "i2");
    expect(afterAttemptPrimary.some((r) => r.id === "i2")).toBe(true);
    const afterDeleteSecondary = planSafeIdentityDelete(rotated, "c1", "i1");
    expect(afterDeleteSecondary.some((r) => r.id === "i1")).toBe(false);
    expect(countPrimaryIdentities(afterDeleteSecondary, "c1")).toBe(1);
  });
});

describe("Tier 1 Adapter 7 — crypto-fle (Canonical Column Inventory, 6-Field AAD, Search, AI Egress & Rotation)", () => {
  const cfg: FleConfig = { primaryKeyId: "k2", activeKeys: ["k1", "k2"] };
  const baseAad: FleAadTuple = {
    version: "v1",
    keyId: "k2",
    organizationId: "org_1",
    tableName: "messages",
    rowId: "msg_42",
    columnName: "body_text",
  };

  it("derives encryption from frozen canonical inventory, proves 6-field AAD injectivity, and enforces mandatory FLE", () => {
    expect(Object.isFrozen(FLE_ENCRYPTED_COLUMNS)).toBe(true);
    expect(isFleEncryptedColumn("messages", "body_text")).toBe(true);
    expect(isFleEncryptedColumn("customers", "email")).toBe(true);
    expect(isFleEncryptedColumn("tickets", "subject")).toBe(true);
    expect(isFleEncryptedColumn("tickets", "status")).toBe(false);
    // Conditional webhook_endpoints.url fails closed to encrypted unless explicitly generic
    expect(isFleEncryptedColumn("webhook_endpoints", "url")).toBe(true);
    expect(isFleEncryptedColumn("webhook_endpoints", "url", { webhookKind: "slack" })).toBe(true);
    expect(isFleEncryptedColumn("webhook_endpoints", "url", { webhookKind: "telegram" })).toBe(
      true,
    );
    expect(isFleEncryptedColumn("webhook_endpoints", "url", { webhookKind: "generic" })).toBe(
      false,
    );

    // G2-M7: FLE cannot be disabled; activeKeys must be non-empty and include primaryKeyId
    expect(() =>
      checkFleWrite(
        { enabled: false, primaryKeyId: "k2", activeKeys: ["k2"] } as unknown as FleConfig,
        { kind: "public_metadata" },
        { sink: "log" },
      ),
    ).toThrow(AdapterValidationError);
    expect(() =>
      checkFleWrite(
        { primaryKeyId: "k2", activeKeys: ["k1"] },
        { kind: "public_metadata" },
        { sink: "log" },
      ),
    ).toThrow(AdapterValidationError);

    expect(aadEquals(baseAad, { ...baseAad })).toBe(true);

    const d1EncryptedSink = {
      sink: "d1_row" as const,
      expectedVersion: baseAad.version,
      organizationId: baseAad.organizationId,
      tableName: baseAad.tableName,
      rowId: baseAad.rowId,
      columnName: baseAad.columnName,
    };

    expect(
      checkFleWrite(cfg, { kind: "ciphertext", keyId: "k2", aad: baseAad }, d1EncryptedSink),
    ).toBe("permit");

    // Non-encrypted column (tickets.status) allows public_metadata; rejects ciphertext
    expect(
      checkFleWrite(
        cfg,
        { kind: "public_metadata" },
        {
          sink: "d1_row",
          expectedVersion: "v1",
          organizationId: "org_1",
          tableName: "tickets",
          rowId: "tkt_1",
          columnName: "status",
        },
      ),
    ).toBe("permit");

    const mutations: readonly FleAadTuple[] = [
      { ...baseAad, version: "v2" },
      { ...baseAad, keyId: "k1" },
      { ...baseAad, organizationId: "org_2" },
      { ...baseAad, tableName: "tickets" },
      { ...baseAad, rowId: "msg_99" },
      { ...baseAad, columnName: "body_html" },
    ];
    for (const mutated of mutations) {
      expect(aadEquals(baseAad, mutated)).toBe(false);
      expect(
        checkFleWrite(cfg, { kind: "ciphertext", keyId: "k2", aad: mutated }, d1EncryptedSink),
      ).toBe("reject");
    }

    for (const visibility of FLE_MSG_VISIBILITIES) {
      expect(checkFleWrite(cfg, { kind: "plaintext_sensitive", visibility }, d1EncryptedSink)).toBe(
        "reject",
      );
      expect(
        checkFleWrite(
          cfg,
          { kind: "plaintext_sensitive", visibility },
          {
            sink: "backup",
            expectedVersion: "v1",
            organizationId: "org_1",
            tableName: "messages",
            rowId: "msg_42",
            columnName: "body_text",
          },
        ),
      ).toBe("reject");
    }
  });

  it("enforces search modes, cross-tenant token isolation, AI egress consent + internal note block, rotation monotonicity & log sink", () => {
    for (const mode of FLE_SEARCH_MODES) {
      for (const blindKind of FLE_BLIND_KINDS) {
        expect(
          checkFleWrite(
            cfg,
            { kind: "blind_token", organizationId: "org_other", blindKind },
            { sink: "search_index", organizationId: "org_1", mode },
          ),
        ).toBe("reject");
      }
    }
    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "external_message" },
        { sink: "search_index", organizationId: "org_1", mode: "blind_tokens" },
      ),
    ).toBe("reject");
    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "external_message" },
        { sink: "search_index", organizationId: "org_1", mode: "metadata_only" },
      ),
    ).toBe("reject");
    expect(
      checkFleWrite(
        cfg,
        { kind: "blind_token", organizationId: "org_1", blindKind: "search_word_token" },
        { sink: "search_index", organizationId: "org_1", mode: "metadata_only" },
      ),
    ).toBe("reject");
    expect(
      checkFleWrite(
        cfg,
        { kind: "blind_token", organizationId: "org_1", blindKind: "email_exact_idx" },
        { sink: "search_index", organizationId: "org_1", mode: "metadata_only" },
      ),
    ).toBe("permit");
    expect(
      checkFleWrite(
        cfg,
        { kind: "blind_token", organizationId: "org_1", blindKind: "search_word_token" },
        { sink: "search_index", organizationId: "org_1", mode: "blind_tokens" },
      ),
    ).toBe("permit");
    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "external_message" },
        { sink: "search_index", organizationId: "org_1", mode: "plaintext_fts" },
      ),
    ).toBe("permit");

    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "external_message" },
        { sink: "ai_prompt", aiConsent: false },
      ),
    ).toBe("reject");
    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "external_message" },
        { sink: "ai_prompt", aiConsent: true },
      ),
    ).toBe("permit");
    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "internal_note" },
        { sink: "ai_prompt", aiConsent: true },
      ),
    ).toBe("reject");

    const k1Aad: FleAadTuple = { ...baseAad, keyId: "k1" };
    expect(
      checkFleWrite(
        cfg,
        { kind: "ciphertext", keyId: "k1", aad: k1Aad },
        {
          sink: "d1_row",
          expectedVersion: "v1",
          organizationId: "org_1",
          tableName: "messages",
          rowId: "msg_42",
          columnName: "body_text",
        },
      ),
    ).toBe("reject");
    expect(
      checkFleWrite(
        cfg,
        { kind: "ciphertext", keyId: "k1", aad: k1Aad },
        {
          sink: "backup",
          expectedVersion: "v1",
          organizationId: "org_1",
          tableName: "messages",
          rowId: "msg_42",
          columnName: "body_text",
        },
      ),
    ).toBe("permit");
    expect(canDecryptWithKeyring(cfg, "k1")).toBe("permit");
    expect(canDecryptWithKeyring(cfg, "k2")).toBe("permit");
    expect(canDecryptWithKeyring(cfg, "k_retired")).toBe("reject");
    expect(isKeyInRing(["k1", "k2"], "k1")).toBe(true);
    expect(isKeyInRing(["k1", "k2"], "k3")).toBe(false);

    expect(checkFleWrite(cfg, { kind: "public_metadata" }, { sink: "log" })).toBe("permit");
    expect(
      checkFleWrite(
        cfg,
        { kind: "plaintext_sensitive", visibility: "external_message" },
        { sink: "log" },
      ),
    ).toBe("reject");
    expect(
      checkFleWrite(cfg, { kind: "ciphertext", keyId: "k2", aad: baseAad }, { sink: "log" }),
    ).toBe("reject");
    expect(
      checkFleWrite(
        cfg,
        { kind: "blind_token", organizationId: "org_1", blindKind: "email_exact_idx" },
        { sink: "log" },
      ),
    ).toBe("reject");
  });
});

describe("Adversarial Fail-Closed Zod & Marshal Boundary Tests (AdapterValidationError)", () => {
  it("rejects numeric overflow, NaN, Infinity, floats, and negative values", () => {
    expect(() => assertU32(-1)).toThrow(AdapterValidationError);
    expect(() => assertU32(U32_MAX + 1)).toThrow(AdapterValidationError);
    expect(() => assertU32(Number.NaN)).toThrow(AdapterValidationError);
    expect(() => assertU32(Number.POSITIVE_INFINITY)).toThrow(AdapterValidationError);
    expect(() => assertU32(1.5)).toThrow(AdapterValidationError);

    expect(() => assertNat(-1)).toThrow(AdapterValidationError);
    expect(() => assertNat(BEND_NAT_MAX + 1)).toThrow(AdapterValidationError);
    expect(() => assertNat(Number.NaN)).toThrow(AdapterValidationError);

    expect(() => claimSingleUseToken({ state: "unused", expiresAt: U32_MAX + 1 }, 10)).toThrow(
      AdapterValidationError,
    );
    expect(() => claimSingleUseToken({ state: "unused", expiresAt: 100 }, -5)).toThrow(
      AdapterValidationError,
    );
    expect(() => claimSingleUseToken({ state: "unused", expiresAt: 100 }, Number.NaN)).toThrow(
      AdapterValidationError,
    );

    expect(() => isBlockedIpv4({ a: 256, b: 0, c: 0, d: 1 }, false)).toThrow(
      AdapterValidationError,
    );
    expect(() => isBlockedIpv4({ a: -1, b: 0, c: 0, d: 1 }, false)).toThrow(AdapterValidationError);
    expect(() => isBlockedIpv6([65_536, 0, 0, 0, 0, 0, 0, 1], false)).toThrow(
      AdapterValidationError,
    );
    expect(() => isBlockedIpv6([0, 0, 0] as unknown as Ipv6Hextets, false)).toThrow(
      AdapterValidationError,
    );

    expect(() => isScheduleOpen({ dayMask: 128, openStartMin: 0, openEndMin: 60 }, 0)).toThrow(
      AdapterValidationError,
    );
    expect(() => isScheduleOpen({ dayMask: 1, openStartMin: 0, openEndMin: 1441 }, 0)).toThrow(
      AdapterValidationError,
    );
    expect(() =>
      addBusinessMinutes({ dayMask: 0, openStartMin: 540, openEndMin: 1020 }, 0, 30),
    ).toThrow(AdapterValidationError);
    expect(() =>
      addBusinessMinutesFast({ dayMask: 127, openStartMin: 0, openEndMin: 1440 }, 0, -1),
    ).toThrow(AdapterValidationError);
  });

  it("rejects oversized arrays, oversized strings, invalid enums, extra strict fields & canonicalizer bounds", () => {
    const tooManyInboxes = Array.from({ length: MAX_INBOX_IDS + 1 }, (_, i) => `inb_${i}`);
    expect(() => isInboxAllowed({ kind: "restricted", inboxIds: tooManyInboxes }, "inb_0")).toThrow(
      AdapterValidationError,
    );

    const tooManyRules = Array.from({ length: MAX_RULES + 1 }, (_, i) => `r_${i}`);
    expect(() => filterUnexecutedRules(tooManyRules, [], "ev_1")).toThrow(AdapterValidationError);
    const tooManyRuns = Array.from({ length: MAX_RULE_RUNS + 1 }, (_, i) => ({
      eventKey: "ev",
      ruleId: `r_${i}`,
    }));
    expect(() => isRuleExecuted(tooManyRuns, "ev", "r_0")).toThrow(AdapterValidationError);

    const tooManyRefs = Array.from({ length: 501 }, (_, i) => `<m${i}@rezolv.help>`);
    expect(() => buildThreadReferences(tooManyRefs, "<last@rezolv.help>")).toThrow(
      AdapterValidationError,
    );

    const tooManyKeys = Array.from({ length: MAX_ACTIVE_KEYS + 1 }, (_, i) => `k_${i}`);
    expect(() => isKeyInRing(tooManyKeys, "k_0")).toThrow(AdapterValidationError);

    const tooManyJobs = Array.from({ length: MAX_PRIVACY_ROWS + 1 }, (_, i) => ({
      id: `j_${i}`,
      signedEnvelope: null,
    }));
    expect(() => redactOutboundJobs(tooManyJobs)).toThrow(AdapterValidationError);
    expect(() => chunkD1Params(new Array<number>(MAX_D1_CHUNK_INPUT + 1).fill(1))).toThrow(
      AdapterValidationError,
    );
    expect(() => chunkD1Params(["a"], 0)).toThrow(AdapterValidationError);
    expect(() => chunkD1Params(["a"], MAX_D1_PARAMS + 1)).toThrow(AdapterValidationError);
    expect(() => chunkD1Params([Number.NaN])).toThrow(AdapterValidationError);

    expect(() => stripTrailingDots("a".repeat(MAX_HOSTNAME_LENGTH + 1))).toThrow(
      AdapterValidationError,
    );

    expect(() => canManageMember("superadmin" as unknown as AuthzRole, "agent")).toThrow(
      AdapterValidationError,
    );
    expect(() =>
      authorize({ authMethod: "session", organizationId: "", liveRole: "owner" }, "ticket_read", {
        organizationId: "org_1",
        inboxId: "inb_1",
        isInternalNote: false,
      }),
    ).toThrow(AdapterValidationError);
    expect(() =>
      stepMailDelivery({ status: "queued", extra: 1 } as unknown as DeliveryJobStatus, {
        type: "staging_failed",
      }),
    ).toThrow(AdapterValidationError);
    expect(() =>
      classifyInboundMail({
        autoSubmitted: "bogus" as unknown as InboundMailSignals["autoSubmitted"],
        precedence: "normal",
        returnPathNull: false,
        isMultipartReport: false,
        isMailerDaemon: false,
        senderIsOwnInbox: false,
        xAutoResponseSuppress: false,
        hasListId: false,
        existingTicketClosed: false,
      }),
    ).toThrow(AdapterValidationError);

    expect(() => toBendList([1, 2, 3], 2)).toThrow(AdapterValidationError);
    expect(() => fromBendList(toBendList([1, 2, 3]), 2)).toThrow(AdapterValidationError);
    const canon = new IdCanonicalizer(2);
    expect(canon.intern("a")).toBe(1);
    expect(canon.intern("a")).toBe(1);
    expect(canon.intern("b")).toBe(2);
    expect(() => canon.intern("c")).toThrow(AdapterValidationError);
    expect(() => canon.requireResolve(99)).toThrow(AdapterValidationError);
  });
});
