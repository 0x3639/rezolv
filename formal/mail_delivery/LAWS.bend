# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 3 Laws: Outbound Mail Delivery & Idempotency Fencing
import Base
import ./MailDelivery.bend as M

# Law 1: Monotonic generation fencing rejects stale worker events on Leased{g, a}
law generation_fencing_mark_attempted:
  for g: U32
  for a: Bool
  for req_gen: U32
  for stale: {U32.is_eq(g, req_gen) == False{} : Bool}
  {M.step_delivery(M.Leased{g, a}, M.EvMarkSendAttempted{req_gen})
    == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult}

law generation_fencing_provider_ack:
  for g: U32
  for a: Bool
  for req_gen: U32
  for stale: {U32.is_eq(g, req_gen) == False{} : Bool}
  {M.step_delivery(M.Leased{g, a}, M.EvProviderAck{req_gen})
    == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult}

law generation_fencing_transient_err:
  for g: U32
  for a: Bool
  for req_gen: U32
  for provider: M.ProviderIdempotency
  for retries_left: Bool
  for stale: {U32.is_eq(g, req_gen) == False{} : Bool}
  {M.step_delivery(M.Leased{g, a}, M.EvProviderTransientErr{req_gen, provider, retries_left})
    == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult}

law generation_fencing_permanent_err:
  for g: U32
  for a: Bool
  for req_gen: U32
  for stale: {U32.is_eq(g, req_gen) == False{} : Bool}
  {M.step_delivery(M.Leased{g, a}, M.EvProviderPermanentErr{req_gen})
    == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult}

# Law 2: Non-idempotent provider after send_attempted -> SendUncertain (NEVER auto-retried)
law non_idempotent_lease_expired_uncertain:
  for g: U32
  for retries_left: Bool
  {M.step_delivery(M.Leased{g, True{}}, M.EvLeaseExpired{M.ProviderNonIdempotent{}, retries_left})
    == M.StepOut{M.SendUncertain{g}, M.AlertOperatorUncertain{g}} : M.StepResult}

law non_idempotent_transient_err_uncertain:
  for g: U32
  for req_gen: U32
  for retries_left: Bool
  for same_gen: {U32.is_eq(g, req_gen) == True{} : Bool}
  {M.step_delivery(M.Leased{g, True{}}, M.EvProviderTransientErr{req_gen, M.ProviderNonIdempotent{}, retries_left})
    == M.StepOut{M.SendUncertain{g}, M.AlertOperatorUncertain{g}} : M.StepResult}

law send_uncertain_never_auto_acquired:
  for g: U32
  for req_gen: U32
  for c: Bool
  for s: Bool
  for w: Bool
  {M.step_delivery(M.SendUncertain{g}, M.EvAcquireAndPrecheck{req_gen, c, s, w})
    == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

# Law 3: Manual retry of SendUncertain requires explicit ack_duplicate_risk == True{}
law uncertain_manual_retry_requires_explicit_ack:
  for g: U32
  {M.step_delivery(M.SendUncertain{g}, M.EvOperatorManualRetry{False{}})
    == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

# Law 4: Complaints and suppressions are absorbing and block pre-send dispatch & CSAT claim
law complained_is_absorbing:
  for ev: M.DeliveryEvent
  {M.step_delivery(M.FailedTerminal{M.ReasonComplained{}}, ev)
    == M.StepOut{M.FailedTerminal{M.ReasonComplained{}}, M.NoEffect{}} : M.StepResult}

law suppressed_is_absorbing:
  for ev: M.DeliveryEvent
  {M.step_delivery(M.FailedTerminal{M.ReasonSuppressed{}}, ev)
    == M.StepOut{M.FailedTerminal{M.ReasonSuppressed{}}, M.NoEffect{}} : M.StepResult}

law precheck_blocks_complained_recipient:
  for st: M.JobStatus
  for req_gen: U32
  for suppressed: Bool
  for wants_csat: Bool
  {M.step_effect(M.step_delivery(st, M.EvAcquireAndPrecheck{req_gen, True{}, suppressed, wants_csat}))
    == M.NoEffect{} : M.OutboundEffect}

law precheck_blocks_suppressed_recipient:
  for st: M.JobStatus
  for req_gen: U32
  for complained: Bool
  for wants_csat: Bool
  {M.step_effect(M.step_delivery(st, M.EvAcquireAndPrecheck{req_gen, complained, True{}, wants_csat}))
    == M.NoEffect{} : M.OutboundEffect}

# Law 5: Proven pre-send throttle clears uncertainty cleanly into RetryWait
law pre_send_throttle_clears_uncertainty:
  for g: U32
  for req_gen: U32
  for same_gen: {U32.is_eq(g, req_gen) == True{} : Bool}
  {M.step_delivery(M.Leased{g, True{}}, M.EvProviderPreSendThrottle{req_gen, True{}})
    == M.StepOut{M.RetryWait{1}, M.NoEffect{}} : M.StepResult}

# Law 6: Sent{} is unconditionally absorbing
law sent_is_absorbing:
  for ev: M.DeliveryEvent
  {M.step_delivery(M.Sent{}, ev) == M.StepOut{M.Sent{}, M.NoEffect{}} : M.StepResult}

law generation_fencing_pre_send_throttle:
  for g: U32
  for a: Bool
  for req_gen: U32
  for retries_left: Bool
  for stale: {U32.is_eq(g, req_gen) == False{} : Bool}
  {M.step_delivery(M.Leased{g, a}, M.EvProviderPreSendThrottle{req_gen, retries_left})
    == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult}

# Law 7: Explicit staging failure records ReasonStagingFailed{} ONLY pre-attempt;
# Leased{send_attempted=True} and SendUncertain absorb EvStagingFailed{} (G2-M2)
law staging_failure_sets_terminal_reason_queued:
  {M.step_delivery(M.Queued{}, M.EvStagingFailed{})
    == M.StepOut{M.FailedTerminal{M.ReasonStagingFailed{}}, M.NoEffect{}} : M.StepResult}

law staging_failure_sets_terminal_reason_leased_pre_attempt:
  for g: U32
  {M.step_delivery(M.Leased{g, False{}}, M.EvStagingFailed{})
    == M.StepOut{M.FailedTerminal{M.ReasonStagingFailed{}}, M.NoEffect{}} : M.StepResult}

law leased_attempted_absorbs_staging_failed:
  for g: U32
  {M.step_delivery(M.Leased{g, True{}}, M.EvStagingFailed{})
    == M.StepOut{M.Leased{g, True{}}, M.NoEffect{}} : M.StepResult}

law send_uncertain_absorbs_staging_failed:
  for g: U32
  {M.step_delivery(M.SendUncertain{g}, M.EvStagingFailed{})
    == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

law send_uncertain_two_step_staging_retry_blocked:
  for g: U32
  {M.step_delivery(
    M.step_next(M.step_delivery(M.SendUncertain{g}, M.EvStagingFailed{})),
    M.EvOperatorManualRetry{False{}}
  ) == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

# Law 8: SendUncertain absorbs lease expiry, permanent err, and transient err; Leased ignores manual retry
law send_uncertain_absorbs_lease_expired:
  for g: U32
  for provider: M.ProviderIdempotency
  for retries_left: Bool
  {M.step_delivery(M.SendUncertain{g}, M.EvLeaseExpired{provider, retries_left})
    == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

law send_uncertain_absorbs_provider_permanent_err:
  for g: U32
  for req_gen: U32
  {M.step_delivery(M.SendUncertain{g}, M.EvProviderPermanentErr{req_gen})
    == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

law send_uncertain_absorbs_provider_transient_err:
  for g: U32
  for req_gen: U32
  for provider: M.ProviderIdempotency
  for retries_left: Bool
  {M.step_delivery(M.SendUncertain{g}, M.EvProviderTransientErr{req_gen, provider, retries_left})
    == M.StepOut{M.SendUncertain{g}, M.NoEffect{}} : M.StepResult}

law leased_ignores_operator_manual_retry:
  for g: U32
  for a: Bool
  for ack: Bool
  {M.step_delivery(M.Leased{g, a}, M.EvOperatorManualRetry{ack})
    == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult}
