# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 3 Proofs
import Base
import ../Prelude.bend as P
import ./MailDelivery.bend as M
import ./LAWS.bend as L

def L.generation_fencing_mark_attempted(g, a, req_gen, stale):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), False{}, stale) : {
    M.fence_guard(_, M.StepOut{M.Leased{g, True{}}, M.NoEffect{}}, M.Leased{g, a})
      == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult
  }
  {==}

def L.generation_fencing_provider_ack(g, a, req_gen, stale):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), False{}, stale) : {
    M.fence_guard(_, M.StepOut{M.Sent{}, M.NoEffect{}}, M.Leased{g, a})
      == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult
  }
  {==}

def L.generation_fencing_transient_err(g, a, req_gen, provider, retries_left, stale):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), False{}, stale) : {
    M.fence_guard(_, M.handle_uncertain_or_retry(a, provider, g, retries_left), M.Leased{g, a})
      == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult
  }
  {==}

def L.generation_fencing_permanent_err(g, a, req_gen, stale):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), False{}, stale) : {
    M.fence_guard(_, M.StepOut{M.FailedTerminal{M.ReasonPermanentProviderError{}}, M.NoEffect{}}, M.Leased{g, a})
      == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult
  }
  {==}

def L.non_idempotent_lease_expired_uncertain(g, retries_left):
  {==}

def L.non_idempotent_transient_err_uncertain(g, req_gen, retries_left, same_gen):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), True{}, same_gen) : {
    M.fence_guard(_, M.StepOut{M.SendUncertain{g}, M.AlertOperatorUncertain{g}}, M.Leased{g, True{}})
      == M.StepOut{M.SendUncertain{g}, M.AlertOperatorUncertain{g}} : M.StepResult
  }
  {==}

def L.send_uncertain_never_auto_acquired(g, req_gen, c, s, w):
  {==}

def L.uncertain_manual_retry_requires_explicit_ack(g):
  {==}

def L.complained_is_absorbing(ev):
  {==}

def L.suppressed_is_absorbing(ev):
  {==}

def L.precheck_blocks_complained_recipient(st, req_gen, suppressed, wants_csat):
  match st:
    case M.Sent{}:
      {==}
    case M.FailedTerminal{r}:
      match r:
        case M.ReasonComplained{}:
          {==}
        case M.ReasonSuppressed{}:
          {==}
        case M.ReasonStagingFailed{}:
          {==}
        case M.ReasonPermanentProviderError{}:
          {==}
        case M.ReasonMaxRetriesExhausted{}:
          {==}
    case M.Queued{}:
      {==}
    case M.RetryWait{_}:
      {==}
    case M.SendUncertain{_}:
      {==}
    case M.Leased{_, _}:
      {==}

def L.precheck_blocks_suppressed_recipient(st, req_gen, complained, wants_csat):
  match st:
    case M.Sent{}:
      {==}
    case M.FailedTerminal{r}:
      match r:
        case M.ReasonComplained{}:
          {==}
        case M.ReasonSuppressed{}:
          {==}
        case M.ReasonStagingFailed{}:
          {==}
        case M.ReasonPermanentProviderError{}:
          {==}
        case M.ReasonMaxRetriesExhausted{}:
          {==}
    case M.Queued{}:
      match complained:
        case True{}:
          {==}
        case False{}:
          {==}
    case M.RetryWait{_}:
      match complained:
        case True{}:
          {==}
        case False{}:
          {==}
    case M.SendUncertain{_}:
      {==}
    case M.Leased{_, _}:
      {==}

def L.pre_send_throttle_clears_uncertainty(g, req_gen, same_gen):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), True{}, same_gen) : {
    M.fence_guard(_, M.StepOut{M.RetryWait{1}, M.NoEffect{}}, M.Leased{g, True{}})
      == M.StepOut{M.RetryWait{1}, M.NoEffect{}} : M.StepResult
  }
  {==}

def L.sent_is_absorbing(ev):
  {==}

def L.generation_fencing_pre_send_throttle(g, a, req_gen, retries_left, stale):
  %Equal.sym(Bool, P.u32_eq(g, req_gen), False{}, stale) : {
    M.fence_guard(_, M.retry_or_exhaust(retries_left), M.Leased{g, a})
      == M.StepOut{M.Leased{g, a}, M.NoEffect{}} : M.StepResult
  }
  {==}

def L.staging_failure_sets_terminal_reason_queued():
  {==}

def L.staging_failure_sets_terminal_reason_leased_pre_attempt(g):
  {==}

def L.leased_attempted_absorbs_staging_failed(g):
  {==}

def L.send_uncertain_absorbs_staging_failed(g):
  {==}

def L.send_uncertain_two_step_staging_retry_blocked(g):
  {==}

def L.send_uncertain_absorbs_lease_expired(g, provider, retries_left):
  {==}

def L.send_uncertain_absorbs_provider_permanent_err(g, req_gen):
  {==}

def L.send_uncertain_absorbs_provider_transient_err(g, req_gen, provider, retries_left):
  {==}

def L.leased_ignores_operator_manual_retry(g, a, ack):
  {==}
