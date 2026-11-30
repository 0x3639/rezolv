# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 3: Outbound Mail Delivery & Generation-Fenced Idempotency State Machine (Tier 1)
import Base
import ../Prelude.bend as P

type ProviderIdempotency is Data:
  ProviderIdempotent{}
  ProviderNonIdempotent{}

type TerminalReason is Data:
  ReasonStagingFailed{}
  ReasonSuppressed{}
  ReasonComplained{}
  ReasonPermanentProviderError{}
  ReasonMaxRetriesExhausted{}

type JobStatus is Data:
  Queued{}
  Leased{gen: U32, send_attempted: Bool}
  SendUncertain{gen: U32}
  RetryWait{attempts: U32}
  Sent{}
  FailedTerminal{reason: TerminalReason}

type OutboundEffect is Data:
  NoEffect{}
  DispatchToProvider{gen: U32}
  ClaimCsatAndDispatch{gen: U32}
  AlertOperatorUncertain{gen: U32}

type StepResult is Data:
  StepOut{next: JobStatus, effect: OutboundEffect}

type DeliveryEvent is Data:
  EvAcquireAndPrecheck{
    req_gen: U32,
    is_complained: Bool,
    is_suppressed: Bool,
    wants_csat: Bool
  }
  EvMarkSendAttempted{req_gen: U32}
  EvProviderAck{req_gen: U32}
  EvProviderPreSendThrottle{req_gen: U32, retries_left: Bool}
  EvProviderTransientErr{req_gen: U32, provider: ProviderIdempotency, retries_left: Bool}
  EvProviderPermanentErr{req_gen: U32}
  EvLeaseExpired{provider: ProviderIdempotency, retries_left: Bool}
  EvStagingFailed{}
  EvOperatorManualRetry{ack_duplicate_risk: Bool}

def step_next(res: StepResult) -> JobStatus:
  match res:
    case StepOut{next, _}:
      next

def step_effect(res: StepResult) -> OutboundEffect:
  match res:
    case StepOut{_, eff}:
      eff

def choose_dispatch_effect(wants_csat: Bool, req_gen: U32) -> OutboundEffect:
  match wants_csat:
    case True{}:
      ClaimCsatAndDispatch{req_gen}
    case False{}:
      DispatchToProvider{req_gen}

def dispatch_on_precheck(
  complained: Bool,
  suppressed: Bool,
  +req_gen: U32,
  wants_csat: Bool
) -> StepResult:
  match complained:
    case True{}:
      StepOut{FailedTerminal{ReasonComplained{}}, NoEffect{}}
    case False{}:
      match suppressed:
        case True{}:
          StepOut{FailedTerminal{ReasonSuppressed{}}, NoEffect{}}
        case False{}:
          StepOut{Leased{req_gen, False{}}, choose_dispatch_effect(wants_csat, req_gen)}

def retry_or_exhaust(retries_left: Bool) -> StepResult:
  match retries_left:
    case True{}:
      StepOut{RetryWait{1}, NoEffect{}}
    case False{}:
      StepOut{FailedTerminal{ReasonMaxRetriesExhausted{}}, NoEffect{}}

def handle_uncertain_or_retry(
  attempted: Bool,
  provider: ProviderIdempotency,
  +gen: U32,
  retries_left: Bool
) -> StepResult:
  match attempted:
    case True{}:
      match provider:
        case ProviderNonIdempotent{}:
          StepOut{SendUncertain{gen}, AlertOperatorUncertain{gen}}
        case ProviderIdempotent{}:
          retry_or_exhaust(retries_left)
    case False{}:
      retry_or_exhaust(retries_left)

def fence_guard(same_gen: Bool, on_match: StepResult, unchanged: JobStatus) -> StepResult:
  match same_gen:
    case True{}:
      on_match
    case False{}:
      StepOut{unchanged, NoEffect{}}

def retry_uncertain_if_acked(ack: Bool, gen: U32) -> StepResult:
  match ack:
    case True{}:
      StepOut{Queued{}, NoEffect{}}
    case False{}:
      StepOut{SendUncertain{gen}, NoEffect{}}

def staging_fail_leased(attempted: Bool, gen: U32) -> StepResult:
  match attempted:
    case False{}:
      StepOut{FailedTerminal{ReasonStagingFailed{}}, NoEffect{}}
    case True{}:
      StepOut{Leased{gen, True{}}, NoEffect{}}

def step_delivery(st: JobStatus, ev: DeliveryEvent) -> StepResult:
  match st:
    # Sent{} is unconditionally absorbing for every DeliveryEvent
    case Sent{}:
      StepOut{Sent{}, NoEffect{}}
    case FailedTerminal{r}:
      match r:
        # Spam complaints and suppressions are absorbing — NEVER retried or overwritten
        case ReasonComplained{}:
          StepOut{FailedTerminal{ReasonComplained{}}, NoEffect{}}
        case ReasonSuppressed{}:
          StepOut{FailedTerminal{ReasonSuppressed{}}, NoEffect{}}
        case ReasonStagingFailed{}:
          match ev:
            case EvOperatorManualRetry{_}:
              StepOut{Queued{}, NoEffect{}}
            case _:
              StepOut{FailedTerminal{ReasonStagingFailed{}}, NoEffect{}}
        case ReasonPermanentProviderError{}:
          match ev:
            case EvOperatorManualRetry{_}:
              StepOut{Queued{}, NoEffect{}}
            case _:
              StepOut{FailedTerminal{ReasonPermanentProviderError{}}, NoEffect{}}
        case ReasonMaxRetriesExhausted{}:
          match ev:
            case EvOperatorManualRetry{_}:
              StepOut{Queued{}, NoEffect{}}
            case _:
              StepOut{FailedTerminal{ReasonMaxRetriesExhausted{}}, NoEffect{}}
    case Queued{}:
      match ev:
        case EvStagingFailed{}:
          StepOut{FailedTerminal{ReasonStagingFailed{}}, NoEffect{}}
        case EvAcquireAndPrecheck{req_gen, is_complained, is_suppressed, wants_csat}:
          dispatch_on_precheck(is_complained, is_suppressed, req_gen, wants_csat)
        case _:
          StepOut{Queued{}, NoEffect{}}
    case RetryWait{n}:
      match ev:
        case EvStagingFailed{}:
          StepOut{FailedTerminal{ReasonStagingFailed{}}, NoEffect{}}
        case EvAcquireAndPrecheck{req_gen, is_complained, is_suppressed, wants_csat}:
          dispatch_on_precheck(is_complained, is_suppressed, req_gen, wants_csat)
        case _:
          StepOut{RetryWait{n}, NoEffect{}}
    case SendUncertain{g}:
      match ev:
        case EvOperatorManualRetry{ack_duplicate_risk}:
          retry_uncertain_if_acked(ack_duplicate_risk, g)
        # SendUncertain strictly absorbs EvStagingFailed{} (closes 2-step duplicate-risk bypass)
        case _:
          StepOut{SendUncertain{g}, NoEffect{}}
    case Leased{+g, +a}:
      match ev:
        case EvStagingFailed{}:
          # Only pre-attempt leases may enter ReasonStagingFailed{}; send_attempted==True{} absorbs it
          staging_fail_leased(a, g)
        case EvMarkSendAttempted{req_gen}:
          fence_guard(P.u32_eq(g, req_gen), StepOut{Leased{g, True{}}, NoEffect{}}, Leased{g, a})
        case EvProviderAck{req_gen}:
          fence_guard(P.u32_eq(g, req_gen), StepOut{Sent{}, NoEffect{}}, Leased{g, a})
        case EvProviderPreSendThrottle{req_gen, retries_left}:
          fence_guard(P.u32_eq(g, req_gen), retry_or_exhaust(retries_left), Leased{g, a})
        case EvProviderTransientErr{req_gen, provider, retries_left}:
          fence_guard(
            P.u32_eq(g, req_gen),
            handle_uncertain_or_retry(a, provider, g, retries_left),
            Leased{g, a}
          )
        case EvProviderPermanentErr{req_gen}:
          fence_guard(
            P.u32_eq(g, req_gen),
            StepOut{FailedTerminal{ReasonPermanentProviderError{}}, NoEffect{}},
            Leased{g, a}
          )
        case EvLeaseExpired{provider, retries_left}:
          handle_uncertain_or_retry(a, provider, g, retries_left)
        case EvAcquireAndPrecheck{_, _, _, _}:
          StepOut{Leased{g, a}, NoEffect{}}
        case EvOperatorManualRetry{_}:
          StepOut{Leased{g, a}, NoEffect{}}
