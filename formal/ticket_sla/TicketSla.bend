# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 2: Ticket Lifecycle, Snooze/SLA State Machine, Business-Hours Math,
# Automation Dedup & Queue/Count Parity (Tier 1)
import Base
import ../Prelude.bend as P

# --- Core Ticket & SLA Types ---

type TicketStatus is Data:
  Open{}
  Pending{}
  WaitingCustomer{}
  Resolved{}
  Closed{}

type MsgKind is Data:
  CustomerMsg{}
  AgentPublicReply{}
  InternalNote{}

type SlaEval is Data:
  SlaOk{}
  FirstResponseBreached{}
  ResolutionBreached{}
  BothBreached{}

type TicketState is Data:
  TState{
    status: TicketStatus,
    snoozed_until: +Maybe<U32>,
    first_response_at: +Maybe<U32>,
    resolved_at: +Maybe<U32>,
    first_response_due_at: +Maybe<U32>,
    resolution_due_at: +Maybe<U32>,
    breach_notified: Bool
  }

type TicketEvent is Data:
  OnMessage{kind: MsgKind, now: U32}
  OnSnooze{wake_at: U32}
  OnWakeTick{now: U32}
  OnResolve{now: U32}
  OnClose{now: U32}
  OnReopen{}
  OnTargetsRefreshed{new_frt_due: +Maybe<U32>, new_res_due: +Maybe<U32>}

type WeekSchedule is Data:
  Sched{day_mask: U32, open_start_min: U32, open_end_min: U32}

# --- M7 Types: Snooze Clock-Pause, Automation Dedup, Queue/Count Parity ---

type SlaClock is Data:
  Clock{snooze_started_at: +Maybe<Nat>, snoozed_total_min: Nat}

type RuleRunRecord is Data:
  RunKey{event_key: U32, rule_id: U32}

type QueueKind is Data:
  QOpen{}
  QPending{}
  QUnassigned{}
  QMine{}
  QOverdue{}
  QDueSoon{}

type QueueTicketView is Data:
  QTicket{
    status: TicketStatus,
    is_snoozed: Bool,
    assignee_id: +Maybe<U32>,
    inbox_allowed: Bool,
    sla_overdue: Bool,
    sla_due_soon: Bool
  }

# --- Ticket State Helpers & Projections ---

def ticket_status(st: TicketState) -> TicketStatus:
  match st:
    case TState{status, _, _, _, _, _, _}:
      status

def ticket_snoozed_until(st: TicketState) -> +Maybe<U32>:
  match st:
    case TState{_, snoozed, _, _, _, _, _}:
      snoozed

def ticket_first_response_at(st: TicketState) -> +Maybe<U32>:
  match st:
    case TState{_, _, frt, _, _, _, _}:
      frt

def ticket_resolved_at(st: TicketState) -> +Maybe<U32>:
  match st:
    case TState{_, _, _, res, _, _, _}:
      res

def ticket_breach_notified(st: TicketState) -> Bool:
  match st:
    case TState{_, _, _, _, _, _, notified}:
      notified

def preserve_or_set(existing: +Maybe<U32>, now: U32) -> +Maybe<U32>:
  match existing:
    case None{}:
      Some{now}
    case Some{t}:
      Some{t}

def is_open_given_snoozed(snoozed: +Maybe<U32>, status: TicketStatus) -> Bool:
  match snoozed:
    case Some{_}:
      False{}
    case None{}:
      match status:
        case Open{}:
          True{}
        case _:
          False{}

# Active open count requires BOTH underlying status == Open{} AND snoozed_until == None{}
def is_open_for_counts(st: TicketState) -> Bool:
  match st:
    case TState{status, snoozed, _, _, _, _, _}:
      is_open_given_snoozed(snoozed, status)

def clear_snooze_if_due(due: Bool, until: U32) -> +Maybe<U32>:
  match due:
    case True{}:
      None{}
    case False{}:
      Some{until}

def wake_snooze(snoozed: +Maybe<U32>, now: U32) -> +Maybe<U32>:
  match snoozed:
    case None{}:
      None{}
    case Some{+until}:
      clear_snooze_if_due(P.u32_le(until, now), until)

def transition(st: TicketState, ev: TicketEvent) -> TicketState:
  match st:
    case TState{status, snoozed, frt, res, frt_due, res_due, notified}:
      match ev:
        case OnMessage{kind, now}:
          match kind:
            case InternalNote{}:
              TState{status, snoozed, frt, res, frt_due, res_due, notified}
            case AgentPublicReply{}:
              TState{status, snoozed, preserve_or_set(frt, now), res, frt_due, res_due, notified}
            case CustomerMsg{}:
              TState{Open{}, None{}, frt, res, frt_due, res_due, notified}
        case OnSnooze{wake_at}:
          TState{status, Some{wake_at}, frt, res, frt_due, res_due, notified}
        case OnWakeTick{now}:
          TState{status, wake_snooze(snoozed, now), frt, res, frt_due, res_due, notified}
        case OnResolve{now}:
          TState{Resolved{}, None{}, frt, preserve_or_set(res, now), frt_due, res_due, notified}
        case OnClose{now}:
          TState{Closed{}, None{}, frt, preserve_or_set(res, now), frt_due, res_due, notified}
        case OnReopen{}:
          TState{Open{}, None{}, frt, res, frt_due, res_due, notified}
        case OnTargetsRefreshed{new_frt_due, new_res_due}:
          TState{status, snoozed, frt, res, new_frt_due, new_res_due, False{}}

# --- SLA Evaluation (never shadows resolution_due_at after first response) ---

def is_frt_breached(frt: +Maybe<U32>, frt_due: +Maybe<U32>, now: U32) -> Bool:
  match frt:
    case Some{_}:
      False{}
    case None{}:
      match frt_due:
        case None{}:
          False{}
        case Some{due}:
          P.u32_lt(due, now)

def is_res_breached(res_due: +Maybe<U32>, now: U32) -> Bool:
  match res_due:
    case None{}:
      False{}
    case Some{due}:
      P.u32_lt(due, now)

def combine_sla(frt_b: Bool, res_b: Bool) -> SlaEval:
  match frt_b res_b:
    case False{} False{}:
      SlaOk{}
    case True{} False{}:
      FirstResponseBreached{}
    case False{} True{}:
      ResolutionBreached{}
    case True{} True{}:
      BothBreached{}

def eval_sla_active(
  frt: +Maybe<U32>,
  frt_due: +Maybe<U32>,
  res_due: +Maybe<U32>,
  +now: U32
) -> SlaEval:
  combine_sla(is_frt_breached(frt, frt_due, now), is_res_breached(res_due, now))

def eval_sla_given_snoozed(
  snoozed: +Maybe<U32>,
  status: TicketStatus,
  frt: +Maybe<U32>,
  frt_due: +Maybe<U32>,
  res_due: +Maybe<U32>,
  +now: U32
) -> SlaEval:
  match snoozed:
    case Some{_}:
      SlaOk{}
    case None{}:
      match status:
        case Resolved{}:
          SlaOk{}
        case Closed{}:
          SlaOk{}
        case Open{}:
          eval_sla_active(frt, frt_due, res_due, now)
        case Pending{}:
          eval_sla_active(frt, frt_due, res_due, now)
        case WaitingCustomer{}:
          eval_sla_active(frt, frt_due, res_due, now)

def eval_sla(st: TicketState, +now: U32) -> SlaEval:
  match st:
    case TState{status, snoozed, frt, _, frt_due, res_due, _}:
      eval_sla_given_snoozed(snoozed, status, frt, frt_due, res_due, now)

# --- Structurally Terminating Business-Hours Deadline Calculator ---

def schedule_is_open(sched: WeekSchedule, +minute_of_epoch: Nat) -> Bool:
  match sched:
    case Sched{day_mask, open_start_min, open_end_min}:
      +week_min = Nat.mod(minute_of_epoch, 10080n)
      day_idx = Nat.div(week_min, 1440n)
      +min_of_day = U32.from_nat(Nat.mod(week_min, 1440n))
      day_open = P.u32_eq(U32.and(P.u32_shrn(day_mask, day_idx), 1), 1)
      Bool.and(day_open, Bool.and(P.u32_ge(min_of_day, open_start_min), P.u32_lt(min_of_day, open_end_min)))

def dec_if_open(open_now: Bool, rem_budget: Nat) -> Nat:
  match open_now:
    case True{}:
      rem_budget
    case False{}:
      1n+rem_budget

def add_business_minutes(
  max_scan_steps: Nat,
  budget: Nat,
  +sched: WeekSchedule,
  +start_min: Nat
) -> Nat:
  match max_scan_steps:
    case 0n:
      start_min
    case 1n+rem_steps:
      match budget:
        case 0n:
          start_min
        case 1n+rem_budget:
          +next_min = {1n+start_min : Nat}
          next_budget = dec_if_open(schedule_is_open(sched, next_min), rem_budget)
          add_business_minutes(rem_steps, next_budget, sched, next_min)

# --- M7: Snooze Clock-Pause & Extension Math ---

def clock_total(c: SlaClock) -> Nat:
  match c:
    case Clock{_, total}:
      total

def apply_snooze(c: SlaClock, now: Nat) -> SlaClock:
  match c:
    case Clock{started, total}:
      match started:
        case None{}:
          Clock{Some{now}, total}
        case Some{t0}:
          # Re-snooze / extension preserves original snooze_started_at
          Clock{Some{t0}, total}

def apply_wake(c: SlaClock, now: Nat) -> SlaClock:
  match c:
    case Clock{started, total}:
      match started:
        case None{}:
          Clock{None{}, total}
        case Some{t0}:
          Clock{None{}, Nat.add(total, Nat.sub(now, t0))}

# --- M7: Automation Rule Deduplication Idempotency ---

def is_rule_executed(executed: +List<RuleRunRecord>, +ev: U32, +rid: U32) -> Bool:
  match executed:
    case Nil{}:
      False{}
    case Con{h, t}:
      match h:
        case RunKey{k_ev, k_rid}:
          Bool.or(
            Bool.and(P.u32_eq(k_ev, ev), P.u32_eq(k_rid, rid)),
            is_rule_executed(t, ev, rid)
          )

def record_rule_run(executed: +List<RuleRunRecord>, ev: U32, rid: U32) -> +List<RuleRunRecord>:
  Con{RunKey{ev, rid}, executed}

def keep_if_not_executed(already: Bool, rid: U32, rest: +List<U32>) -> +List<U32>:
  match already:
    case True{}:
      rest
    case False{}:
      Con{rid, rest}

def filter_unexecuted_rules(
  rules: +List<U32>,
  +executed: +List<RuleRunRecord>,
  +ev: U32
) -> +List<U32>:
  match rules:
    case Nil{}:
      Nil{}
    case Con{+rid, rest}:
      keep_if_not_executed(
        is_rule_executed(executed, ev, rid),
        rid,
        filter_unexecuted_rules(rest, executed, ev)
      )

# --- M7: Queue Filter & Count Predicate Parity ---

def is_active_working_status(status: TicketStatus) -> Bool:
  match status:
    case Open{}:
      True{}
    case Pending{}:
      True{}
    case WaitingCustomer{}:
      True{}
    case Resolved{}:
      False{}
    case Closed{}:
      False{}

def matches_assignee(assignee: +Maybe<U32>, actor_id: U32) -> Bool:
  match assignee:
    case None{}:
      False{}
    case Some{aid}:
      P.u32_eq(aid, actor_id)

def is_unassigned(assignee: +Maybe<U32>) -> Bool:
  match assignee:
    case None{}:
      True{}
    case Some{_}:
      False{}

def matches_queue_core(
  q: QueueKind,
  status: TicketStatus,
  assignee: +Maybe<U32>,
  sla_overdue: Bool,
  sla_due_soon: Bool,
  actor_id: U32
) -> Bool:
  match q:
    case QOpen{}:
      match status:
        case Open{}:
          True{}
        case _:
          False{}
    case QPending{}:
      match status:
        case Pending{}:
          True{}
        case _:
          False{}
    case QUnassigned{}:
      Bool.and(is_active_working_status(status), is_unassigned(assignee))
    case QMine{}:
      Bool.and(is_active_working_status(status), matches_assignee(assignee, actor_id))
    case QOverdue{}:
      Bool.and(is_active_working_status(status), sla_overdue)
    case QDueSoon{}:
      Bool.and(is_active_working_status(status), sla_due_soon)

def matches_queue(q: QueueKind, t: QueueTicketView, actor_id: U32) -> Bool:
  match t:
    case QTicket{status, is_snoozed, assignee, inbox_allowed, sla_overdue, sla_due_soon}:
      match is_snoozed inbox_allowed:
        case False{} True{}:
          matches_queue_core(q, status, assignee, sla_overdue, sla_due_soon, actor_id)
        case _ _:
          False{}

def bool_to_count(b: Bool) -> Nat:
  match b:
    case True{}:
      1n
    case False{}:
      0n

def count_increment(q: QueueKind, t: QueueTicketView, actor_id: U32) -> Nat:
  bool_to_count(matches_queue(q, t, actor_id))
