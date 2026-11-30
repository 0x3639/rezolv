# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 2 Laws: Ticket Lifecycle, Snooze/SLA, Business-Hours Math,
# Automation Dedup & Queue/Count Parity (M7)
import Base
import ../Prelude.bend as P
import ./TicketSla.bend as T

# Law 1: Internal notes NEVER touch first_response_at
law internal_note_immutable_frt:
  for st: T.TicketState
  for now: U32
  {T.ticket_first_response_at(T.transition(st, T.OnMessage{T.InternalNote{}, now}))
    == T.ticket_first_response_at(st) : +Maybe<U32>}

# Law 2: OnClose preserves existing resolved_at timestamp
law close_preserves_resolved_timestamp:
  for status: T.TicketStatus
  for snoozed: +Maybe<U32>
  for frt: +Maybe<U32>
  for t: U32
  for frt_due: +Maybe<U32>
  for res_due: +Maybe<U32>
  for notified: Bool
  for now: U32
  {T.ticket_resolved_at(
    T.transition(T.TState{status, snoozed, frt, Some{t}, frt_due, res_due, notified}, T.OnClose{now})
  ) == Some{t} : +Maybe<U32>}

# Law 3: Snooze is orthogonal: preserves underlying status and hides from open counts
law snooze_preserves_underlying_status:
  for st: T.TicketState
  for wake_at: U32
  {T.ticket_status(T.transition(st, T.OnSnooze{wake_at})) == T.ticket_status(st) : T.TicketStatus}

law snooze_hidden_from_open_counts:
  for st: T.TicketState
  for wake_at: U32
  {T.is_open_for_counts(T.transition(st, T.OnSnooze{wake_at})) == False{} : Bool}

# Law 4: Wake tick clears due snooze while preserving underlying status
law wake_tick_clears_due_snooze:
  for status: T.TicketStatus
  for until: U32
  for frt: +Maybe<U32>
  for res: +Maybe<U32>
  for frt_due: +Maybe<U32>
  for res_due: +Maybe<U32>
  for notified: Bool
  for now: U32
  for is_due: {U32.is_le(until, now) == True{} : Bool}
  {T.ticket_snoozed_until(
    T.transition(T.TState{status, Some{until}, frt, res, frt_due, res_due, notified}, T.OnWakeTick{now})
  ) == None{} : +Maybe<U32>}

law wake_tick_preserves_status:
  for st: T.TicketState
  for now: U32
  {T.ticket_status(T.transition(st, T.OnWakeTick{now})) == T.ticket_status(st) : T.TicketStatus}

# Law 5: Human customer message wakes any snooze and reopens ticket to Open{}
law human_customer_msg_wakes_and_reopens:
  for st: T.TicketState
  for now: U32
  {T.is_open_for_counts(T.transition(st, T.OnMessage{T.CustomerMsg{}, now})) == True{} : Bool}

# Law 6: Target refresh always clears breach_notified
law target_refresh_resets_breach_flag:
  for st: T.TicketState
  for f: +Maybe<U32>
  for r: +Maybe<U32>
  {T.ticket_breach_notified(T.transition(st, T.OnTargetsRefreshed{f, r})) == False{} : Bool}

# Law 7: eval_sla NEVER shadows resolution_due_at after first_response_at is set
law sla_eval_monitors_resolution_after_frt:
  for t: U32
  for res: +Maybe<U32>
  for frt_due: +Maybe<U32>
  for due: U32
  for notified: Bool
  for now: U32
  for past_due: {U32.is_lt(due, now) == True{} : Bool}
  {T.eval_sla(T.TState{T.Open{}, None{}, Some{t}, res, frt_due, Some{due}, notified}, now)
    == T.ResolutionBreached{} : T.SlaEval}

# Law 8: Active snooze suppresses SLA breach
law snooze_suppresses_sla_breach:
  for status: T.TicketStatus
  for until: U32
  for frt: +Maybe<U32>
  for res: +Maybe<U32>
  for frt_due: +Maybe<U32>
  for res_due: +Maybe<U32>
  for notified: Bool
  for now: U32
  {T.eval_sla(T.TState{status, Some{until}, frt, res, frt_due, res_due, notified}, now)
    == T.SlaOk{} : T.SlaEval}

# Law 9: Business-hours arithmetic always returns >= start_min
law business_hours_ge_start:
  for +steps: Nat
  for budget: Nat
  for +sched: T.WeekSchedule
  for +start: Nat
  {Nat.is_le(start, T.add_business_minutes(steps, budget, sched, start)) == True{} : Bool}

# Law 10: Business-hours arithmetic is monotonic in budget
law business_hours_monotonic_budget:
  for +steps: Nat
  for +b1: Nat
  for +b2: Nat
  for +sched: T.WeekSchedule
  for +start: Nat
  for le_b: {Nat.is_le(b1, b2) == True{} : Bool}
  {Nat.is_le(
    T.add_business_minutes(steps, b1, sched, start),
    T.add_business_minutes(steps, b2, sched, start)
  ) == True{} : Bool}

# Law 11 (M7): Wake on unsnoozed clock is idempotent no-op
law wake_idempotent_when_unsnoozed:
  for total: Nat
  for now: Nat
  {T.apply_wake(T.Clock{None{}, total}, now) == T.Clock{None{}, total} : T.SlaClock}

# Law 12 (M7): Snooze/wake monotonically accumulates total paused minutes
law snooze_wake_monotonic_total:
  for c: T.SlaClock
  for now: Nat
  {Nat.is_ge(T.clock_total(T.apply_wake(c, now)), T.clock_total(c)) == True{} : Bool}

# Law 13 (M7): Re-snoozing / extending preserves original snooze start timestamp
law resnooze_preserves_start:
  for t0: Nat
  for total: Nat
  for t1: Nat
  {T.apply_snooze(T.Clock{Some{t0}, total}, t1) == T.Clock{Some{t0}, total} : T.SlaClock}

# Law 14 (M7): Automation dedup idempotency (universally quantified + direct multi-element checks)
law automation_dedup_never_retains_executed:
  for rules: +List<U32>
  for +executed: +List<T.RuleRunRecord>
  for +ev: U32
  for +rid: U32
  for +already: {T.is_rule_executed(executed, ev, rid) == True{} : Bool}
  {P.u32_mem(T.filter_unexecuted_rules(rules, executed, ev), rid) == False{} : Bool}

law rule_executed_matches_second_entry:
  {T.is_rule_executed([T.RunKey{1, 10}, T.RunKey{2, 20}, T.RunKey{3, 30}], 2, 20) == True{} : Bool}

law rule_executed_matches_third_entry:
  {T.is_rule_executed([T.RunKey{1, 10}, T.RunKey{2, 20}, T.RunKey{3, 30}], 3, 30) == True{} : Bool}

law rule_executed_rejects_mismatched_event_key:
  {T.is_rule_executed([T.RunKey{1, 10}, T.RunKey{2, 20}, T.RunKey{3, 30}], 99, 20) == False{} : Bool}

law rule_executed_rejects_mismatched_rule_id:
  {T.is_rule_executed([T.RunKey{1, 10}, T.RunKey{2, 20}, T.RunKey{3, 30}], 2, 99) == False{} : Bool}

law filter_unexecuted_rules_multi_entry_exact:
  {T.filter_unexecuted_rules([10, 20, 30], [T.RunKey{1, 10}, T.RunKey{2, 20}, T.RunKey{3, 30}], 2)
    == [10, 30] : +List<U32>}

# Independent reference queue-count specification (direct case analysis, does NOT call matches_queue)
def ref_queue_active_count(
  q: T.QueueKind,
  status: T.TicketStatus,
  assignee: +Maybe<U32>,
  ov: Bool,
  ds: Bool,
  actor: U32
) -> Nat:
  match q status:
    case T.QOpen{} T.Open{}:
      1n
    case T.QPending{} T.Pending{}:
      1n
    case T.QUnassigned{} T.Open{}:
      match assignee:
        case None{}:
          1n
        case Some{_}:
          0n
    case T.QUnassigned{} T.Pending{}:
      match assignee:
        case None{}:
          1n
        case Some{_}:
          0n
    case T.QUnassigned{} T.WaitingCustomer{}:
      match assignee:
        case None{}:
          1n
        case Some{_}:
          0n
    case T.QMine{} T.Open{}:
      match assignee:
        case None{}:
          0n
        case Some{aid}:
          T.bool_to_count(U32.is_eq(aid, actor))
    case T.QMine{} T.Pending{}:
      match assignee:
        case None{}:
          0n
        case Some{aid}:
          T.bool_to_count(U32.is_eq(aid, actor))
    case T.QMine{} T.WaitingCustomer{}:
      match assignee:
        case None{}:
          0n
        case Some{aid}:
          T.bool_to_count(U32.is_eq(aid, actor))
    case T.QOverdue{} T.Open{}:
      T.bool_to_count(ov)
    case T.QOverdue{} T.Pending{}:
      T.bool_to_count(ov)
    case T.QOverdue{} T.WaitingCustomer{}:
      T.bool_to_count(ov)
    case T.QDueSoon{} T.Open{}:
      T.bool_to_count(ds)
    case T.QDueSoon{} T.Pending{}:
      T.bool_to_count(ds)
    case T.QDueSoon{} T.WaitingCustomer{}:
      T.bool_to_count(ds)
    case _ _:
      0n

def ref_queue_bucket_count(q: T.QueueKind, t: T.QueueTicketView, actor: U32) -> Nat:
  match t:
    case T.QTicket{status, is_snoozed, assignee, inbox_ok, ov, ds}:
      match is_snoozed inbox_ok:
        case True{} _:
          0n
        case False{} False{}:
          0n
        case False{} True{}:
          ref_queue_active_count(q, status, assignee, ov, ds, actor)

# Law 15 (M7): Queue filter and count increment agree with independent bucket specification
law queue_count_matches_independent_spec:
  for q: T.QueueKind
  for t: T.QueueTicketView
  for actor: U32
  {T.count_increment(q, t, actor) == ref_queue_bucket_count(q, t, actor) : Nat}

law queue_count_predicate_parity:
  for +q: T.QueueKind
  for +t: T.QueueTicketView
  for +actor: U32
  {Nat.is_eq(ref_queue_bucket_count(q, t, actor), 1n) == T.matches_queue(q, t, actor) : Bool}

# Law 16 (M7): Snoozed tickets and out-of-scope inboxes are excluded from all working queues
law snoozed_excluded_from_queues:
  for q: T.QueueKind
  for status: T.TicketStatus
  for assignee: +Maybe<U32>
  for inbox_ok: Bool
  for ov: Bool
  for ds: Bool
  for actor: U32
  {T.matches_queue(q, T.QTicket{status, True{}, assignee, inbox_ok, ov, ds}, actor) == False{} : Bool}

law out_of_scope_inbox_excluded_from_queues:
  for q: T.QueueKind
  for status: T.TicketStatus
  for snoozed: Bool
  for assignee: +Maybe<U32>
  for ov: Bool
  for ds: Bool
  for actor: U32
  {T.matches_queue(q, T.QTicket{status, snoozed, assignee, False{}, ov, ds}, actor) == False{} : Bool}
