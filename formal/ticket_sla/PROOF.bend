# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 2 Proofs
import Base
import ../Prelude.bend as P
import ../ProofLemmas.bend as Lem
import ./TicketSla.bend as T
import ./LAWS.bend as L

def L.internal_note_immutable_frt(st, now):
  match st:
    case T.TState{_, _, _, _, _, _, _}:
      {==}

def L.close_preserves_resolved_timestamp(status, snoozed, frt, t, frt_due, res_due, notified, now):
  {==}

def L.snooze_preserves_underlying_status(st, wake_at):
  match st:
    case T.TState{_, _, _, _, _, _, _}:
      {==}

def L.snooze_hidden_from_open_counts(st, wake_at):
  match st:
    case T.TState{_, _, _, _, _, _, _}:
      {==}

def L.wake_tick_clears_due_snooze(status, until, frt, res, frt_due, res_due, notified, now, is_due):
  %Equal.sym(Bool, U32.is_le(until, now), True{}, is_due) : {
    T.clear_snooze_if_due(_, until) == None{} : +Maybe<U32>
  }
  {==}

def L.wake_tick_preserves_status(st, now):
  match st:
    case T.TState{_, _, _, _, _, _, _}:
      {==}

def L.human_customer_msg_wakes_and_reopens(st, now):
  match st:
    case T.TState{_, _, _, _, _, _, _}:
      {==}

def L.target_refresh_resets_breach_flag(st, f, r):
  match st:
    case T.TState{_, _, _, _, _, _, _}:
      {==}

def L.sla_eval_monitors_resolution_after_frt(t, res, frt_due, due, notified, now, past_due):
  %Equal.sym(Bool, U32.is_lt(due, now), True{}, past_due) : {
    T.combine_sla(False{}, _) == T.ResolutionBreached{} : T.SlaEval
  }
  {==}

def L.snooze_suppresses_sla_breach(status, until, frt, res, frt_due, res_due, notified, now):
  {==}

def L.business_hours_ge_start(steps, budget, sched, start):
  match steps:
    case 0n:
      Lem.nat_le_refl(start)
    case 1n+rem_steps:
      match budget:
        case 0n:
          Lem.nat_le_refl(start)
        case 1n+rem_budget:
          +next_min = {1n+start : Nat}
          +next_budget = T.dec_if_open(T.schedule_is_open(sched, next_min), rem_budget)
          h1 = Lem.nat_le_succ_r(start, start, Lem.nat_le_refl(start))
          h2 = L.business_hours_ge_start(rem_steps, next_budget, sched, next_min)
          Lem.nat_le_trans(start, next_min, T.add_business_minutes(rem_steps, next_budget, sched, next_min), h1, h2)

def dec_if_open_le(
  open_now: Bool,
  b1: Nat,
  b2: Nat,
  le_b: {Nat.is_le(b1, b2) == True{} : Bool}
) -> {Nat.is_le(T.dec_if_open(open_now, b1), T.dec_if_open(open_now, b2)) == True{} : Bool}:
  match open_now:
    case True{}:
      le_b
    case False{}:
      le_b

def L.business_hours_monotonic_budget(steps, b1, b2, sched, start, le_b):
  match steps:
    case 0n:
      Lem.nat_le_refl(start)
    case 1n+rem_steps:
      match b1 b2:
        case 0n 0n:
          Lem.nat_le_refl(start)
        case 0n 1n+b2p:
          +next_min = {1n+start : Nat}
          +next_b2 = T.dec_if_open(T.schedule_is_open(sched, next_min), b2p)
          h1 = Lem.nat_le_succ_r(start, start, Lem.nat_le_refl(start))
          h2 = L.business_hours_ge_start(rem_steps, next_b2, sched, next_min)
          Lem.nat_le_trans(start, next_min, T.add_business_minutes(rem_steps, next_b2, sched, next_min), h1, h2)
        case 1n+b1p 0n:
          Empty.absurd(
            {Nat.is_le(
              T.add_business_minutes(1n+rem_steps, 1n+b1p, sched, start),
              start
            ) == True{} : Bool},
            Lem.false_eq_true_absurd(le_b)
          )
        case 1n+b1p 1n+b2p:
          +next_min = {1n+start : Nat}
          +open_now = T.schedule_is_open(sched, next_min)
          L.business_hours_monotonic_budget(
            rem_steps,
            T.dec_if_open(open_now, b1p),
            T.dec_if_open(open_now, b2p),
            sched,
            next_min,
            dec_if_open_le(open_now, b1p, b2p, le_b)
          )

def L.wake_idempotent_when_unsnoozed(total, now):
  {==}

def L.snooze_wake_monotonic_total(c, now):
  match c:
    case T.Clock{started, total}:
      match started:
        case None{}:
          Nat.ge_refl(total)
        case Some{t0}:
          Lem.nat_ge_add_r(total, Nat.sub(now, t0))

def L.resnooze_preserves_start(t0, total, t1):
  {==}

def dedup_keep_step(
  exec_h: Bool,
  eq_rh: Bool,
  +h: U32,
  +rid: U32,
  +executed: +List<T.RuleRunRecord>,
  +ev: U32,
  -rest: +List<U32>,
  h_exec: {T.is_rule_executed(executed, ev, h) == exec_h : Bool},
  h_eq: {U32.is_eq(rid, h) == eq_rh : Bool},
  already: {T.is_rule_executed(executed, ev, rid) == True{} : Bool},
  ih: {P.u32_mem(rest, rid) == False{} : Bool}
) -> {P.u32_mem(T.keep_if_not_executed(exec_h, h, rest), rid) == False{} : Bool}:
  match exec_h eq_rh:
    case True{} _:
      ih
    case False{} True{}:
      e_rid_h = Lem.u32_eq_implies_equal(rid, h, h_eq)
      h_exec_true = Equal.trans(
        Bool,
        T.is_rule_executed(executed, ev, h),
        T.is_rule_executed(executed, ev, rid),
        True{},
        Equal.cong(U32, Bool, x => T.is_rule_executed(executed, ev, x), h, rid, Equal.sym(U32, rid, h, e_rid_h)),
        already
      )
      Empty.absurd(
        {P.u32_mem(Con{h, rest}, rid) == False{} : Bool},
        Lem.true_eq_false_absurd(
          Equal.trans(Bool, True{}, T.is_rule_executed(executed, ev, h), False{},
            Equal.sym(Bool, T.is_rule_executed(executed, ev, h), True{}, h_exec_true),
            h_exec
          )
        )
      )
    case False{} False{}:
      %Equal.sym(Bool, U32.is_eq(rid, h), False{}, h_eq) : {
        Bool.or(_, P.u32_mem(rest, rid)) == False{} : Bool
      }
      ih

def L.automation_dedup_never_retains_executed(rules, executed, ev, rid, already):
  match rules:
    case Nil{}:
      {==}
    case Con{+h, +t}:
      dedup_keep_step(
        T.is_rule_executed(executed, ev, h),
        U32.is_eq(rid, h),
        h,
        rid,
        executed,
        ev,
        T.filter_unexecuted_rules(t, executed, ev),
        {==},
        {==},
        already,
        L.automation_dedup_never_retains_executed(t, executed, ev, rid, already)
      )

def L.rule_executed_matches_second_entry():
  {==}

def L.rule_executed_matches_third_entry():
  {==}

def L.rule_executed_rejects_mismatched_event_key():
  {==}

def L.rule_executed_rejects_mismatched_rule_id():
  {==}

def L.filter_unexecuted_rules_multi_entry_exact():
  {==}

def bool_count_eq_one(b: Bool) -> {Nat.is_eq(T.bool_to_count(b), 1n) == b : Bool}:
  match b:
    case True{}:
      {==}
    case False{}:
      {==}

def ref_queue_core_agree(
  q: T.QueueKind,
  status: T.TicketStatus,
  assignee: +Maybe<U32>,
  ov: Bool,
  ds: Bool,
  actor: U32
) -> {
  T.bool_to_count(T.matches_queue_core(q, status, assignee, ov, ds, actor))
    == L.ref_queue_bucket_count(q, T.QTicket{status, False{}, assignee, True{}, ov, ds}, actor) : Nat
}:
  match q status:
    case T.QOpen{} T.Open{}:
      {==}
    case T.QOpen{} T.Pending{}:
      {==}
    case T.QOpen{} T.WaitingCustomer{}:
      {==}
    case T.QOpen{} T.Resolved{}:
      {==}
    case T.QOpen{} T.Closed{}:
      {==}
    case T.QPending{} T.Open{}:
      {==}
    case T.QPending{} T.Pending{}:
      {==}
    case T.QPending{} T.WaitingCustomer{}:
      {==}
    case T.QPending{} T.Resolved{}:
      {==}
    case T.QPending{} T.Closed{}:
      {==}
    case T.QUnassigned{} T.Open{}:
      match assignee:
        case None{}:
          {==}
        case Some{_}:
          {==}
    case T.QUnassigned{} T.Pending{}:
      match assignee:
        case None{}:
          {==}
        case Some{_}:
          {==}
    case T.QUnassigned{} T.WaitingCustomer{}:
      match assignee:
        case None{}:
          {==}
        case Some{_}:
          {==}
    case T.QUnassigned{} T.Resolved{}:
      {==}
    case T.QUnassigned{} T.Closed{}:
      {==}
    case T.QMine{} T.Open{}:
      match assignee:
        case None{}:
          {==}
        case Some{_}:
          {==}
    case T.QMine{} T.Pending{}:
      match assignee:
        case None{}:
          {==}
        case Some{_}:
          {==}
    case T.QMine{} T.WaitingCustomer{}:
      match assignee:
        case None{}:
          {==}
        case Some{_}:
          {==}
    case T.QMine{} T.Resolved{}:
      {==}
    case T.QMine{} T.Closed{}:
      {==}
    case T.QOverdue{} T.Open{}:
      {==}
    case T.QOverdue{} T.Pending{}:
      {==}
    case T.QOverdue{} T.WaitingCustomer{}:
      {==}
    case T.QOverdue{} T.Resolved{}:
      {==}
    case T.QOverdue{} T.Closed{}:
      {==}
    case T.QDueSoon{} T.Open{}:
      {==}
    case T.QDueSoon{} T.Pending{}:
      {==}
    case T.QDueSoon{} T.WaitingCustomer{}:
      {==}
    case T.QDueSoon{} T.Resolved{}:
      {==}
    case T.QDueSoon{} T.Closed{}:
      {==}

def L.queue_count_matches_independent_spec(q, t, actor):
  match t:
    case T.QTicket{status, is_snoozed, assignee, inbox_ok, ov, ds}:
      match is_snoozed inbox_ok:
        case True{} _:
          {==}
        case False{} False{}:
          {==}
        case False{} True{}:
          ref_queue_core_agree(q, status, assignee, ov, ds, actor)

def L.queue_count_predicate_parity(q, t, actor):
  %L.queue_count_matches_independent_spec(q, t, actor) : {
    Nat.is_eq(_, 1n) == T.matches_queue(q, t, actor) : Bool
  }
  bool_count_eq_one(T.matches_queue(q, t, actor))

def L.snoozed_excluded_from_queues(q, status, assignee, inbox_ok, ov, ds, actor):
  match inbox_ok:
    case True{}:
      {==}
    case False{}:
      {==}

def L.out_of_scope_inbox_excluded_from_queues(q, status, snoozed, assignee, ov, ds, actor):
  match snoozed:
    case True{}:
      {==}
    case False{}:
      {==}
