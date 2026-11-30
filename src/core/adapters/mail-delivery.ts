// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import mailDeliveryKernel from "../generated/mail_delivery.mjs";
import type {
  DeliveryEvent as BendDeliveryEvent,
  JobStatus as BendJobStatus,
  OutboundEffect as BendOutboundEffect,
  ProviderIdempotency as BendProviderIdempotency,
  TerminalReason as BendTerminalReason,
} from "../generated/types.d.ts";
import { parseStrict, u32Schema } from "./marshal";

export const PROVIDER_IDEMPOTENCIES = ["idempotent", "non_idempotent"] as const;
export type ProviderIdempotency = (typeof PROVIDER_IDEMPOTENCIES)[number];

export const TERMINAL_REASONS = [
  "staging_failed",
  "suppressed",
  "complained",
  "permanent_provider_error",
  "max_retries_exhausted",
] as const;
export type TerminalReason = (typeof TERMINAL_REASONS)[number];

export type DeliveryJobStatus =
  | { readonly status: "queued" }
  | { readonly status: "leased"; readonly gen: number; readonly sendAttempted: boolean }
  | { readonly status: "send_uncertain"; readonly gen: number }
  | { readonly status: "retry_wait"; readonly attempts: number }
  | { readonly status: "sent" }
  | { readonly status: "failed_terminal"; readonly reason: TerminalReason };

export type DeliveryOutboundEffect =
  | { readonly type: "none" }
  | { readonly type: "dispatch_to_provider"; readonly gen: number }
  | { readonly type: "claim_csat_and_dispatch"; readonly gen: number }
  | { readonly type: "alert_operator_uncertain"; readonly gen: number };

export type DeliveryEvent =
  | {
      readonly type: "acquire_and_precheck";
      readonly reqGen: number;
      readonly isComplained: boolean;
      readonly isSuppressed: boolean;
      readonly wantsCsat: boolean;
    }
  | { readonly type: "mark_send_attempted"; readonly reqGen: number }
  | { readonly type: "provider_ack"; readonly reqGen: number }
  | {
      readonly type: "provider_pre_send_throttle";
      readonly reqGen: number;
      readonly retriesLeft: boolean;
    }
  | {
      readonly type: "provider_transient_err";
      readonly reqGen: number;
      readonly provider: ProviderIdempotency;
      readonly retriesLeft: boolean;
    }
  | { readonly type: "provider_permanent_err"; readonly reqGen: number }
  | {
      readonly type: "lease_expired";
      readonly provider: ProviderIdempotency;
      readonly retriesLeft: boolean;
    }
  | { readonly type: "staging_failed" }
  | { readonly type: "operator_manual_retry"; readonly ackDuplicateRisk: boolean };

export interface DeliveryStepResult {
  readonly next: DeliveryJobStatus;
  readonly effect: DeliveryOutboundEffect;
}

const providerIdempotencySchema = z.enum(PROVIDER_IDEMPOTENCIES);
const terminalReasonSchema = z.enum(TERMINAL_REASONS);

const jobStatusSchema: z.ZodType<DeliveryJobStatus> = z.discriminatedUnion("status", [
  z.object({ status: z.literal("queued") }).strict(),
  z
    .object({
      status: z.literal("leased"),
      gen: u32Schema,
      sendAttempted: z.boolean(),
    })
    .strict(),
  z.object({ status: z.literal("send_uncertain"), gen: u32Schema }).strict(),
  z.object({ status: z.literal("retry_wait"), attempts: u32Schema }).strict(),
  z.object({ status: z.literal("sent") }).strict(),
  z.object({ status: z.literal("failed_terminal"), reason: terminalReasonSchema }).strict(),
]);

const deliveryEventSchema: z.ZodType<DeliveryEvent> = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("acquire_and_precheck"),
      reqGen: u32Schema,
      isComplained: z.boolean(),
      isSuppressed: z.boolean(),
      wantsCsat: z.boolean(),
    })
    .strict(),
  z.object({ type: z.literal("mark_send_attempted"), reqGen: u32Schema }).strict(),
  z.object({ type: z.literal("provider_ack"), reqGen: u32Schema }).strict(),
  z
    .object({
      type: z.literal("provider_pre_send_throttle"),
      reqGen: u32Schema,
      retriesLeft: z.boolean(),
    })
    .strict(),
  z
    .object({
      type: z.literal("provider_transient_err"),
      reqGen: u32Schema,
      provider: providerIdempotencySchema,
      retriesLeft: z.boolean(),
    })
    .strict(),
  z.object({ type: z.literal("provider_permanent_err"), reqGen: u32Schema }).strict(),
  z
    .object({
      type: z.literal("lease_expired"),
      provider: providerIdempotencySchema,
      retriesLeft: z.boolean(),
    })
    .strict(),
  z.object({ type: z.literal("staging_failed") }).strict(),
  z.object({ type: z.literal("operator_manual_retry"), ackDuplicateRisk: z.boolean() }).strict(),
]);

function toBendProvider(provider: ProviderIdempotency): BendProviderIdempotency {
  return provider === "idempotent" ? { $: "ProviderIdempotent" } : { $: "ProviderNonIdempotent" };
}

function toBendTerminalReason(reason: TerminalReason): BendTerminalReason {
  switch (reason) {
    case "staging_failed":
      return { $: "ReasonStagingFailed" };
    case "suppressed":
      return { $: "ReasonSuppressed" };
    case "complained":
      return { $: "ReasonComplained" };
    case "permanent_provider_error":
      return { $: "ReasonPermanentProviderError" };
    case "max_retries_exhausted":
      return { $: "ReasonMaxRetriesExhausted" };
  }
}

function fromBendTerminalReason(reason: BendTerminalReason): TerminalReason {
  switch (reason.$) {
    case "ReasonStagingFailed":
      return "staging_failed";
    case "ReasonSuppressed":
      return "suppressed";
    case "ReasonComplained":
      return "complained";
    case "ReasonPermanentProviderError":
      return "permanent_provider_error";
    case "ReasonMaxRetriesExhausted":
      return "max_retries_exhausted";
  }
}

function toBendJobStatus(status: DeliveryJobStatus): BendJobStatus {
  switch (status.status) {
    case "queued":
      return { $: "Queued" };
    case "leased":
      return { $: "Leased", gen: status.gen, send_attempted: status.sendAttempted };
    case "send_uncertain":
      return { $: "SendUncertain", gen: status.gen };
    case "retry_wait":
      return { $: "RetryWait", attempts: status.attempts };
    case "sent":
      return { $: "Sent" };
    case "failed_terminal":
      return { $: "FailedTerminal", reason: toBendTerminalReason(status.reason) };
  }
}

function fromBendJobStatus(status: BendJobStatus): DeliveryJobStatus {
  switch (status.$) {
    case "Queued":
      return { status: "queued" };
    case "Leased":
      return { status: "leased", gen: status.gen, sendAttempted: status.send_attempted };
    case "SendUncertain":
      return { status: "send_uncertain", gen: status.gen };
    case "RetryWait":
      return { status: "retry_wait", attempts: status.attempts };
    case "Sent":
      return { status: "sent" };
    case "FailedTerminal":
      return { status: "failed_terminal", reason: fromBendTerminalReason(status.reason) };
  }
}

function toBendDeliveryEvent(event: DeliveryEvent): BendDeliveryEvent {
  switch (event.type) {
    case "acquire_and_precheck":
      return {
        $: "EvAcquireAndPrecheck",
        req_gen: event.reqGen,
        is_complained: event.isComplained,
        is_suppressed: event.isSuppressed,
        wants_csat: event.wantsCsat,
      };
    case "mark_send_attempted":
      return { $: "EvMarkSendAttempted", req_gen: event.reqGen };
    case "provider_ack":
      return { $: "EvProviderAck", req_gen: event.reqGen };
    case "provider_pre_send_throttle":
      return {
        $: "EvProviderPreSendThrottle",
        req_gen: event.reqGen,
        retries_left: event.retriesLeft,
      };
    case "provider_transient_err":
      return {
        $: "EvProviderTransientErr",
        req_gen: event.reqGen,
        provider: toBendProvider(event.provider),
        retries_left: event.retriesLeft,
      };
    case "provider_permanent_err":
      return { $: "EvProviderPermanentErr", req_gen: event.reqGen };
    case "lease_expired":
      return {
        $: "EvLeaseExpired",
        provider: toBendProvider(event.provider),
        retries_left: event.retriesLeft,
      };
    case "staging_failed":
      return { $: "EvStagingFailed" };
    case "operator_manual_retry":
      return { $: "EvOperatorManualRetry", ack_duplicate_risk: event.ackDuplicateRisk };
  }
}

function fromBendOutboundEffect(effect: BendOutboundEffect): DeliveryOutboundEffect {
  switch (effect.$) {
    case "NoEffect":
      return { type: "none" };
    case "DispatchToProvider":
      return { type: "dispatch_to_provider", gen: effect.gen };
    case "ClaimCsatAndDispatch":
      return { type: "claim_csat_and_dispatch", gen: effect.gen };
    case "AlertOperatorUncertain":
      return { type: "alert_operator_uncertain", gen: effect.gen };
  }
}

export function stepMailDelivery(
  state: DeliveryJobStatus,
  event: DeliveryEvent,
): DeliveryStepResult {
  const validState = parseStrict(jobStatusSchema, state, "mailDelivery.state");
  const validEvent = parseStrict(deliveryEventSchema, event, "mailDelivery.event");
  const out = mailDeliveryKernel.step_delivery(
    toBendJobStatus(validState),
    toBendDeliveryEvent(validEvent),
  );
  return {
    next: fromBendJobStatus(out.next),
    effect: fromBendOutboundEffect(out.effect),
  };
}
