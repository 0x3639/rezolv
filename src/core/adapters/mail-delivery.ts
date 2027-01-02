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

const jobStatusSchema = z.discriminatedUnion("status", [
  z.strictObject({ status: z.literal("queued") }),
  z.strictObject({ status: z.literal("leased"), gen: u32Schema, sendAttempted: z.boolean() }),
  z.strictObject({ status: z.literal("send_uncertain"), gen: u32Schema }),
  z.strictObject({ status: z.literal("retry_wait"), attempts: u32Schema }),
  z.strictObject({ status: z.literal("sent") }),
  z.strictObject({ status: z.literal("failed_terminal"), reason: z.enum(TERMINAL_REASONS) }),
]);
export type DeliveryJobStatus = Readonly<z.infer<typeof jobStatusSchema>>;

const deliveryEventSchema = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("acquire_and_precheck"),
    reqGen: u32Schema,
    isComplained: z.boolean(),
    isSuppressed: z.boolean(),
    wantsCsat: z.boolean(),
  }),
  z.strictObject({ type: z.literal("mark_send_attempted"), reqGen: u32Schema }),
  z.strictObject({ type: z.literal("provider_ack"), reqGen: u32Schema }),
  z.strictObject({
    type: z.literal("provider_pre_send_throttle"),
    reqGen: u32Schema,
    retriesLeft: z.boolean(),
  }),
  z.strictObject({
    type: z.literal("provider_transient_err"),
    reqGen: u32Schema,
    provider: z.enum(PROVIDER_IDEMPOTENCIES),
    retriesLeft: z.boolean(),
  }),
  z.strictObject({ type: z.literal("provider_permanent_err"), reqGen: u32Schema }),
  z.strictObject({
    type: z.literal("lease_expired"),
    provider: z.enum(PROVIDER_IDEMPOTENCIES),
    retriesLeft: z.boolean(),
  }),
  z.strictObject({ type: z.literal("staging_failed") }),
  z.strictObject({ type: z.literal("operator_manual_retry"), ackDuplicateRisk: z.boolean() }),
]);
export type DeliveryEvent = Readonly<z.infer<typeof deliveryEventSchema>>;

export type DeliveryOutboundEffect =
  | { readonly type: "none" }
  | {
      readonly type:
        "dispatch_to_provider" | "claim_csat_and_dispatch" | "alert_operator_uncertain";
      readonly gen: number;
    };

export interface DeliveryStepResult {
  readonly next: DeliveryJobStatus;
  readonly effect: DeliveryOutboundEffect;
}

const TERMINAL_REASON_TAGS = {
  staging_failed: "ReasonStagingFailed",
  suppressed: "ReasonSuppressed",
  complained: "ReasonComplained",
  permanent_provider_error: "ReasonPermanentProviderError",
  max_retries_exhausted: "ReasonMaxRetriesExhausted",
} as const satisfies Record<TerminalReason, BendTerminalReason["$"]>;

const EFFECT_TYPES = {
  DispatchToProvider: "dispatch_to_provider",
  ClaimCsatAndDispatch: "claim_csat_and_dispatch",
  AlertOperatorUncertain: "alert_operator_uncertain",
} as const satisfies Partial<Record<BendOutboundEffect["$"], string>>;

function toBendProvider(provider: ProviderIdempotency): BendProviderIdempotency {
  return { $: provider === "idempotent" ? "ProviderIdempotent" : "ProviderNonIdempotent" };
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
      return { $: "FailedTerminal", reason: { $: TERMINAL_REASON_TAGS[status.reason] } };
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
      return {
        status: "failed_terminal",
        reason: TERMINAL_REASONS.find((r) => TERMINAL_REASON_TAGS[r] === status.reason.$)!,
      };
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
  const { effect } = out;
  return {
    next: fromBendJobStatus(out.next),
    effect:
      effect.$ === "NoEffect"
        ? { type: "none" }
        : { type: EFFECT_TYPES[effect.$], gen: effect.gen },
  };
}
