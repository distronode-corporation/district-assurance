// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Paylink (pay): payment by a hosted link sent to the subject on file, by text to the number on
// file or, when the caller chose it, by email to the verified address on file. The engine never sees a
// card. In a flow, the `paylink.request` step carries the amount, the payment mode, the link's
// life and the payment methods, so they are checked when the config is saved; outside a flow the
// host's code passes the amount and Paylink's settings give the rest. Either way none of it comes
// from the model.
//
// Two modes, chosen per step: `connect` takes the money on the business's own account at the
// provider (the business is the merchant), `platform` on the platform's own account (the platform
// is the merchant). One adapter shape serves both: the request carries the mode and, in connect
// mode, the connected account.
//
// Before every link, code reads the amount back to the caller (`readBackPayment`) and the caller
// confirms it (`confirmPaymentAmount`), whether the amount is fixed or resolved by the host's
// `AmountSource` adapter from the step's `amountRef` (PAY-2); no link is sent without that.
//
// The link is reserved in one write (the call enters `paying`, so a second request is refused
// everywhere), created and texted, then committed. Once texted it lives `linkLifeMinutes` (15 by
// default): the engine expires it itself at that deadline (`expirePaymentLinks`), because a
// provider's shortest link life can be longer than a call. A failed create leaves the request open
// to resume; once a link exists, only the provider's outcome, the engine's deadline, a cancel or
// the end of the call settles it. Money that moves after the engine closed a link is still
// recorded as paid, and flagged in the ledger.
//
// The channel (`paylink.channel`): when the subject has a verified address on file, the caller
// chooses text (key 1) or email (key 2), and the keypress is their consent to that channel, under
// its versioned wording. Without an address the choice is not offered and the link goes by text.
// Either way it is the same single-use link, with the same deadline, send lease and close.
//
// Saved-card charges (PAY-4, `chargeSavedCard`): off unless Paylink's `savedCardCharges` is on, a
// host call outside a flow charges the card the business already holds for the matched subject,
// through the `savedCards` adapter, for a grant covering `payment.saved_card` (never below level 2)
// and only the amount the caller confirmed. It is sent once; a lost answer is `unknown` (ADR-40).
import type { AmountSource, EmailSender, InstantPaymentMethod, PaymentLinkCapabilities, PaymentLinkClose, PaymentMode, SavedCardCapabilities, SavedCardChargeResult, SubjectRecord } from "../core/adapters.ts";
import type { JsonValue } from "../core/canonical.ts";
import { isEmailAddress } from "../core/email.ts";
import { EngineError } from "../core/errors.ts";
import { stepOfType } from "../core/flow.ts";
import { stepAmount, type StepUpAmount } from "../core/policy.ts";
import { hexDigestsEqual } from "../core/hash.ts";
import { problem, problemMessage, type AssuranceModule, type FlowStep, type StepContext, type StepStatus, type StepView, type StructuredProblem, type ValidationProblem } from "../core/module.ts";
import type { CallDraft, CallRecord, EngineRuntime, Locale } from "../core/runtime.ts";
import type { SessionState } from "../core/session.ts";
import { isIntegerIn, isObject, unknownKeys } from "../core/shape.ts";
import { keepEmailAddress, keptEmailAddress, recordConsent, TRACE, type TraceSettings, type TraceSlice } from "../prove/trace.ts";
import { detailCarriesCardNumber } from "../prove/ledger.ts";
import { matchedSubject } from "../verify/badge.ts";
import { AMOUNT_REF, buildAmountReadBack, formatAmount, type AmountQuote, type AmountReadBack } from "./amount.ts";
import {
  DEFAULT_LINK_LIFE_MINUTES,
  INSTANT_PAYMENT_METHODS,
  MAX_LINK_AMOUNT_MINOR,
  MAX_LINK_LIFE_MINUTES,
  MIN_LINK_LIFE_MINUTES,
  PAYMENT_MODES,
  outcomeAccountMatches,
  paymentMethodErrors,
  settlementFor,
  validateAmount,
  type AmountSourceKind,
  type PaymentChannel,
  type PaymentOutcome,
  type PaymentRequest,
  type PaymentStatus,
  type SavedCardCharge,
  type SavedCardChargeStatus,
} from "./payment.ts";
import type { PaymentAfterwards } from "./refunds.ts";

export const PAYLINK = "paylink";

/**
 * The scope a saved-card charge needs (PAY-4). A money scope by its name, so never below level 2,
 * and refused unless the policy lists it: the business names it, at 2 or 3, to allow the charges.
 */
export const SAVED_CARD_SCOPE = "payment.saved_card";

export { AMOUNT_REGION, formatAmount } from "./amount.ts";

const AMOUNT_SOURCES: readonly AmountSourceKind[] = ["intake_record", "business_endpoint", "price_list"];
const CONFIRMED_BY: readonly string[] = ["voice", "keypad"];

/** A provider's account id, or a saved-card charge's id: what a host's adapter passes on (for Stripe, `acct_...`, `pi_...`). */
const ACCOUNT_ID = /^[A-Za-z0-9_-]{1,255}$/;

export interface PaylinkSettings {
  /** Upper bound per link, in minor units. At most 1,000,000. */
  maxAmountMinor?: number;
  /** The mode for a step that names none, and for payments outside a flow. Default `platform`. */
  mode?: PaymentMode;
  /** The business's account at the provider, which `connect` mode needs. */
  connectedAccountId?: string;
  /** The default link life, in minutes, from 5 to 60. Default 15. */
  linkLifeMinutes?: number;
  /** The default payment methods: instant ones only. Default card, Apple Pay, Google Pay and Link. */
  paymentMethods?: InstantPaymentMethod[];
  /**
   * The channels a link may go by: `["text"]` (the default) or `["text", "email"]`, which turns on
   * the `paylink.channel` step and needs the `emails` adapter. Text is always one: it is the channel
   * when no verified address is on file.
   */
  channels?: PaymentChannel[];
  /**
   * Turns on charging the card the business already holds for the subject (`chargeSavedCard`,
   * PAY-4), through the `savedCards` adapter, for a caller whose grant covers `payment.saved_card`
   * (a money scope, never below level 2). Off unless set to `true`.
   */
  savedCardCharges?: boolean;
}

/** A step with a fixed amount (`amountMinor` and `currency`) or one the AmountSource resolves (`amountRef`), never both. */
export interface PaylinkRequestStep extends FlowStep {
  type: "paylink.request";
  amountMinor?: number;
  currency?: string;
  /** Instead of `amountMinor` and `currency`: a reference the `amounts` adapter resolves (PAY-2). */
  amountRef?: string;
  description: string;
  amountSource: AmountSourceKind;
  mode?: PaymentMode;
  linkLifeMinutes?: number;
  paymentMethods?: InstantPaymentMethod[];
}

/** A fixed amount, from the host's code. */
export interface FixedPaymentInput {
  amountMinor: number;
  currency: string;
  description: string;
  amountSource: AmountSourceKind;
}

/** An amount the `amounts` adapter resolves from a reference; read back and confirmed before the link. */
export interface ReferencedPaymentInput {
  amountRef: string;
  description: string;
  amountSource: AmountSourceKind;
}

export type PaymentInput = FixedPaymentInput | ReferencedPaymentInput;

/** A channel step: the caller chooses how the next payment link reaches them. It has no fields of its own. */
export interface PaylinkChannelStep extends FlowStep {
  type: "paylink.channel";
}

/** The channel chosen for the next link on this call, and for whom. */
export interface ChannelChoice {
  channel: PaymentChannel;
  /** The subject matched when it was chosen: the link goes only to that subject. */
  subjectKey: string;
  /**
   * On an email choice: the address the call kept for the subject, the same one a receipt email
   * goes to, the destination a link by email goes to and the request keeps. Absent on a text
   * choice, and on a choice a 0.3.0 engine recorded.
   */
  to?: string | null;
  /** The consent the keypress recorded (`payment_link_text` or `payment_link_email`); null when no choice was offered. */
  consentId: string | null;
  at: string;
}

export interface PaylinkSlice {
  /** Each request, and once a platform payment is paid, its payment intent, refunds and disputes (`refunds.ts`). */
  payments: Array<PaymentRequest & PaymentAfterwards>;
  /** The amount last read back on this call and not yet used by a link (PAY-2). Absent on a call saved before PAY-2. */
  quote?: AmountQuote | null;
  /** The channel chosen and not yet used by a link. Absent on a call saved before channels existed. */
  channel?: ChannelChoice | null;
  /** How many choices were made on this call, for the channel step's status. Absent before the first. */
  choices?: number;
  /** The call's saved-card charges (PAY-4). Absent on a call that made none. */
  charges?: SavedCardCharge[];
}

/** The channels a link can go by, in the order they are offered. */
export const PAYMENT_CHANNELS: readonly PaymentChannel[] = ["text", "email"];

/** The key the caller presses for each channel. Fixed in code: the host never maps keys to channels. */
export const PAYMENT_CHANNEL_KEYS: Readonly<Record<PaymentChannel, string>> = Object.freeze({ text: "1", email: "2" });

/** The consent purpose each channel's choice records, with its versioned wording from Trace's settings. */
export const PAYMENT_CHANNEL_PURPOSES: Readonly<Record<PaymentChannel, string>> = Object.freeze({ text: "payment_link_text", email: "payment_link_email" });

/** What `offerPaymentChannels` answers. */
export interface PaymentChannelOffer {
  /** The channels offered, each with its key: text only when no verified address is on file. */
  channels: Array<{ channel: PaymentChannel; key: string }>;
  /** The line the host reads, built by code: each channel's consent wording and its key. Null when only text is offered. */
  prompt: string | null;
  /** `text` when nothing was offered and the choice is already made (no address on file); null while the caller chooses. */
  chosen: PaymentChannel | null;
}

/** How a payment is taken: from the step, then the settings, then the defaults. */
interface PaymentTerms {
  mode: PaymentMode;
  connectedAccountId: string | null;
  linkLifeMinutes: number;
  paymentMethods: InstantPaymentMethod[];
}

function requestErrors(input: Record<string, unknown>, maxMinor: number | undefined): StructuredProblem[] {
  const errors: StructuredProblem[] = [];
  if (input.amountRef !== undefined) {
    if (input.amountMinor !== undefined || input.currency !== undefined) errors.push(problem("paylink.amount_ref_and_amount", "name amountMinor and currency, or amountRef, not both"));
    if (typeof input.amountRef !== "string" || !AMOUNT_REF.test(input.amountRef)) errors.push(problem("paylink.amount_ref_shape", "amountRef must be 1 to 64 letters, digits, '.', ':', '-' or '_'"));
  } else {
    const amount = input.amountMinor;
    const currency = input.currency;
    errors.push(
      ...(typeof amount === "number" && typeof currency === "string"
        ? validateAmount(amount, currency, maxMinor)
        : [problem("paylink.amount_required", "amountMinor and currency are required")]),
    );
  }
  const description = input.description;
  if (typeof description !== "string" || description.trim() === "" || description.trim().length > 200) errors.push(problem("paylink.description_length", "description must be 1 to 200 characters"));
  // A lone surrogate is not text: it cannot be read back or hashed into the read-back's digest.
  else if (!description.isWellFormed()) errors.push(problem("paylink.description_surrogate", "description must be well-formed text, with no lone surrogate"));
  if (!AMOUNT_SOURCES.includes(input.amountSource as AmountSourceKind)) errors.push(problem("paylink.amount_source", `amountSource must be one of ${AMOUNT_SOURCES.join(", ")}`));
  return errors;
}

/** Problems with the fields a step and the settings share: mode, link life and payment methods. */
function termErrors(value: Record<string, unknown>): StructuredProblem[] {
  const errors: StructuredProblem[] = [];
  if (value.mode !== undefined && !(PAYMENT_MODES as readonly unknown[]).includes(value.mode)) errors.push(problem("paylink.mode", "mode must be connect or platform"));
  if (value.linkLifeMinutes !== undefined && !isIntegerIn(value.linkLifeMinutes, MIN_LINK_LIFE_MINUTES, MAX_LINK_LIFE_MINUTES)) {
    errors.push(problem("paylink.link_life", `linkLifeMinutes must be an integer from ${MIN_LINK_LIFE_MINUTES} to ${MAX_LINK_LIFE_MINUTES}`, { min: MIN_LINK_LIFE_MINUTES, max: MAX_LINK_LIFE_MINUTES }));
  }
  if (value.paymentMethods !== undefined) errors.push(...paymentMethodErrors(value.paymentMethods));
  return errors;
}

function termsFor(settings: PaylinkSettings, step: PaylinkRequestStep | null): PaymentTerms {
  const mode = step?.mode ?? settings.mode ?? "platform";
  return {
    mode,
    connectedAccountId: mode === "connect" ? (settings.connectedAccountId ?? null) : null,
    linkLifeMinutes: step?.linkLifeMinutes ?? settings.linkLifeMinutes ?? DEFAULT_LINK_LIFE_MINUTES,
    paymentMethods: [...(step?.paymentMethods ?? settings.paymentMethods ?? INSTANT_PAYMENT_METHODS)],
  };
}

/** How long a process that is texting a link holds it against a concurrent expiry. */
const SEND_LEASE_MS = 60_000;

const CONNECT_NEEDS_ACCOUNT = "connect mode needs connectedAccountId in the paylink settings";
const NEEDS_AMOUNTS = "an amountRef needs the amounts adapter, which the engine does not have";

function isCapabilities(value: unknown): value is PaymentLinkCapabilities {
  if (!isObject(value)) return false;
  const { modes, minLinkMinutes: min, maxLinkMinutes: max } = value;
  return Array.isArray(modes) && modes.every((m) => (PAYMENT_MODES as readonly unknown[]).includes(m)) && isIntegerIn(min, 0, 100_000) && isIntegerIn(max, 1, 100_000) && min <= max;
}

/** Problems between a mode and a link life and what the payments adapter declares it can do. */
function adapterErrors(caps: PaymentLinkCapabilities, mode: PaymentMode, lifeMinutes: number): StructuredProblem[] {
  const errors: StructuredProblem[] = [];
  // A refund is optional for the adapter: no flow step needs one (refunds are host calls), so a
  // platform payment flow is valid without it, and `refundPayment` is refused at run time instead.
  if (!caps.modes.includes(mode)) errors.push(problem("paylink.adapter_mode", `the payments adapter does not take ${mode} payments (it takes: ${caps.modes.join(", ") || "none"})`, { mode, modes: caps.modes.join(", ") || "none" }));
  if (lifeMinutes > caps.maxLinkMinutes) errors.push(problem("paylink.adapter_life", `linkLifeMinutes ${lifeMinutes} is longer than the payments adapter keeps a link (${caps.maxLinkMinutes} minutes)`, { lifeMinutes, max: caps.maxLinkMinutes }));
  return errors;
}

/**
 * What the provider is asked for: twice the link life from the request, so a text that goes out
 * late (a resumed request) still gets its full life after it is sent, kept within what the adapter
 * declares (Stripe Checkout: 30 minutes to 24 hours), so the provider never refuses the time.
 */
function providerExpiry(requestedAt: string, lifeMinutes: number, caps: PaymentLinkCapabilities): string {
  // A margin over the provider's minimum, so the create that follows the reservation is never under it.
  const minutes = Math.min(Math.max(2 * lifeMinutes, caps.minLinkMinutes + MIN_LINK_LIFE_MINUTES), caps.maxLinkMinutes);
  return deadline(requestedAt, minutes);
}

/** Problems with Paylink's `channels` setting. */
function channelsErrors(value: unknown): StructuredProblem[] {
  if (!Array.isArray(value) || !value.every((c) => (PAYMENT_CHANNELS as readonly unknown[]).includes(c))) return [problem("paylink.channels_shape", "channels must list text, and email or not")];
  if (new Set(value).size !== value.length) return [problem("paylink.channels_duplicates", "channels has duplicates")];
  return value.includes("text") ? [] : [problem("paylink.channels_text", "channels must include text: it is how a link goes when no verified address is on file")];
}

/** Whether Paylink's settings turn the email channel on. */
function emailOn(settings: PaylinkSettings | undefined | null): boolean {
  return (settings?.channels ?? []).includes("email");
}

/** Problems with a `paylink.channel` step: the email channel on, and Trace's wordings and business name the choice and the email need. */
function channelStepErrors(step: FlowStep, ctx: StepContext): StructuredProblem[] {
  const errors = unknownKeys(step, ["type"]).map((k) => problem("paylink.channel_unknown_field", `${k} is not a field of this step`, { key: k }));
  // Settings that did not validate are reported on their own.
  if (ctx.settings !== null && !emailOn(ctx.settings as PaylinkSettings | undefined)) errors.push(problem("paylink.channel_needs_email", 'the channel choice needs "email" in Paylink\'s channels setting'));
  // Without a config in view, or with Trace's settings refused (reported on their own), there is nothing to check against.
  if (ctx.settingsOf === undefined) return errors;
  const trace = ctx.settingsOf(TRACE) as TraceSettings | undefined | null;
  if (trace === null) return errors;
  for (const purpose of Object.values(PAYMENT_CHANNEL_PURPOSES)) {
    if (!(trace?.wordings ?? []).some((w) => w.purpose === purpose)) errors.push(problem("paylink.channel_needs_wording", `the channel choice needs a wording for ${purpose} in the trace settings`, { purpose }));
  }
  if (trace?.businessName === undefined) errors.push(problem("paylink.channel_needs_business_name", "the email channel needs businessName in the trace settings"));
  return errors;
}

/** Problems between Paylink's settings and what the payments adapter declares. */
function linkAdapterErrors(s: PaylinkSettings, capabilities: Readonly<Record<string, unknown>>): StructuredProblem[] {
  // Known to be absent (an engine's adapter declared nothing): refused. Not known at all: skipped.
  if (Object.hasOwn(capabilities, "payments") && capabilities.payments === undefined) {
    return [problem("paylink.adapter_capabilities_missing", "the payments adapter declares no capabilities ({ modes, minLinkMinutes, maxLinkMinutes })")];
  }
  const caps = capabilities.payments;
  if (caps === undefined) return [];
  if (!isCapabilities(caps)) return [problem("paylink.adapter_capabilities_shape", "the payments adapter's capabilities must be { modes, minLinkMinutes, maxLinkMinutes }")];
  // The provider is asked for at least its minimum plus 5 minutes, so a narrower range could never create a link.
  if (caps.maxLinkMinutes < caps.minLinkMinutes + MIN_LINK_LIFE_MINUTES) {
    return [problem("paylink.adapter_minutes_range", `the payments adapter's maxLinkMinutes must be at least its minLinkMinutes plus ${MIN_LINK_LIFE_MINUTES}`, { min: caps.minLinkMinutes, max: caps.maxLinkMinutes })];
  }
  return adapterErrors(caps, s.mode ?? "platform", s.linkLifeMinutes ?? DEFAULT_LINK_LIFE_MINUTES);
}

function isSavedCardCapabilities(value: unknown): value is SavedCardCapabilities {
  return isObject(value) && Array.isArray(value.modes) && value.modes.every((m) => (PAYMENT_MODES as readonly unknown[]).includes(m));
}

/** Problems between saved-card charges, turned on, and what the savedCards adapter declares: the mode charges are made in. */
function savedCardAdapterErrors(s: PaylinkSettings, capabilities: Readonly<Record<string, unknown>>): StructuredProblem[] {
  // Absent from the map: the adapter is missing (reported on its own), or the registry knows no capabilities.
  if (!Object.hasOwn(capabilities, "savedCards")) return [];
  const caps = capabilities.savedCards;
  if (!isSavedCardCapabilities(caps)) return [problem("paylink.saved_cards_capabilities", "the savedCards adapter's capabilities must be { modes }, each connect or platform")];
  const mode = s.mode ?? "platform";
  return caps.modes.includes(mode) ? [] : [problem("paylink.saved_cards_mode", `the savedCards adapter does not charge in ${mode} mode (it charges in: ${caps.modes.join(", ") || "none"})`, { mode, modes: caps.modes.join(", ") || "none" })];
}

export const paylinkModule: AssuranceModule = {
  manifest: {
    name: PAYLINK,
    version: "3",
    summary: "Take a payment by a hosted link sent to the subject on file, by text or by email, on the business's account or the platform's.",
    provides: { factors: [], steps: ["paylink.request", "paylink.channel"], outcomes: ["payment"] },
    scopes: { grants: [], needs: { "paylink.request": "payment.request" }, classes: { "payment.request": "money", [SAVED_CARD_SCOPE]: "money" } },
    adapters: ["payments", "messages"],
  },

  validateSettings(settings: unknown): ValidationProblem[] {
    if (settings === undefined) return [];
    if (!isObject(settings)) return [problem("paylink.settings_shape", "must be an object")];
    const errors = unknownKeys(settings, ["maxAmountMinor", "mode", "connectedAccountId", "linkLifeMinutes", "paymentMethods", "channels", "savedCardCharges"]).map((k) => problem("paylink.unknown_setting", `${k} is not a paylink setting`, { key: k }));
    if (settings.channels !== undefined) errors.push(...channelsErrors(settings.channels));
    if (settings.savedCardCharges !== undefined && typeof settings.savedCardCharges !== "boolean") errors.push(problem("paylink.saved_card_charges_shape", "savedCardCharges must be true or false"));
    if (settings.maxAmountMinor !== undefined && !isIntegerIn(settings.maxAmountMinor, 1, MAX_LINK_AMOUNT_MINOR)) {
      errors.push(problem("paylink.max_amount", `maxAmountMinor must be an integer from 1 to ${MAX_LINK_AMOUNT_MINOR}`, { max: MAX_LINK_AMOUNT_MINOR }));
    }
    errors.push(...termErrors(settings));
    const account = settings.connectedAccountId;
    if (account !== undefined && (typeof account !== "string" || !ACCOUNT_ID.test(account))) {
      errors.push(problem("paylink.connected_account_shape", "connectedAccountId must be 1 to 255 letters, digits, hyphens or underscores"));
    } else if (settings.mode === "connect" && account === undefined) {
      errors.push(problem("paylink.connect_needs_account", CONNECT_NEEDS_ACCOUNT));
    } else if (account !== undefined && settings.mode === undefined) {
      // A business account with the default mode would quietly take the money on the platform's.
      errors.push(problem("paylink.connected_account_mode", "connectedAccountId needs an explicit mode: connect, or platform with connect chosen per step"));
    }
    return errors;
  },

  checkAdapters(settings: unknown, capabilities: Readonly<Record<string, unknown>>): ValidationProblem[] {
    const s = (settings ?? {}) as PaylinkSettings;
    return [...linkAdapterErrors(s, capabilities), ...(s.savedCardCharges === true ? savedCardAdapterErrors(s, capabilities) : [])];
  },

  requiredAdapters(settings: unknown): string[] {
    const s = settings as PaylinkSettings | undefined;
    return [...(emailOn(s) ? ["payments", "messages", "emails"] : ["payments", "messages"]), ...(s?.savedCardCharges === true ? ["savedCards"] : [])];
  },

  validateStep(step: FlowStep, ctx: StepContext): ValidationProblem[] {
    if (step.type === "paylink.channel") return channelStepErrors(step, ctx);
    const errors = unknownKeys(step, ["type", "amountMinor", "currency", "amountRef", "description", "amountSource", "mode", "linkLifeMinutes", "paymentMethods"]).map(
      (k) => problem("paylink.step_unknown_field", `${k} is not a field of this step`, { key: k }),
    );
    const settings = ctx.settings as PaylinkSettings | undefined | null;
    errors.push(...requestErrors(step, settings?.maxAmountMinor));
    if (step.amountRef !== undefined && !ctx.adapters.has("amounts")) errors.push(problem("paylink.needs_amounts", NEEDS_AMOUNTS));
    errors.push(...termErrors(step));
    // Settings that did not validate are reported on their own; the cross-check needs good ones.
    if (settings !== null && (step.mode ?? settings?.mode) === "connect" && settings?.connectedAccountId === undefined) errors.push(problem("paylink.connect_needs_account", CONNECT_NEEDS_ACCOUNT));
    const caps = ctx.capabilities.payments;
    if (settings !== null && isCapabilities(caps) && (PAYMENT_MODES as readonly unknown[]).includes(step.mode ?? settings?.mode ?? "platform")) {
      const life = isIntegerIn(step.linkLifeMinutes, MIN_LINK_LIFE_MINUTES, MAX_LINK_LIFE_MINUTES) ? step.linkLifeMinutes : (settings?.linkLifeMinutes ?? DEFAULT_LINK_LIFE_MINUTES);
      errors.push(...adapterErrors(caps, (step.mode ?? settings?.mode ?? "platform") as PaymentMode, life));
    }
    return errors;
  },

  validateFlow(steps: readonly FlowStep[], ctx: StepContext): ValidationProblem[] {
    // A choice serves the one link after it: each channel step is followed by a request, before another choice.
    const errors: StructuredProblem[] = [];
    let waiting = false;
    let verified = false;
    // The level payment.request needs; without a policy in view nothing is checked against it.
    const min = ctx.policy === null ? 0 : (ctx.policy.scopes["payment.request"] ?? Infinity);
    steps.forEach((step, index) => {
      // The composition reports a step that is not an object itself (#173); skip it here, as the
      // whole-flow checks of Gate and step-up do, so a malformed step never crashes the check that
      // answers every problem at once.
      if (!isObject(step)) return;
      if (step.type === "badge.verify") {
        // The last verification is the one the call holds: it must reach payment.request and, when it lists scopes, grant it.
        verified = typeof step.level === "number" && step.level >= min && (!Array.isArray(step.scopes) || step.scopes.includes("payment.request"));
      } else if (step.type === "paylink.channel") {
        // It needs no scope in the manifest (a choice is not a money action a receipt names), so its
        // place after the verification is checked here: it asks for payment.request when it runs.
        if (!verified) errors.push(problem("paylink.channel_before_verify", `steps[${index}]: a paylink.channel step comes after a badge.verify step that grants payment.request, since it needs that scope when it runs`, { index }));
        if (waiting) errors.push(problem("paylink.channel_twice", `steps[${index}]: a second paylink.channel step before the paylink.request the first one is for`, { index }));
        waiting = true;
      } else if (step.type === "paylink.request") waiting = false;
    });
    if (waiting) errors.push(problem("paylink.channel_needs_request", "a paylink.channel step must be followed by the paylink.request step it chooses for"));
    return errors;
  },

  initCall(): JsonValue {
    return { payments: [], quote: null, channel: null, choices: 0 };
  },

  onUntrusted(s: JsonValue): JsonValue {
    // A confirmation, or a channel choice, heard before untrusted text entered the call no longer counts: ask again.
    return { ...(s as unknown as PaylinkSlice), quote: null, channel: null } as unknown as JsonValue;
  },

  enterStep(step: FlowStep, s: JsonValue): JsonValue {
    const slice = s as unknown as PaylinkSlice;
    return step.type === "paylink.channel" ? (slice.choices ?? 0) : slice.payments.length;
  },

  stepStatus(step: FlowStep, view: StepView): StepStatus {
    if (step.type === "paylink.channel") return ((view.slice as unknown as PaylinkSlice).choices ?? 0) > (view.mark as number) ? "complete" : "pending";
    const payments = (view.slice as unknown as PaylinkSlice).payments;
    if (payments.length <= (view.mark as number)) return "pending";
    const status = payments.at(-1)!.status;
    return status === "paid" ? "complete" : status === "open" ? "pending" : "failed";
  },

  receiptPart(s: JsonValue, _state: SessionState): { [key: string]: JsonValue } {
    const slice = s as unknown as PaylinkSlice;
    return {
      payments: [
        ...slice.payments.map((p) => ({
          paymentId: p.paymentId,
          status: p.status,
          amountMinor: p.amountMinor,
          currency: p.currency,
          // A payment recorded before modes existed was taken on the host's own account: platform.
          mode: p.mode ?? "platform",
          providerRef: p.linkId,
        })),
        // The end of the call settled every charge still waiting for its answer, so none is `charging` here.
        ...(slice.charges ?? []).map((c) => ({
          paymentId: c.paymentId,
          status: c.status,
          amountMinor: c.amountMinor,
          currency: c.currency,
          mode: c.mode,
          providerRef: c.providerRef ?? "",
          method: "saved_card",
        })),
      ],
    };
  },
};

// ---- runtime -------------------------------------------------------------------------------

/**
 * The checks every payment entry point makes: the flow's step, the scope, and the subject Badge
 * matched. The scope is held at the minimum the step-up rules raise it to for `amount` (VER-13;
 * null when no amount is known yet, so amount rules wait for it); `requestPayment` holds it itself
 * (`requireScope`), so the flow fails and the ledger keeps the rule, and passes `false`.
 */
function requestContext(
  rt: EngineRuntime,
  record: CallRecord,
  input: PaymentInput | undefined,
  amount: StepUpAmount | null | false,
): { step: PaylinkRequestStep | null; subject: SubjectRecord } {
  const step = stepOfType<PaylinkRequestStep>(record, "paylink.request");
  if (amount !== false && !rt.authorized(record, "payment.request", amount)) throw new EngineError("scope_denied", "the grant does not cover payment.request");
  if (step !== null && input !== undefined) throw new EngineError("invalid_input", "the flow step sets the amount; pass no input");
  return { step, subject: matchedSubject(record) };
}

const OUTSIDE_A_FLOW = "outside a flow, the amount (or amountRef), description and amountSource are required";

/** What an amount was read back for, so a read-back serves only the request it was made for. */
function specKey(spec: PaymentInput): string {
  const s = spec as Partial<FixedPaymentInput & ReferencedPaymentInput>;
  return JSON.stringify([s.amountMinor ?? null, s.currency ?? null, s.amountRef ?? null, s.description, s.amountSource]);
}

/** The amount request in force on an open call, checked: the flow step's, or outside a flow the host's. */
function readBackSpec(
  rt: EngineRuntime,
  record: CallRecord,
  input: PaymentInput | undefined,
  maxMinor: number | undefined,
  amount: StepUpAmount | null,
): { spec: PaymentInput; subject: SubjectRecord } {
  const { step, subject } = requestContext(rt, record, input, amount);
  if (record.state.phase !== "open") throw new EngineError("invalid_transition", `an amount is read back on an open call, not while ${record.state.phase}`);
  // validateConfig let a step through with a fixed amount or an amountRef, never neither.
  const spec = (step as PaymentInput | null) ?? input;
  if (spec === undefined) throw new EngineError("invalid_input", OUTSIDE_A_FLOW);
  const errors = requestErrors({ ...spec }, maxMinor);
  if (errors.length > 0) throw new EngineError("invalid_input", errors.map(problemMessage).join("; "));
  return { spec, subject };
}

/**
 * Builds the amount read-back the host speaks before a link is sent. The amount is the step's (or
 * the host's) fixed amount, or the one the `amounts` adapter resolves from its reference; it is
 * checked like any amount. The read-back replaces any earlier one on the call and waits for
 * `confirmPaymentAmount`. Its ledger entry carries the amount and the digest, never the reference.
 */
export async function readBackPayment(rt: EngineRuntime, callId: string, given?: PaymentInput): Promise<AmountReadBack> {
  const settings = rt.settings<PaylinkSettings | undefined>(PAYLINK) ?? {};
  // Read once, before the lookup: the request checked, looked up and quoted is one snapshot, so a
  // host changing its object (an amountRef) while the amount is looked up changes nothing.
  const input = given === undefined ? undefined : ({ ...given } as PaymentInput);
  const before = await rt.read(callId);
  // An amount not looked up yet waits for its answer before the step-up rules on amounts judge it.
  const known = input === undefined ? stepAmount(stepOfType<PaylinkRequestStep>(before, "paylink.request")) : stepAmount(input as unknown as Record<string, unknown>);
  const { spec, subject } = readBackSpec(rt, before, input, settings.maxAmountMinor, known ?? null);
  const named = spec as Partial<FixedPaymentInput & ReferencedPaymentInput>;
  let amount = { amountMinor: named.amountMinor!, currency: named.currency! };
  if (named.amountRef !== undefined) {
    const source = rt.adapter("amounts") as AmountSource | undefined;
    if (source === undefined) throw new EngineError("precondition_failed", NEEDS_AMOUNTS);
    const found = await source.resolve({
      workspaceId: rt.workspaceId,
      callId,
      source: spec.amountSource,
      reference: named.amountRef,
      subjectKey: subject.subjectKey,
      recordIds: [...before.state.recordIds],
    });
    // undefined too: an async resolve that falls through answers it instead of null.
    if (found === null || found === undefined) throw new EngineError("precondition_failed", "the amount source has no amount for this reference");
    amount = { amountMinor: found.amountMinor, currency: found.currency };
    const errors = requestErrors({ ...amount, description: spec.description, amountSource: spec.amountSource }, settings.maxAmountMinor);
    if (errors.length > 0) throw new EngineError("invalid_input", `the amount source answered with a bad amount: ${errors.map(problemMessage).join("; ")}`);
  }
  // Each read-back has an id of its own, in its digest: a confirmation of an earlier, identical
  // read-back (a second deposit of the same amount) never confirms this one.
  const readBack = buildAmountReadBack(before.locale, { ...amount, description: spec.description.trim() }, rt.ids.next("amt"));
  return rt.update(callId, (draft) => {
    // Checked again: the call can have moved on while the amount was looked up, and now on the
    // amount the caller will hear (a step-up rule on amounts judges it here, VER-13).
    const now = readBackSpec(rt, draft.record, input, settings.maxAmountMinor, amount);
    if (now.subject.subjectKey !== subject.subjectKey) {
      throw new EngineError("precondition_failed", "the matched subject changed while the amount was looked up; read it back again");
    }
    draft.slice<PaylinkSlice>(PAYLINK).quote = {
      spec: specKey(spec),
      subjectKey: subject.subjectKey,
      amountMinor: readBack.amountMinor,
      currency: readBack.currency,
      description: readBack.description,
      amountSource: spec.amountSource,
      digest: readBack.digest,
      readAt: rt.now(),
      confirmedAt: null,
      currencyFormat: 1,
    };
    draft.emit("payment.amount_read_back", "code", { amountMinor: readBack.amountMinor, currency: readBack.currency, amountSource: spec.amountSource, digest: readBack.digest });
    return readBack;
  });
}

/**
 * The caller said yes to the amount read back. `digest` is the read-back's digest as the host got
 * it; a different one (a newer read-back, or none) is refused, so a confirmation is only ever for
 * the amount the caller heard. Confirming twice is harmless. `confirmedBy` goes into the ledger,
 * so it is one of two fixed words, never the host's text.
 */
export async function confirmPaymentAmount(rt: EngineRuntime, callId: string, input: { digest: string; confirmedBy: "voice" | "keypad" }): Promise<void> {
  rt.settings(PAYLINK);
  if (!isObject(input)) throw new EngineError("invalid_input", "digest must be the read-back's digest");
  // Read once: the checked values are the ones compared and ledgered, so a getter or a host
  // changing the object while the update waits cannot swap them.
  const digest: unknown = input.digest;
  const confirmedBy = input.confirmedBy as unknown as string;
  if (typeof digest !== "string") throw new EngineError("invalid_input", "digest must be the read-back's digest");
  if (!CONFIRMED_BY.includes(confirmedBy)) throw new EngineError("invalid_input", "confirmedBy must be voice or keypad");
  await rt.update(callId, (draft) => {
    requestContext(rt, draft.record, undefined, null);
    // A call saved before PAY-2 has no quote field: the same as no read-back.
    const quote = draft.slice<PaylinkSlice>(PAYLINK).quote ?? null;
    if (quote === null) throw new EngineError("precondition_failed", "no amount was read back on this call");
    assertSaidFromTable(quote);
    if (!hexDigestsEqual(digest, quote.digest)) throw new EngineError("precondition_failed", "this is not the amount last read back; read it back again");
    if (quote.confirmedAt !== null) return;
    quote.confirmedAt = rt.now();
    draft.emit("payment.amount_confirmed", "caller", { digest: quote.digest, confirmedBy });
  });
}

// ---- channel ------------------------------------------------------------------------------

/** What a channel choice is judged on: the subject, the channels it can be offered, and the words for them. */
interface ChannelContext {
  subject: SubjectRecord;
  offered: PaymentChannel[];
  trace: TraceSlice;
}

/**
 * The checks a channel offer and a choice make: Paylink on, the flow on its channel step (or no
 * flow), an open call, `payment.request` covered and a keypad or PIN match standing. Email is
 * offered only with the email channel on (Paylink's `channels`) and a verified address on file; then the call must have both
 * channels' wordings in its language and the business's name, or nothing is offered (fail closed).
 */
function channelContext(rt: EngineRuntime, record: CallRecord): ChannelContext {
  rt.settings(PAYLINK);
  stepOfType<PaylinkChannelStep>(record, "paylink.channel");
  if (record.state.phase !== "open") throw new EngineError("invalid_transition", `a channel is chosen on an open call, not while ${record.state.phase}`);
  if (!rt.authorized(record, "payment.request", null)) throw new EngineError("scope_denied", "the grant does not cover payment.request");
  const subject = matchedSubject(record);
  const trace = record.modules[TRACE] as unknown as TraceSlice;
  // Email is offered only while the address on file is still the one the call kept for the
  // subject at its first read, as the verification started, the same one a receipt email goes to
  // (ADR-36): a change to the host's records since (a recheck re-reads the subject) stops the
  // offer, never redirects the link, and a call that has kept nothing (a verification that started
  // under 0.3.0) offers what is on file now, this engine's first look.
  const kept = keptEmailAddress(record, subject.subjectKey);
  const pin = kept !== undefined ? kept : subject.emailOnFile;
  const email = emailOn(rt.settings<PaylinkSettings | undefined>(PAYLINK)) && isEmailAddress(pin) && pin === subject.emailOnFile;
  if (!email) return { subject, offered: ["text"], trace };
  for (const channel of PAYMENT_CHANNELS) {
    const purpose = PAYMENT_CHANNEL_PURPOSES[channel];
    if (trace.wordings.find((w) => w.purpose === purpose)?.text[record.locale] === undefined) {
      throw new EngineError("precondition_failed", `the channel choice needs a ${record.locale} wording for ${purpose} on this call`);
    }
  }
  if (trace.businessName === null) throw new EngineError("precondition_failed", "the email channel needs the business's name on this call");
  return { subject, offered: [...PAYMENT_CHANNELS], trace };
}

/** Records a choice on the call, for the next link: the step completes, and the ledger names the channel, never the address. */
function noteChoice(rt: EngineRuntime, draft: CallDraft, channel: PaymentChannel, ctx: ChannelContext, consentId: string | null): void {
  const slice = draft.slice<PaylinkSlice>(PAYLINK);
  // The destination a link by email goes to: the address the call kept at its first read of the
  // subject, as the verification started (ADR-36), never the one on file at request time. A call
  // whose verification started under a 0.3.0 engine kept nothing: this engine's first look at it
  // is now, and it is kept here, in the one shared list, so a later verification cannot keep a
  // different address while this choice pins another. Kept as no address means no address, however
  // the records changed since.
  const pin = keepEmailAddress(draft, ctx.subject);
  slice.channel = { channel, subjectKey: ctx.subject.subjectKey, ...(channel === "email" ? { to: pin } : {}), consentId, at: rt.now() };
  slice.choices = (slice.choices ?? 0) + 1;
  draft.emit("payment.channel_chosen", consentId === null ? "code" : "caller", { channel, offered: [...ctx.offered], ...(consentId === null ? {} : { consentId }) });
}

/**
 * Offers the caller a channel for the next payment link. With a verified address on file it
 * answers both channels and the prompt the host reads (each channel's consent wording, then its
 * key, in the call's language) and writes nothing; the caller's key goes to `choosePaymentChannel`.
 * Without one, nothing is offered: the link goes by text, and that choice is recorded now (the step
 * completes, `chosen: "text"`).
 */
export async function offerPaymentChannels(rt: EngineRuntime, callId: string): Promise<PaymentChannelOffer> {
  const record = await rt.read(callId);
  const ctx = channelContext(rt, record);
  const channels = ctx.offered.map((channel) => ({ channel, key: PAYMENT_CHANNEL_KEYS[channel] }));
  if (ctx.offered.length > 1) {
    const locale = record.locale;
    const prompt = ctx.offered
      .map((channel) => `${ctx.trace.wordings.find((w) => w.purpose === PAYMENT_CHANNEL_PURPOSES[channel])!.text[locale]!.trim()} ${CHANNEL_KEY_TEXT[locale](PAYMENT_CHANNEL_KEYS[channel])}`)
      .join(" ");
    return { channels, prompt, chosen: null };
  }
  await rt.update(callId, (draft) => {
    const now = channelContext(rt, draft.record);
    // An address that came on file since the read (a restart that read the subject again) is offered next time.
    if (now.offered.length > 1) throw new EngineError("precondition_failed", "the channels changed while they were offered; offer them again");
    noteChoice(rt, draft, "text", now, null);
  });
  return { channels, prompt: null, chosen: "text" };
}

/**
 * The caller keyed their choice: `1` for text, `2` for email (`PAYMENT_CHANNEL_KEYS`), only among
 * the channels offered. With both offered, the keypress is the caller's consent to that channel:
 * recorded as a consent to `payment_link_text` or `payment_link_email` under its wording (version
 * and digest), through the ConsentStore when there is one, before the choice. The choice serves
 * the next link on the call, for the subject matched now.
 */
export async function choosePaymentChannel(rt: EngineRuntime, callId: string, input: { key: string }): Promise<{ channel: PaymentChannel }> {
  // Read once: the key checked is the one used.
  const key: unknown = isObject(input) ? input.key : undefined;
  if (typeof key !== "string") throw new EngineError("invalid_input", "key must be the digit the caller keyed");
  const ctx = channelContext(rt, await rt.read(callId));
  const channel = ctx.offered.find((c) => PAYMENT_CHANNEL_KEYS[c] === key);
  if (channel === undefined) throw new EngineError("invalid_input", `key must be one of ${ctx.offered.map((c) => PAYMENT_CHANNEL_KEYS[c]).join(", ")}`);
  const consentId =
    ctx.offered.length > 1
      ? (await recordConsent(rt, callId, { purpose: PAYMENT_CHANNEL_PURPOSES[channel], answer: "yes", channel: "call" }, (record) => matchedSubject(record).subjectKey, "paylink.channel")).consentId
      : null;
  await rt.update(callId, (draft) => {
    const now = channelContext(rt, draft.record);
    if (now.subject.subjectKey !== ctx.subject.subjectKey || now.offered.length !== ctx.offered.length) {
      throw new EngineError("precondition_failed", "the call changed while the choice was recorded; offer the channels again");
    }
    noteChoice(rt, draft, channel, now, consentId);
  });
  return { channel };
}

/**
 * The channel a new link goes by: the one chosen on the call, for this subject, or text when none
 * was. A choice that recorded a consent needs the caller's latest answer to that purpose to still
 * be yes (a later no withdraws it). Email needs the channel still on and the address still there.
 */
function chosenChannel(record: CallRecord, slice: PaylinkSlice, subject: SubjectRecord): { channel: PaymentChannel; consentId: string | null } {
  const choice = slice.channel ?? null;
  if (choice === null) return { channel: "text", consentId: null };
  if (choice.subjectKey !== subject.subjectKey) throw new EngineError("precondition_failed", "the channel was chosen for another subject; offer the channels again");
  if (choice.consentId !== null && !consentStands(record, choice.channel)) throw new EngineError("precondition_failed", "the caller withdrew their consent to this channel; offer the channels again");
  return { channel: choice.channel, consentId: choice.consentId };
}

/** A request's channel consent withdrawn: it stays open with its link, for the host to cancel or the end of the call to close. */
const WITHDRAWN = "the caller withdrew their consent to this channel; cancel the payment (cancelPaymentLink) and offer the channels again";

/** Whether the caller's latest answer to a channel's consent purpose on this call is still yes (a later no withdraws it). */
function consentStands(record: CallRecord, channel: PaymentChannel): boolean {
  const purpose = PAYMENT_CHANNEL_PURPOSES[channel];
  return (record.modules[TRACE] as unknown as TraceSlice).consents.filter((c) => c.purpose === purpose).at(-1)?.answer === "yes";
}

/**
 * The channel the call's last delivered payment link went by: the caller's choice for the payment
 * link they actually received, or text when the call sent none (or was saved before channels
 * existed). A request sits in `payments` before its link exists, and one whose send failed stays
 * there, so the last entry is not always a link the caller got. Trace reads this to send a receipt
 * link by the channel the caller chose here.
 */
export function paymentChannelOf(record: CallRecord): PaymentChannel {
  const slice = record.modules[PAYLINK] as PaylinkSlice | undefined;
  return slice?.payments.findLast((p) => p.textedAt !== null)?.channel ?? "text";
}

/**
 * The channel the call's payment link goes by: the choice the caller made and no link has used yet,
 * else the channel of the last delivered link, text when there was none. This is the reading a
 * conditioned consent step matches (ADR-38); the receipt link reads the last delivered link only
 * (`paymentChannelOf`), because its consent is asked after the payment by design.
 */
export function chosenPaymentChannel(record: CallRecord): PaymentChannel {
  const choice = (record.modules[PAYLINK] as PaylinkSlice | undefined)?.channel;
  return choice !== undefined && choice !== null ? choice.channel : paymentChannelOf(record);
}

/** A payment link as `engine.payments` shows it: what a host needs to follow it, never where it went. */
export interface PaymentLinkView {
  paymentId: string;
  status: PaymentStatus;
  amountMinor: number;
  currency: string;
  mode: PaymentMode;
  /** The business's account at the provider, in `connect` mode; null in `platform` mode. */
  connectedAccountId: string | null;
  /** The provider's id for the hosted page (for example a Checkout Session id). */
  linkId: string;
  /** How the link is sent: by text for a request saved before channels existed. */
  channel: PaymentChannel;
  requestedAt: string;
  /** When the link was sent; null while it is still being created or sent. */
  sentAt: string | null;
  /** The engine's deadline for the link; null until it is sent, and for a request saved before links had one. */
  expiresAt: string | null;
  settledAt: string | null;
}

/** A saved-card charge (PAY-4) as `engine.payments` shows it. */
export interface SavedCardChargeView {
  paymentId: string;
  status: SavedCardChargeStatus;
  amountMinor: number;
  currency: string;
  mode: PaymentMode;
  connectedAccountId: string | null;
  /** The provider's id for the charge, once it said `charged`; null otherwise. */
  providerRef: string | null;
  requestedAt: string;
  settledAt: string | null;
}

/** What `engine.payments` answers: a copy, so nothing a host does with it reaches the call. */
export interface CallPayments {
  /** The call's payment links, in the order they were requested. */
  links: PaymentLinkView[];
  /** The call's saved-card charges, in the order they were made. */
  charges: SavedCardChargeView[];
  /** The amount last read back and not yet used by a link: its read-back digest, and whether the caller confirmed it. */
  quote: { digest: string; amountMinor: number; currency: string; confirmed: boolean } | null;
  /** The channel the caller chose for the next link, not yet used by one; null when none is pending. */
  channel: PaymentChannel | null;
}

/**
 * A call's payments, read from Paylink's part of the call (absent when Paylink was off: no
 * payments). Only the fields named here, copied: never the number or address a link went to.
 */
export function callPayments(slice: PaylinkSlice | undefined): CallPayments {
  if (slice === undefined) return { links: [], charges: [], quote: null, channel: null };
  const quote = slice.quote ?? null;
  return {
    links: slice.payments.map((p) => ({
      paymentId: p.paymentId,
      status: p.status,
      amountMinor: p.amountMinor,
      currency: p.currency,
      // A request saved before modes existed was taken on the host's own account: platform. It had
      // no engine deadline either, so `expiresAt` is null for it, as for a link not sent yet.
      mode: p.mode ?? "platform",
      connectedAccountId: p.connectedAccountId ?? null,
      linkId: p.linkId,
      channel: p.channel ?? "text",
      requestedAt: p.requestedAt,
      sentAt: p.textedAt,
      expiresAt: p.expiresAt ?? null,
      settledAt: p.settledAt,
    })),
    charges: (slice.charges ?? []).map((c) => ({
      paymentId: c.paymentId,
      status: c.status,
      amountMinor: c.amountMinor,
      currency: c.currency,
      mode: c.mode,
      connectedAccountId: c.connectedAccountId,
      providerRef: c.providerRef,
      requestedAt: c.requestedAt,
      settledAt: c.settledAt,
    })),
    quote: quote === null ? null : { digest: quote.digest, amountMinor: quote.amountMinor, currency: quote.currency, confirmed: quote.confirmedAt !== null },
    channel: slice.channel?.channel ?? null,
  };
}

/** Where a link goes, by its channel: the number on file, or the verified address on file with the business's name. */
interface Destination {
  phone: string;
  email: string | null;
  businessName: string | null;
  locale: Locale;
}

function destinationFor(rt: EngineRuntime, record: CallRecord, subject: SubjectRecord, channel: PaymentChannel, pinnedEmail: string | null | undefined): Destination {
  const businessName = (record.modules[TRACE] as unknown as TraceSlice).businessName;
  if (channel === "email") {
    // The channel turned off since the choice (or a call resumed on an engine without it), or a subject read again without its address.
    if (!emailOn(rt.settings<PaylinkSettings | undefined>(PAYLINK))) throw new EngineError("precondition_failed", "the link is to be emailed, and the email channel is off");
    // The destination is pinned at the choice, the moment the caller consented, and a resume
    // carries the same pin on its request: an address the host's records changed to later on the
    // call (a keypad recheck re-reads the subject) never receives the link, and a choice or a
    // request that kept no address (none on file then, or a call saved before the pin) is
    // refused, never redirected to whatever is on file now.
    if (pinnedEmail === undefined || pinnedEmail === null || !isEmailAddress(pinnedEmail) || businessName === null) {
      throw new EngineError("precondition_failed", "the link is to be emailed, and no verified address was kept when the caller chose email");
    }
    return { phone: subject.phoneOnFile, email: pinnedEmail, businessName, locale: record.locale };
  }
  return { phone: subject.phoneOnFile, email: null, businessName, locale: record.locale };
}

/** Refuses an amount read back by an engine before the currency table: a yes to it may be to another amount. */
function assertSaidFromTable(quote: AmountQuote): void {
  if (quote.currencyFormat !== 1) throw new EngineError("precondition_failed", "the amount was read back before an update that changed how amounts are said; read it back again");
}

/**
 * The read-back a new link is for. Every link needs one, confirmed by the caller and made for this
 * request and this subject, fixed amount or not: the caller hears every amount before it is sent.
 */
function confirmedQuote(quote: AmountQuote | null, spec: PaymentInput | undefined, subject: SubjectRecord): AmountQuote {
  if (quote === null) throw new EngineError("precondition_failed", "the amount is read back and confirmed before the link is sent");
  assertSaidFromTable(quote);
  if (quote.subjectKey !== subject.subjectKey) throw new EngineError("precondition_failed", "the amount was read back for another subject; read it back again");
  if (spec !== undefined && specKey(spec) !== quote.spec) throw new EngineError("precondition_failed", "this request is not the amount read back; read it back again");
  if (quote.confirmedAt === null) throw new EngineError("precondition_failed", "the caller has not confirmed the amount read back");
  return quote;
}

/**
 * Sends a hosted payment link: by text to the number on file, or by email to the verified address
 * on file when the caller chose email (`choosePaymentChannel`). In a flow, the step sets the amount and
 * `input` must be left out; outside one, the host's code passes it (`amountSource` says where from).
 * Every link needs a read-back on the call (`readBackPayment`) that the caller confirmed
 * (`confirmPaymentAmount`), for this request, and the link is for exactly that amount.
 *
 * The request is reserved first. If creating or texting the link fails, the request stays open
 * (a provider can create a link and still fail to answer), and calling `requestPayment` again
 * resumes it with the same payment id and idempotency keys: the provider returns the same link,
 * and the text is sent again. Once texted, `expiresAt` is the engine's deadline: the host calls
 * `expirePaymentLinks` at that time (or later), which expires the link if it is still open.
 */
export async function requestPayment(
  rt: EngineRuntime,
  callId: string,
  input?: PaymentInput,
): Promise<{ paymentId: string; status: PaymentStatus; expiresAt: string | null }> {
  const settings = rt.settings<PaylinkSettings | undefined>(PAYLINK) ?? {};
  const reserved = await rt.update(callId, (draft) => {
    const slice = draft.slice<PaylinkSlice>(PAYLINK);
    const last = slice.payments.at(-1);
    const resuming = draft.record.state.phase === "paying" && last !== undefined && last.status === "open" && last.textedAt === null;
    // The scope is held to its minimum for this amount first, as every scope check (VER-13): the
    // request being resumed, else the amount the caller confirmed, else the one named (an amountRef
    // not read back yet has none, and is refused below for want of a read-back).
    const named = (stepOfType<PaylinkRequestStep>(draft.record, "paylink.request") ?? input ?? null) as Readonly<Record<string, unknown>> | null;
    const refused = rt.requireScope(draft, "payment.request", resuming ? last : (slice.quote ?? stepAmount(named) ?? null));
    if (refused !== null) return { refused };
    const { step, subject } = requestContext(rt, draft.record, input, false);
    if (resuming) {
      // Checked like a new amount, before the provider is asked: a request saved before the currency
      // table can hold a currency or a fraction that is refused now. It can still be cancelled.
      const errors = validateAmount(last.amountMinor, last.currency);
      if (errors.length > 0) throw new EngineError("invalid_input", `${errors.map(problemMessage).join("; ")}; cancel this payment request`);
      // A request whose channel the caller consented to resumes only while that consent stands: a
      // "no" since (the send failed, then the caller changed their mind) sends nothing. The request
      // stays open with its link reserved, for the host to cancel (`cancelPaymentLink`) or the end of the call to close.
      if (last.channelConsentId !== undefined && !consentStands(draft.record, last.channel!)) {
        throw new EngineError("precondition_failed", WITHDRAWN);
      }
      const where = destinationFor(rt, draft.record, subject, last.channel ?? "text", last.emailTo);
      const named = input as Partial<FixedPaymentInput & ReferencedPaymentInput> | undefined;
      // A resume names nothing, the same amount, or the same amountRef request it was made for.
      const same =
        named === undefined ||
        (named.amountRef !== undefined ? last.requestKey === specKey(named as PaymentInput) : named.amountMinor === last.amountMinor && named.currency === last.currency);
      if (!same) throw new EngineError("invalid_input", "a payment link is still being sent on this call; resume it with the same amount or amountRef, or none");
      return { request: last, ...where };
    }
    // A link already out (or a call not open) is refused as a transition, before the read-back.
    draft.assertCan({ type: "payment_requested", paymentId: "next" });
    // A saved-card charge whose outcome is not known may have taken the money: no link follows it.
    if (chargeUnsettled(slice)) throw new EngineError("precondition_failed", CHARGE_UNSETTLED);
    const { channel, consentId } = chosenChannel(draft.record, slice, subject);
    const where = destinationFor(rt, draft.record, subject, channel, slice.channel !== null && slice.channel !== undefined && slice.channel.subjectKey === subject.subjectKey ? slice.channel.to : undefined);
    // A call saved before PAY-2 has no quote field: the same as no read-back.
    const quote = confirmedQuote(slice.quote ?? null, (step as PaymentInput | null) ?? input, subject);
    const chosen: FixedPaymentInput = { amountMinor: quote.amountMinor, currency: quote.currency, description: quote.description, amountSource: quote.amountSource };
    const errors = requestErrors({ ...chosen }, settings.maxAmountMinor).map(problemMessage);
    const terms = termsFor(settings, step);
    // The config was checked when saved; a call keeps its steps while the settings can change under it.
    if (terms.mode === "connect" && terms.connectedAccountId === null) errors.push(CONNECT_NEEDS_ACCOUNT);
    // So can the engine: a call saved by an engine whose adapter took connect payments, or longer
    // links, is resumed here against this engine's adapter, before the read-back is used up.
    errors.push(...adapterErrors(rt.adapter("payments").capabilities, terms.mode, terms.linkLifeMinutes).map(problemMessage));
    if (errors.length > 0) throw new EngineError("invalid_input", errors.join("; "));
    slice.quote = null;
    // A choice serves one link.
    slice.channel = null;
    const paymentId = rt.ids.next("pay");
    const requestedAt = rt.now();
    draft.apply({ type: "payment_requested", paymentId });
    const request: PaymentRequest = {
      paymentId,
      callId,
      amountMinor: chosen.amountMinor,
      currency: chosen.currency,
      description: chosen.description.trim(),
      amountSource: chosen.amountSource,
      linkId: "",
      status: "open",
      requestedAt,
      settledAt: null,
      textedAt: null,
      channel,
      ...(consentId === null ? {} : { channelConsentId: consentId }),
      // The address this request's email goes to, pinned at the choice: a resume sends to the
      // same place. Absent on a text request, and on one saved before the pin.
      ...(channel === "email" ? { emailTo: where.email } : {}),
      // The request the read-back was made for (confirmedQuote held any request named to it).
      requestKey: quote.spec,
      ...terms,
      expiresAt: null,
      providerExpiresAt: providerExpiry(requestedAt, terms.linkLifeMinutes, rt.adapter("payments").capabilities),
      sendingSince: null,
    };
    draft.slice<PaylinkSlice>(PAYLINK).payments.push(request);
    return { request, ...where };
  });
  if ("refused" in reserved) throw reserved.refused;
  const { request } = reserved;
  // A link not known to exist yet must be created with at least the provider's shortest life left,
  // or the provider refuses it, every retry included. Too late for that: the request is expired
  // (it was never texted, so nobody holds its link) and a new one may follow.
  const caps = rt.adapter("payments").capabilities;
  // One minute over the minimum, for the provider's own latency on the create.
  if (request.linkId === "" && Date.parse(request.providerExpiresAt) - rt.clock.now().getTime() < (caps.minLinkMinutes + 1) * 60_000) {
    await rt.update(callId, (draft) => {
      const current = find(draft, request.paymentId);
      if (current.status !== "open") return;
      // Checked again in this write: another process may have created the link meanwhile, and only
      // it may decide about a link that exists (it expires it at the provider if it is too late).
      if (current.linkId !== "") throw new EngineError("precondition_failed", "another process created this payment link meanwhile");
      draft.emit("payment.link_expired", "code", { paymentId: request.paymentId, provider: "not_created", reason: "not_created_in_time" });
      settle(rt, draft, request.paymentId, "expired");
    });
    throw new EngineError("precondition_failed", "the payment link could not be created in time and the request was expired; request a new payment");
  }
  const link = await rt.adapter("payments").createLink({
    callId,
    paymentId: request.paymentId,
    amountMinor: request.amountMinor,
    currency: request.currency,
    description: request.description,
    mode: request.mode,
    ...(request.connectedAccountId === null ? {} : { connectedAccountId: request.connectedAccountId }),
    paymentMethods: request.paymentMethods,
    expiresAt: request.providerExpiresAt,
    // The mode is part of the key, so a request resumed under another mode can never replay the first.
    idempotencyKey: rt.idempotencyKey(callId, request.paymentId, "link", request.mode),
  });
  // A text that goes out this late would carry a link with less than the shortest life left, or
  // one already dead: the request is expired instead (at the provider too), and never sent.
  // The process that will text it holds a short lease, so a concurrent resume never expires the
  // link while it is being sent; once the lease lapses (that sender stopped), it may.
  let claimedAt = "";
  let recorded: { paymentId: string; status: PaymentStatus; expiresAt: string | null } | null = null;
  const claim = await rt.update(callId, (draft): "sent" | "claimed" | "late" | "settled" => {
    const pending = find(draft, request.paymentId);
    pending.linkId = link.linkId;
    if (pending.textedAt !== null) {
      recorded = { paymentId: request.paymentId, status: pending.status, expiresAt: pending.expiresAt };
      return "sent";
    }
    // Another process settled the request while this one created the link (it took too long), or
    // the call ended meanwhile (its links are being closed): the link is live at the provider but
    // must never be texted.
    // A close that has begun (a cancel, or the end of the call, waiting on the provider) counts too.
    if (pending.status !== "open" || draft.record.state.phase === "ended" || pending.closingSince !== undefined) return "settled";
    // Another sender's live lease is never replaced: it may be in the middle of the text.
    if (sending(rt, pending)) throw new EngineError("precondition_failed", "another process is texting this payment link");
    if (Date.parse(request.providerExpiresAt) - rt.clock.now().getTime() >= MIN_LINK_LIFE_MINUTES * 60_000) {
      claimedAt = rt.now();
      pending.sendingSince = claimedAt;
      return "claimed";
    }
    return "late";
  });
  // Another resume texted it and recorded the delivery while this one created the link: nothing is
  // sent again, and the delivery recorded is the answer.
  if (claim === "sent") return recorded!;
  const closeLate = async (): Promise<never> => {
    const answer = await expireAtProvider(rt, callId, request, link.linkId);
    await rt.update(callId, (draft) => {
      if (find(draft, request.paymentId).status !== "open") return;
      draft.emit("payment.link_expired", "code", { paymentId: request.paymentId, provider: answer.state, reason: "not_sent_in_time" });
      // Only an expiry the provider confirms settles it; a link no longer open waits for its webhook.
      if (answer.state === "expired") settle(rt, draft, request.paymentId, "expired");
    });
    if (answer.state === "expired") throw new EngineError("precondition_failed", "the payment link could not be texted in time and was expired; request a new payment");
    // The provider says the link is no longer open (paid, or expired on its side) before its webhook
    // came: the payment stays open until that outcome arrives, so no new payment can start yet.
    throw new EngineError("precondition_failed", "the payment link could not be texted in time and the provider says it is no longer open; wait for its outcome");
  };
  const leftMs = () => Date.parse(request.providerExpiresAt) - rt.clock.now().getTime();
  try {
    await rt.bindRef(paymentRef(request, link.linkId), callId);
    // Checked again right before the text: binding the reference can take time too.
    if (claim === "settled") {
      await expireAtProvider(rt, callId, request, link.linkId);
      throw new EngineError("precondition_failed", "the payment request was closed while its link was created; the link was expired and never texted");
    }
    if (claim === "late" || leftMs() < MIN_LINK_LIFE_MINUTES * 60_000) await closeLate();
    // Only a claimed sender gets here. Binding the reference can stall past the lease, and then a
    // cancel or the end of the call may have gone ahead (and failed to expire the link at the
    // provider). So the claim is checked again, and renewed, in a write right before the text: a
    // request closed, a call ended, or a lease another sender took since is never texted from here.
    // The lease this sender holds is fixed before the write: a retry of the write (another write
    // won the compare-and-set) compares against the same one, and the renewal is adopted only once
    // the write is saved.
    const held = claimedAt;
    let renewed = held;
    let hold: EngineError | null = null;
    const still = await rt.update(callId, (draft): "ok" | "closed" | "taken" | "held" | "withdrawn" => {
      const pending = find(draft, request.paymentId);
      if (pending.status !== "open" || draft.record.state.phase === "ended" || pending.closingSince !== undefined) return "closed";
      if (pending.textedAt !== null || pending.sendingSince !== held) return "taken";
      // A "no" to the channel's consent while the link was created or bound: nothing is sent.
      if (pending.channelConsentId !== undefined && !consentStands(draft.record, pending.channel!)) return "withdrawn";
      // Checked again before the text: a signal raised, or a time window opened, while the link was
      // being created holds the request (VER-13). The link id is kept, so a resume finds the same link.
      try {
        hold = rt.requireScope(draft, "payment.request", request);
      } catch (e) {
        hold = e as EngineError;
      }
      if (hold !== null) return "held";
      renewed = rt.now();
      pending.sendingSince = renewed;
      return "ok";
    });
    claimedAt = renewed;
    if (still === "closed") {
      await expireAtProvider(rt, callId, request, link.linkId);
      throw new EngineError("precondition_failed", "the payment request was closed while its link was being sent; the link was expired and never texted");
    }
    if (still === "withdrawn") throw new EngineError("precondition_failed", WITHDRAWN);
    if (still === "taken") throw new EngineError("precondition_failed", "another process took over texting this payment link");
    if (still === "held") throw hold!;
    // And the life left, once more: the renewal can take time too.
    if (leftMs() < MIN_LINK_LIFE_MINUTES * 60_000) await closeLate();
    if (reserved.email !== null) {
      // The life the email states: the link's, or what the provider has left of it, whichever is shorter.
      const minutes = Math.min(request.linkLifeMinutes, Math.floor(leftMs() / 60_000));
      const email = PAYMENT_EMAIL[reserved.locale];
      const amount = formatAmount(reserved.locale, request.amountMinor, request.currency);
      await (rt.adapter("emails") as EmailSender).sendEmail({
        to: reserved.email,
        subject: email.subject(reserved.businessName!),
        body: email.body(reserved.businessName!, amount, minutes, link.url),
        locale: reserved.locale,
        purpose: "payment_link",
        idempotencyKey: rt.idempotencyKey(callId, request.paymentId, "email"),
      });
    } else {
      await rt.adapter("messages").sendText({
        to: reserved.phone,
        body: paymentText(reserved.locale, link.url, request.amountMinor, request.currency),
        purpose: "payment_link",
        idempotencyKey: rt.idempotencyKey(callId, request.paymentId, "text"),
      });
    }
  } catch (error) {
    // A sender that fails (the text, or a write before it) gives its own lease back at once, so
    // the immediate retry can claim it; one another sender holds now is left as it is. A release
    // that fails leaves the lease to lapse, and the first error is the one thrown.
    if (claim === "claimed") await releaseLease(rt, callId, request.paymentId, claimedAt).catch(() => undefined);
    throw error;
  }
  return rt.update(callId, (draft) => {
    const sent = find(draft, request.paymentId);
    // Two resumes of one request can both get here: the first records the delivery, once. A request
    // the engine closed meanwhile (a cancel, or the call ended, after this sender's lease lapsed) had
    // its link expired at the provider first, so the text carried a dead link: nothing is recorded,
    // so no entry follows the close or the call's receipt.
    const closed = sent.status === "expired" || draft.record.state.phase === "ended";
    if (sent.textedAt !== null || closed) return { paymentId: request.paymentId, status: sent.status, expiresAt: sent.expiresAt };
    sent.textedAt = rt.now();
    // The link life counts from the text, but never past what the provider was asked for when the
    // link was created, so the engine never promises a deadline the link itself would not reach.
    sent.expiresAt = new Date(Math.min(Date.parse(deadline(sent.textedAt, sent.linkLifeMinutes)), Date.parse(sent.providerExpiresAt))).toISOString();
    draft.emit("payment.link_sent", "code", {
      paymentId: request.paymentId,
      linkId: link.linkId,
      amountMinor: request.amountMinor,
      currency: request.currency,
      amountSource: request.amountSource,
      mode: request.mode,
      channel: request.channel ?? "text",
      expiresAt: sent.expiresAt,
    });
    return { paymentId: request.paymentId, status: sent.status, expiresAt: sent.expiresAt };
  });
}

/** Gives a sender's lease on a link's text back, if it still holds it and nothing was texted. */
async function releaseLease(rt: EngineRuntime, callId: string, paymentId: string, held: string): Promise<void> {
  await rt.update(callId, (draft) => {
    const pending = find(draft, paymentId);
    if (pending.textedAt === null && pending.sendingSince === held) pending.sendingSince = null;
  });
}

/** The session store reference a payment link is bound under: per connected account in connect mode. */
function paymentRef(payment: Pick<PaymentRequest, "connectedAccountId">, linkId: string): string {
  return payment.connectedAccountId === null ? `payment:${linkId}` : `payment:${JSON.stringify([payment.connectedAccountId, linkId])}`;
}

/**
 * Asks the provider to expire a link, on the account the payment was taken on. Its answer goes into
 * the ledger (`payment.link_expired`'s `provider`), so it is read once and must be one of its two
 * answers: anything else ("paid", a phone number, nothing) is a provider fault, thrown like one
 * that throws, and the payment stays open.
 */
async function expireAtProvider(rt: EngineRuntime, callId: string, payment: PaymentRequest, linkId: string): Promise<{ state: "expired" | "not_open" }> {
  const answer: unknown = await rt.adapter("payments").expireLink(closeInput(rt, callId, payment, linkId, "expire"));
  const state: unknown = typeof answer === "object" && answer !== null ? (answer as { state?: unknown }).state : undefined;
  if (state !== "expired" && state !== "not_open") throw new EngineError("precondition_failed", "the payment provider answered neither expired nor not_open; the link is still open");
  return { state };
}

/** The request to close a payment's link at the provider, on its account. The operation and the mode are part of the key. */
function closeInput(rt: EngineRuntime, callId: string, payment: PaymentRequest, linkId: string, operation: "expire" | "cancel"): PaymentLinkClose {
  return {
    linkId,
    mode: payment.mode,
    ...(payment.connectedAccountId === null ? {} : { connectedAccountId: payment.connectedAccountId }),
    idempotencyKey: rt.idempotencyKey(callId, payment.paymentId, operation, payment.mode),
  };
}

function deadline(from: string, minutes: number): string {
  return new Date(Date.parse(from) + minutes * 60_000).toISOString();
}

function find(draft: CallDraft, paymentId: string): PaymentRequest {
  return draft.slice<PaylinkSlice>(PAYLINK).payments.find((p) => p.paymentId === paymentId)!;
}

/** Settles an open request. The session leaves `paying` only if it is still there (a call can end first). */
function settle(rt: EngineRuntime, draft: CallDraft, paymentId: string, status: Exclude<PaymentStatus, "open">): void {
  const request = find(draft, paymentId);
  request.status = status;
  request.settledAt = rt.now();
  if (draft.record.state.phase === "paying") draft.apply({ type: "payment_settled", paymentId });
  draft.emit("payment.settled", "system", { paymentId, status });
}

/**
 * The payment provider's verified webhook outcome. "Paid" only when the provider says paid; each
 * request settles once. An outcome from another account than the payment's (a connect-mode
 * payment's event without its connected account, or a platform payment's event from a connected
 * account) is ignored and written to the ledger.
 *
 * The one exception to settling once: a payment the engine closed (cancelled, its call ended, its
 * deadline came) can still be paid at the provider, by a caller already on the page. The money
 * moved, so it is recorded as paid, flagged `late` in the ledger. The session does not move.
 */
export async function applyPaymentOutcome(
  rt: EngineRuntime,
  given: PaymentOutcome & { paymentIntentId?: string },
): Promise<{ applied: false; unbound?: true } | { applied: true; callId: string; status: PaymentStatus }> {
  // One snapshot, taken before the first wait: the link looked up, the account checked and the
  // payment settled are the same one, even if the host reuses its object while the lookup runs.
  const outcome = { ...given };
  // A connect-mode payment is bound under its account, so two accounts' link ids never collide. A
  // platform payment's binding is tried last, so a connected account's event for one is seen (and
  // written down as ignored) rather than lost.
  const account = outcome.account ?? null;
  const callId = (account === null ? null : await rt.resolveRef(paymentRef({ connectedAccountId: account }, outcome.linkId))) ?? (await rt.resolveRef(paymentRef({ connectedAccountId: null }, outcome.linkId)));
  // No call holds this link yet: its reference may still be being bound (the provider can answer
  // before the engine wrote it down). `unbound` tells the host to have the event delivered again.
  if (callId === null) return { applied: false, unbound: true };
  const { result, paymentIntentId } = await rt.update(callId, (draft) => {
    const payments = draft.slice<PaylinkSlice>(PAYLINK).payments.filter((p) => p.linkId === outcome.linkId);
    const request = payments.find((p) => p.connectedAccountId === account) ?? payments[0]!;
    if (!outcomeAccountMatches(request, outcome)) {
      draft.emit("payment.outcome_ignored", "system", { paymentId: request.paymentId, reason: "account" });
      return { result: { applied: false } as const, paymentIntentId: undefined };
    }
    const status = settlementFor(outcome);
    // A platform payment's disputes name its payment intent, not the page: it is kept to bind,
    // whenever it is paid (late too: a disputed late payment is still the platform's).
    const keepIntent = () => {
      if (request.mode === "platform" && outcome.paymentIntentId !== undefined) request.paymentIntentId ??= outcome.paymentIntentId;
    };
    // Money that moved is always recorded: a payment the engine had expired (its own deadline, or a
    // race with a slow create) and the provider then reports paid becomes paid, flagged as late.
    if (request.status === "expired" && status === "paid") {
      request.status = "paid";
      request.settledAt = rt.now();
      keepIntent();
      draft.emit("payment.settled", "system", { paymentId: request.paymentId, status: "paid", late: true });
      return { result: { applied: true, callId, status } as const, paymentIntentId: request.paymentIntentId };
    }
    if (request.status === "open" && status !== null) {
      settle(rt, draft, request.paymentId, status);
      if (status === "paid") keepIntent();
      return { result: { applied: true, callId, status } as const, paymentIntentId: request.paymentIntentId };
    }
    // Paid already, by an outcome that named no payment intent: a later one that names it is kept.
    if (request.status === "paid" && status === "paid") keepIntent();
    return { result: { applied: false } as const, paymentIntentId: request.paymentIntentId };
  });
  // Bound after the write, and again on every later outcome for the link, so a bind that failed
  // is made when the provider sends the event again.
  if (paymentIntentId !== undefined) await rt.bindRef(paymentIntentRef(paymentIntentId), callId);
  return result;
}

/** The provider reference a payment intent is bound under, so a dispute can land on any process. */
export function paymentIntentRef(paymentIntentId: string): string {
  return `payment_intent:${paymentIntentId}`;
}

/**
 * Expires every texted link of a call that is still open at or after its deadline, at the
 * provider first. The host calls it at the `expiresAt` that `requestPayment` returned, or later
 * (a timer, a sweep); calling it early or twice does nothing. A link the provider says is no
 * longer open is left for its webhook to settle (it may have been paid at the last moment).
 */
export async function expirePaymentLinks(rt: EngineRuntime, callId: string): Promise<{ expired: string[] }> {
  const record = await rt.read(callId);
  const slice = record.modules[PAYLINK] as unknown as PaylinkSlice | undefined;
  if (slice === undefined) throw new EngineError("module_disabled", `${PAYLINK} was off when this call started`);
  const now = rt.clock.now().getTime();
  const due = slice.payments.filter((p) => p.status === "open" && p.expiresAt !== null && Date.parse(p.expiresAt) <= now);
  const expired: string[] = [];
  for (const payment of due) {
    const answer = await expireAtProvider(rt, callId, payment, payment.linkId);
    const settled = await rt.update(callId, (draft) => {
      const request = find(draft, payment.paymentId);
      if (request.status !== "open") return false;
      draft.emit("payment.link_expired", "code", { paymentId: payment.paymentId, provider: answer.state });
      if (answer.state !== "expired") return false;
      settle(rt, draft, payment.paymentId, "expired");
      return true;
    });
    if (settled) expired.push(payment.paymentId);
  }
  return { expired };
}

// ---- saved-card charges (PAY-4) --------------------------------------------------------------

/** How long the end of a call waits for a saved-card charge's answer before it settles it unknown. */
const CHARGE_LEASE_MS = 60_000;
/**
 * How long after a charge was reserved the ended call's record is kept for an answer still on its
 * way (`chargeAnswerDue`): a sender that has not answered by then is taken to have stopped.
 */
const CHARGE_ANSWER_WAIT_MS = 24 * 60 * 60_000;

const CHARGE_UNSETTLED = "a saved-card charge on this call has no known outcome, so no other payment is taken on this call; settle it with the provider";

/** Whether a saved-card charge of the call is still waiting for its answer, or answered nothing that can be read. */
function chargeUnsettled(slice: PaylinkSlice): boolean {
  return (slice.charges ?? []).some((c) => c.status === "charging" || c.status === "unknown");
}

/** What `chargeSavedCard` answers: the status the call holds. `unknown` is never charged nor declined: do not assume either. */
export interface SavedCardChargeAnswer {
  paymentId: string;
  status: Exclude<SavedCardChargeStatus, "charging">;
}

/**
 * Charges the card the business already holds for the matched subject (PAY-4), through the
 * `savedCards` adapter, for the amount the caller heard read back and confirmed. Only with Paylink's
 * `savedCardCharges` on, outside a flow, on an open call, with a keypad or PIN match and a grant
 * that covers `payment.saved_card` (a money scope, never below level 2) at its minimum for that
 * amount. The host's code passes the request it read back (`readBackPayment`); the read-back is used
 * up by the charge.
 *
 * The charge is reserved in one write, sent once with an idempotency key the engine derives, and
 * its answer committed in another. It is never retried: an answer that was lost or cannot be read is
 * recorded `unknown`, never as charged, and while a charge of the call is unknown (or still waiting)
 * no other charge or payment link is taken on that call. A charge whose 60 seconds ran out before it
 * could be sent is never sent: it is recorded `not_sent`, and this throws `precondition_failed`.
 */
export async function chargeSavedCard(rt: EngineRuntime, callId: string, given: PaymentInput): Promise<SavedCardChargeAnswer> {
  const settings = rt.settings<PaylinkSettings | undefined>(PAYLINK) ?? {};
  if (settings.savedCardCharges !== true) throw new EngineError("precondition_failed", "saved-card charges are off in Paylink's settings");
  // Read once: the request checked against the read-back is the one charged.
  const input = isObject(given) ? ({ ...given } as PaymentInput) : undefined;
  const reserved = await rt.update(callId, (draft) => {
    // Outside a flow only: checked first, so a refused host call never fails a flow's step.
    if (stepOfType<PaylinkRequestStep>(draft.record, "paylink.request") !== null) throw new EngineError("precondition_failed", "a saved-card charge is a host call outside a flow");
    const slice = draft.slice<PaylinkSlice>(PAYLINK);
    // The scope is held to its minimum for the amount the caller confirmed (VER-13).
    const refused = rt.requireScope(draft, SAVED_CARD_SCOPE, slice.quote ?? null);
    if (refused !== null) return { refused };
    if (draft.record.state.phase !== "open") throw new EngineError("invalid_transition", `a saved card is charged on an open call, not while ${draft.record.state.phase}`);
    const subject = matchedSubject(draft.record);
    if (chargeUnsettled(slice)) throw new EngineError("precondition_failed", CHARGE_UNSETTLED);
    if (input === undefined) throw new EngineError("invalid_input", OUTSIDE_A_FLOW);
    const quote = confirmedQuote(slice.quote ?? null, input, subject);
    // Checked again against the limit in force: the settings can change between the read-back and the charge.
    const errors = requestErrors({ amountMinor: quote.amountMinor, currency: quote.currency, description: quote.description, amountSource: quote.amountSource }, settings.maxAmountMinor);
    if (errors.length > 0) throw new EngineError("invalid_input", errors.map(problemMessage).join("; "));
    // The settings were checked when saved: connect mode always names the business's account.
    const terms = termsFor(settings, null);
    slice.quote = null;
    const charge: SavedCardCharge = {
      paymentId: rt.ids.next("pay"),
      amountMinor: quote.amountMinor,
      currency: quote.currency,
      description: quote.description,
      amountSource: quote.amountSource,
      mode: terms.mode,
      connectedAccountId: terms.connectedAccountId,
      status: "charging",
      providerRef: null,
      requestedAt: rt.now(),
      settledAt: null,
    };
    (slice.charges ??= []).push(charge);
    draft.emit("payment.card_charge_requested", "code", { paymentId: charge.paymentId, amountMinor: charge.amountMinor, currency: charge.currency, amountSource: charge.amountSource, mode: charge.mode });
    return { charge, subjectKey: subject.subjectKey };
  });
  if ("refused" in reserved) throw reserved.refused;
  const { charge, subjectKey } = reserved;
  // The reservation's write returns once its ledger entries are appended, which can take a while:
  // the charge is read again, with nothing awaited between this check and the send. One whose 60
  // seconds ran out (the end of the call may settle it unknown from then on) is never sent.
  const held = ((await rt.read(callId)).modules[PAYLINK] as unknown as PaylinkSlice).charges!.find((c) => c.paymentId === charge.paymentId)!;
  if (held.status !== "charging" || rt.clock.now().getTime() - Date.parse(charge.requestedAt) >= CHARGE_LEASE_MS) {
    await rt.update(callId, (draft) => {
      const c = draft.slice<PaylinkSlice>(PAYLINK).charges!.find((x) => x.paymentId === charge.paymentId)!;
      // Only this process sends the charge, so it is still waiting, or settled unknown by the end of
      // the call (flagged late): either way nothing was sent.
      const late = c.status === "unknown" ? { late: true } : {};
      delete c.answerDue;
      c.status = "not_sent";
      c.settledAt = rt.now();
      draft.emit("payment.card_not_sent", "code", { paymentId: c.paymentId, reason: "lease_lapsed", ...late });
    });
    throw new EngineError("precondition_failed", "the saved card was not charged: the charge could not be sent within its 60 seconds; read the amount back again");
  }
  let answer: SavedCardChargeResult | "lost" | "malformed";
  try {
    answer = readChargeAnswer(
      await rt.adapter("savedCards").charge({
        callId,
        paymentId: charge.paymentId,
        subjectKey,
        amountMinor: charge.amountMinor,
        currency: charge.currency,
        description: charge.description,
        mode: charge.mode,
        ...(charge.connectedAccountId === null ? {} : { connectedAccountId: charge.connectedAccountId }),
        idempotencyKey: rt.idempotencyKey(callId, charge.paymentId, "charge", charge.mode),
        // The lease's end: a sender paused after the check above is told not to send past it.
        notAfter: new Date(Date.parse(charge.requestedAt) + CHARGE_LEASE_MS).toISOString(),
      }),
    );
  } catch {
    // The answer was lost (a timeout, a dropped connection, a provider error): the card may or may
    // not have been charged. Recorded so, and never sent again.
    answer = "lost";
  }
  // What a readable answer settles the charge at, and the entry that says so.
  const settled =
    answer === "lost" || answer === "malformed"
      ? null
      : answer.outcome === "charged"
        ? ({ status: "paid", providerRef: answer.providerRef, event: "payment.card_charged", detail: { paymentId: charge.paymentId, providerRef: answer.providerRef, amountMinor: charge.amountMinor, currency: charge.currency, mode: charge.mode } } as const)
        : ({ status: "declined", providerRef: null, event: "payment.card_declined", detail: { paymentId: charge.paymentId, reason: declineCode(answer.reason) } } as const);
  try {
    return await rt.update(callId, (draft) => {
      const c = draft.slice<PaylinkSlice>(PAYLINK).charges!.find((x) => x.paymentId === charge.paymentId)!;
      // Only this process sends the charge, so it is still `charging`, or `unknown` when the call
      // ended first (`settleChargesAtEnd`): an answer that comes after that is recorded, flagged late.
      // Whatever came back, the sender is done, so the record need not wait for it any more.
      delete c.answerDue;
      if (settled === null) {
        if (c.status === "charging") {
          c.status = "unknown";
          c.settledAt = rt.now();
          draft.emit("payment.card_unknown", "code", { paymentId: c.paymentId, reason: answer === "lost" ? "answer_lost" : "malformed_answer" });
        }
      } else {
        const late = c.status !== "charging" ? { late: true } : {};
        c.status = settled.status;
        c.providerRef = settled.providerRef;
        c.settledAt = rt.now();
        draft.emit(settled.event, "code", { ...settled.detail, ...late });
      }
      return { paymentId: c.paymentId, status: c.status as SavedCardChargeAnswer["status"] };
    });
  } catch (error) {
    // The host removed the ended call's record while this answer was on its way, which removeCall
    // allows only once the answer is a day overdue (`chargeAnswerDue`): the answer still reaches the
    // ledger, flagged late, once per charge, and the host gets it. A lost answer adds nothing to
    // `unknown`. This append has no outbox, so a ledger that fails it fails the call here.
    if (settled === null || !(error instanceof EngineError && error.code === "unknown_call")) throw error;
    await rt.append({
      eventId: JSON.stringify([rt.workspaceId, callId, settled.event, charge.paymentId]),
      callId,
      actor: "code",
      event: settled.event,
      at: rt.now(),
      detail: { ...settled.detail, late: true },
    });
    return { paymentId: charge.paymentId, status: settled.status };
  }
}

/**
 * A saved-card adapter's answer, read once and checked: a charge with a provider id, or a decline
 * with a string reason. Anything else does not establish what the provider did: "malformed",
 * recorded as unknown, never as charged or declined.
 */
function readChargeAnswer(raw: unknown): SavedCardChargeResult | "malformed" {
  if (!isObject(raw)) return "malformed";
  const { outcome, providerRef, reason } = raw;
  // A provider's id, as the ledger and the receipt carry it: letters, digits, `_` and `-` (never a lone surrogate), and never a card number.
  if (outcome === "charged" && typeof providerRef === "string" && ACCOUNT_ID.test(providerRef) && !detailCarriesCardNumber(providerRef)) return { outcome, providerRef };
  if (outcome === "declined" && typeof reason === "string") return { outcome, reason };
  return "malformed";
}

/** A provider's decline reason as a short code for the ledger, never a card number; anything else becomes "declined". */
function declineCode(reason: string): string {
  return /^[a-z][a-z0-9_]{0,31}$/.test(reason) && !detailCarriesCardNumber(reason) ? reason : "declined";
}

/**
 * In the write that ends a call: refuses (`precondition_failed`) while a saved-card charge has been
 * waiting for its answer less than 60 seconds, so its answer is recorded before the receipt; a
 * charge waiting longer is settled `unknown` (the process that sent it may have stopped). Nothing
 * to do on a call that started with Paylink off, or made no charge.
 */
export function settleChargesAtEnd(rt: EngineRuntime, draft: CallDraft): void {
  const slice = draft.record.modules[PAYLINK] as unknown as PaylinkSlice | undefined;
  const now = rt.clock.now().getTime();
  for (const c of slice?.charges ?? []) {
    if (c.status !== "charging") continue;
    if (now - Date.parse(c.requestedAt) < CHARGE_LEASE_MS) throw new EngineError("precondition_failed", "a saved card is being charged on this call; end the call once it answers");
    c.status = "unknown";
    c.settledAt = rt.now();
    c.answerDue = true;
    draft.emit("payment.card_unknown", "system", { paymentId: c.paymentId, reason: "no_answer_recorded" });
  }
}

/**
 * Whether an ended call's record is still kept for a saved-card answer on its way: a charge the end
 * settled `unknown` whose sender has not recorded what came back, reserved less than a day ago.
 * While it is, `removeCall` is refused, so the late answer is written with the record, through its
 * outbox, and a ledger that fails it leaves it pending for `flushLedger`.
 */
export function chargeAnswerDue(rt: EngineRuntime, record: CallRecord): boolean {
  const now = rt.clock.now().getTime();
  const slice = record.modules[PAYLINK] as unknown as PaylinkSlice | undefined;
  return (slice?.charges ?? []).some((c) => c.answerDue === true && now - Date.parse(c.requestedAt) < CHARGE_ANSWER_WAIT_MS);
}

/** The key instruction after each channel's wording in the channel prompt, in every supported locale (SPEC.md section 16). */
export const CHANNEL_KEY_TEXT: Record<Locale, (key: string) => string> = {
  en: (key) => `Press ${key}.`,
  fr: (key) => `Appuyez sur ${key}.`,
  es: (key) => `Pulse ${key}.`,
};

/**
 * The payment link email, in every supported locale (SPEC.md section 16). It names the merchant,
 * the amount, the link's life and the link, so a forwarded copy holds nothing more: never a code,
 * a phone number or an account number.
 */
export const PAYMENT_EMAIL: Record<Locale, { subject: (business: string) => string; body: (business: string, amount: string, minutes: number, url: string) => string }> = {
  en: {
    subject: (business) => `Your secure payment link from ${business}`,
    body: (business, amount, minutes, url) =>
      `${business} sent you a secure payment link for ${amount}. It works once and expires in ${minutes} minutes.\n\n${url}\n\nIf you did not ask for this payment, do not use the link.`,
  },
  fr: {
    subject: (business) => `Votre lien de paiement sécurisé de ${business}`,
    body: (business, amount, minutes, url) =>
      `${business} vous a envoyé un lien de paiement sécurisé pour ${amount}. Il ne sert qu'une fois et expire dans ${minutes} minutes.\n\n${url}\n\nSi vous n'avez pas demandé ce paiement, n'utilisez pas le lien.`,
  },
  es: {
    subject: (business) => `Su enlace de pago seguro de ${business}`,
    body: (business, amount, minutes, url) =>
      `${business} le envió un enlace de pago seguro por ${amount}. Sirve una sola vez y caduca en ${minutes} minutos.\n\n${url}\n\nSi no solicitó este pago, no use el enlace.`,
  },
};

/** The payment link text, in every supported locale (SPEC.md section 16). */
export const PAYMENT_TEXT: Record<Locale, (amount: string, url: string) => string> = {
  en: (amount, url) => `Your secure payment link for ${amount}: ${url}`,
  fr: (amount, url) => `Votre lien de paiement sécurisé pour ${amount} : ${url}`,
  es: (amount, url) => `Su enlace de pago seguro por ${amount}: ${url}`,
};

/**
 * Closes one open payment for good: settles it `expired`, at the provider first when a link exists.
 * Unlike the deadline, a `not_open` answer settles it too, because the engine stops waiting for
 * it: a payment that went through after all is recorded by its webhook as a late payment. A
 * request whose link was never created (or whose create was never answered) is settled here
 * alone, in one write, and `requestPayment` closes the link at the provider if one comes back.
 * Returns the payment's status, which is the one it had when it was no longer open.
 */
async function closePayment(rt: EngineRuntime, callId: string, paymentId: string, reason: "cancelled" | "call_ended"): Promise<PaymentStatus> {
  const close = (draft: CallDraft, provider: "expired" | "not_open" | "not_created"): PaymentStatus => {
    draft.emit("payment.link_expired", "code", { paymentId, provider, reason });
    settle(rt, draft, paymentId, "expired");
    return "expired";
  };
  const seen = await rt.update(callId, (draft) => {
    const request = draft.slice<PaylinkSlice>(PAYLINK).payments.find((p) => p.paymentId === paymentId);
    if (request === undefined) throw new EngineError("invalid_input", "no payment with that id on this call");
    if (request.status !== "open") return request.status;
    // The link id is written once, so a request without one here is closed before any link can be texted.
    if (request.linkId === "") return close(draft, "not_created");
    // A process is texting the link now: closing it under that sender would text a dead link.
    if (sending(rt, request)) throw new EngineError("precondition_failed", "a payment link is being texted on this call; close it once it is sent");
    // The close is claimed in this write, before the provider is asked: no sender texts the link
    // from now on (it would be a dead one), and a close that fails at the provider can be tried
    // again without a sender taking over meanwhile.
    request.closingSince ??= rt.now();
    return structuredClone(request);
  });
  if (typeof seen === "string") return seen;
  const links = rt.adapter("payments");
  const answer =
    reason === "cancelled" && links.cancel !== undefined ? await links.cancel(closeInput(rt, callId, seen, seen.linkId, "cancel")) : await expireAtProvider(rt, callId, seen, seen.linkId);
  // The provider's answer goes into the ledger: anything but its two answers is a provider fault,
  // like one that throws, so the payment stays open and the next cancel or endCall closes it.
  const state: unknown = isObject(answer) ? answer.state : undefined;
  if (state !== "expired" && state !== "not_open") throw new EngineError("precondition_failed", "the payment provider answered neither expired nor not_open; the link is still open");
  return rt.update(callId, (draft) => {
    const request = find(draft, paymentId);
    return request.status === "open" ? close(draft, state) : request.status;
  });
}

/**
 * Cancels a payment's link: the caller changed their mind. Through `PaymentLinks.cancel` when the
 * adapter has it, else `expireLink`. The request settles `expired` (its flow step fails) and the
 * session leaves `paying`. It needs no scope, since it only closes, and cancelling a payment that
 * is no longer open changes nothing and returns its status.
 */
export async function cancelPaymentLink(rt: EngineRuntime, callId: string, paymentId: string): Promise<{ paymentId: string; status: PaymentStatus }> {
  return { paymentId, status: await closePayment(rt, callId, paymentId, "cancelled") };
}

/**
 * Expires every open payment of an ended call, at the provider first (`expireLink`), so the
 * receipt shows them `expired` and no link outlives its call. Nothing to do on a call that
 * started with Paylink off.
 */
export async function expireOpenPayments(rt: EngineRuntime, record: CallRecord): Promise<void> {
  for (const payment of openPayments(record)) await closePayment(rt, record.state.callId, payment.paymentId, "call_ended");
}

/** Whether a process holds the lease to text this request's link now (it claimed it and has not recorded the text). */
function sending(rt: EngineRuntime, payment: PaymentRequest): boolean {
  return payment.textedAt === null && payment.sendingSince !== null && rt.clock.now().getTime() - Date.parse(payment.sendingSince) < SEND_LEASE_MS;
}

/**
 * Refuses, inside the write that ends a call, while a payment link is being texted: the call ends
 * once the text is recorded or the sender's lease lapses, so no text goes out, and no entry is
 * written, after the call ended. Nothing to check on a call that started with Paylink off.
 */
export function assertNoSendInFlight(rt: EngineRuntime, record: CallRecord): void {
  if (openPayments(record).some((p) => sending(rt, p))) {
    throw new EngineError("precondition_failed", "a payment link is being texted on this call; end the call once it is sent");
  }
}

/** A call's payments still open; none on a call that started with Paylink off. */
export function openPayments(record: CallRecord): PaymentRequest[] {
  const slice = record.modules[PAYLINK] as unknown as PaylinkSlice | undefined;
  return (slice?.payments ?? []).filter((p) => p.status === "open");
}


function paymentText(locale: Locale, url: string, amountMinor: number, currency: string): string {
  return PAYMENT_TEXT[locale](formatAmount(locale, amountMinor, currency), url);
}
