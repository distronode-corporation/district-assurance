// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Amounts from code (PAY-2). A `paylink.request` step carries a fixed amount, or names a reference
// that the host's `AmountSource` adapter resolves (a record, the business's endpoint, a price
// list). Either way code builds the read-back, the caller hears the amount and confirms it, and
// only then is the link texted. The read-back's digest binds the confirmation to what was heard.
import type { AmountLookup, AmountSource } from "../core/adapters.ts";
import { canonicalJson } from "../core/canonical.ts";
import { EngineError } from "../core/errors.ts";
import { sha256Hex } from "../core/hash.ts";
import type { Locale } from "../core/runtime.ts";
import { UNKNOWN_CURRENCY, currencyRule } from "./currency.ts";
import type { AmountSourceKind } from "./payment.ts";

/** A reference an `AmountSource` resolves: 1 to 64 of letters, digits, `.`, `:`, `-`, `_`. */
export const AMOUNT_REF = /^[A-Za-z0-9.:_-]{1,64}$/;

/** An amount read back to the caller on this call, waiting for (or holding) their confirmation. */
export interface AmountQuote {
  /** What the amount was read back for (the step's or the host's request), so a different request cannot use it. */
  spec: string;
  /** The subject matched when the amount was looked up; the link goes only to that subject. */
  subjectKey: string;
  amountMinor: number;
  currency: string;
  description: string;
  amountSource: AmountSourceKind;
  /** SHA-256 over the read-back the caller heard. */
  digest: string;
  readAt: string;
  confirmedAt: string | null;
  /**
   * How the amount was said: 1 is with the decimals of the currency table (`currencyRule`). Absent on
   * an amount read back before the table, which may have been said 100 times too high: it is never
   * confirmed or paid, only read back again.
   */
  currencyFormat?: 1;
}

export interface AmountReadBack {
  /** The line the host speaks, built by code in the call's locale, with the fixed confirm prompt. */
  text: string;
  /** What the host passes back to `confirmPaymentAmount` once the caller said yes. */
  digest: string;
  amountMinor: number;
  currency: string;
  description: string;
}

/**
 * Where each locale's amounts are formatted: English and French as in Canada, Spanish as in the
 * United States (`$1,500.50`, a period before the cents).
 */
export const AMOUNT_REGION: Record<Locale, string> = { en: "en-CA", fr: "fr-CA", es: "es-US" };

/**
 * Formats an amount in minor units with the decimals it is charged in (`currencyRule`), all of them
 * shown. Throws `invalid_input` for a currency the engine does not take.
 */
export function formatAmount(locale: Locale, amountMinor: number, currency: string): string {
  const digits = currencyRule(currency.toLowerCase())?.decimals;
  if (digits === undefined) throw new EngineError("invalid_input", UNKNOWN_CURRENCY);
  const format = new Intl.NumberFormat(AMOUNT_REGION[locale], { style: "currency", currency: currency.toUpperCase(), minimumFractionDigits: digits, maximumFractionDigits: digits });
  return format.format(amountMinor / 10 ** digits);
}

/** The amount read-back, in every locale, ending with the fixed confirm prompt (SPEC.md section 16). */
export const AMOUNT_READBACK_TEXT: Record<Locale, (amount: string, description: string) => string> = {
  en: (amount, description) => `The amount to pay is ${amount}, for ${description}. Is that correct?`,
  fr: (amount, description) => `Le montant à payer est de ${amount}, pour ${description}. Est-ce exact ?`,
  es: (amount, description) => `El importe a pagar es de ${amount}, por ${description}. ¿Es correcto?`,
};

/**
 * The amount read-back in the call's locale, and its digest:
 * `SHA-256(canonicalJson({amountMinor, currency, description, locale, readBackId, text}))`, where
 * `readBackId` is the engine's own id for this read-back, so two identical read-backs never share a digest.
 */
export function buildAmountReadBack(locale: Locale, amount: { amountMinor: number; currency: string; description: string }, readBackId: string): AmountReadBack {
  const text = AMOUNT_READBACK_TEXT[locale](formatAmount(locale, amount.amountMinor, amount.currency), amount.description);
  const digest = sha256Hex(canonicalJson({ amountMinor: amount.amountMinor, currency: amount.currency, description: amount.description, locale, readBackId, text }));
  return { text, digest, amountMinor: amount.amountMinor, currency: amount.currency, description: amount.description };
}

/**
 * The reference `AmountSource`: a fixed price list, by reference. It answers `price_list` lookups
 * only; a host's own source reads its records or calls the business's endpoint.
 */
export class PriceListAmounts implements AmountSource {
  readonly #prices: Map<string, { amountMinor: number; currency: string }>;

  constructor(prices: Readonly<Record<string, { amountMinor: number; currency: string }>>) {
    this.#prices = new Map(Object.entries(prices).map(([ref, { amountMinor, currency }]) => [ref, { amountMinor, currency }]));
  }

  async resolve(input: AmountLookup): Promise<{ amountMinor: number; currency: string } | null> {
    const price = input.source === "price_list" ? this.#prices.get(input.reference) : undefined;
    return price === undefined ? null : { ...price };
  }
}
