// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The currencies the engine takes, in one place for everything that shows, speaks or checks an
// amount (SPEC.md section 14).

/** How one currency's `amountMinor` is written: its decimals, and the step it must be a multiple of. */
export interface CurrencyRule {
  decimals: 0 | 2 | 3;
  step: 1 | 10 | 100;
}

const rows = (codes: string, rule: CurrencyRule) => codes.split(" ").map((code) => [code, rule] as const);

/**
 * The unit Stripe charges in, which is not always the one `Intl` shows (ISK, HUF, COP and others
 * have no decimals there). A currency is in this list by name or it is refused: a guess of its
 * decimals can be wrong by a factor of 100.
 *
 * Source: https://docs.stripe.com/currencies, checked on 2026-12-22 for two decimals as the
 * default, for ISK, UGX, HUF and TWD having two, and for the zero-decimal list. UGX is on that
 * list too, but the page's special case for it (two decimals ending in 00) is the specific rule.
 * HUF and TWD can be charged in fractions there but only paid out whole, so they are held to whole
 * amounts here. The page names no three-decimal currency: those five follow ISO 4217, with a last
 * digit of 0. The other two-decimal codes are ISO 4217 currencies in use, not checked one by one.
 */
const CURRENCIES: ReadonlyMap<string, CurrencyRule> = new Map([
  ...rows("bif clp djf gnf jpy kmf krw mga pyg rwf vnd vuv xaf xof xpf", { decimals: 0, step: 1 }),
  ...rows("bhd jod kwd omr tnd", { decimals: 3, step: 10 }),
  ...rows("huf isk twd ugx", { decimals: 2, step: 100 }),
  ...rows(
    "aed afn all amd aoa ars aud awg azn bam bbd bdt bmd bnd bob brl bsd bwp byn bzd cad cdf chf cny cop crc cve czk " +
      "dkk dop dzd egp etb eur fjd fkp gbp gel gip gmd gtq gyd hkd hnl htg idr ils inr jmd kes kgs khr kyd kzt lak lbp " +
      "lkr lrd lsl mad mdl mkd mmk mnt mop mur mvr mwk mxn myr mzn nad ngn nio nok npr nzd pab pen pgk php pkr pln " +
      "qar ron rsd sar sbd scr sek sgd shp sle sos srd szl thb tjs top try ttd tzs uah usd uyu uzs wst xcd xcg yer zar zmw",
    { decimals: 2, step: 1 },
  ),
]);

/** What a currency with no rule is refused with. */
export const UNKNOWN_CURRENCY = "currency is not one the engine knows the decimals of";

/** The rule of a lower-case currency code, or undefined for a currency the engine does not take. */
export function currencyRule(currency: string): CurrencyRule | undefined {
  return CURRENCIES.get(currency);
}
