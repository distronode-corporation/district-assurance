// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The decimals of an amount, in one place for everything that shows, speaks or checks one.

/**
 * How many decimals `amountMinor` carries where it is not two: the unit Stripe charges in, which
 * is not always the one `Intl` shows (ISK, HUF and UGX have no decimals there). Every amount shown
 * or spoken reads this table, so it is the amount charged.
 *
 * Source: https://docs.stripe.com/currencies, read on 2026-12-22 for the default of two decimals,
 * and for ISK, UGX, HUF and TWD having two. The entries below were not checked against that page
 * when they were written: check them there before relying on one.
 */
const CURRENCY_DECIMALS: ReadonlyMap<string, number> = new Map([
  ...["bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "vnd", "vuv", "xaf", "xof", "xpf"].map((c) => [c, 0] as const),
  ...["bhd", "jod", "kwd", "omr", "tnd"].map((c) => [c, 3] as const),
]);

/** Sent with two decimals that must be 00: Stripe cannot charge a fraction of them (same page, same date). */
export const WHOLE_UNITS_ONLY: ReadonlySet<string> = new Set(["isk", "ugx"]);

/** The number of decimals in a currency's `amountMinor`, whatever the code's letter case. */
export function currencyDecimals(currency: string): number {
  return CURRENCY_DECIMALS.get(currency.toLowerCase()) ?? 2;
}
