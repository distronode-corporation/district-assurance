// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The currency table (SPEC.md section 14, #240): the amount a caller hears is the amount Stripe
// charges, an amount the currency does not allow is refused, and so is a currency not in the table.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { validateConfig } from "../src/core/config.ts";
import { formatAmount } from "../src/pay/amount.ts";
import { validateAmount } from "../src/pay/payment.ts";
import type { PaylinkSlice } from "../src/pay/paylink.ts";
import { FakeSavedCards, type TestEngine } from "../src/testing/index.ts";
import { confirmAmount, rejects, setup, testConfig, verifiedCall } from "./helpers.ts";

const request = { amountMinor: 500_000, currency: "isk", description: "Deposit", amountSource: "price_list" as const };
const NOT_LISTED = "currency is not one the engine knows the decimals of";

/** Intl puts no-break spaces in amounts; the tests read them as plain ones. */
const said = (locale: "en" | "fr" | "es", amountMinor: number, currency: string) => formatAmount(locale, amountMinor, currency).replace(/\s/gu, " ");

/** The messages of an amount's problems. */
const problems = (amountMinor: number, currency: string) => validateAmount(amountMinor, currency).map((p) => p.message);

describe("currency decimals: what the caller hears is what Stripe charges", () => {
  it("says two-decimal amounts as Stripe counts them, where Intl has no decimals", () => {
    assert.equal(said("en", 500_000, "isk"), "ISK 5,000.00");
    assert.equal(said("fr", 500_000, "isk"), "5 000,00 ISK");
    for (const currency of ["huf", "twd", "ugx", "afn", "all", "cop", "idr", "lak", "lbp", "mmk", "pkr", "sos", "yer"]) {
      assert.match(said("en", 500_000, currency), /5,000\.00$/, currency);
    }
  });

  it("says no decimals for zero-decimal currencies and three for the dinars and the rial", () => {
    for (const currency of ["bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "vnd", "vuv", "xaf", "xof", "xpf"]) {
      assert.match(said("en", 5000, currency), /5,000$/, currency);
    }
    for (const currency of ["bhd", "jod", "kwd", "omr", "tnd"]) assert.match(said("en", 5000, currency), /5\.000$/, currency);
    assert.equal(said("en", 15_000, "CAD"), "$150.00", "either letter case");
  });

  it("never shows a scale taken from Intl: every currency it knows is said from the table or refused", () => {
    const zero = ["bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "vnd", "vuv", "xaf", "xof", "xpf"];
    const three = ["bhd", "jod", "kwd", "omr", "tnd"];
    let listed = 0;
    for (const locale of ["en", "fr", "es"] as const) {
      for (const code of Intl.supportedValuesOf("currency").map((c) => c.toLowerCase())) {
        if (validateAmount(5000, code).length > 0) {
          assert.throws(() => formatAmount(locale, 5000, code), rejects("invalid_input"), code);
          continue;
        }
        listed++;
        const digits = said(locale, 5000, code).replace(/\D/g, "");
        assert.equal(digits, "5000", `${code}: every minor digit is shown`);
        const decimals = /[.,](\d+)\D*$/.exec(said(locale, 1_234_560, code))?.[1]?.length ?? 0;
        assert.equal(decimals, zero.includes(code) ? (locale === "fr" ? 0 : 3) : three.includes(code) ? 3 : 2, `${locale} ${code}`);
      }
    }
    assert.equal(listed, 136 * 3, "the whole table was checked in each locale");
  });

  it("reads back, texts and sends to the provider one and the same amount", async () => {
    const t = setup();
    const callId = await verifiedCall(t);
    const readBack = await t.engine.readBackPayment(callId, request);
    assert.equal(readBack.text.replace(/\s/gu, " "), "The amount to pay is ISK 5,000.00, for Deposit. Is that correct?");
    await t.engine.confirmPaymentAmount(callId, { digest: readBack.digest, confirmedBy: "voice" });
    await t.engine.requestPayment(callId, request);
    assert.match(t.messages.sent.at(-1)!.body.replace(/\s/gu, " "), /ISK 5,000\.00:/);
    assert.deepEqual([t.payments.created[0]!.amountMinor, t.payments.created[0]!.currency], [500_000, "isk"]);
  });
});

describe("currency decimals: refused before anything is said or charged", () => {
  it("refuses an amount that is not a multiple of the currency's step", () => {
    for (const currency of ["huf", "isk", "twd", "ugx"]) {
      assert.deepEqual(problems(500_000, currency), [], currency);
      assert.deepEqual(problems(500_050, currency), [`amountMinor must be a multiple of 100 in ${currency}`]);
    }
    for (const currency of ["bhd", "jod", "kwd", "omr", "tnd"]) {
      assert.deepEqual(problems(1_500, currency), [], currency);
      assert.deepEqual(problems(1_505, currency), [`amountMinor must be a multiple of 10 in ${currency}`]);
    }
    assert.deepEqual(problems(1, "jpy"), []);
    assert.deepEqual(problems(1, "cad"), []);
  });

  it("refuses a currency not in the table: made up, withdrawn, or with decimals Stripe does not document", () => {
    for (const currency of ["zzz", "xxx", "iqd", "lyd"]) assert.deepEqual(problems(100, currency), [NOT_LISTED], currency);
    for (const currency of ["zzz", "LYD", ""]) assert.throws(() => formatAmount("en", 100, currency), rejects("invalid_input", /decimals/), currency);
  });

  it("refuses both in a config when it is saved", () => {
    const step = (amountMinor: number, currency: string) =>
      validateConfig(
        testConfig((c) => {
          c.flows.pay = {
            steps: [
              { type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["payment.request"] },
              { type: "paylink.request", amountMinor, currency, description: "Deposit", amountSource: "price_list" },
            ],
          } as never;
        }),
        setup().engine.registry,
      );
    assert.deepEqual(step(500_000, "isk"), []);
    assert.match(step(500_050, "isk").join(), /multiple of 100 in isk/);
    assert.match(step(500_000, "zzz").join(), /not one the engine knows/);
  });

  it("refuses both from the host and from an amount source, with nothing read back, written or charged", async () => {
    for (const bad of [{ amountMinor: 500_050, currency: "isk" }, { amountMinor: 500_000, currency: "zzz" }]) {
      const t: TestEngine = setup({ adapters: { amounts: { resolve: async () => bad } } });
      const callId = await verifiedCall(t);
      const entries = (await t.ledger.list()).length;
      await assert.rejects(t.engine.readBackPayment(callId, { ...request, ...bad }), rejects("invalid_input"));
      await assert.rejects(t.engine.readBackPayment(callId, { amountRef: "deposit", description: "Deposit", amountSource: "price_list" }), rejects("invalid_input", /bad amount/));
      assert.equal((await t.ledger.list()).length, entries);
      assert.equal(t.payments.created.length, 0);
    }
  });
});

describe("currency decimals: partial refunds", () => {
  it("refuses a part the currency does not allow before asking the provider, and takes one it allows", async () => {
    const t = setup();
    const callId = await verifiedCall(t);
    await confirmAmount(t.engine, callId, request);
    const { paymentId } = await t.engine.requestPayment(callId, request);
    await t.engine.applyPaymentOutcome({ kind: "completed", linkId: "cs_fake_1", paymentStatus: "paid", paymentIntentId: "pi_1" });
    const part = (amountMinor: number, sequence: number) => t.engine.refundPayment({ callId, paymentId, reason: "requested_by_customer", amountMinor, sequence });
    await assert.rejects(part(150, 1), rejects("invalid_input", /multiple of 100 in isk/));
    assert.equal(t.payments.refunds.length, 0);
    assert.equal((await part(100_000, 1)).refundedMinor, 100_000);
    assert.equal((await part(400_000, 2)).refundedMinor, 500_000);
  });

  it("still refunds a payment made before these rules: all that is left, and a currency not in the table", async () => {
    for (const old of [{ amountMinor: 500_050, currency: "isk" }, { amountMinor: 5001, currency: "zzz" }]) {
      const t = setup();
      const callId = await verifiedCall(t);
      await confirmAmount(t.engine, callId, request);
      const { paymentId } = await t.engine.requestPayment(callId, request);
      await t.engine.applyPaymentOutcome({ kind: "completed", linkId: "cs_fake_1", paymentStatus: "paid", paymentIntentId: "pi_1" });
      const saved = (await t.sessions.get("ws_test", callId))!;
      const record = structuredClone(saved.record) as unknown as { modules: { paylink: { payments: Array<{ amountMinor: number; currency: string }> } } };
      Object.assign(record.modules.paylink.payments[0]!, old);
      assert.equal((await t.sessions.compareAndSet("ws_test", callId, saved.version, record as never)).ok, true);
      const refund = (amountMinor: number, sequence: number) => t.engine.refundPayment({ callId, paymentId, reason: "requested_by_customer", amountMinor, sequence });
      const first = old.currency === "zzz" ? 1 : 100;
      assert.equal((await refund(first, 1)).refundedMinor, first);
      assert.equal((await refund(old.amountMinor - first, 2)).refundedMinor, old.amountMinor);
    }
  });
});

/** Changes Paylink's part of a saved call, as a call saved by the engine before the currency table holds it. */
async function saveAsBefore(t: TestEngine, callId: string, change: (paylink: PaylinkSlice) => void): Promise<void> {
  const saved = (await t.sessions.get("ws_test", callId))!;
  const record = structuredClone(saved.record) as unknown as { modules: { paylink: PaylinkSlice } };
  change(record.modules.paylink);
  assert.equal((await t.sessions.compareAndSet("ws_test", callId, saved.version, record as never)).ok, true);
}

describe("currency decimals: a payment request saved before the table and never sent", () => {
  /** A request reserved, whose link the provider then failed to create, holding `old` as its amount. */
  async function unsent(old: { amountMinor: number; currency: string }) {
    const t = setup();
    const callId = await verifiedCall(t);
    await confirmAmount(t.engine, callId, request);
    const createLink = t.payments.createLink.bind(t.payments);
    let asked = 0;
    t.payments.createLink = async () => {
      asked++;
      throw new Error("provider down");
    };
    await assert.rejects(t.engine.requestPayment(callId, request), /provider down/);
    t.payments.createLink = async (input) => {
      asked++;
      return createLink(input);
    };
    await saveAsBefore(t, callId, (paylink) => Object.assign(paylink.payments[0]!, old));
    asked = 0;
    return { t, callId, asked: () => asked };
  }

  for (const [name, old, why] of [
    ["a currency not in the table", { amountMinor: 5001, currency: "zzz" }, /decimals.*cancel/],
    ["a fraction its currency does not allow", { amountMinor: 15_050, currency: "huf" }, /multiple of 100 in huf.*cancel/],
  ] as const) {
    it(`is not resumed with ${name}: the provider is never asked, and it can be cancelled`, async () => {
      const { t, callId, asked } = await unsent(old);
      const entries = (await t.ledger.list()).length;
      const texts = t.messages.sent.length;
      for (const input of [undefined, { ...request, ...old }]) await assert.rejects(t.engine.requestPayment(callId, input), rejects("invalid_input", why));
      assert.deepEqual([asked(), t.messages.sent.length, (await t.ledger.list()).length], [0, texts, entries], "nothing asked, texted or written");
      const { paymentId } = (await t.engine.payments(callId)).links[0]!;
      assert.deepEqual(await t.engine.cancelPaymentLink(callId, paymentId), { paymentId, status: "expired" });
      assert.equal((await t.engine.state(callId)).phase, "open");
      // The caller can pay after all, for an amount that is allowed.
      await confirmAmount(t.engine, callId, request);
      assert.equal((await t.engine.requestPayment(callId, request)).status, "open");
    });
  }

  it("is resumed as before when its currency and amount are allowed", async () => {
    const { t, callId, asked } = await unsent({ amountMinor: 15_000, currency: "cad" });
    assert.equal((await t.engine.requestPayment(callId)).status, "open");
    assert.equal(asked(), 1);
  });
});

describe("currency decimals: an amount read back before the table", () => {
  const card = testConfig((c) => {
    c.policy.scopes["payment.saved_card"] = 2;
    c.modules.paylink = { settings: { savedCardCharges: true } };
  });

  for (const confirmed of [true, false]) {
    it(`is read back again before a link or a charge when it was ${confirmed ? "confirmed" : "waiting for its yes"} then`, async () => {
      const savedCards = new FakeSavedCards();
      const t = setup({ config: card, adapters: { savedCards } });
      const callId = await verifiedCall(t);
      const heard = await t.engine.readBackPayment(callId, request);
      if (confirmed) await t.engine.confirmPaymentAmount(callId, { digest: heard.digest, confirmedBy: "voice" });
      await saveAsBefore(t, callId, (paylink) => delete paylink.quote!.currencyFormat);
      const again = rejects("precondition_failed", /read.* back again/);
      const entries = (await t.ledger.list()).length;
      await assert.rejects(t.engine.confirmPaymentAmount(callId, { digest: heard.digest, confirmedBy: "voice" }), again);
      await assert.rejects(t.engine.requestPayment(callId, request), again);
      await assert.rejects(t.engine.chargeSavedCard(callId, request), again);
      assert.deepEqual([t.payments.created.length, savedCards.charged.length, (await t.ledger.list()).length], [0, 0, entries]);
      await confirmAmount(t.engine, callId, request);
      assert.equal((await t.engine.requestPayment(callId, request)).status, "open");
    });
  }
});
