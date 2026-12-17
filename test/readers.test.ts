// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The read-only readers a host follows a call with: `engine.payments` (its links, saved-card
// charges, amount quote and channel choice) and `engine.textCodeStatus` (whether a texted code was
// held or refused), so a host never reads the call record's private shape.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { FlowConfig } from "../src/core/config.ts";
import { SAVED_CARD_SCOPE, callPayments, type PaylinkSlice } from "../src/pay/paylink.ts";
import { FakeSavedCards, TEST_KNOWLEDGE_KEY, createTestEngine, testSubject, type TestEngine } from "../src/testing/index.ts";
import { textCodeStatus } from "../src/verify/text-code.ts";
import type { BadgeSlice } from "../src/verify/badge.ts";
import { ACCOUNT, DOB, PHONE_ON_FILE, confirmAmount, rejects, setup, testConfig, verifiedCall } from "./helpers.ts";

const EMAIL = "pat.caller@example.test";
const request = { amountMinor: 15000, currency: "cad", description: "Deposit", amountSource: "price_list" as const };

async function settle(): Promise<void> {
  for (let i = 0; i < 10; i++) await new Promise((resolve) => setImmediate(resolve));
}

describe("engine.payments", () => {
  it("answers nothing for a call that has asked for no payment", async () => {
    const t = setup();
    const { callId } = await t.engine.startCall();
    assert.deepEqual(await t.engine.payments(callId), { links: [], charges: [], quote: null, channel: null });
  });

  it("follows the quote from read-back to confirmation, then the link it was used for", async () => {
    const t = setup();
    const callId = await verifiedCall(t);
    const back = await t.engine.readBackPayment(callId, request);
    assert.deepEqual((await t.engine.payments(callId)).quote, { digest: back.digest, amountMinor: 15000, currency: "cad", confirmed: false });
    await t.engine.confirmPaymentAmount(callId, { digest: back.digest, confirmedBy: "keypad" });
    assert.equal((await t.engine.payments(callId)).quote!.confirmed, true);
    const { paymentId } = await t.engine.requestPayment(callId, request);
    const seen = await t.engine.payments(callId);
    assert.deepEqual(seen, {
      links: [
        {
          paymentId,
          status: "open",
          amountMinor: 15000,
          currency: "cad",
          mode: "platform",
          connectedAccountId: null,
          linkId: "cs_fake_1",
          channel: "text",
          requestedAt: "2026-01-01T00:00:00.000Z",
          sentAt: "2026-01-01T00:00:00.000Z",
          expiresAt: "2026-01-01T00:15:00.000Z",
          settledAt: null,
        },
      ],
      charges: [],
      quote: null,
      channel: null,
    });
    // Never where the link went: not the number on file.
    assert.equal(JSON.stringify(seen).includes(PHONE_ON_FILE), false);
    // A copy: changing it changes nothing on the call.
    seen.links[0]!.status = "paid";
    assert.equal((await t.engine.payments(callId)).links[0]!.status, "open");
    // It follows the outcome.
    await t.engine.applyPaymentOutcome({ kind: "completed", linkId: "cs_fake_1", paymentStatus: "paid" });
    const paid = (await t.engine.payments(callId)).links[0]!;
    assert.equal(paid.status, "paid");
    assert.equal(paid.settledAt, "2026-01-01T00:00:00.000Z");
  });

  it("shows a pending channel choice, and an emailed link's channel, never its address", async () => {
    const config = testConfig((c) => {
      c.modules.paylink = { settings: { mode: "platform", channels: ["text", "email"] } };
      c.modules.trace = {
        settings: {
          receipts: true,
          businessName: "Maple Property Management",
          wordings: [
            { purpose: "texts", version: "1", text: { en: "May we text you?", fr: "Pouvons-nous vous texter?" } },
            { purpose: "payment_link_text", version: "1", text: { en: "By text,", fr: "Par texto," } },
            { purpose: "payment_link_email", version: "1", text: { en: "By email,", fr: "Par courriel," } },
          ],
        },
      };
    });
    const t = createTestEngine({ config });
    const subject = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
    subject.emailOnFile = EMAIL;
    t.records.putSubject("ws_test", subject);
    const callId = await verifiedCall(t);
    await t.engine.offerPaymentChannels(callId);
    await t.engine.choosePaymentChannel(callId, { key: "2" });
    assert.equal((await t.engine.payments(callId)).channel, "email");
    await confirmAmount(t.engine, callId, request);
    await t.engine.requestPayment(callId, request);
    const seen = await t.engine.payments(callId);
    assert.equal(seen.channel, null, "the choice was used by the link");
    assert.equal(seen.links[0]!.channel, "email");
    assert.equal(JSON.stringify(seen).includes(EMAIL), false);
  });

  it("lists saved-card charges with their status", async () => {
    const config = testConfig((c) => {
      c.modules.paylink = { settings: { savedCardCharges: true } };
      c.policy.scopes[SAVED_CARD_SCOPE] = 2;
    });
    const t = setup({ config, adapters: { savedCards: new FakeSavedCards() } });
    const { callId } = await t.engine.startCall();
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    t.carrier.set(PHONE_ON_FILE, { identityMatch: "match" });
    await t.engine.checkCarrier(callId);
    assert.equal((await t.engine.finishVerification(callId)).level, 2);
    await confirmAmount(t.engine, callId, request);
    await t.engine.chargeSavedCard(callId, request);
    const { charges, links } = await t.engine.payments(callId);
    assert.deepEqual(links, []);
    assert.equal(charges.length, 1);
    assert.deepEqual({ ...charges[0], providerRef: typeof charges[0]!.providerRef }, {
      paymentId: "pay_1",
      status: "paid",
      amountMinor: 15000,
      currency: "cad",
      mode: "platform",
      connectedAccountId: null,
      providerRef: "string",
      requestedAt: "2026-01-01T00:00:00.000Z",
      settledAt: "2026-01-01T00:00:00.000Z",
    });
  });

  it("reads a call with Paylink off as no payments, and a call saved before channels, quotes and charges", () => {
    assert.deepEqual(callPayments(undefined), { links: [], charges: [], quote: null, channel: null });
    const old = {
      payments: [
        {
          paymentId: "pay_1",
          callId: "c1",
          amountMinor: 100,
          currency: "cad",
          description: "Deposit",
          amountSource: "price_list",
          linkId: "cs_1",
          status: "expired",
          requestedAt: "2026-01-01T00:00:00.000Z",
          settledAt: "2026-01-01T00:15:00.000Z",
          textedAt: null,
          mode: "connect",
          connectedAccountId: "acct_1",
          paymentMethods: ["card"],
          linkLifeMinutes: 15,
          expiresAt: null,
          providerExpiresAt: "2026-01-01T00:30:00.000Z",
          sendingSince: null,
        },
      ],
    } as unknown as PaylinkSlice;
    const seen = callPayments(old);
    assert.equal(seen.links[0]!.channel, "text", "a request saved before channels went by text");
    assert.equal(seen.links[0]!.connectedAccountId, "acct_1");
    assert.deepEqual([seen.charges, seen.quote, seen.channel], [[], null, null]);
  });

  it("refuses an unknown call", async () => {
    const t = setup();
    await assert.rejects(t.engine.payments("no_such_call"), rejects("unknown_call"));
  });
});

describe("engine.textCodeStatus", () => {
  function codeSetup(patch: (c: FlowConfig) => void = () => undefined): TestEngine {
    return setup({
      config: testConfig((c) => {
        c.modules.badge = { settings: { factors: ["keypad_knowledge", "carrier_identity_match", "text_code"] } };
        c.policy.textCodeCountryCodes = ["1"];
        patch(c);
      }),
    });
  }

  async function matchedCall(t: TestEngine): Promise<string> {
    const { callId } = await t.engine.startCall();
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    assert.equal((await t.engine.submitKeypad(callId, { dob: DOB })).matched, true);
    return callId;
  }

  it("is none before a send, and held once a code went to the SMS adapter", async () => {
    const t = codeSetup();
    const callId = await matchedCall(t);
    assert.equal(await t.engine.textCodeStatus(callId), "none");
    assert.deepEqual(await t.engine.sendTextCode(callId), { sent: true });
    assert.equal(await t.engine.textCodeStatus(callId), "held");
    await settle();
    assert.equal(t.messages.sent.length, 1);
    assert.equal(await t.engine.textCodeStatus(callId), "held");
  });

  it("is refused for a send the country list refused, though the caller heard the same", async () => {
    const t = codeSetup((c) => (c.policy.textCodeCountryCodes = ["44"]));
    const callId = await matchedCall(t);
    assert.deepEqual(await t.engine.sendTextCode(callId), { sent: true });
    await settle();
    assert.equal(t.messages.sent.length, 0);
    assert.equal(await t.engine.textCodeStatus(callId), "refused");
  });

  it("is none again once the verification the code was sent for is voided", async () => {
    const t = codeSetup();
    const callId = await matchedCall(t);
    await t.engine.sendTextCode(callId);
    await settle();
    await t.engine.markUntrusted(callId, "document");
    assert.equal(await t.engine.textCodeStatus(callId), "none");
  });

  it("is refused once the SMS adapter failed the send, though the code still matches should it arrive", async () => {
    const t = codeSetup();
    const callId = await matchedCall(t);
    let body = "";
    t.messages.sendText = async (input) => {
      body = input.body;
      throw new Error("sms down");
    };
    await t.engine.sendTextCode(callId);
    assert.equal(await t.engine.textCodeStatus(callId), "held", "still going out until the send's entry is written");
    await settle();
    assert.equal(await t.engine.textCodeStatus(callId), "refused");
    assert.deepEqual(await t.engine.checkTextCode(callId, /\d{6}/.exec(body)![0]), { matched: true, locked: false });
  });

  it("is refused when the send's hold ran out before the code went out, and nothing was texted", async () => {
    const t = codeSetup();
    const callId = await matchedCall(t);
    await t.engine.sendTextCode(callId);
    // Past the 30 second hold before the send claims it: it is recorded as failed and never sent.
    t.clock.advance(31_000);
    await settle();
    assert.equal(t.messages.sent.length, 0);
    assert.equal(await t.engine.textCodeStatus(callId), "refused");
  });

  it("marks only the failed send's own code: a newer send's code stays held, and a voided one stays none", async () => {
    const t = codeSetup();
    const callId = await matchedCall(t);
    const real = t.messages.sendText.bind(t.messages);
    let calls = 0;
    t.messages.sendText = async (input) => {
      calls++;
      if (calls > 1) return real(input);
      // While the first send is out, a second one replaces its code; then the first fails.
      t.clock.advance(60_000);
      await t.engine.sendTextCode(callId);
      throw new Error("sms down");
    };
    await t.engine.sendTextCode(callId);
    await settle();
    await settle();
    assert.equal(t.messages.sent.length, 1, "the second send went out");
    assert.equal(await t.engine.textCodeStatus(callId), "held");

    const v = codeSetup();
    const voided = await matchedCall(v);
    v.messages.sendText = async () => {
      await v.engine.markUntrusted(voided, "document");
      throw new Error("sms down");
    };
    await v.engine.sendTextCode(voided);
    await settle();
    assert.equal(await v.engine.textCodeStatus(voided), "none");
  });

  it("reads a call with Badge off, or saved before the field was kept, as none", () => {
    assert.equal(textCodeStatus(undefined), "none");
    assert.equal(textCodeStatus({} as BadgeSlice), "none");
    assert.equal(textCodeStatus({ textCode: { digest: null, expiresAt: "2026-01-01T00:10:00.000Z", tries: 0 } } as unknown as BadgeSlice), "refused");
    assert.equal(textCodeStatus({ textCode: { digest: "ab".repeat(32), expiresAt: "2026-01-01T00:10:00.000Z", tries: 0, unsent: true } } as unknown as BadgeSlice), "refused");
  });

  it("refuses an unknown call", async () => {
    const t = codeSetup();
    await assert.rejects(t.engine.textCodeStatus("no_such_call"), rejects("unknown_call"));
  });
});
