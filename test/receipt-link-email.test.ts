// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// A receipt link by email (#161): the channel the caller chose for their payment link carried to
// the receipt, to the verified address on file only, off by default, and a "no" that stops it with
// no fallback to text. Mirrors 0.3.0's payment link email (ADR-32).
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { ConsentRecord, ConsentStore, EmailPurpose, EmailSender, MessagePurpose, MessageSender } from "../src/core/adapters.ts";
import type { AssuranceModule } from "../src/core/module.ts";
import { validateConfig, type FlowConfig } from "../src/core/config.ts";
import { ModuleRegistry } from "../src/core/module.ts";
import { builtInModules } from "../src/modules.ts";
import { RECEIPT_EMAIL_PURPOSE, traceModule } from "../src/prove/trace.ts";
import { FakeEmailSender, FakeMessageSender, MemoryConsentStore, TEST_KNOWLEDGE_KEY, createTestEngine, testSubject, type TestEngine } from "../src/testing/index.ts";
import { ACCOUNT, DOB, passTextCode, PHONE_ON_FILE, confirmAmount, rejects, testConfig, wording } from "./helpers.ts";

const EMAIL = "pat.caller@example.test";
const BUSINESS = "Maple Property Management";
const LINK = "https://receipts.example.test/r/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const textWording = { purpose: "payment_link_text", version: "1", text: { en: "To get your payment link by text message,", fr: "Pour recevoir votre lien de paiement par texto," } };
const emailWording = { purpose: "payment_link_email", version: "1", text: { en: "To get it by email at the address on file,", fr: "Pour le recevoir par courriel à l'adresse au dossier," } };
const receiptEmailWording = { purpose: "receipt_email", version: "1", text: { en: "May we email you a link to your receipt?", fr: "Pouvons-nous vous envoyer votre reçu par courriel?" } };
const receiptTextsWording = { purpose: "receipt_texts", version: "1", text: { en: "May we text you a receipt?", fr: "Pouvons-nous vous texter un reçu?" } };
const verify = { type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["payment.request"] };
const verifyContact = { type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["contact.update"] };
const NEW_PHONE = "+15555550199";

/** A host's outside module: a step that changes contact details in the host's own systems. */
function acmeModule(): AssuranceModule {
  return {
    manifest: {
      name: "acme",
      version: "1",
      summary: "Changes contact details in the host's own systems.",
      provides: { factors: [], steps: ["acme.change_phone"], outcomes: [] },
      scopes: { grants: [], needs: { "acme.change_phone": "contact.update" } },
      adapters: [],
    },
    validateSettings: () => [],
    requiredAdapters: () => [],
    validateStep: () => [],
    initCall: () => ({ done: 0 }),
    enterStep: (_step, slice) => (slice as { done: number }).done,
    stepStatus: (_step, view) => ((view.slice as { done: number }).done > (view.mark as number) ? "complete" : "pending"),
  };
}
const channel = { type: "paylink.channel" } as const;
const pay = { type: "paylink.request", amountMinor: 5000, currency: "cad", description: "Deposit", amountSource: "price_list" } as const;
const askEmail = { type: "trace.consent", purpose: "receipt_email", require: "answer" } as const;
const askTexts = { type: "trace.consent", purpose: "receipt_texts", require: "answer" } as const;
const receipt = { type: "trace.receipt", textLink: { consent: "receipt_texts" } } as const;

function config(patch: (c: FlowConfig) => void = () => undefined): FlowConfig {
  return testConfig((c) => {
    c.modules.paylink = { settings: { mode: "platform", channels: ["text", "email"] } };
    c.modules.trace = {
      settings: {
        receipts: true,
        wordings: [structuredClone(wording), textWording, emailWording, receiptEmailWording, receiptTextsWording],
        businessName: BUSINESS,
        channels: ["text", "email"],
      },
    };
    c.policy.scopes["contact.update"] = 2;
    c.modules.acme = { settings: {} };
    c.flows = {
      deposit: { steps: [verify, channel, pay, askEmail, askTexts, receipt] },
      "deposit-twice": { steps: [verify, channel, pay, askEmail, askTexts, channel, pay, receipt] },
      "change-only": { steps: [verifyContact, { type: "acme.change_phone" }, askTexts, receipt] },
      "deposit-asked-twice": { steps: [verify, channel, pay, askEmail, askEmail, askTexts, receipt] },
      "deposit-no-choice": { steps: [verify, pay, askTexts, receipt] },
      "deposit-unasked": { steps: [verify, channel, pay, askTexts, receipt] },
      "deposit-quiet": { steps: [verify, channel, pay, askEmail, { type: "trace.receipt" }] },
      // A keypad recheck after the payment, as a flow that re-reads the subject on file (PRV-10's repay).
      "deposit-recheck": { steps: [verify, channel, pay, askEmail, askTexts, { type: "badge.verify", level: 1, factors: ["keypad_knowledge"] }, receipt] },
      // Two payments around a recheck: the first saw no address, the recheck read one the host added.
      "deposit-late-address": { steps: [verify, channel, pay, { type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["payment.request"] }, channel, pay, askEmail, askTexts, receipt] },
      // A contact change between the payment and the recheck: both the notice and the kept address
      // are read from before the change.
      "change-recheck": { steps: [{ type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["payment.request", "contact.update"] }, channel, pay, { type: "acme.change_phone" }, askEmail, askTexts, { type: "badge.verify", level: 1, factors: ["keypad_knowledge"] }, receipt] },
      // Each consent question asked only of the caller whose payment channel it is for (issue #179).
      "deposit-conditional": { steps: [verify, channel, pay, { ...askEmail, when: { paymentChannel: "email" } }, { ...askTexts, when: { paymentChannel: "text" } }, receipt] },
      // The question asked while the choice is still pending, before the link is sent.
      "ask-before-pay": { steps: [verify, channel, { ...askEmail, when: { paymentChannel: "email" } }, { ...askTexts, when: { paymentChannel: "text" } }, pay, receipt] },
    };
    patch(c);
  });
}

/** An engine with one subject on file, with a verified email address unless `email` is null. */
function engine(email: string | null = EMAIL, patch?: (c: FlowConfig) => void, options: { consents?: ConsentStore } = {}): TestEngine {
  const t = createTestEngine({
    config: config(patch),
    modules: [acmeModule()],
    ...(options.consents === undefined ? {} : { adapters: { consents: options.consents } }),
  });
  t.carrier.set(PHONE_ON_FILE, { identityMatch: "match" });
  const subject = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
  if (email !== null) subject.emailOnFile = email;
  t.records.putSubject("ws_test", subject);
  return t;
}

/** A verified call on the flow's first step, in the locale given. */
async function verified(t: TestEngine, flow = "deposit", locale: "en" | "fr" = "en"): Promise<string> {
  const { callId } = await t.engine.startCall({ flow, locale });
  await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
  await t.engine.submitKeypad(callId, { dob: DOB });
  await t.engine.checkCarrier(callId);
  await passTextCode(t, callId);
  assert.equal((await t.engine.finishVerification(callId)).level, 2);
  return callId;
}

/** A paid call that chose `key` for its payment link, ending on the receipt_email consent step. */
async function paidCall(t: TestEngine, key: "1" | "2", flow = "deposit", locale: "en" | "fr" = "en"): Promise<string> {
  const callId = await verified(t, flow, locale);
  const offer = await t.engine.offerPaymentChannels(callId);
  assert.deepEqual(offer.channels, [
    { channel: "text", key: "1" },
    { channel: "email", key: "2" },
  ]);
  await t.engine.choosePaymentChannel(callId, { key });
  await confirmAmount(t.engine, callId);
  await t.engine.requestPayment(callId);
  await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
  return callId;
}

/** A paid call whose flow has no channel step: the payment went by text, chosen by default. */
async function paidWithoutChoice(t: TestEngine, flow = "deposit-no-choice"): Promise<string> {
  const callId = await verified(t, flow);
  await confirmAmount(t.engine, callId);
  await t.engine.requestPayment(callId);
  await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
  return callId;
}

/** A paid, consented, ended call: the receipt link is ready to send. */
async function emailedCall(
  t: TestEngine,
  answers: { receipt_email?: "yes" | "no"; receipt_texts?: "yes" | "no" } = { receipt_email: "yes" },
  flow = "deposit",
  locale: "en" | "fr" = "en",
): Promise<string> {
  const callId = await paidCall(t, "2", flow, locale);
  if (answers.receipt_email !== undefined) await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: answers.receipt_email });
  if (answers.receipt_texts !== undefined) await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: answers.receipt_texts });
  assert.notEqual(await t.engine.endCall(callId), null);
  return callId;
}

const emails = (t: TestEngine, purpose: EmailPurpose) => t.emails.sent.filter((m) => m.purpose === purpose);
const texts = (t: TestEngine, purpose: MessagePurpose) => t.messages.sent.filter((m) => m.purpose === purpose);
const events = async (t: TestEngine, name: string) => (await t.ledger.list()).filter((e) => e.event === name);

describe("receipt link email", () => {
  it("goes by the channel the caller chose for their payment link, to the verified address on file, once", async () => {
    const t = engine();
    const callId = await emailedCall(t);
    assert.equal(emails(t, "payment_link").length, 1, "the payment link went by email");
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "email" });
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null }, "at most one per call");
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: false }, "the text path counts it too");
    const [sent] = emails(t, "receipt_link");
    assert.equal(sent!.to, EMAIL);
    assert.equal(sent!.locale, "en");
    assert.equal(sent!.subject, `Your receipt from ${BUSINESS}`);
    assert.equal(sent!.body, `${BUSINESS} sent you a receipt for a payment on your call.\n\n${LINK}\n\nIf you did not have this call, do not use the link.`);
    for (const value of ["150", "5000", ACCOUNT, DOB, PHONE_ON_FILE, "cad"]) assert.ok(!sent!.body.includes(value), value);
    assert.equal(texts(t, "receipt_link").length, 0, "nothing is texted");
    assert.deepEqual((await events(t, "receipt.link_emailed")).map((e) => e.detail), [{ actions: ["money"] }]);
    assert.equal((await events(t, "receipt.link_texted")).length, 0);
    assert.ok(!JSON.stringify(await t.ledger.list()).includes("receipts.example.test"), "the link never reaches the ledger");
  });

  it("is built in the call's locale", async () => {
    const t = engine();
    const callId = await emailedCall(t, { receipt_email: "yes" }, "deposit", "fr");
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "email" });
    const [sent] = emails(t, "receipt_link");
    assert.equal(sent!.locale, "fr");
    assert.equal(sent!.subject, `Votre reçu de ${BUSINESS}`);
    assert.equal(sent!.body, `${BUSINESS} vous a envoyé un reçu pour un paiement lors de votre appel.\n\n${LINK}\n\nSi vous n'avez pas passé cet appel, n'utilisez pas le lien.`);
  });

  it("is off by default: without the email channel in Trace's settings, nothing is ever emailed", async () => {
    const t = engine(EMAIL, (c) => delete (c.modules.trace as { settings: { channels?: unknown } }).settings.channels);
    const callId = await emailedCall(t, { receipt_email: "yes", receipt_texts: "yes" });
    assert.equal(emails(t, "payment_link").length, 1, "the payment link still went by email: that channel is Paylink's own setting");
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "text" }, "the receipt link follows the text rules");
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 1);
  });

  it("never falls back to text: an email choice without its own yes sends nothing, and the ask is the answer, not a textLink", async () => {
    const t = engine();
    const callId = await emailedCall(t, { receipt_texts: "yes" }, "deposit-unasked");
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null }, "no answer to receipt_email");
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 0, "never by text instead");
    const quiet = await emailedCall(t, { receipt_email: "yes" }, "deposit-quiet");
    assert.deepEqual(await t.engine.sendReceiptLink(quiet, LINK), { sent: true, channel: "email" }, "a flow whose receipt step has no textLink still emails");
  });

  it("stops at a later no to receipt_email, and sends nothing", async () => {
    const t = engine();
    const callId = await emailedCall(t, { receipt_email: "yes" }, "deposit-asked-twice");
    const again = await paidCall(t, "2", "deposit-asked-twice");
    await t.engine.recordConsent(again, { purpose: "receipt_email", answer: "yes" });
    await t.engine.recordConsent(again, { purpose: "receipt_email", answer: "no" });
    await t.engine.endCall(again);
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "email" }, "the first call's yes stood");
    assert.deepEqual(await t.engine.sendReceiptLink(again, LINK), { sent: false, channel: null }, "the latest answer wins");
    assert.equal(emails(t, "receipt_link").length, 1, "only the first call's");
    assert.equal(texts(t, "receipt_link").length, 0, "a no to email is not a yes to text");
  });

  it("sends nothing while an answer is still being stored, which may be a no (fail closed)", async () => {
    const consents = new (class extends MemoryConsentStore {
      failNext = 0;
      override async putConsent(workspaceId: string, record: ConsentRecord): Promise<void> {
        if (this.failNext > 0) {
          this.failNext--;
          throw new Error("consent store down");
        }
        return super.putConsent(workspaceId, record);
      }
    })();
    const t = engine(EMAIL, undefined, { consents });
    const callId = await paidCall(t, "2");
    consents.failNext = 1;
    await assert.rejects(t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" }), /consent store down/);
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null });
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("sends nothing for a yes the caller has since revoked in the store", async () => {
    const consents = new MemoryConsentStore();
    const t = engine(EMAIL, undefined, { consents });
    const callId = await paidCall(t, "2");
    const consent = await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    await t.engine.endCall(callId);
    await t.engine.revokeConsent({ consentId: consent.consentId, via: "web" });
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null });
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("goes by text, as textReceiptLink does, when the caller chose text or nothing for their payment link", async () => {
    const t = engine();
    const byText = await paidCall(t, "1", "deposit-unasked");
    await t.engine.recordConsent(byText, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(byText);
    assert.deepEqual(await t.engine.sendReceiptLink(byText, LINK), { sent: true, channel: "text" });
    assert.equal(emails(t, "receipt_link").length, 0, "no email without the email choice");
    assert.equal(texts(t, "receipt_link").length, 1);
    const unchosen = await paidWithoutChoice(t);
    await t.engine.recordConsent(unchosen, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(unchosen);
    assert.deepEqual(await t.engine.sendReceiptLink(unchosen, LINK), { sent: true, channel: "text" }, "no choice defaults to text");
    assert.equal(emails(t, "receipt_link").length, 0);
  });

  it("goes to the address kept when the call's action was noted, never one the host's records changed to before a recheck", async () => {
    const t = engine();
    const callId = await paidCall(t, "2", "deposit-recheck");
    await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    const changed = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
    changed.emailOnFile = "attacker@evil.test";
    t.records.putSubject("ws_test", changed);
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    assert.equal((await t.engine.finishVerification(callId)).level, 1);
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "email" });
    assert.deepEqual(emails(t, "receipt_link").map((m) => m.to), [EMAIL], "the address on file when the payment completed");
    assert.equal(emails(t, "receipt_link").some((m) => m.to !== EMAIL), false);
    assert.equal(texts(t, "receipt_link").length, 0, "never by text instead");
  });

  it("keeps the address through a contact change too, as the text keeps the number from before it", async () => {
    const contactChanged = async (t: TestEngine, key: "1" | "2"): Promise<string> => {
      const callId = await paidCall(t, key, "change-recheck");
      const changed = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: NEW_PHONE, knowledge: { dob: DOB } });
      changed.emailOnFile = "new-owner@evil.test";
      t.records.putSubject("ws_test", changed);
      await t.engine.updateModule(callId, "acme", (s) => ({ done: (s as { done: number }).done + 1 }));
      await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
      await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
      await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
      await t.engine.submitKeypad(callId, { dob: DOB });
      await t.engine.finishVerification(callId);
      await t.engine.endCall(callId);
      return callId;
    };
    const emailed = engine();
    const emailCall = await contactChanged(emailed, "2");
    assert.deepEqual(await emailed.engine.sendReceiptLink(emailCall, LINK), { sent: true, channel: "email" });
    assert.deepEqual(emails(emailed, "receipt_link").map((m) => m.to), [EMAIL], "the address from before the change");
    assert.equal(texts(emailed, "receipt_link").length, 0);
    const texted = engine();
    const textCall = await contactChanged(texted, "1");
    assert.deepEqual(await texted.engine.sendReceiptLink(textCall, LINK), { sent: true, channel: "text" });
    assert.deepEqual(texts(texted, "receipt_link").map((m) => m.to), [PHONE_ON_FILE], "the number from before the change, as the notice kept it");
    assert.deepEqual(await texted.engine.textReceiptLink(textCall, LINK), { texted: false }, "at most one link per call, whichever entry point sent it");
  });

  it("never emails a malformed address, whoever's records hold it now", async () => {
    const t = engine();
    const callId = await paidCall(t, "2", "deposit-recheck");
    await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    const changed = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
    changed.emailOnFile = "pat@example.test\r\nBcc: other@example.test";
    t.records.putSubject("ws_test", changed);
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    await t.engine.finishVerification(callId);
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "email" });
    assert.deepEqual(emails(t, "receipt_link").map((m) => m.to), [EMAIL], "the kept address, never the malformed one");
    // A record whose kept address is not a plain address (storage that was tampered with) sends nothing.
    const good = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
    good.emailOnFile = EMAIL;
    t.records.putSubject("ws_test", good);
    const hostile = await emailedCall(t, { receipt_email: "yes" });
    const stored = (await t.sessions.get("ws_test", hostile))!;
    const textsSlice = (stored.record as { modules: { trace: { texts: { emails: Array<{ subjectKey: string; to: string }> } } } }).modules.trace.texts;
    textsSlice.emails[0]!.to = "pat@example.test\r\nBcc: other@example.test";
    assert.deepEqual(await t.sessions.compareAndSet("ws_test", hostile, stored.version, stored.record), { ok: true, version: stored.version + 1 });
    assert.deepEqual(await t.engine.sendReceiptLink(hostile, LINK), { sent: false, channel: null });
    assert.equal(emails(t, "receipt_link").length, 1, "only the well-formed one went out");
  });

  it("sends nothing once the keypad or PIN match no longer stands, on either channel", async () => {
    const t = engine();
    const callId = await paidCall(t, "2");
    await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    await t.engine.markUntrusted(callId, "crm_note");
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null }, "the email channel needs the match too");
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("two sends at once email once by their key and log one entry", async () => {
    const t = engine();
    const callId = await emailedCall(t);
    const keys: string[] = [];
    const send = t.emails.sendEmail.bind(t.emails);
    t.emails.sendEmail = async (input) => (keys.push(input.idempotencyKey), send(input));
    const results = await Promise.all([t.engine.sendReceiptLink(callId, LINK), t.engine.sendReceiptLink(callId, LINK)]);
    assert.deepEqual(results, [
      { sent: true, channel: "email" },
      { sent: true, channel: "email" },
    ]);
    assert.deepEqual([keys.length, new Set(keys).size], [2, 1], "both sends carry one idempotency key");
    assert.equal((await events(t, "receipt.link_emailed")).length, 1);
  });

  it("counts a link a 0.3.0 process recorded as sent, and never emails a call with no kept address", async () => {
    const t = engine();
    const callId = await emailedCall(t, { receipt_email: "yes", receipt_texts: "yes" });
    // A call record written by 0.3.0 holds "sent" for a link it texted, and no channels and no kept address.
    const stored = (await t.sessions.get("ws_test", callId))!;
    const textsSlice = (stored.record as { modules: { trace: { texts: { receiptLink: string; receiptLinkChannels?: unknown; emails?: unknown } } } }).modules.trace.texts;
    textsSlice.receiptLink = "sent";
    delete textsSlice.receiptLinkChannels;
    delete textsSlice.emails;
    assert.deepEqual(await t.sessions.compareAndSet("ws_test", callId, stored.version, stored.record), { ok: true, version: stored.version + 1 });
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: false });
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null });
    // And a 0.3.0 call that never sent its link keeps no address either: no email, fail closed.
    const fresh = await emailedCall(t, { receipt_email: "yes" });
    const unsent = (await t.sessions.get("ws_test", fresh))!;
    delete (unsent.record as { modules: { trace: { texts: { emails?: unknown } } } }).modules.trace.texts.emails;
    assert.deepEqual(await t.sessions.compareAndSet("ws_test", fresh, unsent.version, unsent.record), { ok: true, version: unsent.version + 1 });
    assert.deepEqual(await t.engine.sendReceiptLink(fresh, LINK), { sent: false, channel: null }, "no address kept: nothing is sent");
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("sends both entry points at once, and the ledger logs one entry per channel that sent", async () => {
    const t = engine();
    const callId = await emailedCall(t, { receipt_email: "yes", receipt_texts: "yes" });
    const both = await Promise.all([t.engine.textReceiptLink(callId, LINK), t.engine.sendReceiptLink(callId, LINK)]);
    assert.deepEqual(both, [{ texted: true }, { sent: true, channel: "email" }]);
    assert.deepEqual([texts(t, "receipt_link").length, emails(t, "receipt_link").length], [1, 1], "one message per channel, by each channel's key");
    assert.equal((await events(t, "receipt.link_texted")).length, 1);
    assert.equal((await events(t, "receipt.link_emailed")).length, 1, "the email that really went out is logged, not swallowed by the text's entry");
  });

  it("records nothing while the email keeps failing, and a retry sends it once", async () => {
    const inner = new FakeEmailSender();
    let down = false;
    const flaky = { async sendEmail(input: { to: string; subject: string; body: string; locale: "en" | "fr" | "es"; purpose: EmailPurpose; idempotencyKey: string }) { if (down) throw new Error("smtp down"); return inner.sendEmail(input); } };
    const t = createTestEngine({ config: config(), modules: [acmeModule()], adapters: { emails: flaky } });
    t.carrier.set(PHONE_ON_FILE, { identityMatch: "match" });
    const subject = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
    subject.emailOnFile = EMAIL;
    t.records.putSubject("ws_test", subject);
    const callId = await emailedCall(t, { receipt_email: "yes" });
    down = true;
    await assert.rejects(t.engine.sendReceiptLink(callId, LINK), /smtp down/);
    assert.equal(inner.sent.filter((m) => m.purpose === "receipt_link").length, 0, "nothing went out");
    assert.equal((await t.ledger.list()).some((e) => e.event === "receipt.link_emailed"), false, "and nothing was recorded");
    down = false;
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "email" }, "the retry sends it");
    assert.equal(inner.sent.filter((m) => m.purpose === "receipt_link").length, 1, "once, by its key");
    assert.equal((await t.ledger.list()).filter((e) => e.event === "receipt.link_emailed").length, 1);
  });

  it("an email chooser who says no to receipt_email gets nothing from sendReceiptLink, and textReceiptLink is its own entry point", async () => {
    const t = engine();
    const callId = await emailedCall(t, { receipt_email: "no", receipt_texts: "yes" });
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: false, channel: null }, "no fallback to text");
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: true }, "the text entry point runs on its own consent");
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 1);
  });

  it("goes by text on a call that paid nothing, and a text channel that is not consented to sends nothing", async () => {
    const t = engine();
    const changePhone = async (callId: string): Promise<void> => {
      t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: NEW_PHONE, knowledge: { dob: DOB } }));
      await t.engine.updateModule(callId, "acme", (s) => ({ done: (s as { done: number }).done + 1 }));
    };
    t.carrier.set(NEW_PHONE, { identityMatch: "match" });
    const unanswered = await verified(t, "change-only");
    await changePhone(unanswered);
    await t.engine.endCall(unanswered);
    assert.deepEqual(await t.engine.sendReceiptLink(unanswered, LINK), { sent: false, channel: null }, "a contact action with no payment and no text consent");
    const answered = await verified(t, "change-only");
    await changePhone(answered);
    await t.engine.recordConsent(answered, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(answered);
    assert.deepEqual(await t.engine.sendReceiptLink(answered, LINK), { sent: true, channel: "text" }, "no payment on the call: the channel is text");
    assert.equal(emails(t, "receipt_link").length, 0);
    assert.equal(texts(t, "receipt_link").length, 1);
  });

  it("follows the last link the caller actually received, never a request whose send failed", async () => {
    // The provider adapters fail only where the test wants a request whose link was never delivered.
    const sent = { emails: new FakeEmailSender(), messages: new FakeMessageSender() };
    const down = { emails: false, messages: false };
    const flaky: { emails: EmailSender; messages: MessageSender } = {
      emails: { async sendEmail(input) { if (down.emails) throw new Error("email provider down"); return sent.emails.sendEmail(input); } },
      messages: { async sendText(input) { if (down.messages) throw new Error("carrier down"); return sent.messages.sendText(input); } },
    };
    const wired = (adapters: { emails: EmailSender; messages: MessageSender }): TestEngine => {
      const t = createTestEngine({ config: config(), modules: [acmeModule()], adapters: { emails: adapters.emails, messages: adapters.messages } });
      t.carrier.set(PHONE_ON_FILE, { identityMatch: "match" });
      const subject = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
      subject.emailOnFile = EMAIL;
      t.records.putSubject("ws_test", subject);
      return t;
    };
    const paidThenFailed = async (t: TestEngine, first: "1" | "2", second: "1" | "2", answers: { receipt_email?: "yes" | "no"; receipt_texts?: "yes" | "no" }): Promise<string> => {
      const callId = await verified(t, "deposit-twice");
      const offer = await t.engine.offerPaymentChannels(callId);
      assert.equal(offer.channels.length, 2);
      await t.engine.choosePaymentChannel(callId, { key: first });
      await confirmAmount(t.engine, callId);
      await t.engine.requestPayment(callId);
      await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
      await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: answers.receipt_email ?? "no" });
      await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: answers.receipt_texts ?? "no" });
      await t.engine.offerPaymentChannels(callId);
      await t.engine.choosePaymentChannel(callId, { key: second });
      await confirmAmount(t.engine, callId);
      down[first === "2" ? "messages" : "emails"] = true;
      await assert.rejects(t.engine.requestPayment(callId), first === "2" ? /carrier down/ : /email provider down/);
      down.emails = false;
      down.messages = false;
      await t.engine.endCall(callId);
      return callId;
    };
    // The email link was received; the text request after it failed, and the receipt still goes by email.
    const byEmail = wired(flaky);
    const emailed = await paidThenFailed(byEmail, "2", "1", { receipt_email: "yes" });
    assert.deepEqual(await byEmail.engine.sendReceiptLink(emailed, LINK), { sent: true, channel: "email" });
    assert.equal(sent.emails.sent.filter((m) => m.purpose === "receipt_link").length, 1, "the delivered email link's channel");
    assert.equal(sent.messages.sent.filter((m) => m.purpose === "receipt_link").length, 0, "the failed text request never becomes the receipt channel");
    // The reverse: a text link received, an email request after it that failed.
    const byText = wired(flaky);
    const texted = await paidThenFailed(byText, "1", "2", { receipt_texts: "yes" });
    assert.equal(sent.emails.sent.filter((m) => m.purpose === "receipt_link").length, 1, "still only the first call's");
    assert.deepEqual(await byText.engine.sendReceiptLink(texted, LINK), { sent: true, channel: "text" });
    assert.equal(sent.messages.sent.filter((m) => m.purpose === "receipt_link").length, 1, "the delivered text link's channel");
    assert.equal(sent.emails.sent.filter((m) => m.purpose === "receipt_link").length, 1, "the failed email request never becomes the receipt channel");
  });

  it("asks only the consent question of the caller's payment channel, skipping the other (#179)", async () => {
    // An email caller: the email question is asked (the flow waits on it), the texts one is
    // skipped; one answer later, the flow is done and only the email consent exists.
    const emailed = engine(EMAIL);
    let callId = await paidCall(emailed, "2", "deposit-conditional");
    let position = await emailed.engine.flowPosition(callId);
    assert.equal(position!.step!.type, "trace.consent", "the flow waits on the email question");
    assert.equal((position!.step! as unknown as { purpose: string }).purpose, "receipt_email");
    const before = (await events(emailed, "flow.step_completed")).map((e) => e.detail.step);
    assert.deepEqual(before, [0, 1, 2], "the flow waits on the email question, the texts one not yet reached");
    await emailed.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    assert.equal((await emailed.engine.flowPosition(callId))!.status, "completed", "the receipt step ends the flow");
    const after = (await events(emailed, "flow.step_completed")).map((e) => e.detail.step);
    assert.deepEqual(after, [0, 1, 2, 3, 4, 5], "the texts question (step 4) completed by being skipped, never asked");
    assert.equal((await emailed.ledger.list()).filter((e) => e.event === "consent.recorded" && e.detail.purpose === "receipt_texts").length, 0, "the skipped question recorded nothing");
    assert.notEqual((await emailed.ledger.list()).filter((e) => e.event === "consent.recorded" && e.detail.purpose === "receipt_email").length, 0, "the asked question recorded");

    // A text caller: the email question is skipped, the texts one asked.
    const texted = engine(EMAIL);
    callId = await paidCall(texted, "1", "deposit-conditional");
    position = await texted.engine.flowPosition(callId);
    assert.equal((position!.step! as unknown as { purpose: string }).purpose, "receipt_texts", "the flow waits on the texts question");
    assert.equal((await texted.ledger.list()).filter((e) => e.event === "consent.recorded" && e.detail.purpose === "receipt_email").length, 0, "the skipped question recorded nothing");
    await texted.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    assert.equal((await texted.engine.flowPosition(callId))!.status, "completed");
  });

  it("runs a conditioned consent step only on a trace.consent step, never another module's (#180 review)", async () => {
    // The probe's case: an outside module's step carrying when must run as itself, whatever the
    // call's channel, because the condition is a trace.consent step's (ADR-38). The acme module
    // accepts any step field, so the config is valid and the step is the flow's current one.
    const t = engine(EMAIL, (c) => {
      c.flows = { "acme-when": { steps: [verifyContact, { type: "acme.change_phone", when: { paymentChannel: "email" } }, askTexts, receipt] } };
    });
    const callId = await verified(t, "acme-when");
    const position = await t.engine.flowPosition(callId);
    assert.equal(position!.step!.type, "acme.change_phone", "the outside step is the flow's current step, never skipped");
    const record = (await t.sessions.get("ws_test", callId))!.record as unknown as { flow: { index: number } };
    assert.equal(record.flow.index, 1, "the flow waits on it, not past it");
  });

  it("reads a delivered link a 0.3.0 process recorded, with no channel of its own, as text", async () => {
    // A payment record written before channels existed holds no channel; the condition reading
    // counts it as text, exactly as the receipt link does. Only an edit can produce that record.
    const t = engine(EMAIL, (c) => {
      c.flows = {
        "ask-after-pay": { steps: [verify, channel, pay, { ...askEmail, when: { paymentChannel: "email" } }, { ...askTexts, when: { paymentChannel: "text" } }, receipt] },
      };
    });
    const callId = await verified(t, "ask-after-pay");
    await t.engine.offerPaymentChannels(callId);
    await t.engine.choosePaymentChannel(callId, { key: "1" });
    await confirmAmount(t.engine, callId);
    await t.engine.requestPayment(callId);
    await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
    const stored = (await t.sessions.get("ws_test", callId))!;
    const paylink = (stored.record as { modules: { paylink: { payments: Array<{ channel?: unknown }> } } }).modules.paylink;
    delete paylink.payments.at(-1)!.channel;
    await t.sessions.compareAndSet("ws_test", callId, stored.version, stored.record as never);
    // Any write re-advances the flow: the email question skips, the texts one is asked.
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    const position = await t.engine.flowPosition(callId);
    assert.ok(position === null || position.status === "completed" || (position.step! as unknown as { purpose: string }).purpose === "receipt_texts", "the channel-less link reads as text: the email question skipped");
    assert.equal((await t.ledger.list()).filter((e) => e.event === "consent.recorded" && e.detail.purpose === "receipt_email").length, 0);
  });

  it("reads the choice the caller made and no link has used yet, asked before the link is sent", async () => {
    // The question sits between the choice and the payment, so the pending choice is what the
    // condition reads: an email chooser is asked, a text chooser skips straight to the payment.
    const emailed = engine(EMAIL);
    let callId = await verified(emailed, "ask-before-pay");
    await emailed.engine.offerPaymentChannels(callId);
    await emailed.engine.choosePaymentChannel(callId, { key: "2" });
    let position = await emailed.engine.flowPosition(callId);
    assert.equal((position!.step! as unknown as { purpose: string }).purpose, "receipt_email", "the pending email choice matches");
    await emailed.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    position = await emailed.engine.flowPosition(callId);
    assert.equal(position!.step!.type, "paylink.request", "the texts question skipped, the payment is next");

    const texted = engine(EMAIL);
    callId = await verified(texted, "ask-before-pay");
    await texted.engine.offerPaymentChannels(callId);
    await texted.engine.choosePaymentChannel(callId, { key: "1" });
    position = await texted.engine.flowPosition(callId);
    assert.equal((position!.step! as unknown as { purpose: string }).purpose, "receipt_texts", "the pending text choice skips the email question");
    assert.equal((await texted.ledger.list()).filter((e) => e.event === "consent.recorded" && e.detail.purpose === "receipt_email").length, 0);
  });

  it("asks a question whose stored condition was corrupted, rather than skipping on it", async () => {
    // The config validates `when` at save, so only an edit to the stored record can put a garbage
    // condition on a step. A corrupted condition must fail toward asking, never toward skipping.
    for (const [name, corrupted] of [["an unknown channel", { paymentChannel: "fax" }], ["an extra key", { paymentChannel: "email", extra: true }]] as const) {
      const t = engine(EMAIL);
      const callId = await verified(t, "ask-before-pay");
      const stored = (await t.sessions.get("ws_test", callId))!;
      (stored.record as unknown as { flow: { steps: Array<{ when?: unknown }> } }).flow.steps[2]!.when = corrupted;
      await t.sessions.compareAndSet("ws_test", callId, stored.version, stored.record as never);
      await t.engine.offerPaymentChannels(callId);
      await t.engine.choosePaymentChannel(callId, { key: "1" });
      const position = await t.engine.flowPosition(callId);
      assert.equal((position!.step! as unknown as { purpose: string }).purpose, "receipt_email", `${name}: the corrupted condition skipped nothing, the question is asked`);
    }
  });

  it("keeps a first observation of no address, and a later re-read never fills one in", async () => {
    const t = engine(null);
    const callId = await verified(t, "deposit-late-address");
    const offered = await t.engine.offerPaymentChannels(callId);
    assert.deepEqual([offered.channels, offered.chosen], [[{ channel: "text", key: "1" }], "text"], "text chosen at once with no address on file");
    await confirmAmount(t.engine, callId);
    await t.engine.requestPayment(callId);
    await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
    // The host adds an address to its records, and the recheck step reads it.
    const added = testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } });
    added.emailOnFile = "attacker@evil.test";
    t.records.putSubject("ws_test", added);
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    await t.engine.checkCarrier(callId);
    await passTextCode(t, callId);
    await t.engine.finishVerification(callId);
    // The call kept its first look at the subject: no address. The address the host added since is
    // not the kept one, so email is not offered for the second payment either, the same rule the
    // receipt follows below: the link goes by text, never to an address the call did not start with.
    const again = await t.engine.offerPaymentChannels(callId);
    assert.deepEqual([again.channels, again.chosen], [[{ channel: "text", key: "1" }], "text"], "the added address is not the kept one, so text again");
    await confirmAmount(t.engine, callId);
    await t.engine.requestPayment(callId);
    await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
    assert.equal(emails(t, "payment_link").length, 0, "no payment link ever emails the address the call did not start with");
    assert.equal(texts(t, "payment_link").length, 2, "both payments went by text");
    await t.engine.recordConsent(callId, { purpose: "receipt_email", answer: "yes" });
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(callId);
    // The payment went by text (the caller's only offered channel), so the receipt follows it by
    // text, on the caller's receipt_texts yes; the kept rule keeps the email out either way.
    assert.deepEqual(await t.engine.sendReceiptLink(callId, LINK), { sent: true, channel: "text" }, "the receipt follows the payment's channel, text");
    assert.equal(emails(t, "receipt_link").length, 0, "the receipt never emails the address the call did not start with");
    assert.equal(texts(t, "receipt_link").length, 1);
  });

  it("refuses a bad link, a call that has not ended, or one without a receipt", async () => {
    const t = engine();
    const open = await paidCall(t, "2");
    await assert.rejects(t.engine.sendReceiptLink(open, "http://receipts.example.test/r/1"), rejects("invalid_input", /https URL/));
    await assert.rejects(t.engine.sendReceiptLink(open, LINK), rejects("precondition_failed", /has ended/));
    const callId = await emailedCall(t);
    for (const bad of ["", "receipts.example.test", `https://receipts.example.test/r/${"A".repeat(513)}`, "https://receipts.example.test/r/a b", `https://receipts.example.test/r/${"A".repeat(42)}\u0000`]) {
      await assert.rejects(t.engine.sendReceiptLink(callId, bad), rejects("invalid_input", /https URL/), JSON.stringify(bad));
    }
    assert.equal(emails(t, "receipt_link").length, 0, "nothing went out while refusing");
  });
});

describe("receipt email channels config", () => {
  const registry = (adapters: string[]) => new ModuleRegistry({ adapters, modules: builtInModules() });
  const ALL = ["ledger", "records", "carrier", "identity", "messages", "codes", "emails", "payments", "signer", "counters"];

  it("the channels setting is validated, and email needs its wording", () => {
    const at = (channels: unknown, wordings: unknown = [structuredClone(wording), receiptEmailWording, receiptTextsWording]) =>
      validateConfig(
        config((c) => {
          const settings = c.modules.trace as { settings: { channels?: unknown; wordings?: unknown } };
          settings.settings.channels = channels;
          settings.settings.wordings = wordings;
        }),
        registry(ALL),
      ).filter((p) => p.startsWith("modules.trace"));
    assert.deepEqual(at(["text"]), []);
    assert.deepEqual(at(["text", "email"]), []);
    assert.deepEqual(at(["email", "text"]), []);
    assert.deepEqual(at(["text", "email"], [structuredClone(wording), receiptTextsWording]), [
      "modules.trace.settings: the email channel needs a receipt_email wording in the trace settings",
    ]);
    for (const [channels, problem] of [
      ["text and email", "channels must list text, and email or not"],
      [["text", "text"], "channels has duplicates"],
      [["email"], "channels must include text: it is how a receipt link goes when the caller chose text, or nothing, for their payment link"],
      [["text", "phone"], "channels must list text, and email or not"],
    ] as const) {
      assert.deepEqual(at(channels), [`modules.trace.settings: ${problem}`], JSON.stringify(channels));
    }
  });

  it("the email channel needs the emails adapter when the config is saved", () => {
    assert.deepEqual(validateConfig(config(), registry(ALL.filter((a) => a !== "emails"))).filter((p) => p.startsWith("modules.trace")), [
      "modules.trace: needs the emails adapter, which the engine does not have",
    ]);
    const textOnly = (c: FlowConfig) => {
      (c.modules.paylink as { settings: { channels?: unknown } }).settings.channels = ["text"];
      delete (c.modules.trace as { settings: { channels?: unknown } }).settings.channels;
    };
    assert.deepEqual(validateConfig(config(textOnly), registry(ALL.filter((a) => a !== "emails"))).filter((p) => p.includes("emails")), [], "the text channel alone does not");
    assert.deepEqual(traceModule.requiredAdapters({ channels: ["text", "email"] }), ["ledger", "signer", "emails"]);
    assert.deepEqual(traceModule.requiredAdapters({}), ["ledger", "signer"]);
    assert.equal(RECEIPT_EMAIL_PURPOSE, "receipt_email");
  });
});
