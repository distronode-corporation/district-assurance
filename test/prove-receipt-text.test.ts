// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// PRV-10: the receipt link texted to the caller after a money, contact or access step, and the
// security notice after a contact change.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { MessagePurpose } from "../src/core/adapters.ts";
import type { CallRecord } from "../src/core/runtime.ts";
import type { JsonValue } from "../src/core/canonical.ts";
import { validateConfig, type FlowConfig } from "../src/core/config.ts";
import type { AssuranceModule } from "../src/core/module.ts";
import { contactNoticeText, noteAction, receiptLinkText } from "../src/prove/trace.ts";
import { TEST_KNOWLEDGE_KEY, testSubject, type TestEngine } from "../src/testing/index.ts";
import { ACCOUNT, confirmAmount, DOB, passTextCode, PHONE_ON_FILE, rejects, setup, testConfig, wording } from "./helpers.ts";

const NEW_PHONE = "+15555550199";
const BUSINESS = "Maple Property Management";
const TOKEN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LINK = `https://receipts.example.test/r/${TOKEN}`;
const OTHER_ACCOUNT = "87654321";
const OTHER_DOB = "19700101";
const OTHER_PHONE = "+15555550142";
const consentWording = { purpose: "receipt_texts", version: "1", text: { en: "May we text you a receipt?", fr: "Pouvons-nous vous texter un reçu?" } };
const pay = { type: "paylink.request", amountMinor: 15000, currency: "cad", description: "Deposit", amountSource: "price_list" } as const;
const verify = (scopes: string[]) => ({ type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes });
const consent = { type: "trace.consent", purpose: "receipt_texts", require: "answer" } as const;
const textedReceipt = { type: "trace.receipt", textLink: { consent: "receipt_texts" } } as const;

/** A host's outside module: steps the host completes after it changed contact details or opened a door. */
function acmeModule(): AssuranceModule {
  return {
    manifest: {
      name: "acme",
      version: "1",
      summary: "Changes contact details and opens doors, in the host's own systems.",
      provides: { factors: [], steps: ["acme.change_phone", "acme.change_email", "acme.open_door"], outcomes: [] },
      scopes: { grants: [], needs: { "acme.change_phone": "contact.update", "acme.change_email": "contact.update", "acme.open_door": "access.door" } },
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

function config(patch: (c: FlowConfig) => void = () => undefined): FlowConfig {
  return testConfig((c) => {
    c.policy.scopes["contact.update"] = 2;
    c.policy.scopes["access.door"] = 2;
    c.modules.acme = { settings: {} };
    c.modules.trace = { settings: { receipts: true, wordings: [structuredClone(wording), consentWording], businessName: BUSINESS } };
    c.flows = {
      deposit: { steps: [verify(["payment.request"]), pay, consent, textedReceipt] },
      "deposit-quiet": { steps: [verify(["payment.request"]), pay, consent, { type: "trace.receipt" }] },
      change: {
        steps: [
          verify(["contact.update", "access.door", "payment.request"]),
          { type: "acme.change_phone" },
          { type: "acme.change_email" },
          { type: "acme.open_door" },
          pay,
          consent,
          textedReceipt,
        ],
      },
      "change-only": { steps: [verify(["contact.update"]), { type: "acme.change_phone" }] },
      repay: { steps: [verify(["payment.request"]), pay, consent, { type: "badge.verify", level: 1, factors: ["keypad_knowledge"] }, textedReceipt] },
      // A contact change for one subject, then a second verification and a payment for another.
      "two-subjects": { steps: [verify(["contact.update"]), { type: "acme.change_phone" }, verify(["contact.update", "payment.request"]), { type: "acme.change_email" }, pay, consent, textedReceipt] },
      "change-then-other": { steps: [verify(["contact.update"]), { type: "acme.change_phone" }, verify(["payment.request"]), pay, consent, textedReceipt] },
    };
    patch(c);
  });
}

function engine(patch?: (c: FlowConfig) => void, options: Parameters<typeof setup>[0] = {}): TestEngine {
  const t = setup({ config: config(patch), modules: [acmeModule()], ...options });
  t.carrier.set(PHONE_ON_FILE, { identityMatch: "match" });
  t.carrier.set(OTHER_PHONE, { identityMatch: "match" });
  t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: OTHER_ACCOUNT, phoneOnFile: OTHER_PHONE, knowledge: { dob: OTHER_DOB } }));
  return t;
}

/** A second verification on the same call, for the other subject. */
async function verifyOther(t: TestEngine, callId: string): Promise<void> {
  await t.engine.beginVerification(callId, { accountNumber: OTHER_ACCOUNT });
  await t.engine.submitKeypad(callId, { dob: OTHER_DOB });
  await t.engine.checkCarrier(callId);
  await passTextCode(t, callId);
  assert.equal((await t.engine.finishVerification(callId)).level, 2);
}

async function verified(t: TestEngine, flow: string, locale: "en" | "fr" = "en"): Promise<string> {
  const { callId } = await t.engine.startCall({ flow, locale });
  await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
  await t.engine.submitKeypad(callId, { dob: DOB });
  await t.engine.checkCarrier(callId);
  await passTextCode(t, callId);
  assert.equal((await t.engine.finishVerification(callId)).level, 2);
  return callId;
}

async function paid(t: TestEngine, callId: string): Promise<void> {
  // Every link needs a confirmed read-back of its amount first (PAY-2, #88).
  await confirmAmount(t.engine, callId);
  await t.engine.requestPayment(callId);
  await t.engine.applyPaymentOutcome({ kind: "completed", linkId: t.payments.created.at(-1)!.linkId, paymentStatus: "paid" });
}

/** The host changes the phone on file in its own records, then completes its step. */
async function changePhone(t: TestEngine, callId: string): Promise<void> {
  t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: NEW_PHONE, knowledge: { dob: DOB } }));
  await t.engine.updateModule(callId, "acme", (s) => ({ done: (s as { done: number }).done + 1 }));
}

async function depositCall(t: TestEngine, answer: "yes" | "no", locale: "en" | "fr" = "en"): Promise<string> {
  const callId = await verified(t, "deposit", locale);
  await paid(t, callId);
  await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer });
  assert.notEqual(await t.engine.endCall(callId), null);
  return callId;
}

const texts = (t: TestEngine, purpose: MessagePurpose) => t.messages.sent.filter((m) => m.purpose === purpose);
const events = async (t: TestEngine, name: string) => (await t.ledger.list()).filter((e) => e.event === name);

describe("noting actions", () => {
  it("refuses a contact action with no matched subject, notes a money one, and keeps no address without a subject", () => {
    // The engine's own scope checks refuse a contact change without a match before this guard runs;
    // the guard is what answers when they do not. A money action notes with no subject: its step
    // can complete after a taint, and no address is kept for the receipt email (fail closed).
    const emitted: string[] = [];
    const draftOf = () =>
      ({
        record: { modules: { trace: { wordings: [], consents: [], storing: null, unrecorded: [], endedHead: null, receipt: null, businessName: null, texts: { actions: [], notices: [], emails: [], receiptLink: "none" } } } },
        emit: (name: string) => emitted.push(name),
      }) as unknown as Parameters<typeof noteAction>[0];
    assert.throws(() => noteAction(draftOf(), "contact", () => ({ subjectKey: null, numberOnFile: null, emailOnFile: null })), (e: unknown) => e instanceof Error && /have not matched/.test(e.message));
    const draft = draftOf();
    noteAction(draft, "money", () => ({ subjectKey: null, numberOnFile: null, emailOnFile: null }));
    const texts = (draft.record as unknown as { modules: { trace: { texts: { actions: string[]; emails: unknown[]; notices: unknown[] } } } }).modules.trace.texts;
    assert.deepEqual([texts.actions, texts.emails, texts.notices, emitted], [["money"], [], [], []]);
  });
});

describe("receipt link text", () => {
  it("is sent after a money flow, with consent, to the number on file, once, and carries no values", async () => {
    const t = engine();
    const callId = await depositCall(t, "yes");
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: true });
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: false }, "at most one per call");
    const sent = texts(t, "receipt_link");
    assert.equal(sent.length, 1);
    assert.equal(sent[0]!.to, PHONE_ON_FILE);
    assert.equal(sent[0]!.body, `Receipt from ${BUSINESS} for a payment on your call: ${LINK}`);
    for (const value of ["150", "15000", ACCOUNT, DOB, PHONE_ON_FILE, "cad"]) assert.ok(!sent[0]!.body.replace(LINK, "").includes(value), value);
    const logged = await events(t, "receipt.link_texted");
    assert.deepEqual(logged.map((e) => e.detail), [{ actions: ["money"] }]);
    assert.ok(!JSON.stringify(await t.ledger.list()).includes(TOKEN), "the link never reaches the ledger");
    assert.equal(texts(t, "contact_changed").length, 0, "no notice without a contact change");
  });

  it("is built in the call's locale", async () => {
    const t = engine();
    const callId = await depositCall(t, "yes", "fr");
    await t.engine.textReceiptLink(callId, LINK);
    assert.equal(texts(t, "receipt_link")[0]!.body, `Reçu de ${BUSINESS} pour un paiement lors de votre appel : ${LINK}`);
  });

  it("is not sent without consent, or when the flow does not ask for it", async () => {
    const t = engine();
    assert.deepEqual(await t.engine.textReceiptLink(await depositCall(t, "no"), LINK), { texted: false });
    const quiet = await verified(t, "deposit-quiet");
    await paid(t, quiet);
    await t.engine.recordConsent(quiet, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(quiet);
    assert.deepEqual(await t.engine.textReceiptLink(quiet, LINK), { texted: false });
    const { callId: noFlow } = await t.engine.startCall();
    await t.engine.endCall(noFlow);
    assert.deepEqual(await t.engine.textReceiptLink(noFlow, LINK), { texted: false });
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("is not sent before a scoped step completed, or once the keypad or PIN match no longer stands", async () => {
    const t = engine();
    // The keypad answer is wrong: the flow fails at verification, nothing was done.
    const { callId: failed } = await t.engine.startCall({ flow: "deposit" });
    await t.engine.beginVerification(failed, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(failed, { dob: "19000101" });
    await t.engine.finishVerification(failed);
    await t.engine.endCall(failed);
    assert.deepEqual(await t.engine.textReceiptLink(failed, LINK), { texted: false });
    // The wrong answer started a wait across calls (VER-1, #71): waited out.
    t.clock.advance(900_000);
    // Paid and consented, then untrusted text and a new verification from nothing that never matched.
    const callId = await verified(t, "repay");
    await paid(t, callId);
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.markUntrusted(callId, "crm_note");
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.finishVerification(callId);
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: false });
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("lets a payment texted before a taint complete when the provider reports it paid, without restoring the match", async () => {
    const t = engine();
    const callId = await verified(t, "deposit");
    await confirmAmount(t.engine, callId);
    await t.engine.requestPayment(callId);
    await t.engine.markUntrusted(callId, "crm_note");
    const linkId = t.payments.created.at(-1)!.linkId;
    const applied = await t.engine.applyPaymentOutcome({ kind: "completed", linkId, paymentStatus: "paid" });
    assert.deepEqual(applied, { applied: true, callId, status: "paid" }, "the settlement is saved");
    const record = (await t.sessions.get("ws_test", callId))!.record as unknown as CallRecord;
    assert.equal(record.flow!.index, 2, "the flow moved past the payment step");
    assert.equal((record.modules.badge as unknown as { knowledgeMatched: boolean }).knowledgeMatched, false, "the match stays void");
    assert.equal((await events(t, "flow.step_completed")).filter((e) => e.detail.type === "paylink.request").length, 1);
  });

  it("is not sent when the caller's latest answer withdrew an earlier yes", async () => {
    const t = engine();
    // A "yes" recorded before the flow started, while no step was active, then a "no" at the step.
    const { callId } = await t.engine.startCall();
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.startFlow(callId, "deposit");
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    await t.engine.checkCarrier(callId);
    await passTextCode(t, callId);
    await t.engine.finishVerification(callId);
    await paid(t, callId);
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "no" });
    assert.notEqual(await t.engine.endCall(callId), null);
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: false });
    assert.equal(texts(t, "receipt_link").length, 0);
  });

  it("is not sent after a later verification for an unknown account", async () => {
    const t = engine();
    const callId = await verified(t, "repay");
    await paid(t, callId);
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.markUntrusted(callId, "crm_note");
    await t.engine.beginVerification(callId, { accountNumber: "99999999" });
    await t.engine.finishVerification(callId);
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: false });
  });

  it("refuses a bad link, a call still running and a call without a receipt", async () => {
    const t = engine((c) => {
      c.modules.trace!.settings = { receipts: false, wordings: [consentWording] };
      c.flows = {};
    });
    const { callId } = await t.engine.startCall();
    // A lone surrogate would reach the text as is (URL parsing would replace it, the body does not); null and numbers are not links.
    for (const bad of ["http://receipts.example.test/r/x", "https://a.example.test/ x", `https://a.example.test/${"x".repeat(512)}`, "not a url", "https://a.example.test/r/\ud800", null, 7]) {
      await assert.rejects(t.engine.textReceiptLink(callId, bad as never), rejects("invalid_input"));
    }
    await assert.rejects(t.engine.textReceiptLink(callId, LINK), rejects("precondition_failed", /once the call has ended/));
    await t.engine.endCall(callId);
    await assert.rejects(t.engine.textReceiptLink(callId, LINK), rejects("precondition_failed", /no receipt yet/));
  });

  it("records one text when two processes send it at once", async () => {
    const t = engine();
    const callId = await depositCall(t, "yes");
    let inner: Promise<{ texted: boolean }> | null = null;
    const send = t.messages.sendText.bind(t.messages);
    t.messages.sendText = async (input) => {
      if (inner === null) {
        inner = t.engine.textReceiptLink(callId, LINK);
        await inner;
      }
      return send(input);
    };
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: true });
    assert.deepEqual(await inner, { texted: true });
    assert.equal((await events(t, "receipt.link_texted")).length, 1);
  });
});

describe("removeCall and an owed contact notice (CodeRabbit, local review)", () => {
  it("keeps a call that still owes its notice, and removes it once sweepAlerts sent it", async () => {
    const t = engine();
    const send = t.messages.sendText.bind(t.messages);
    let down = true;
    t.messages.sendText = async (input) => {
      if (down && input.purpose === "contact_changed") throw new Error("texts down");
      return send(input);
    };
    const callId = await verified(t, "change");
    await changePhone(t, callId).catch(() => undefined);
    await t.engine.endCall(callId).catch(() => undefined);
    assert.equal((await t.engine.state(callId)).phase, "ended");
    await assert.rejects(t.engine.removeCall(callId), rejects("precondition_failed", /still owes a notification/));
    down = false;
    assert.deepEqual((await t.engine.sweepAlerts()).failed, []);
    // The endCall that failed on the notice left the receipt owed too (CodeRabbit #139): it is signed first.
    await assert.rejects(t.engine.removeCall(callId), rejects("precondition_failed", /owes its receipt/));
    await t.engine.endCall(callId);
    assert.deepEqual(await t.engine.removeCall(callId), { removed: true });
  });
});

describe("contact change security notice", () => {
  it("goes to the number on file when the call started, and so does the receipt link", async () => {
    const t = engine();
    const callId = await verified(t, "change");
    await changePhone(t, callId);
    await changePhone(t, callId);
    await t.engine.updateModule(callId, "acme", (s) => ({ done: (s as { done: number }).done + 1 }));
    await paid(t, callId);
    assert.equal(t.messages.sent.at(-1)!.to, PHONE_ON_FILE, "the payment link went to the number Badge matched");
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(callId);
    const notices = texts(t, "contact_changed");
    assert.equal(notices.length, 1, "one notice: both contact steps changed the same subject's same number on file");
    assert.equal(notices[0]!.to, PHONE_ON_FILE);
    assert.equal(notices[0]!.body, contactNoticeText("en", BUSINESS));
    assert.equal(notices[0]!.body, `${BUSINESS}: the contact details on your account were changed during a call. If it was not you, contact us right away.`);
    assert.ok(!notices[0]!.body.includes(NEW_PHONE) && !notices[0]!.body.includes(PHONE_ON_FILE));
    assert.deepEqual((await events(t, "contact.notice_sent")).map((e) => e.detail), [{}]);
    await t.engine.textReceiptLink(callId, LINK);
    const receipt = texts(t, "receipt_link")[0]!;
    assert.equal(receipt.to, PHONE_ON_FILE);
    assert.equal(receipt.body, `Receipt from ${BUSINESS} for a change to your contact details, an access request and a payment on your call: ${LINK}`);
    assert.ok(t.messages.sent.every((m) => m.to !== NEW_PHONE), "nothing goes to the new number");
  });

  it("always goes, whatever the caller answered and with no receipt at all", async () => {
    const t = engine();
    const declined = await verified(t, "change");
    await changePhone(t, declined);
    // The flow is abandoned before its consent step: the notice goes anyway, and not twice.
    await assert.rejects(t.engine.endCall(declined).then(() => t.engine.endCall(declined)), rejects("invalid_transition"));
    assert.deepEqual(texts(t, "contact_changed").map((n) => n.to), [PHONE_ON_FILE]);
    assert.deepEqual(await t.engine.textReceiptLink(declined, LINK), { texted: false });
    const u = engine();
    const only = await verified(u, "change-only", "fr");
    await changePhone(u, only);
    assert.equal(await u.engine.endCall(only), null);
    const notices = texts(u, "contact_changed");
    assert.deepEqual(notices.map((n) => n.to), [PHONE_ON_FILE]);
    assert.equal(notices[0]!.body, contactNoticeText("fr", BUSINESS));
  });

  it("goes for a contact change an outside module makes outside a flow, right after the change is saved", async () => {
    const t = engine();
    const { callId } = await t.engine.startCall();
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    // Outside a flow the module's step scope must be granted (ADR-25, #47): verified to level 2.
    await t.engine.checkCarrier(callId);
    await passTextCode(t, callId);
    await t.engine.finishVerification(callId);
    t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: NEW_PHONE, knowledge: { dob: DOB } }));
    await t.engine.updateModule(callId, "acme", (s, call) => {
      call.contactChanged();
      return { done: (s as { done: number }).done + 1 };
    });
    assert.deepEqual(texts(t, "contact_changed").map((m) => [m.to, m.body]), [[PHONE_ON_FILE, contactNoticeText("en", BUSINESS)]], "to the number before the change, before the call ends");
    assert.deepEqual([(await events(t, "contact.notice_owed")).length, (await events(t, "contact.notice_sent")).length], [1, 1]);
    await t.engine.endCall(callId);
    assert.equal(texts(t, "contact_changed").length, 1, "never twice");
  });

  it("refuses a contact change outside a flow with no keypad or PIN match, and keeps none of it", async () => {
    const t = engine();
    const { callId } = await t.engine.startCall();
    await assert.rejects(
      t.engine.updateModule(callId, "acme", (s, call) => {
        call.contactChanged();
        return { done: (s as { done: number }).done + 1 };
      }),
      // #47's scope check (ADR-25) refuses it first, before contactChanged's match check.
      (e: unknown) => rejects("scope_denied")(e) || rejects("precondition_failed")(e),
    );
    assert.deepEqual(await t.engine.moduleState(callId, "acme"), { done: 0 });
  });

  it("alerts through sweepAlerts on a call that is never ended", async () => {
    const t = engine();
    const callId = await verified(t, "change-only");
    const send = t.messages.sendText.bind(t.messages);
    let down = true;
    t.messages.sendText = async (input) => {
      if (down) throw new Error("carrier down");
      return send(input);
    };
    await changePhone(t, callId);
    // Another workspace's entry and one with no event id on the same ledger are not this engine's.
    await t.ledger.append({ eventId: JSON.stringify(["ws_other", callId, 1, 0]), callId, actor: "code", event: "contact.notice_owed", at: "2026-01-01T00:00:00.000Z", detail: {} });
    await t.ledger.append({ callId: "call_x", actor: "code", event: "contact.notice_owed", at: "2026-01-01T00:00:00.000Z", detail: {} });
    assert.deepEqual(await t.engine.sweepAlerts(), { sent: [], failed: [callId] }, "still owed while the carrier is down");
    down = false;
    assert.deepEqual(await t.engine.sweepAlerts(), { sent: [callId], failed: [] });
    assert.deepEqual(texts(t, "contact_changed").map((m) => m.to), [PHONE_ON_FILE]);
    assert.notEqual((await t.engine.state(callId)).phase, "ended", "the call was never ended");
    assert.deepEqual(await t.engine.sweepAlerts(), { sent: [], failed: [] }, "nothing owed now");
    assert.equal(texts(t, "contact_changed").length, 1);
  });

  it("is logged once when two processes sweep the same notice at once, and a notice sent but not yet logged is not sent again", async () => {
    const t = engine();
    const other = setup({ config: config(), modules: [acmeModule()], adapters: { sessions: t.sessions, ledger: t.ledger, records: t.records, messages: t.messages } });
    const callId = await verified(t, "change-only");
    const send = t.messages.sendText.bind(t.messages);
    let down = true;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    let holds = 0;
    t.messages.sendText = async (input) => {
      if (down) throw new Error("carrier down");
      // The first sweep's text is held until the other process has sent and logged the same notice.
      if (holds++ === 0) await held;
      return send(input);
    };
    await changePhone(t, callId);
    down = false;
    const first = t.engine.sweepAlerts();
    while (holds === 0) await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(await other.engine.sweepAlerts(), { sent: [callId], failed: [] });
    release();
    assert.deepEqual(await first, { sent: [callId], failed: [] });
    assert.equal((await events(t, "contact.notice_sent")).length, 1, "logged once");
    assert.equal(texts(t, "contact_changed").length, 2, "one text by its idempotency key, sent by both");

    // Sent, its ledger entry pending: the ledger still says owed, the call does not.
    t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } }));
    const callId2 = await verified(t, "change-only");
    const append = t.ledger.append.bind(t.ledger);
    t.ledger.append = async (input) => {
      if (input.event === "contact.notice_sent") throw new Error("ledger down");
      return append(input);
    };
    await changePhone(t, callId2);
    const sent = texts(t, "contact_changed").length;
    assert.deepEqual(await t.engine.sweepAlerts(), { sent: [], failed: [] });
    assert.equal(texts(t, "contact_changed").length, sent, "not sent again");
    t.ledger.append = append;
  });

  it("is sent again by endCall after a failed text, without ending the call again", async () => {
    const t = engine((c) => {
      c.modules.trace!.settings = { receipts: true, wordings: [consentWording] };
      c.flows = { "change-only": c.flows["change-only"]! };
    });
    const callId = await verified(t, "change-only");
    const send = t.messages.sendText.bind(t.messages);
    // Down for the send right after the change, and for both of endCall's tries (after its write, then its own).
    let failures = 3;
    t.messages.sendText = async (input) => {
      if (failures > 0) {
        failures--;
        throw new Error("carrier down");
      }
      return send(input);
    };
    await changePhone(t, callId);
    assert.equal(texts(t, "contact_changed").length, 0, "owed, not sent: the change itself still succeeded");
    assert.equal((await events(t, "contact.notice_owed")).length, 1);
    await assert.rejects(t.engine.endCall(callId), /carrier down/);
    assert.equal((await t.engine.state(callId)).phase, "ended");
    assert.equal(await t.engine.endCall(callId), null);
    assert.equal(texts(t, "contact_changed")[0]!.body, contactNoticeText("en", null));
    assert.equal((await events(t, "call.ended")).length, 1);
    await assert.rejects(t.engine.endCall(callId), rejects("invalid_transition"));
  });

  it("goes for each subject whose contact details changed, and the receipt link only to its own subject", async () => {
    const t = engine();
    const callId = await verified(t, "two-subjects");
    await changePhone(t, callId);
    await verifyOther(t, callId);
    await t.engine.updateModule(callId, "acme", (s) => ({ done: (s as { done: number }).done + 1 }));
    await paid(t, callId);
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(callId);
    assert.deepEqual(texts(t, "contact_changed").map((n) => n.to), [PHONE_ON_FILE, OTHER_PHONE]);
    assert.equal((await events(t, "contact.notice_sent")).length, 2);
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: true });
    assert.deepEqual(texts(t, "receipt_link").map((m) => m.to), [OTHER_PHONE]);
  });

  it("never sends another subject's receipt link to the number kept for a contact change", async () => {
    const t = engine();
    const callId = await verified(t, "change-then-other");
    await changePhone(t, callId);
    await verifyOther(t, callId);
    await paid(t, callId);
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    await t.engine.endCall(callId);
    assert.deepEqual(texts(t, "contact_changed").map((n) => n.to), [PHONE_ON_FILE], "the notice still goes to the first subject's earlier number");
    assert.deepEqual(await t.engine.textReceiptLink(callId, LINK), { texted: true });
    assert.deepEqual(texts(t, "receipt_link").map((m) => m.to), [OTHER_PHONE], "the receipt goes to its own subject's number");
  });

  it("finishes after the notice was sent but its ledger entry failed, without ending or texting again", async () => {
    const t = engine();
    const callId = await verified(t, "change-only");
    const append = t.ledger.append.bind(t.ledger);
    let fail = true;
    t.ledger.append = async (input) => {
      if (fail && input.event === "contact.notice_sent") {
        fail = false;
        throw new Error("ledger down");
      }
      return append(input);
    };
    // The notice goes right after the change; its ledger entry fails and stays pending.
    await changePhone(t, callId);
    assert.equal(texts(t, "contact_changed").length, 1);
    assert.equal((await events(t, "contact.notice_sent")).length, 0);
    assert.equal(await t.engine.endCall(callId), null);
    assert.equal(texts(t, "contact_changed").length, 1);
    assert.equal((await events(t, "contact.notice_sent")).length, 1);
    assert.equal((await events(t, "call.ended")).length, 1);
    await assert.rejects(t.engine.endCall(callId), rejects("invalid_transition"));
  });

  it("returns the receipt kept when its ledger entry failed, without signing again", async () => {
    const t = engine();
    const callId = await verified(t, "deposit");
    await paid(t, callId);
    await t.engine.recordConsent(callId, { purpose: "receipt_texts", answer: "yes" });
    const append = t.ledger.append.bind(t.ledger);
    t.ledger.append = async (input) => {
      if (input.event === "receipt.issued") {
        t.ledger.append = append;
        throw new Error("ledger down");
      }
      return append(input);
    };
    await assert.rejects(t.engine.endCall(callId), /ledger down/);
    const kept = await t.engine.receipt(callId);
    assert.notEqual(kept, null);
    assert.deepEqual(await t.engine.endCall(callId), kept);
    assert.equal((await events(t, "receipt.issued")).length, 1);
  });

  it("records one notice when two processes send it at once", async () => {
    const t = engine();
    const callId = await verified(t, "change-only");
    await changePhone(t, callId);
    let inner: Promise<unknown> | null = null;
    const send = t.messages.sendText.bind(t.messages);
    t.messages.sendText = async (input) => {
      if (inner === null) {
        inner = t.engine.endCall(callId);
        await inner;
      }
      return send(input);
    };
    await t.engine.endCall(callId);
    assert.equal((await events(t, "contact.notice_sent")).length, 1);
  });
});

describe("text wording", () => {
  it("names the business and the kinds of action, in English and French", () => {
    assert.equal(receiptLinkText("en", "B", ["money", "contact"], LINK), `Receipt from B for a payment and a change to your contact details on your call: ${LINK}`);
    assert.equal(receiptLinkText("fr", "B", ["access"], LINK), `Reçu de B pour une demande d'accès lors de votre appel : ${LINK}`);
    assert.equal(contactNoticeText("fr", null).startsWith("Avis de sécurité : "), true);
    // Without a business name each locale opens on its own generic sender (Spanish copy unreviewed, #122).
    assert.equal(contactNoticeText("en", null).startsWith("Security notice: "), true);
    assert.equal(contactNoticeText("es", null).startsWith("Aviso de seguridad: "), true);
    assert.equal(contactNoticeText("es", "B").startsWith("B: "), true);
  });
});

describe("receipt text config", () => {
  const problems = (t: TestEngine, patch: (c: FlowConfig) => void) => validateConfig(config(patch), t.engine.registry);

  it("checks textLink, the consent wording, the business name and the messages adapter", () => {
    const t = engine();
    const receiptStep = (c: FlowConfig, step: JsonValue) => {
      c.flows = { f: { steps: [step as never] } };
    };
    assert.deepEqual(problems(t, (c) => receiptStep(c, { type: "trace.receipt", textLink: "yes" })), ["flows.f.steps[0] (trace.receipt): textLink must be { consent: <a wording purpose> }"]);
    assert.deepEqual(problems(t, (c) => receiptStep(c, { type: "trace.receipt", textLink: { consent: "x", more: 1 } })), ["flows.f.steps[0] (trace.receipt): textLink must be { consent: <a wording purpose> }"]);
    assert.deepEqual(problems(t, (c) => receiptStep(c, { type: "trace.receipt", textLink: { consent: "other" } })), ["flows.f.steps[0] (trace.receipt): no wording for other in the trace settings"]);
    assert.deepEqual(
      problems(t, (c) => {
        receiptStep(c, textedReceipt);
        c.modules.trace = {};
      }),
      ["flows.f.steps[0] (trace.receipt): no wording for receipt_texts in the trace settings", "flows.f.steps[0] (trace.receipt): a texted receipt link needs businessName in the trace settings"],
    );
    assert.deepEqual(
      problems(t, (c) => {
        receiptStep(c, textedReceipt);
        c.modules.trace = { settings: { businessName: "" } };
      }),
      ["modules.trace.settings: businessName must be 1 to 64 characters on one line"],
    );
    // A lone surrogate, or a bidirectional override that could make the text read as another business's.
    for (const name of [3, "   ", "A\nB", "x".repeat(65), "Acme\ud800", "Acme \u202eknaB", "\u2066Acme\u2069"]) {
      // A lone surrogate also gets #47's config-wide lone-surrogate problem.
      assert.deepEqual(problems(t, (c) => (c.modules.trace = { settings: { businessName: name as never } })).filter((p) => !p.includes("lone surrogate")), ["modules.trace.settings: businessName must be 1 to 64 characters on one line"]);
    }
    const withoutTexts = (c: FlowConfig) => {
      // Level 2 without a text: a callback to the number on file.
      c.modules.badge!.settings = { factors: ["keypad_knowledge", "callback"] };
      c.policy.levels[1]!.anyOf.push(["keypad_knowledge", "callback"]);
      c.modules.paylink = { enabled: false };
      c.flows = {};
    };
    const noMessages = engine(withoutTexts, { adapters: { messages: undefined } });
    const missing = problems(noMessages, (c) => {
      withoutTexts(c);
      c.flows = { f: { steps: [textedReceipt] }, g: { steps: [{ ...verify(["contact.update"]), factors: ["keypad_knowledge", "callback"] }, { type: "acme.change_phone" }] } };
    });
    assert.deepEqual(missing, [
      "flows.f.steps[0] (trace.receipt): a texted receipt link needs the messages adapter, which the engine does not have",
      "flows.g.steps[1] (acme.change_phone): changes contact details, so it needs the messages adapter for the security notice, which the engine does not have",
    ]);
  });

  it("refuses to attach a texting flow to a call that kept no business name", async () => {
    const t = engine((c) => {
      c.modules.trace!.settings = { receipts: true, wordings: [consentWording] };
      c.flows = {};
    });
    const { callId } = await t.engine.startCall();
    t.engine.configure(config());
    await assert.rejects(t.engine.startFlow(callId, "deposit"), rejects("precondition_failed", /no business name/));
    await t.engine.startFlow(callId, "deposit-quiet");
  });
});
