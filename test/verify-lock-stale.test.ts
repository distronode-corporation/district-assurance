// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// A hard lock an entry reaches is written to the ledger and told to the business even when the
// entry itself does not count: the call ended or verification restarted while it was judged, or
// its judge threw.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { AttemptCounterKey } from "../src/core/adapters.ts";
import type { JsonValue } from "../src/core/canonical.ts";
import { MemorySessionStore } from "../src/core/session-store.ts";
import { numberKeyFor } from "../src/verify/counters.ts";
import { subjectKeyFor } from "../src/verify/knowledge.ts";
import { FakeNotifier, MemoryAttemptCounters, TEST_KNOWLEDGE_KEY, type TestEngine } from "../src/testing/index.ts";
import { ACCOUNT, PIN, rejects, setup, testConfig } from "./helpers.ts";

const SUBJECT = subjectKeyFor(TEST_KNOWLEDGE_KEY, ACCOUNT);
const WRONG = "0000";

/** A session store whose writes queuing a `verification.locked` entry are refused while `refuseLocks` is set. */
class LockRefusingStore extends MemorySessionStore {
  refuseLocks = false;
  override async compareAndSet(workspaceId: string, callId: string, expectedVersion: number, record: JsonValue) {
    const outbox = (record as { outbox: Array<{ name: string }> }).outbox;
    if (this.refuseLocks && outbox.some((e) => e.name === "verification.locked")) return { ok: false as const };
    return super.compareAndSet(workspaceId, callId, expectedVersion, record);
  }
}

/** A test engine where `lockAfterFailures` wrong PINs (one by default) lock hard, with a lock notifier. */
function oneStrike(sessions = new MemorySessionStore(), lockAfterFailures = 1): TestEngine & { notifier: FakeNotifier } {
  const notifier = new FakeNotifier();
  const config = testConfig((c) => ((c.modules.badge!.settings as { lockout?: unknown }).lockout = { lockAfterFailures }));
  return { ...setup({ config, adapters: { notifier, sessions } }), notifier };
}

async function verifying(t: TestEngine, accountNumber = ACCOUNT, callingNumber?: string): Promise<string> {
  const { callId } = await t.engine.startCall();
  await t.engine.beginVerification(callId, { accountNumber, ...(callingNumber === undefined ? {} : { callingNumber }) });
  return callId;
}

/** Runs `during` inside the PIN judge's read of the subject, once; `fail` makes that read throw after it. */
function duringJudge(t: TestEngine, during: () => Promise<void>, fail = false): void {
  const real = t.records.getSubject.bind(t.records);
  t.records.getSubject = async (workspaceId, subjectKey) => {
    t.records.getSubject = real;
    await during();
    if (fail) throw new Error("key store down");
    return real(workspaceId, subjectKey);
  };
}

const settle = async () => {
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
};

async function locks(t: TestEngine) {
  return (await t.ledger.list()).filter((e) => e.event === "verification.locked").map((e) => ({ callId: e.callId, detail: e.detail }));
}

/** Counters where another attempt's failure lands on the calling number just before this one's, once armed. */
class NumberRacedCounters extends MemoryAttemptCounters {
  armed = false;
  override async recordFailure(key: AttemptCounterKey, at: string, since: string): Promise<string[]> {
    if (this.armed && key.scope === "number") {
      this.armed = false;
      await super.recordFailure(key, new Date(Date.parse(at) - 1).toISOString(), since);
    }
    return super.recordFailure(key, at, since);
  }
}

describe("a hard lock reached by an entry that does not count", () => {
  it("is written and told when the call ends while the entry is judged", async () => {
    const t = oneStrike();
    const callId = await verifying(t);
    duringJudge(t, async () => void (await t.engine.endCall(callId)));
    await assert.rejects(t.engine.submitPin(callId, WRONG), rejects("invalid_transition"));
    await settle();
    assert.deepEqual(await locks(t), [{ callId, detail: { kind: "pin", scope: "subject", hard: true, until: "2026-01-02T00:00:00.000Z" } }]);
    assert.deepEqual(
      t.notifier.notices.map((n) => [n.factor, n.scope, n.key, n.hard]),
      [["pin", "subject", SUBJECT, true]],
    );
    assert.deepEqual(await t.engine.submitPin(await verifying(t), WRONG), { matched: false, locked: true }, "the lock holds");
  });

  it("is written and told for a right PIN whose call ended while it was judged, whose attempt stays counted", async () => {
    const t = oneStrike();
    const callId = await verifying(t);
    duringJudge(t, async () => void (await t.engine.endCall(callId)));
    await assert.rejects(t.engine.submitPin(callId, PIN), rejects("invalid_transition"));
    await settle();
    assert.deepEqual(await locks(t), [{ callId, detail: { kind: "pin", scope: "subject", hard: true, until: "2026-01-02T00:00:00.000Z" } }]);
    assert.deepEqual(
      t.notifier.notices.map((n) => [n.factor, n.scope, n.key, n.hard]),
      [["pin", "subject", SUBJECT, true]],
    );
  });

  it("is written and told when its failure locked the subject and another attempt locked the number before it was judged", async () => {
    const counters = new NumberRacedCounters();
    const notifier = new FakeNotifier();
    const config = testConfig((c) => ((c.modules.badge!.settings as { lockout?: unknown }).lockout = { lockAfterFailures: 1 }));
    const t = setup({ config, adapters: { notifier, counters } });
    const callId = await verifying(t, ACCOUNT, "+15555550143");
    counters.armed = true;
    assert.deepEqual(await t.engine.submitPin(callId, WRONG), { matched: false, locked: true });
    await settle();
    assert.deepEqual(
      (await locks(t)).map((l) => [l.detail.scope, l.detail.hard]),
      [
        ["subject", true],
        ["number", true],
      ],
    );
    assert.deepEqual(
      notifier.notices.filter((n) => n.scope === "subject").map((n) => [n.factor, n.key, n.hard]),
      [["pin", SUBJECT, true]],
    );
  });

  it("names the counter it counted when untrusted content entered and verification restarted on another account while it was judged", async () => {
    const t = oneStrike();
    const callId = await verifying(t);
    duringJudge(t, async () => {
      await t.engine.markUntrusted(callId, "a pasted message");
      await t.engine.finishVerification(callId);
      await t.engine.beginVerification(callId, { accountNumber: "99999999" });
    });
    await assert.rejects(t.engine.submitPin(callId, WRONG), rejects("precondition_failed", /verification restarted/));
    await settle();
    assert.equal((await locks(t)).length, 1);
    assert.deepEqual(
      t.notifier.notices.map((n) => n.key),
      [SUBJECT],
    );
  });

  it("names the calling number's counter when that is the one the stale entry locked", async () => {
    const calling = "+15555550142";
    const t = oneStrike(new MemorySessionStore(), 2);
    // A first wrong PIN on another account from the same number: the number has one failure, each account at most one.
    await t.engine.submitPin(await verifying(t, "99999999", calling), WRONG);
    t.clock.advance(60_000);
    const callId = await verifying(t, ACCOUNT, calling);
    duringJudge(t, async () => void (await t.engine.endCall(callId)));
    await assert.rejects(t.engine.submitPin(callId, WRONG), rejects("invalid_transition"));
    await settle();
    assert.deepEqual(
      (await locks(t)).map((l) => l.detail.scope),
      ["number"],
    );
    assert.deepEqual(
      t.notifier.notices.filter((n) => n.hard).map((n) => [n.scope, n.key]),
      [["number", numberKeyFor(TEST_KNOWLEDGE_KEY, calling)]],
    );
  });

  it("is written with the factor error when the judge throws on a call still verifying", async () => {
    const t = oneStrike();
    const callId = await verifying(t);
    duringJudge(t, async () => undefined, true);
    await assert.rejects(t.engine.submitPin(callId, WRONG), /key store down/);
    await settle();
    const events = (await t.ledger.list()).filter((e) => e.callId === callId).map((e) => e.event);
    assert.deepEqual(events.slice(-2), ["verification.factor_error", "verification.locked"]);
    assert.equal(t.notifier.notices.length, 1);
  });

  it("is written on its own when the judge throws on a call that ended while it was judged", async () => {
    const t = oneStrike();
    const callId = await verifying(t);
    duringJudge(t, async () => void (await t.engine.endCall(callId)), true);
    await assert.rejects(t.engine.submitPin(callId, WRONG), /key store down/);
    await settle();
    const events = (await t.ledger.list()).filter((e) => e.callId === callId).map((e) => e.event);
    assert.equal(events.includes("verification.factor_error"), false, "an ended call takes no factor note");
    assert.equal(events.at(-1), "verification.locked");
    assert.equal(t.notifier.notices.length, 1);
  });

  it("writes nothing more for a throwing judge that reached no lock", async () => {
    const notifier = new FakeNotifier();
    const t = setup({ adapters: { notifier } });
    const callId = await verifying(t);
    duringJudge(t, async () => void (await t.engine.endCall(callId)), true);
    await assert.rejects(t.engine.submitPin(callId, WRONG), /key store down/);
    assert.deepEqual(await locks(t), []);
  });

  it("leaves the entry's own error to the host when the lock's write fails", async () => {
    const sessions = new LockRefusingStore();
    const t = oneStrike(sessions);
    const callId = await verifying(t);
    duringJudge(t, async () => {
      await t.engine.endCall(callId);
      sessions.refuseLocks = true;
    });
    await assert.rejects(t.engine.submitPin(callId, WRONG), rejects("invalid_transition"));
    sessions.refuseLocks = false;
    assert.deepEqual(await locks(t), []);
  });
});
