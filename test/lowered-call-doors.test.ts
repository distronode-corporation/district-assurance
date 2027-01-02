// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// A synthetic voice score that puts doors out of the call's reach: what was granted before it and
// may still be acted on is written down with the score and withdrawn where it can be, once, as
// after a taint. That goes for a door that is still asked, a credential not yet used and a texted
// door code nobody has keyed yet. One whose door had not answered is asked for once more after it.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { AccessController, AuditInput, MessageSender, UnlockResult } from "../src/core/adapters.ts";
import type { JsonValue } from "../src/core/canonical.ts";
import type { FlowConfig } from "../src/core/config.ts";
import type { CallRecord } from "../src/core/runtime.ts";
import { MemoryAccessCodeStore, accessCodes } from "../src/gate/codes.ts";
import { MemoryAuditLedger } from "../src/prove/ledger.ts";
import { FakeAccessController, FakeMessageSender, FixedClock, MemoryCodeStore, generateTestSigner } from "../src/testing/index.ts";
import { ACCOUNT, DOB, passTextCode, rejects, setup, testConfig, verifiedCall } from "./helpers.ts";

/** A ledger that can be told to refuse the next appends. */
class FlakyLedger extends MemoryAuditLedger {
  failures = 0;
  override async append(input: AuditInput) {
    if (this.failures > 0) {
      this.failures -= 1;
      throw new Error("ledger down");
    }
    return super.append(input);
  }
}

/** A door that can withdraw a grant. `answer` is what it does when asked to. */
class RevocableDoor extends FakeAccessController {
  readonly revoked: string[] = [];
  answer: () => Promise<void> = async () => undefined;
  async revoke(input: Parameters<NonNullable<AccessController["revoke"]>>[0]): Promise<void> {
    this.revoked.push(input.idempotencyKey);
    await this.answer();
  }
}

const KEYPAD = { workspaceId: "ws_test", audience: "keypad", target: "keypad-1" };
const score = (value: number) => ({ score: value, vendor: "acme" });

function world(lobby: AccessController = new RevocableDoor(), patch: (c: FlowConfig) => void = () => undefined) {
  const clock = new FixedClock();
  const ledger = new FlakyLedger();
  const texts = new FakeMessageSender();
  const store = new MemoryAccessCodeStore();
  const accessSigner = generateTestSigner("gate-key-1");
  const codes = accessCodes({ key: "access-code-key-not-a-secret", signer: accessSigner, store, ledger, messages: texts as MessageSender, limits: new MemoryCodeStore(), clock });
  const config = testConfig((c) => {
    c.policy.scopes["entry.open"] = 2;
    (c.modules.badge!.settings as { syntheticVoice?: unknown }).syntheticVoice = { acme: { spokenKnowledgeAbove: 0.5, levelOneAbove: 0.8 } };
    c.modules.gate = {
      settings: {
        targets: [
          { id: "front-door", controller: "lobby", ref: "door-1" },
          { id: "side-door", controller: "keypad", ref: "keypad-1" },
        ],
      },
    };
    patch(c);
  });
  const t = setup({ clock, config, adapters: { access: { lobby, keypad: codes.controller }, accessSigner, ledger } });
  const call = async () => {
    const { callId } = await t.engine.startCall({});
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    await t.engine.checkCarrier(callId);
    await passTextCode(t, callId);
    assert.equal((await t.engine.finishVerification(callId)).level, 2);
    return callId;
  };
  /** A door code texted to the call's number on file, usable for 15 minutes. */
  const texted = async (callId: string) => {
    assert.equal((await codes.issue(t.engine, callId, { target: "side-door", lifetimeSeconds: 900 })).status, "delivered");
    return /door code: (\d{8})/.exec(texts.sent.at(-1)!.body)![1]!;
  };
  const open = async (code: string) => (await codes.redeem({ ...KEYPAD, code })).ok;
  const events = async (name: string) => (await ledger.list()).filter((e) => e.event === name).map((e) => e.detail);
  /**
   * A call verified at level 2 with a spoken answer and a texted code, and with `keypad` by keypad
   * too. Takes `SPOKEN`. With `photoId` it is level 3 by photo ID as well, and takes `RAISED`.
   */
  const spokenCall = async (keypad: boolean, photoId = false) => {
    const { callId } = await t.engine.startCall({});
    await t.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await t.engine.submitKeypad(callId, { dob: DOB });
    await t.engine.checkCarrier(callId);
    const stored = (await t.sessions.get("ws_test", callId))!;
    const record = structuredClone(stored.record) as unknown as CallRecord;
    const at = clock.now().toISOString();
    if (!keypad) record.state.factors = record.state.factors.filter((f) => f.kind !== "keypad_knowledge");
    record.state.factors.push({ kind: "spoken_knowledge", passed: true, at }, { kind: "text_code", passed: true, at });
    if (photoId) record.state.factors.push({ kind: "photo_id", passed: true, at });
    assert.equal((await t.sessions.compareAndSet("ws_test", callId, stored.version, record as unknown as JsonValue)).ok, true);
    assert.equal((await t.engine.finishVerification(callId)).level, photoId ? 3 : 2);
    return callId;
  };
  return { ...t, clock, ledger, texts, store, codes, call, spokenCall, texted, open, events };
}

/** A host's own policy, in which a spoken answer and a texted code reach level 2. */
const SPOKEN = (c: FlowConfig) => {
  c.policy.spoken = { fields: { postal_code: "ca_postal_code" }, maxAttemptsPerCall: 2 };
  c.policy.levels[1]!.anyOf.push(["spoken_knowledge", "text_code"]);
};

/**
 * A host's own policy, in which a door asks for level 3 while a step-up rule holds. A spoken answer
 * and photo ID reach level 3; without the spoken answer, photo ID and a texted code still reach level 2.
 */
const RAISED = (when: { signal: string } | { localTime: { from: string; to: string } }) => (c: FlowConfig) => {
  SPOKEN(c);
  c.policy.levels[1]!.anyOf.push(["text_code", "photo_id"]);
  c.policy.levels[2]!.anyOf.push(["spoken_knowledge", "photo_id"]);
  c.policy.timeZone = "America/Toronto";
  c.policy.stepUp = [{ name: "door_at_risk", scope: "entry.open", level: 3, ...when }];
};

/** Something that is reached and then waits: `reached` resolves when it was, `release` lets it go on. */
function gate() {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  let arrive!: () => void;
  const reached = new Promise<void>((resolve) => (arrive = resolve));
  const pass = async () => {
    arrive();
    await released;
  };
  return { pass, reached, release };
}

/** Holds the door's answer until it is released. */
function hold(door: FakeAccessController) {
  const held = gate();
  const unlock = door.unlock.bind(door);
  door.unlock = async (input): Promise<UnlockResult> => {
    await held.pass();
    return unlock(input);
  };
  return held;
}

describe("a synthetic voice score after a door was granted", () => {
  it("writes the grant down and asks its controller to withdraw it, once", async () => {
    const door = new RevocableDoor();
    const w = world(door);
    const callId = await w.call();
    assert.equal((await w.engine.grantAccess(callId, { target: "front-door", lifetimeSeconds: 600 })).status, "delivered");
    await w.engine.reportSyntheticVoice(callId, score(0.4));
    await w.engine.reportSyntheticVoice(callId, score(0.6));
    assert.deepEqual(door.revoked, [], "the call may still have the door");
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    assert.equal(await w.engine.authorize(callId, "entry.open"), false);
    assert.deepEqual(door.revoked, [JSON.stringify(["ws_test", callId, "acc_1", "revoke"])]);
    const written = await w.events("access.level_lowered");
    assert.deepEqual(written.map((d) => [d.grantId, d.status, d.revocable, typeof d.digest]), [["acc_1", "delivered", true, "string"]]);
    assert.deepEqual(await w.events("access.revoked"), [{ grantId: "acc_1", outcome: "revoked" }]);
    await w.engine.reportSyntheticVoice(callId, score(0.95));
    await w.engine.reportSyntheticVoice(callId, score(0.1));
    assert.equal(door.revoked.length, 1, "a later score asks nothing again");
    assert.equal((await w.events("access.level_lowered")).length, 1);
    assert.deepEqual(await w.events("access.tainted"), [], "it is not a taint");
  });

  it("takes a texted door code back, which would open its door for the rest of its 15 minutes", async () => {
    const w = world();
    const kept = await w.texted(await w.call());
    w.clock.advance(14 * 60_000);
    assert.equal(await w.open(kept), true, "without a score the code works for its whole time");
    const callId = await w.call();
    const code = await w.texted(callId);
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    assert.equal(w.store.size, 0);
    assert.equal(await w.open(code), false);
    assert.deepEqual(await w.events("access.revoked"), [{ grantId: (await w.engine.accessGrants(callId))[0]!.grantId, outcome: "revoked" }]);
  });

  it("does so when the score lands while the caller is verified again, and for a code after that", async () => {
    const w = world();
    const callId = await w.call();
    const code = await w.texted(callId);
    await w.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    assert.equal(await w.open(code), false);
  });

  it("does so when a score only stops a spoken answer counting and the rest does not reach a door, and not when it does", async () => {
    for (const keypad of [false, true]) {
      const w = world(new RevocableDoor(), SPOKEN);
      const callId = await w.spokenCall(keypad);
      const code = await w.texted(callId);
      await w.engine.reportSyntheticVoice(callId, score(0.6));
      assert.equal(await w.engine.authorize(callId, "entry.open"), keypad);
      assert.equal(await w.open(code), keypad);
      assert.equal((await w.events("access.level_lowered")).length, keypad ? 0 : 1);
    }
  });

  it("does so for a grant that rested on a spoken answer after another account was named on the call since, and for no other", async () => {
    for (const keypad of [false, true]) {
      const w = world(new RevocableDoor(), SPOKEN);
      const callId = await w.spokenCall(keypad);
      const code = await w.texted(callId);
      await w.engine.beginVerification(callId, { accountNumber: `${ACCOUNT}9` });
      assert.equal((await w.engine.finishVerification(callId)).level, 0, "nothing collected for the first account counts for this one");
      await w.engine.reportSyntheticVoice(callId, score(0.6));
      assert.equal(await w.open(code), keypad);
      assert.equal((await w.events("access.level_lowered")).length, keypad ? 0 : 1);
    }
  });

  it("judges the door by the level it asks for now, step-up rules included", async () => {
    // The clock starts at 19:00 in Toronto.
    const evening = { localTime: { from: "18:00", to: "23:00" } };
    const signal = { signal: "door_watched" };
    for (const [when, raised] of [[signal, "before the code"], [signal, "after the code"], [evening, "by the time"]] as const) {
      const w = world(new RevocableDoor(), RAISED(when));
      const callId = await w.spokenCall(false, true);
      if (raised === "before the code") await w.engine.raiseSignal(callId, "door_watched");
      const code = await w.texted(callId);
      if (raised === "after the code") await w.engine.raiseSignal(callId, "door_watched");
      assert.equal(await w.engine.authorize(callId, "entry.open"), true, raised);
      await w.engine.reportSyntheticVoice(callId, score(0.6));
      assert.equal(await w.engine.authorize(callId, "entry.open"), false, raised);
      assert.equal(await w.open(code), false, raised);
      assert.equal((await w.events("access.level_lowered")).length, 1, raised);
      assert.equal((await w.events("access.revoked")).length, 1, raised);
    }
  });

  it("does so for a grant that reached a raised door only with a spoken answer, after another account was named since", async () => {
    for (const raised of [true, false]) {
      const w = world(new RevocableDoor(), RAISED({ signal: "door_watched" }));
      const callId = await w.spokenCall(false, true);
      if (raised) await w.engine.raiseSignal(callId, "door_watched");
      const code = await w.texted(callId);
      await w.engine.beginVerification(callId, { accountNumber: `${ACCOUNT}9` });
      assert.equal((await w.engine.finishVerification(callId)).level, 0);
      await w.engine.reportSyntheticVoice(callId, score(0.6));
      assert.equal(await w.open(code), !raised, "photo ID and a texted code reach the door while no rule raises it");
    }
  });

  it("withdraws nothing for a door a rule put out of reach before the score, until a score lowers what the call reached", async () => {
    const w = world(new RevocableDoor(), RAISED({ signal: "door_watched" }));
    const callId = await w.call();
    const code = await w.texted(callId);
    await w.engine.raiseSignal(callId, "door_watched");
    assert.equal(await w.engine.authorize(callId, "entry.open"), false);
    for (const value of [0.4, 0.6]) await w.engine.reportSyntheticVoice(callId, score(value));
    assert.deepEqual(await w.events("access.level_lowered"), [], "the score took nothing from a call with no spoken answer");
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    assert.equal((await w.events("access.level_lowered")).length, 1, "held to level 1, below what the code was given at");
    assert.equal(await w.open(code), false);
  });

  it("asks again only for a score that lowers the level again, when a rule raised the door after the first score", async () => {
    const w = world(new RevocableDoor(), RAISED({ signal: "door_watched" }));
    const callId = await w.spokenCall(false, true);
    const code = await w.texted(callId);
    await w.engine.reportSyntheticVoice(callId, score(0.6));
    await w.engine.raiseSignal(callId, "door_watched");
    for (const value of [0.6, 0.1]) await w.engine.reportSyntheticVoice(callId, score(value));
    assert.deepEqual(await w.events("access.level_lowered"), [], "photo ID and the texted code reached the door when the code was given");
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    assert.equal((await w.events("access.level_lowered")).length, 1);
    assert.equal(await w.open(code), false);
  });

  it("writes a grant down that is at its door, and asks for it once more after the answer, unless the door certainly did not act", async () => {
    for (const [mode, status] of [["deliver", "delivered"], ["lose", "unknown"], ["refuse", "refused"]] as const) {
      const door = new RevocableDoor();
      door.mode = mode;
      const held = hold(door);
      const w = world(door);
      const callId = await w.call();
      const granted = w.engine.grantAccess(callId, { target: "front-door" });
      await held.reached;
      await w.engine.reportSyntheticVoice(callId, score(0.9));
      const key = (request: string) => JSON.stringify(["ws_test", callId, "acc_1", request]);
      assert.deepEqual(door.revoked, [key("revoke")], "asked at once");
      held.release();
      assert.equal((await granted).status, status);
      assert.deepEqual((await w.events("access.level_lowered")).map((d) => d.status), ["reserved"]);
      assert.deepEqual(door.revoked, status === "refused" ? [key("revoke")] : [key("revoke"), key("revoke_after_unlock")]);
      assert.equal((await w.events("access.revoked")).length, door.revoked.length);
    }
  });

  it("asks once more also when the answer's own ledger entry could not be written, and throws that failure after", async () => {
    const door = new RevocableDoor();
    const held = hold(door);
    const w = world(door);
    const callId = await w.call();
    const granted = w.engine.grantAccess(callId, { target: "front-door" });
    await held.reached;
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    w.ledger.failures = 1;
    held.release();
    await assert.rejects(granted, /ledger down/);
    assert.equal(door.revoked.length, 2);
    assert.equal((await w.events("access.delivered")).length, 1, "it came with the next write");
  });

  it("asks for that grant only: a code that is gone already is no error, and one given since still opens its door", async () => {
    const w = world(new RevocableDoor(), (c) => {
      SPOKEN(c);
      (c.modules.gate!.settings as { maxGrantsPerCall?: number }).maxGrantsPerCall = 5;
    });
    const callId = await w.spokenCall(false);
    const sending = gate();
    const send = w.texts.sendText.bind(w.texts);
    w.texts.sendText = async (input) => {
      await sending.pass();
      return send(input);
    };
    const first = w.codes.issue(w.engine, callId, { target: "side-door", lifetimeSeconds: 900 });
    await sending.reached;
    await w.engine.reportSyntheticVoice(callId, score(0.6));
    assert.equal(w.store.size, 0, "the code is gone before its text went out");
    w.texts.sendText = send;
    const again = gate();
    const revoke = w.store.revoke.bind(w.store);
    w.store.revoke = async (...input) => {
      await again.pass();
      return revoke(...input);
    };
    sending.release();
    await again.reached;
    // While it is asked for once more, the caller is verified without a spoken answer and gets codes,
    // more of them than the waiting request holds, a minute apart: the send limits of one number.
    w.clock.advance(60_000);
    await w.engine.beginVerification(callId, { accountNumber: ACCOUNT });
    await w.engine.submitKeypad(callId, { dob: DOB });
    await w.engine.checkCarrier(callId);
    await passTextCode(w, callId);
    assert.equal((await w.engine.finishVerification(callId)).level, 2);
    const since: string[] = [];
    for (let i = 0; i < 4; i++) {
      since.push(await w.texted(callId));
      w.clock.advance(60_000);
    }
    again.release();
    assert.equal((await first).status, "delivered");
    const code = /door code: (\d{8})/.exec(w.texts.sent[0]!.body)![1]!;
    assert.equal(new Set([code, ...since]).size, 5, "each grant has a code of its own");
    assert.equal(await w.open(code), false);
    for (const later of since) assert.equal(await w.open(later), true);
    assert.deepEqual(await w.events("access.revoked"), [
      { grantId: "acc_1", outcome: "revoked" },
      { grantId: "acc_1", outcome: "revoked" },
    ]);
  });

  it("texts a code for an issue that another one of the same call overtook", async () => {
    const w = world();
    const callId = await w.call();
    const stuck = gate();
    const get = w.sessions.get.bind(w.sessions);
    w.sessions.get = async (...input) => {
      w.sessions.get = get;
      await stuck.pass();
      return get(...input);
    };
    const first = w.codes.issue(w.engine, callId, { target: "side-door" });
    await stuck.reached;
    const second = await w.texted(callId);
    w.clock.advance(60_000);
    stuck.release();
    assert.equal((await first).status, "delivered");
    assert.notEqual(/door code: (\d{8})/.exec(w.texts.sent.at(-1)!.body)![1], second);
  });

  it("leaves a grant alone that cannot be acted on any more", async () => {
    const door = new RevocableDoor();
    const w = world(door);
    const callId = await w.call();
    assert.equal((await w.engine.grantAccess(callId, { target: "front-door" })).status, "delivered");
    w.clock.advance(61_000);
    await w.engine.reportSyntheticVoice(callId, score(0.9));
    assert.deepEqual(await w.events("access.level_lowered"), []);
    assert.deepEqual(door.revoked, []);
  });

  it("lands on an engine with Gate off too, as a taint does, where nobody can be asked", async () => {
    const config = testConfig((c) => {
      c.policy.scopes["entry.open"] = 2;
      (c.modules.badge!.settings as { syntheticVoice?: unknown }).syntheticVoice = { acme: { spokenKnowledgeAbove: 0.5, levelOneAbove: 0.8 } };
      delete c.modules.gate;
    });
    for (const event of ["access.level_lowered", "access.tainted"]) {
      const w = world();
      const callId = await w.call();
      await w.engine.grantAccess(callId, { target: "front-door" });
      const off = setup({ clock: w.clock, config, adapters: { sessions: w.sessions, ledger: w.ledger, access: undefined } });
      await (event === "access.tainted" ? off.engine.markUntrusted(callId, "webhook_reply") : off.engine.reportSyntheticVoice(callId, score(0.9)));
      assert.equal(await w.engine.authorize(callId, "entry.open"), false);
      assert.deepEqual((await w.events(event)).map((d) => d.revocable), [false]);
      assert.deepEqual(await w.events("access.revoked"), []);
    }
  });

  it("holds the call to level 1 whatever the controller answers: nothing it can do, an error, or silence", async () => {
    // A door that cannot withdraw a grant: it runs to its end.
    const plain = world(new FakeAccessController());
    const first = await plain.call();
    await plain.engine.grantAccess(first, { target: "front-door" });
    await plain.engine.reportSyntheticVoice(first, score(0.9));
    assert.deepEqual((await plain.events("access.level_lowered")).map((d) => d.revocable), [false]);
    assert.deepEqual(await plain.events("access.revoked"), []);

    // One that fails: recorded, and never asked again.
    const door = new RevocableDoor();
    door.answer = () => Promise.reject(new Error("door offline"));
    const w = world(door);
    const second = await w.call();
    await w.engine.grantAccess(second, { target: "front-door" });
    await w.engine.reportSyntheticVoice(second, score(0.9));
    await w.engine.reportSyntheticVoice(second, score(0.9));
    assert.deepEqual(await w.events("access.revoked"), [{ grantId: "acc_1", outcome: "failed" }]);
    assert.equal(door.revoked.length, 1);

    // One that answers late: the call is held at once, and a code at another door is gone already.
    let answer!: () => void;
    const slow = new RevocableDoor();
    slow.answer = () => new Promise<void>((resolve) => (answer = resolve));
    const s = world(slow);
    const third = await s.call();
    await s.engine.grantAccess(third, { target: "front-door", lifetimeSeconds: 600 });
    const code = await s.texted(third);
    const reported = s.engine.reportSyntheticVoice(third, score(0.9));
    while (slow.revoked.length === 0) await new Promise((resolve) => setImmediate(resolve));
    assert.equal(await s.engine.authorize(third, "entry.open"), false);
    assert.equal(await s.open(code), false, "a slow door does not keep the code at the other one alive");
    while ((await s.events("access.revoked")).length === 0) await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(await s.events("access.revoked"), [{ grantId: "acc_2", outcome: "revoked" }], "nor hides what the other one answered");
    answer();
    await reported;
    assert.deepEqual(await s.events("access.revoked"), [
      { grantId: "acc_2", outcome: "revoked" },
      { grantId: "acc_1", outcome: "revoked" },
    ]);
  });

  it("records the other answers when one could not be written, and throws that failure after", async () => {
    const door = new RevocableDoor();
    const w = world(door);
    const callId = await w.call();
    await w.engine.grantAccess(callId, { target: "front-door", lifetimeSeconds: 600 });
    const code = await w.texted(callId);
    door.answer = async () => void (w.ledger.failures = 1);
    await assert.rejects(w.engine.reportSyntheticVoice(callId, score(0.9)), /ledger down/);
    assert.equal(await w.open(code), false);
    assert.deepEqual((await w.events("access.revoked")).map((d) => d.grantId).sort(), ["acc_1", "acc_2"]);
  });

  it("still asks when the score's own ledger entries could not be written, and throws that failure after", async () => {
    const w = world();
    const callId = await w.call();
    const code = await w.texted(callId);
    w.ledger.failures = 1;
    await assert.rejects(w.engine.reportSyntheticVoice(callId, score(0.9)), /ledger down/);
    assert.equal(await w.engine.authorize(callId, "entry.open"), false, "the score was saved");
    assert.equal(await w.open(code), false);
    assert.equal((await w.events("access.level_lowered")).length, 1, "its entries came with the next write");
  });

  it("asks nothing for a report that is refused, or on a call without doors", async () => {
    const door = new RevocableDoor();
    const w = world(door);
    const callId = await w.call();
    await w.engine.grantAccess(callId, { target: "front-door" });
    await assert.rejects(w.engine.reportSyntheticVoice(callId, { score: 2, vendor: "acme" }), rejects("invalid_input"));
    await assert.rejects(w.engine.reportSyntheticVoice(callId, { score: 0.9, vendor: "nobody" }), rejects("invalid_input"));
    assert.deepEqual(door.revoked, []);
    const plain = setup({
      config: testConfig((c) => {
        (c.modules.badge!.settings as { syntheticVoice?: unknown }).syntheticVoice = { acme: { spokenKnowledgeAbove: 0.5, levelOneAbove: 0.8 } };
        c.policy.scopes["entry.open"] = 2;
      }),
    });
    const other = await verifiedCall(plain);
    await plain.engine.reportSyntheticVoice(other, score(0.9));
    assert.deepEqual((await plain.ledger.list()).filter((e) => e.event.startsWith("access.")), []);
  });
});
