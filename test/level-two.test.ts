// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Level 2 and above need two things. A step the caller takes: a texted code, photo ID or a callback.
// And something about the caller beyond the number on file: what they know, or photo ID. A carrier
// match stands for neither. A config saved for 1.0.0 may count on it, so the engine names every
// place that has to change, all at once, and a call that was verified that way before the update
// counts as level 1 from then on. The rule itself, set by set: level-two-table.test.ts.
import { strict as assert } from "node:assert";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { main } from "../src/cli/simulate.ts";
import type { JsonValue } from "../src/core/canonical.ts";
import { ConfigError, configProblems, validateConfig, type ConfigProblem, type FlowConfig } from "../src/core/config.ts";
import type { CallRecord } from "../src/core/runtime.ts";
import { verifyReceipt } from "../src/prove/receipt.ts";
import { TEST_KNOWLEDGE_KEY, testSubject, type TestEngine } from "../src/testing/index.ts";
import { DOB, PHONE_ON_FILE, confirmAmount, passTextCode, rejects, setup, testConfig, verifiedCall } from "./helpers.ts";

const NEW_ACCOUNT = "87654321";
const pay = { type: "paylink.request", amountMinor: 15000, currency: "cad", description: "Deposit", amountSource: "price_list" } as const;
const registry = () => setup().engine.registry;

/** A config as 1.0.0 took it: two level 2 sets and two steps count on a carrier match alone. No texted codes. */
function saved(patch: (c: FlowConfig) => void = () => undefined): FlowConfig {
  return testConfig((c) => {
    c.revision = "saved-1";
    c.policy.version = "default-1";
    c.policy.levels[0]!.anyOf.push(["pin"]);
    c.policy.levels[1]!.anyOf = [["keypad_knowledge", "text_code"], ["keypad_knowledge", "carrier_identity_match"], ["pin", "carrier_identity_match"]];
    delete c.policy.textCodeCountryCodes;
    (c.modules.badge!.settings as { factors: string[] }).factors = ["keypad_knowledge", "pin", "carrier_identity_match", "photo_id"];
    c.flows = {
      deposit: { steps: [{ type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match"], scopes: ["payment.request"] }, pay] },
      status: { steps: [{ type: "badge.verify", level: 1, factors: ["keypad_knowledge", "carrier_identity_match"], scopes: ["status.read"] }] },
      owner: {
        steps: [
          { type: "badge.verify", level: 1, factors: ["pin"], scopes: ["status.read"] },
          { type: "badge.verify", level: 2, factors: ["pin", "carrier_identity_match"], scopes: ["payment.request"] },
          pay,
        ],
      },
    };
    patch(c);
  });
}

/** The same with sets and a step that rest on the number on file alone, as a host's own policy may. */
const savedByPhone = (): FlowConfig =>
  saved((c) => {
    c.policy.textCodeCountryCodes = ["1"];
    c.policy.levels[1]!.anyOf.push(["text_code", "carrier_identity_match"], ["text_code", "callback", "carrier_identity_match"]);
    (c.modules.badge!.settings as { factors: string[] }).factors.push("text_code");
    c.flows.door = { steps: [{ type: "badge.verify", level: 2, factors: ["text_code", "carrier_identity_match"], scopes: ["payment.request"] }] };
  });

/** What the changelog tells a host to change in it: each set, each step, the factor on, and where codes may go. */
function updated(c: FlowConfig): FlowConfig {
  const next = structuredClone(c);
  next.policy.levels[1]!.anyOf = [["keypad_knowledge", "text_code"], ["pin", "text_code"]];
  next.policy.textCodeCountryCodes = ["1"];
  const settings = next.modules.badge!.settings as { factors: string[] };
  settings.factors = [...new Set([...settings.factors, "text_code"])];
  if (next.flows.door !== undefined) (next.flows.door.steps[0]!.factors as string[]).push("keypad_knowledge");
  for (const flow of [next.flows.deposit!, next.flows.owner!]) for (const step of flow.steps) if (step.level === 2) (step.factors as string[]).push("text_code");
  return next;
}

const refusedSet = (factors: string): ConfigProblem => ({
  path: "policy",
  code: "policy.factor_set_caller_step",
  params: { level: 2, factors, accepted: "text_code, photo_id, callback" },
  message: `policy: level 2 set [${factors}]: a carrier match does not replace a step the caller takes, so add one of text_code, photo_id, callback`,
});
const refusedByPhone = (factors: string): ConfigProblem => ({
  path: "policy",
  code: "policy.factor_set_knowledge_or_photo_id",
  params: { level: 2, factors, accepted: "keypad_knowledge, spoken_knowledge, pin, photo_id" },
  message: `policy: level 2 set [${factors}]: these are all about the number on file, so add something the caller knows or photo ID (keypad_knowledge, spoken_knowledge, pin, photo_id)`,
});
const refusedStep = (path: string, factors: string): ConfigProblem => ({
  path,
  code: "badge.step_level_unreachable",
  params: { level: 2, factors },
  message: `${path}: level 2 cannot be reached with [${factors}] under the policy`,
});
/** Every place in `saved()` that has to change. */
const ALL_PLACES = [
  refusedSet("keypad_knowledge, carrier_identity_match"),
  refusedSet("pin, carrier_identity_match"),
  refusedStep("flows.deposit.steps[0] (badge.verify)", "keypad_knowledge, carrier_identity_match"),
  refusedStep("flows.owner.steps[1] (badge.verify)", "pin, carrier_identity_match"),
];

describe("a config saved for 1.0.0 that counts a carrier match as level 2", () => {
  it("names every place that has to change at once: each set of the level list and each step", () => {
    assert.deepEqual(configProblems(saved(), registry()), ALL_PLACES);
  });

  it("names the ones that rest on the number on file alone in the same pass, under a code of their own", () => {
    const [firstSet, secondSet, ...steps] = ALL_PLACES;
    assert.deepEqual(configProblems(savedByPhone(), registry()), [
      firstSet,
      secondSet,
      refusedByPhone("text_code, carrier_identity_match"),
      refusedByPhone("text_code, callback, carrier_identity_match"),
      ...steps,
      refusedStep("flows.door.steps[0] (badge.verify)", "text_code, carrier_identity_match"),
    ]);
    assert.deepEqual(configProblems(updated(savedByPhone()), registry()), []);
  });

  it("stops the engine from starting, and a running one from taking it, with the same list", async () => {
    const refused = (e: unknown) => {
      assert.ok(e instanceof ConfigError);
      assert.deepEqual(e.details, ALL_PLACES);
      assert.ok(ALL_PLACES.every((place) => e.message.includes(place.message)), "the message a log shows holds the whole list");
      return true;
    };
    assert.throws(() => setup({ config: saved() }), refused);
    const t = setup();
    assert.throws(() => t.engine.configure(saved()), refused);
    assert.equal(t.engine.config.policy.version, "default-2", "the config in force stays");
  });

  it("lists the same places on the command line, before the update reaches a call", async () => {
    const file = join(mkdtempSync(join(tmpdir(), "da-level-two-")), "config.json");
    const simulate = async (config: FlowConfig, flow: string) => {
      writeFileSync(file, JSON.stringify(config));
      const out: string[] = [];
      const err: string[] = [];
      const code = await main(["simulate", file, "--flow", flow, "--script", "pass"], { out: (line) => out.push(line), err: (line) => err.push(line) });
      return { code, out: out.join("\n"), err };
    };
    const before = await simulate(saved(), "deposit");
    assert.equal(before.code, 1);
    assert.deepEqual(before.err, ["simulate: refused, 4 problem(s):", ...ALL_PLACES.map((place) => `  - ${place.message}`)]);
    const byPhone = await simulate(savedByPhone(), "door");
    assert.deepEqual([byPhone.code, byPhone.err[0], byPhone.err.length], [1, "simulate: refused, 7 problem(s):", 8]);
    for (const flow of ["deposit", "owner", "door"]) {
      const after = await simulate(updated(savedByPhone()), flow);
      assert.deepEqual([after.code, after.err], [0, []], flow);
      assert.match(after.out, /decision: level 2, scopes: payment\.request/);
      assert.match(after.out, /^flow: completed$/m);
    }
  });

  it("gets to level 2 by a texted code or a callback only with the carrier check kept in the step, as the changelog says", async () => {
    const file = join(mkdtempSync(join(tmpdir(), "da-level-two-")), "config.json");
    for (const by of ["text_code", "callback"]) {
      for (const carrier of [["carrier_identity_match"], []]) {
        const factors = ["keypad_knowledge", by, ...carrier];
        const config = testConfig((c) => {
          c.policy.levels[1]!.anyOf = [["keypad_knowledge", by]];
          c.modules.badge = { settings: { factors } };
          c.flows = { deposit: { steps: [{ type: "badge.verify", level: 2, factors, scopes: ["payment.request"] }] } };
        });
        writeFileSync(file, JSON.stringify(config));
        const out: string[] = [];
        const code = await main(["simulate", file, "--flow", "deposit", "--script", "pass"], { out: (line) => out.push(line), err: (line) => out.push(line) });
        assert.equal(code, 0, "the config is accepted either way");
        assert.equal(out.includes("flow: completed"), carrier.length > 0, factors.join(", "));
        assert.equal(out.includes("flow: failed"), carrier.length === 0, factors.join(", "));
      }
    }
  });

  it("still names the sets when the policy has another problem, and the steps once that one is gone", () => {
    const both = saved((c) => (c.policy.keypadFields = []));
    assert.deepEqual(validateConfig(both, registry()), [refusedSet("keypad_knowledge, carrier_identity_match").message, refusedSet("pin, carrier_identity_match").message, "policy: keypadFields is empty"]);
  });
});

describe("a level 2 step that lists only one of the two things level 2 needs", () => {
  const step = (level: number, factors: string[]) => validateConfig(testConfig((c) => (c.flows = { f: { steps: [{ type: "badge.verify", level, factors, scopes: ["status.read"] }] } })), registry());

  it("is refused also under a policy that is right, and the same step at level 1 is not", () => {
    assert.deepEqual(step(2, ["keypad_knowledge", "carrier_identity_match"]), ["flows.f.steps[0] (badge.verify): level 2 cannot be reached with [keypad_knowledge, carrier_identity_match] under the policy"]);
    assert.deepEqual(step(1, ["keypad_knowledge", "carrier_identity_match"]), []);
    assert.deepEqual(step(2, ["text_code", "carrier_identity_match"]), ["flows.f.steps[0] (badge.verify): level 2 cannot be reached with [text_code, carrier_identity_match] under the policy"]);
  });

  it("may keep the carrier match as an extra beside the step the caller takes", () => {
    assert.deepEqual(step(2, ["keypad_knowledge", "carrier_identity_match", "text_code"]), []);
  });
});

/** A call at level 2 by keypad and a texted code, with a carrier match beside them. */
async function levelTwo(t: TestEngine, flow?: string): Promise<string> {
  const { callId } = await t.engine.startCall(flow === undefined ? {} : { flow });
  await t.engine.beginVerification(callId, { accountNumber: NEW_ACCOUNT });
  assert.equal((await t.engine.submitKeypad(callId, { dob: DOB })).matched, true);
  await t.engine.checkCarrier(callId);
  await passTextCode(t, callId);
  assert.equal((await t.engine.finishVerification(callId)).level, 2);
  return callId;
}

/** Rewrites a level 2 call as 1.0.0 left it: the same grant, for these factors alone. */
async function asBefore(t: TestEngine, callId: string, methods: readonly string[] = ["carrier_identity_match", "keypad_knowledge"]): Promise<void> {
  const stored = (await t.sessions.get("ws_test", callId))!;
  const record = structuredClone(stored.record) as unknown as CallRecord;
  record.state.factors = record.state.factors.filter((f) => methods.includes(f.kind));
  Object.assign(record.state.grant!, { policyVersion: "default-1" });
  Object.assign(record.modules.badge as object, { lastMethods: [...methods], lastJudgedBy: { policyVersion: "default-1", configRevision: "default" } });
  assert.equal((await t.sessions.compareAndSet("ws_test", callId, stored.version, record as unknown as JsonValue)).ok, true);
}

describe("a call verified to level 2 before the update without what level 2 needs", () => {
  function world(): TestEngine {
    const t = setup({
      config: testConfig((c) => {
        c.flows = { deposit: { steps: [{ type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["payment.request"] }, pay] } };
      }),
    });
    // On file without a PIN, so the caller could choose one at level 2.
    t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: NEW_ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: { dob: DOB } }));
    t.carrier.set(PHONE_ON_FILE, { identityMatch: "match" });
    return t;
  }

  it("counts as level 1 at once: level 1 scopes stay, a payment and a new PIN are refused", async () => {
    // By something the caller knew, by a texted code or by a callback: beside the match, each was enough for some policy.
    for (const methods of [["carrier_identity_match", "keypad_knowledge"], ["carrier_identity_match", "text_code"], ["callback", "carrier_identity_match"], ["callback", "carrier_identity_match", "text_code"]]) {
      const by = methods.join(", ");
      const t = world();
      const callId = await levelTwo(t);
      assert.equal(await t.engine.authorize(callId, "payment.request"), true, by);
      await asBefore(t, callId, methods);
      assert.equal(await t.engine.authorize(callId, "payment.request"), false, by);
      assert.equal(await t.engine.authorize(callId, "status.read"), true, by);
      assert.equal(await t.engine.authorize(callId, "intake.file"), true, by);
      await assert.rejects(t.engine.readBackPayment(callId, { amountMinor: 15000, currency: "cad", description: "Deposit", amountSource: "price_list" }), rejects("scope_denied"), by);
      await assert.rejects(t.engine.enrolPin(callId, { pin: "5831", confirm: "5831" }), rejects("scope_denied", /level 2 or above/), by);
      assert.equal(t.payments.created.length, 0, by);

      // Verified again on the same call, by keypad and a code this time, it is level 2 as any other.
      await t.engine.beginVerification(callId, { accountNumber: NEW_ACCOUNT });
      await t.engine.submitKeypad(callId, { dob: DOB });
      await t.engine.checkCarrier(callId);
      await passTextCode(t, callId);
      assert.equal((await t.engine.finishVerification(callId)).level, 2, by);
      assert.equal(await t.engine.authorize(callId, "payment.request"), true, by);
      assert.deepEqual(await t.engine.enrolPin(callId, { pin: "5831", confirm: "5831" }), { enrolled: true }, by);
    }
  });

  it("refuses the next step of its flow, and the caller has to call again", async () => {
    const t = world();
    const callId = await levelTwo(t, "deposit");
    await asBefore(t, callId);
    await assert.rejects(confirmAmount(t.engine, callId), rejects("scope_denied"));
    await assert.rejects(t.engine.beginVerification(callId, { accountNumber: NEW_ACCOUNT }), rejects("precondition_failed"), "the flow is past its verification");
    assert.equal(t.payments.created.length, 0);
    const again = await levelTwo(t, "deposit");
    await confirmAmount(t.engine, again);
    await t.engine.requestPayment(again);
    assert.equal(t.payments.created.length, 1);
  });

  it("keeps on its receipt what was decided at the time, under the policy that decided it", async () => {
    const t = world();
    const callId = await levelTwo(t);
    await asBefore(t, callId);
    const receipt = (await t.engine.endCall(callId))!;
    assert.deepEqual(receipt.body.verification, { level: 2, methods: ["carrier_identity_match", "keypad_knowledge"], policyVersion: "default-1", configRevision: "default" });
    assert.equal(verifyReceipt(receipt, t.engine.receiptKeys()), true);
  });

  it("leaves a grant that rests on a step the caller took as it is", async () => {
    const t = world();
    const callId = await verifiedCall(t);
    assert.equal(await t.engine.authorize(callId, "contact.update"), true, "keypad and photo ID, level 3");
    const texted = await levelTwo(t);
    assert.equal(await t.engine.authorize(texted, "payment.request"), true, "keypad and a texted code, level 2");
  });
});
