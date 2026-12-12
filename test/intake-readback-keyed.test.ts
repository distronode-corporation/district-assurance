// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The read-back digest a host gets is keyed and bound to its call: a sensitive value never read
// aloud cannot be recovered from a kept digest by hashing guesses.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { JsonValue } from "../src/core/canonical.ts";
import { buildReadBack, type IntakeForm } from "../src/file/index.ts";
import { FakeFieldCipher } from "../src/testing/fakes.ts";
import { heard, rejects, setup, testConfig, verifiedCall } from "./helpers.ts";

const CODE = "4821";
const form: IntakeForm = {
  formId: "code",
  version: "1",
  fields: [{ key: "code", label: { en: "Code", fr: "Code" }, type: "text", required: true, sensitive: true }],
};
const config = () => testConfig((c) => (c.modules.dossier = { settings: { forms: [form] } as unknown as JsonValue }));

async function drafted(value = CODE) {
  const t = setup({ config: config(), adapters: { fieldCipher: new FakeFieldCipher() } });
  const callId = await verifiedCall(t);
  await t.engine.startIntake(callId, "code");
  await t.engine.setIntakeField(callId, "code", value);
  return { t, callId };
}

describe("intakeReadBack's digest", () => {
  it("matches no unkeyed digest of any guess at a sensitive value", async () => {
    const { t, callId } = await drafted();
    const { digest, text } = await t.engine.intakeReadBack(callId);
    assert.equal(text.includes(CODE), false, "never read aloud");
    assert.match(digest, /^[0-9a-f]{64}$/);
    for (let n = 0; n < 10_000; n++) {
      const guess = String(n).padStart(4, "0");
      assert.notEqual(buildReadBack(form, { code: guess }, "en").digest, digest);
    }
  });

  it("is bound to the call: the same draft on two calls reads back to two digests", async () => {
    const a = await drafted();
    const callId = await verifiedCall(a.t);
    await a.t.engine.startIntake(callId, "code");
    await a.t.engine.setIntakeField(callId, "code", CODE);
    assert.notEqual(await heard(a.t, a.callId), await heard(a.t, callId));
  });

  it("is what confirmIntake takes: the unkeyed digest, and another call's digest, are refused", async () => {
    const { t, callId } = await drafted();
    const plain = buildReadBack(form, { code: CODE }, "en").digest;
    await assert.rejects(t.engine.confirmIntake(callId, { confirmedBy: "voice", readBack: plain }), rejects("precondition_failed", /changed since the caller heard/));
    const other = await verifiedCall(t);
    await t.engine.startIntake(other, "code");
    await t.engine.setIntakeField(other, "code", CODE);
    await assert.rejects(t.engine.confirmIntake(callId, { confirmedBy: "voice", readBack: await heard(t, other) }), rejects("precondition_failed", /changed since the caller heard/));
    const filed = await t.engine.confirmIntake(callId, { confirmedBy: "voice", readBack: await heard(t, callId) });
    assert.equal(filed.callId, callId);
  });

  it("changes with a sensitive value, so a value changed after the caller heard it is refused", async () => {
    const { t, callId } = await drafted();
    const before = await heard(t, callId);
    await t.engine.setIntakeField(callId, "code", "4822");
    assert.notEqual(await heard(t, callId), before);
    await assert.rejects(t.engine.confirmIntake(callId, { confirmedBy: "voice", readBack: before }), rejects("precondition_failed", /changed since the caller heard/));
  });
});
