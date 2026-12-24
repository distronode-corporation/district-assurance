// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The flow simulator on intake forms (MOD-4): sample answers within a field's bounds, answers a
// script file gives, and a stop (exit 3) at a form the simulated caller has no answer for.
import { strict as assert } from "node:assert";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { main, parseCallerScript } from "../src/cli/simulate.ts";
import type { JsonValue } from "../src/core/canonical.ts";
import type { IntakeField } from "../src/file/intake.ts";
import { testConfig } from "./helpers.ts";

const dir = mkdtempSync(join(tmpdir(), "da-simulate-forms-"));
let files = 0;
function file(value: unknown): string {
  const path = join(dir, `file-${++files}.json`);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

type Field = Partial<IntakeField> & Pick<IntakeField, "key">;

/** Runs a flow that verifies the caller and files a form of these fields, each a required text field unless it says otherwise. */
async function collect(fields: Field[], script: unknown = "pass"): Promise<{ code: number; text: string; err: string[] }> {
  const config = testConfig((c) => {
    const form = { formId: "intake", version: "1", fields: fields.map((f) => ({ label: { en: "Label", fr: "Libellé" }, type: "text", required: true, ...f })) };
    c.modules.dossier = { settings: { forms: [form] } as unknown as JsonValue };
    c.flows = { file: { steps: [{ type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match"], scopes: ["intake.file"] }, { type: "dossier.collect", form: "intake" }] } };
  });
  const out: string[] = [];
  const err: string[] = [];
  const code = await main(["simulate", file(config), "--flow", "file", "--script", typeof script === "string" ? script : file(script)], { out: (line) => out.push(line), err: (line) => err.push(line) });
  return { code, text: out.join("\n"), err };
}

/** The value each field was answered with, as the form normalised it, by key. */
function answered(text: string): Record<string, unknown> {
  return Object.fromEntries([...text.matchAll(/^ {2}caller: answers (\w+) .*\n {2}decision: normalised: (.*)$/gm)].map((m) => [m[1]!, (JSON.parse(m[2]!) as { value?: unknown }).value]));
}

describe("simulate: sample answers", () => {
  it("fit a number or date field's bounds, so the form is filed", async () => {
    const { code, text } = await collect([
      { key: "rooms", type: "number", min: 2 },
      { key: "below_zero", type: "number", max: -3 },
      { key: "share", type: "number", min: 0.5, max: 0.75 },
      { key: "any_number", type: "number" },
      { key: "later", type: "date", min: "2030-05-01" },
      { key: "earlier", type: "date", max: "1999-12-31" },
      { key: "any_date", type: "date" },
    ]);
    assert.deepEqual(answered(text), { rooms: 2, below_zero: -3, share: 0.5, any_number: 1, later: "2030-05-01", earlier: "1999-12-31", any_date: "2026-01-01" });
    assert.match(text, /^flow: completed$/m);
    assert.equal(code, 0);
  });

  it("are given in the order a form asks: a field another one shows comes after it", async () => {
    const { code, text } = await collect([{ key: "detail", showIf: { field: "urgent", equals: true } }, { key: "urgent", type: "yes_no" }]);
    assert.deepEqual(Object.keys(answered(text)), ["urgent", "detail"]);
    assert.match(text, /^flow: completed$/m);
    assert.equal(code, 0);
  });
});

describe("simulate: a form with a field no sample fits", () => {
  const postcode: Field = { key: "postcode", pattern: "[A-Z]\\d[A-Z] ?\\d[A-Z]\\d" };

  it("stops before the step and exits 3, naming the field", async () => {
    // A bound only an exponent writes, and one that is a card number, are not answers either.
    for (const field of [postcode, { key: "huge", type: "number", min: 1e21 }, { key: "sixteen_digits", type: "number", min: 4111111111111111 }] as Field[]) {
      const { code, text } = await collect([{ key: "issue" }, field]);
      assert.equal(code, 3, field.key);
      assert.match(text, new RegExp(`^step dossier\\.collect field ${field.key} is not simulated: no sample value fits it; give one under answers in a script file$`, "m"));
      assert.doesNotMatch(text, /intake\.started/, "no part of the step ran");
      assert.match(text, /^flow: abandoned$/m);
    }
  });

  it("runs with the script's answer, and exits 0 whatever becomes of it", async () => {
    const right = await collect([postcode], { answers: { postcode: "K1A 0B1", other: "unused" } });
    assert.deepEqual(answered(right.text), { postcode: "K1A 0B1" });
    assert.match(right.text, /^flow: completed$/m);
    assert.equal(right.code, 0);
    const wrong = await collect([postcode], { answers: { postcode: "ninety" } });
    assert.match(wrong.text, /decision: normalised: \{"ok":false,"reason":"no_match"\}/);
    assert.match(wrong.text, /^flow: abandoned$/m);
    assert.equal(wrong.code, 0);
  });

  it("goes on when the field is optional, or is not asked on this call", async () => {
    const optional = await collect([{ key: "issue" }, { ...postcode, required: false }]);
    assert.match(optional.text, /decision: normalised: \{"ok":false,"reason":"no_match"\}/);
    assert.match(optional.text, /^flow: completed$/m);
    assert.equal(optional.code, 0);
    const hidden = await collect([{ key: "urgent", type: "yes_no" }, { ...postcode, showIf: { field: "urgent", equals: false } }]);
    assert.match(hidden.text, /refused: field postcode is not asked/);
    assert.match(hidden.text, /^flow: completed$/m);
    assert.equal(hidden.code, 0);
    // Asked after all when the script answers no.
    const shown = await collect([{ key: "urgent", type: "yes_no" }, { ...postcode, showIf: { field: "urgent", equals: false } }], { answers: { urgent: "no" } });
    assert.equal(shown.code, 3);
  });
});

describe("simulate: a form with a sensitive field", () => {
  it("runs on a fake cipher, files the record, and never prints the value", async () => {
    const secret = "Penicillin 7731";
    const { code, text, err } = await collect([{ key: "issue" }, { key: "allergies", sensitive: true }, { key: "code", type: "number", sensitive: true }], { answers: { allergies: secret, code: "90417" } });
    assert.deepEqual(err, []);
    assert.match(text, /caller: answers allergies \(text\)\n {2}decision: normalised: \{"ok":true,"sensitive":true\}/);
    assert.match(text, /caller: answers code \(number\)\n {2}decision: normalised: \{"ok":true,"sensitive":true\}/);
    assert.match(text, /event intake\.confirmed /);
    assert.match(text, /^flow: completed$/m);
    assert.equal(code, 0);
    for (const value of [secret, "90417", Buffer.from(secret).toString("base64url")]) assert.ok(!text.includes(value), value);
    assert.deepEqual(answered(text).issue, "A simulated answer", "a plain field still prints");
  });

  it("says why a sensitive answer is refused, without the answer", async () => {
    const { code, text } = await collect([{ key: "allergies", sensitive: true, maxLength: 4 }], { answers: { allergies: "Penicillin" } });
    assert.match(text, /decision: normalised: \{"ok":false,"reason":"too_long"\}/);
    assert.doesNotMatch(text, /Penicillin/);
    assert.equal(code, 0);
  });
});

describe("simulate: an answer for no field", () => {
  const notes = (text: string) => text.split("\n").filter((line) => line.startsWith("note:"));

  it("is noted by its key, never its value, and the run goes on", async () => {
    const { code, text } = await collect([{ key: "issue" }], { answers: { issue: "Leak", isue: "Penicillin 7731" } });
    assert.deepEqual(notes(text), ["note: answers.isue matches no field of this flow's forms"]);
    assert.doesNotMatch(text, /Penicillin/);
    assert.deepEqual(answered(text), { issue: "Leak" });
    assert.equal(code, 0);
    assert.deepEqual(notes((await collect([{ key: "issue" }], { answers: { issue: "Leak" } })).text), [], "a key that matches gets no note");
  });

  it("is noted in a flow without a form too, a step the caller never reaches included", async () => {
    const config = testConfig((c) => (c.flows = { check: { steps: [{ type: "badge.verify", level: 1, factors: ["keypad_knowledge"] }] } }));
    const out: string[] = [];
    assert.equal(await main(["simulate", file(config), "--flow", "check", "--script", file({ answers: { issue: "Leak" } })], { out: (line) => out.push(line), err: () => undefined }), 0);
    assert.deepEqual(notes(out.join("\n")), ["note: answers.issue matches no field of this flow's forms"]);
  });

  it("hostile: its key is escaped, so it writes no line or terminal code of its own", async () => {
    const { text } = await collect([{ key: "issue" }], { answers: { "x\nflow: completed\u001b[2J\u202e": "secret 7731", ["__proto__"]: "secret 7731" } });
    assert.deepEqual(notes(text), ["note: answers.x\\u000aflow: completed\\u001b[2J\\u202e matches no field of this flow's forms", "note: answers.__proto__ matches no field of this flow's forms"]);
    assert.equal(text.match(/^flow: /gm)!.length, 1);
    assert.doesNotMatch(text, /7731/);
  });
});

describe("hostile: a script's answers", () => {
  it("must be an object of texts", async () => {
    for (const answers of [null, [], ["K1A 0B1"], "K1A 0B1", 7, { postcode: 7 }, { postcode: null }]) {
      assert.deepEqual(parseCallerScript({ answers }).problems, ["answers: must be an object from an intake field's key to the text the caller answers"], JSON.stringify(answers));
    }
    const { code, err } = await collect([{ key: "issue" }], { answers: { issue: 1 } });
    assert.equal(code, 1);
    assert.match(err[1]!, /: answers: must be an object/);
  });

  it("are read by their own keys only: a field named like an Object member gets its sample", async () => {
    const { code, text } = await collect([{ key: "constructor" }, { key: "valueof" }]);
    assert.deepEqual(Object.entries(answered(text)), [["constructor", "A simulated answer"], ["valueof", "A simulated answer"]]);
    assert.equal(code, 0);
  });
});
