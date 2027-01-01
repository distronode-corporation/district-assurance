// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Every set of the seven built-in factors, and whether it may stand at level 1 and at level 2. The
// answers are written out, one row a set, so the rule is checked against a list a person can read
// and not against itself. Level 2 needs a step the caller takes (a texted code, photo ID
// or a callback) and something the caller knows or photo ID.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { configProblems } from "../src/core/config.ts";
import { FACTOR_KINDS, defaultVerificationPolicy, evaluateAssurance, validatePolicy, type CarrierSignalReport, type FactorKind, type VerificationPolicy } from "../src/core/policy.ts";
import { setup, testConfig } from "./helpers.ts";

const K = "keypad_knowledge";
const S = "spoken_knowledge";
const P = "pin";
const I = "photo_id";
const T = "text_code";
const B = "callback";
const C = "carrier_identity_match";

/** "yes", or what is wrong with the set: the codes without `policy.factor_set_`. */
const TABLE: ReadonlyArray<readonly [set: readonly FactorKind[], level1: string, level2: string]> = [
  // One factor.
  [[K], "yes", "two, non_knowledge"],
  [[S], "yes", "two, non_knowledge"],
  [[P], "yes", "two, non_knowledge"],
  [[I], "yes", "two"],
  [[T], "number_possession", "two, number_possession"],
  [[B], "number_possession", "two, number_possession"],
  [[C], "yes", "two, caller_step"],
  // Two.
  [[K, S], "yes", "non_knowledge"],
  [[K, P], "yes", "non_knowledge"],
  [[K, I], "yes", "yes"],
  [[K, T], "yes", "yes"],
  [[K, B], "yes", "yes"],
  [[K, C], "yes", "caller_step"],
  [[S, P], "yes", "non_knowledge"],
  [[S, I], "yes", "yes"],
  [[S, T], "yes", "yes"],
  [[S, B], "yes", "yes"],
  [[S, C], "yes", "caller_step"],
  [[P, I], "yes", "yes"],
  [[P, T], "yes", "yes"],
  [[P, B], "yes", "yes"],
  [[P, C], "yes", "caller_step"],
  [[I, T], "yes", "yes"],
  [[I, B], "yes", "yes"],
  [[I, C], "yes", "yes"],
  [[T, B], "number_possession", "number_possession"],
  [[T, C], "yes", "knowledge_or_photo_id"],
  [[B, C], "yes", "knowledge_or_photo_id"],
  // Three.
  [[K, S, P], "yes", "non_knowledge"],
  [[K, S, I], "yes", "yes"],
  [[K, S, T], "yes", "yes"],
  [[K, S, B], "yes", "yes"],
  [[K, S, C], "yes", "caller_step"],
  [[K, P, I], "yes", "yes"],
  [[K, P, T], "yes", "yes"],
  [[K, P, B], "yes", "yes"],
  [[K, P, C], "yes", "caller_step"],
  [[K, I, T], "yes", "yes"],
  [[K, I, B], "yes", "yes"],
  [[K, I, C], "yes", "yes"],
  [[K, T, B], "yes", "yes"],
  [[K, T, C], "yes", "yes"],
  [[K, B, C], "yes", "yes"],
  [[S, P, I], "yes", "yes"],
  [[S, P, T], "yes", "yes"],
  [[S, P, B], "yes", "yes"],
  [[S, P, C], "yes", "caller_step"],
  [[S, I, T], "yes", "yes"],
  [[S, I, B], "yes", "yes"],
  [[S, I, C], "yes", "yes"],
  [[S, T, B], "yes", "yes"],
  [[S, T, C], "yes", "yes"],
  [[S, B, C], "yes", "yes"],
  [[P, I, T], "yes", "yes"],
  [[P, I, B], "yes", "yes"],
  [[P, I, C], "yes", "yes"],
  [[P, T, B], "yes", "yes"],
  [[P, T, C], "yes", "yes"],
  [[P, B, C], "yes", "yes"],
  [[I, T, B], "yes", "yes"],
  [[I, T, C], "yes", "yes"],
  [[I, B, C], "yes", "yes"],
  [[T, B, C], "yes", "knowledge_or_photo_id"],
  // Four.
  [[K, S, P, I], "yes", "yes"],
  [[K, S, P, T], "yes", "yes"],
  [[K, S, P, B], "yes", "yes"],
  [[K, S, P, C], "yes", "caller_step"],
  [[K, S, I, T], "yes", "yes"],
  [[K, S, I, B], "yes", "yes"],
  [[K, S, I, C], "yes", "yes"],
  [[K, S, T, B], "yes", "yes"],
  [[K, S, T, C], "yes", "yes"],
  [[K, S, B, C], "yes", "yes"],
  [[K, P, I, T], "yes", "yes"],
  [[K, P, I, B], "yes", "yes"],
  [[K, P, I, C], "yes", "yes"],
  [[K, P, T, B], "yes", "yes"],
  [[K, P, T, C], "yes", "yes"],
  [[K, P, B, C], "yes", "yes"],
  [[K, I, T, B], "yes", "yes"],
  [[K, I, T, C], "yes", "yes"],
  [[K, I, B, C], "yes", "yes"],
  [[K, T, B, C], "yes", "yes"],
  [[S, P, I, T], "yes", "yes"],
  [[S, P, I, B], "yes", "yes"],
  [[S, P, I, C], "yes", "yes"],
  [[S, P, T, B], "yes", "yes"],
  [[S, P, T, C], "yes", "yes"],
  [[S, P, B, C], "yes", "yes"],
  [[S, I, T, B], "yes", "yes"],
  [[S, I, T, C], "yes", "yes"],
  [[S, I, B, C], "yes", "yes"],
  [[S, T, B, C], "yes", "yes"],
  [[P, I, T, B], "yes", "yes"],
  [[P, I, T, C], "yes", "yes"],
  [[P, I, B, C], "yes", "yes"],
  [[P, T, B, C], "yes", "yes"],
  [[I, T, B, C], "yes", "yes"],
  // Five.
  [[K, S, P, I, T], "yes", "yes"],
  [[K, S, P, I, B], "yes", "yes"],
  [[K, S, P, I, C], "yes", "yes"],
  [[K, S, P, T, B], "yes", "yes"],
  [[K, S, P, T, C], "yes", "yes"],
  [[K, S, P, B, C], "yes", "yes"],
  [[K, S, I, T, B], "yes", "yes"],
  [[K, S, I, T, C], "yes", "yes"],
  [[K, S, I, B, C], "yes", "yes"],
  [[K, S, T, B, C], "yes", "yes"],
  [[K, P, I, T, B], "yes", "yes"],
  [[K, P, I, T, C], "yes", "yes"],
  [[K, P, I, B, C], "yes", "yes"],
  [[K, P, T, B, C], "yes", "yes"],
  [[K, I, T, B, C], "yes", "yes"],
  [[S, P, I, T, B], "yes", "yes"],
  [[S, P, I, T, C], "yes", "yes"],
  [[S, P, I, B, C], "yes", "yes"],
  [[S, P, T, B, C], "yes", "yes"],
  [[S, I, T, B, C], "yes", "yes"],
  [[P, I, T, B, C], "yes", "yes"],
  // Six.
  [[K, S, P, I, T, B], "yes", "yes"],
  [[K, S, P, I, T, C], "yes", "yes"],
  [[K, S, P, I, B, C], "yes", "yes"],
  [[K, S, P, T, B, C], "yes", "yes"],
  [[K, S, I, T, B, C], "yes", "yes"],
  [[K, P, I, T, B, C], "yes", "yes"],
  [[S, P, I, T, B, C], "yes", "yes"],
  // All seven.
  [[K, S, P, I, T, B, C], "yes", "yes"],
];

/** A factor plug-in counts as something the caller knows. */
const PLUG_IN: typeof TABLE = [
  [["desk_code"], "yes", "two, non_knowledge"],
  [["desk_code", C], "yes", "caller_step"],
  [["desk_code", K], "yes", "non_knowledge"],
  [["desk_code", T], "yes", "yes"],
  [["desk_code", B], "yes", "yes"],
  [["desk_code", I], "yes", "yes"],
  [["desk_code", T, C], "yes", "yes"],
];

const PREFIX = "policy.factor_set_";
const spoken = { fields: { postal_code: "ca_postal_code" as const }, maxAttemptsPerCall: 2 };
const policy = (level: 1 | 2, set: readonly FactorKind[]): VerificationPolicy => ({ ...defaultVerificationPolicy(), spoken, textCodeCountryCodes: ["1"], levels: [{ level, anyOf: [[...set]] }] });
const answer = (level: 1 | 2, set: readonly FactorKind[], known?: readonly string[]): string =>
  validatePolicy(policy(level, set), known)
    .map((p) => p.code.slice(PREFIX.length))
    .join(", ") || "yes";
const clean: CarrierSignalReport = { checked: true, simSwapChecked: true, lastSimSwapHoursAgo: null, lastPortHoursAgo: null, identityMatch: "match" };

describe("every set of the built-in factors, at level 1 and level 2", () => {
  it("has each set in the table once", () => {
    const names = TABLE.map(([set]) => [...set].sort().join(", "));
    const all = Array.from({ length: 2 ** FACTOR_KINDS.length - 1 }, (_, i) => FACTOR_KINDS.filter((_kind, bit) => (i + 1) & (1 << bit)).sort().join(", "));
    assert.equal(all.length, 127);
    assert.deepEqual([...names].sort(), all.sort());
  });

  it("answers as the table says", () => {
    for (const [set, level1, level2] of TABLE) {
      assert.equal(answer(1, set), level1, `level 1 [${set.join(", ")}]`);
      assert.equal(answer(2, set), level2, `level 2 [${set.join(", ")}]`);
      assert.equal(answer(2, [...set].reverse()), level2, `level 2, the other way round [${set.join(", ")}]`);
    }
    for (const [set, level1, level2] of PLUG_IN) {
      assert.equal(answer(1, set, [...FACTOR_KINDS, "desk_code"]), level1, `level 1 [${set.join(", ")}]`);
      assert.equal(answer(2, set, [...FACTOR_KINDS, "desk_code"]), level2, `level 2 [${set.join(", ")}]`);
    }
  });

  it("gives level 2 for the same sets and no other, also under a policy nobody validated", () => {
    // The rule that a set needs two factors belongs to the policy's own check, so one factor is left out here.
    for (const [set, , level2] of [...TABLE, ...PLUG_IN].filter(([one]) => one.length > 1)) {
      const passed = set.map((kind) => ({ kind, passed: true, at: "2026-01-01T00:00:00.000Z" }));
      assert.equal(evaluateAssurance(policy(2, set), passed, clean).level, level2 === "yes" ? 2 : 0, set.join(", "));
    }
  });

  it("names the set and the step that lists it in one pass", () => {
    const registry = setup().engine.registry;
    for (const [set, , level2] of TABLE.filter(([one]) => one.length > 1)) {
      const config = testConfig((c) => {
        c.policy = policy(2, set);
        (c.modules.badge!.settings as { factors: string[] }).factors = [...FACTOR_KINDS];
        c.flows = { one: { steps: [{ type: "badge.verify", level: 2, factors: [...set] }] } };
      });
      // The adapters this engine lacks (a dialer, for the callback) are not what is asked here.
      const codes = configProblems(config, registry).filter((p) => p.code !== "module.adapter_missing").map((p) => p.code);
      const expected = level2 === "yes" ? [] : level2 === "caller_step" || level2 === "knowledge_or_photo_id" ? [PREFIX + level2, "badge.step_level_unreachable"] : [PREFIX + level2];
      assert.deepEqual(codes, expected, set.join(", "));
    }
  });
});
