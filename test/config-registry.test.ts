// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The registry a config is checked against: a running engine's own, one a host builds where no
// engine runs, and none at all, which is a problem and never a crash.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { JsonValue } from "../src/core/canonical.ts";
import { ConfigError, assertConfig, configProblems, validateConfig, type FlowConfig } from "../src/core/config.ts";
import { ModuleRegistry } from "../src/core/module.ts";
import { builtInModules, defaultConfig } from "../src/modules.ts";
import { FakePaymentLinks } from "../src/testing/index.ts";
import { setup, testConfig } from "./helpers.ts";

/** A config with Gate on and a flow through it, whose door is at `controller`. */
function entry(controller: string): FlowConfig {
  return testConfig((c) => {
    c.policy.scopes["entry.open"] = 2;
    c.modules.gate = { settings: { targets: [{ id: "front-door", controller, ref: "door-1" }] } as unknown as JsonValue };
    c.flows = { entry: { steps: [{ type: "badge.verify", level: 2, factors: ["keypad_knowledge", "carrier_identity_match", "text_code"], scopes: ["entry.open"] }, { type: "gate.grant", target: "front-door" }] } };
  });
}

/** The registry of the README's example, for an engine whose one door controller is `door`. */
const built = (): ModuleRegistry =>
  new ModuleRegistry({
    modules: builtInModules(),
    adapters: ["ledger", "sessions", "counters", "records", "carrier", "identity", "messages", "codes", "payments", "signer", "access", "accessSigner"],
    capabilities: { payments: new FakePaymentLinks().capabilities as unknown as JsonValue, access: { controllers: ["door"] } },
  });

describe("validateConfig: the registry", () => {
  it("one a host builds without an engine gives the same answer as the engine's own", () => {
    const { engine } = setup();
    for (const config of [defaultConfig(), entry("door"), entry("another-door")]) assert.deepEqual(configProblems(config, built()), configProblems(config, engine.registry));
    assert.deepEqual(validateConfig(entry("door"), built()), []);
    assert.equal(validateConfig(entry("another-door"), built()).length, 1);
  });

  it("none is one problem, never a throw", () => {
    const partial = { get: () => undefined, list: () => [], stepOwner: () => undefined, factorKinds: () => [], scopeClasses: () => ({}) };
    const own = built();
    const without = (capabilities?: unknown) => ({ adapters: own.adapters, capabilities, get: own.get.bind(own), list: own.list.bind(own), stepOwner: own.stepOwner.bind(own), factorKinds: own.factorKinds.bind(own), scopeClasses: own.scopeClasses.bind(own) });
    for (const registry of [undefined, null, "registry", 7, [], {}, { adapters: new Set() }, partial, { ...partial, adapters: ["ledger"] }, { ...partial, adapters: {} }, { ...partial, adapters: new Set(), list: [] }, without(), without(null), without(["door"])]) {
      const problems = configProblems(entry("door"), registry as never);
      assert.deepEqual(problems.map((p) => [p.path, p.code, p.params]), [["", "config.no_registry", {}]]);
      assert.deepEqual(validateConfig(entry("door"), registry as never), [problems[0]!.message]);
      assert.match(problems[0]!.message, /engine\.registry.*new ModuleRegistry/);
      assert.throws(() => assertConfig(defaultConfig(), registry as never), (e: unknown) => e instanceof ConfigError && e.details[0]!.code === "config.no_registry");
    }
    assert.deepEqual(validateConfig(null, undefined as never), ["the config must be an object"], "what is wrong with the config itself comes first");
  });

  it("another copy of this package's registry is one, by its methods", () => {
    const own = built();
    const other = { adapters: own.adapters, capabilities: own.capabilities, get: own.get.bind(own), list: own.list.bind(own), stepOwner: own.stepOwner.bind(own), factorKinds: own.factorKinds.bind(own), scopeClasses: own.scopeClasses.bind(own) };
    assert.deepEqual(validateConfig(entry("door"), other as never), []);
  });
});
