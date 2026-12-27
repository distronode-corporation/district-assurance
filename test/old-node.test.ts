// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// A Node.js without crypto.argon2 (before 24.7) cannot run this package. This load hook takes it
// away from node:crypto, as such a version lacks it, and every entry point that loads the engine must
// say what is needed (district-assurance/carrier does not load it).
import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";

const NO_ARGON2 = `data:text/javascript,${encodeURIComponent(`
import * as real from "node:crypto";
import { registerHooks } from "node:module";
globalThis.cryptoBefore24_7 = Object.fromEntries(Object.entries(real.default).filter(([name]) => !name.startsWith("argon2")));
const names = Object.keys(real).filter((name) => name !== "default" && !name.startsWith("argon2"));
const source = "const c = globalThis.cryptoBefore24_7; export default c; export const { " + names.join(", ") + " } = c;";
registerHooks({
  resolve: (specifier, context, next) => (specifier === "node:crypto" ? { url: "old:crypto", format: "module", shortCircuit: true } : next(specifier, context)),
  load: (url, context, next) => (url === "old:crypto" ? { source, format: "module", shortCircuit: true } : next(url, context)),
});
`)}`;

function load(entry: string, hook: string[] = ["--import", NO_ARGON2]): { status: number | null; stderr: string } {
  const code = `await import(${JSON.stringify(new URL(`../src/${entry}`, import.meta.url).href)})`;
  return spawnSync(process.execPath, [...hook, "--input-type=module", "-e", code], { encoding: "utf8", timeout: 60_000 });
}

describe("on a Node.js without crypto.argon2", () => {
  for (const entry of ["index.ts", "testing/index.ts", "stripe/index.ts", "cli/simulate.ts"]) {
    it(`${entry} names the version needed and the one running`, () => {
      const { status, stderr } = load(entry);
      assert.equal(status, 1);
      assert.match(stderr, /^Error: district-assurance needs Node\.js 24\.19 or later \(crypto\.argon2, for PIN records\), and this is v\d+\.\d+\.\d+/m);
      assert.doesNotMatch(stderr, /does not provide an export/);
      assert.equal(load(entry, []).status, 0, "and it loads on this one");
    });
  }
});
