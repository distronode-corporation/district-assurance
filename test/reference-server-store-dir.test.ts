// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// #203: the reference server's durable stores, opt-in through STORE_DIR for `npm run ui` and
// `npm run serve`, and the startup check of the directory: each refusal with its own message,
// before any database file is made.
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { hostingFromEnv } from "../examples/reference-server/src/hosting.ts";
import { createServe } from "../examples/reference-server/src/main.ts";
import { STORE_FILE, openStoreDirectory } from "../examples/reference-server/src/sqlite-stores.ts";
import { createUi } from "../examples/reference-server/src/ui.ts";
import { verifyChain } from "../src/prove/ledger.ts";
import { TEST_KNOWLEDGE_KEY } from "../src/testing/index.ts";
import { subjectKeyFor } from "../src/verify/knowledge.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const posix = { skip: process.platform === "win32" ? "the file-backed stores are POSIX only" : false };

const base = mkdtempSync(join(tmpdir(), "da-store-dir-"));
after(() => {
  // A directory a test made read-only is made writable again so it can be removed.
  for (const name of readdirSync(base)) chmodSync(join(base, name), 0o700);
  rmSync(base, { recursive: true, force: true });
});
let made = 0;
/** A new directory under the test's own, with `mode`. */
function directory(mode = 0o700): string {
  const path = join(base, `store-${++made}`);
  mkdirSync(path);
  chmodSync(path, mode);
  return path;
}

describe("STORE_DIR (#203)", () => {
  it("is off unless set, and taken as written when set", () => {
    assert.equal("storeDir" in hostingFromEnv({}), false);
    assert.equal("storeDir" in hostingFromEnv({ STORE_DIR: "" }), false);
    assert.equal(hostingFromEnv({ STORE_DIR: "/srv/demo" }).storeDir, "/srv/demo");
  });

  it("opens both stores in an owner-only directory, owner-only, and leaves no probe behind", posix, async () => {
    const dir = directory();
    const stores = openStoreDirectory(dir);
    try {
      await stores.ledger.append({ callId: "call_a", actor: "code", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: { n: 1 } });
    } finally {
      stores.close();
    }
    assert.deepEqual(readdirSync(dir).filter((name) => name.startsWith(".")), [], "the hard-link probe is removed");
    assert.equal(statSync(join(dir, STORE_FILE)).mode & 0o777, 0o600);
    const again = openStoreDirectory(dir);
    try {
      assert.equal((await again.ledger.list()).length, 1, "kept across a reopen");
    } finally {
      again.close();
    }
  });

  it("refuses a relative path", posix, () => {
    assert.throws(() => openStoreDirectory("data"), /^Error: STORE_DIR must be an absolute path, not "data"$/);
  });

  it("refuses a directory that does not exist, and creates nothing", posix, () => {
    const missing = join(base, "missing");
    assert.throws(() => openStoreDirectory(missing), /STORE_DIR: .*missing does not exist; create it, owner-only \(mkdir -m 700\), first/);
    assert.equal(readdirSync(base).includes("missing"), false);
  });

  it("refuses a file in place of a directory", posix, () => {
    const file = join(base, `file-${++made}`);
    writeFileSync(file, "", { mode: 0o600 });
    assert.throws(() => openStoreDirectory(file), /STORE_DIR: .* is not a directory/);
  });

  it("refuses a directory group or others can read, write or enter", posix, () => {
    for (const mode of [0o750, 0o705, 0o770, 0o701]) {
      const dir = directory(mode);
      assert.throws(() => openStoreDirectory(dir), /is open to group or others; make it owner-only \(chmod 700\) first/, mode.toString(8));
      assert.deepEqual(readdirSync(dir), [], "nothing created");
    }
  });

  it("refuses a directory the server cannot write or search, as on a read-only filesystem", { skip: posix.skip || (process.getuid?.() === 0 ? "root writes anywhere" : false) }, () => {
    for (const mode of [0o500, 0o600]) {
      const dir = directory(mode);
      assert.throws(() => openStoreDirectory(dir), /is not writable and searchable by the server \(a read-only filesystem, or no x bit\?\)/, mode.toString(8));
    }
  });

  it("refuses a filesystem without hard links, and removes its probe", posix, () => {
    const dir = directory();
    const noLinks = () => {
      throw Object.assign(new Error("operation not permitted"), { code: "EPERM" });
    };
    assert.throws(() => openStoreDirectory(dir, { link: noLinks }), /is on a filesystem without hard links \(EPERM\), which the stores need/);
    const bare = () => {
      throw new Error("no code");
    };
    assert.throws(() => openStoreDirectory(dir, { link: bare }), /without hard links \(error\)/);
    assert.deepEqual(readdirSync(dir), [], "no probe and no database left");
  });

  it("refuses on Windows, where an owner-only mode sets no ACL", { skip: process.platform === "win32" ? false : "Windows only" }, () => {
    assert.throws(() => openStoreDirectory(directory()), /STORE_DIR: the file-backed stores are POSIX only/);
  });

  it("npm run ui keeps its ledger and records in STORE_DIR, under random ids", posix, async () => {
    const dir = directory();
    const ui = createUi({ STORE_DIR: dir, PORT: "0" });
    try {
      const { callId } = await ui.world.engine.startCall();
      assert.doesNotMatch(callId, /^call_\d+$/, "random ids: the ledger outlives the process");
      const entries = await ui.world.ledger.list();
      assert.ok(entries.some((e) => e.callId === callId));
      assert.equal((await ui.world.t.ledger.list()).length, 0, "nothing went to the memory ledger");
    } finally {
      ui.closeStores();
      await ui.world.close();
    }
    const stores = openStoreDirectory(dir);
    try {
      const kept = await stores.ledger.list();
      assert.ok(kept.length > 0);
      assert.equal(verifyChain(kept).ok, true);
      assert.equal((await stores.records.getSubject("ws_test", subjectKeyFor(TEST_KNOWLEDGE_KEY, "12345678")))?.phoneOnFile, "+15555550100", "the demo's subjects are in the store");
    } finally {
      stores.close();
    }
    // Without STORE_DIR nothing is opened, and closing is a no-op.
    const memory = createUi({ PORT: "0" });
    memory.closeStores();
    await memory.world.close();
  });

  it("npm run serve keeps its ledger in the stores it is given, under random ids", posix, async () => {
    const stores = openStoreDirectory(directory());
    try {
      const serve = createServe({ env: {}, stores, log: () => undefined });
      const { callId } = await serve.t.engine.startCall();
      assert.doesNotMatch(callId, /^call_\d+$/);
      assert.ok((await stores.ledger.list()).some((e) => e.callId === callId));
      assert.equal((await serve.t.ledger.list()).length, 0);
      // Without stores the ids stay sequential.
      const plain = createServe({ env: {}, log: () => undefined });
      assert.equal((await plain.t.engine.startCall()).callId, "call_1");
    } finally {
      stores.close();
    }
  });

  for (const script of ["ui.ts", "main.ts"]) {
    it(`${script} stops at once, with the reason, on a STORE_DIR it cannot use`, posix, async () => {
      const dir = directory(0o755);
      const env: NodeJS.ProcessEnv = { ...process.env, PORT: "0", STORE_DIR: dir };
      for (const name of ["HOST", "PUBLIC_ORIGINS", "TRUST_PROXY_ADDRESSES", "TRUST_PROXY_HOPS"]) delete env[name];
      const child = spawn(process.execPath, [resolve(ROOT, "examples/reference-server/src", script)], { env, stdio: ["ignore", "pipe", "pipe"] });
      let stderr = "";
      child.stderr.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
      const code = await new Promise<number | null>((done) => child.once("exit", done));
      assert.notEqual(code, 0);
      assert.match(stderr, /STORE_DIR: .* is open to group or others; make it owner-only \(chmod 700\) first/);
      assert.deepEqual(readdirSync(dir), []);
    });
  }
});
