// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// `npm run ui`: the reference server with the demo's browser UI, on 127.0.0.1 by default. Pick a
// flow, run the scripted call one step at a time, and watch the session state, the ledger entries
// and the signed receipt, which the page checks itself against /.well-known/receipt-keys.json.
//
// Environment (hosting.ts, `hostingFromEnv`; README.md, "Hosting the reference server"):
//   PORT                    default 8787 (0: any free port, named in the first line)
//   HOST                    the bind address, default 127.0.0.1; 0.0.0.0 in a container
//   PUBLIC_ORIGINS          the public origins the page is served on, such as https://demo.example.test
//   TRUST_PROXY_ADDRESSES   the proxies whose X-Forwarded-For the rate limit believes, or
//   TRUST_PROXY_HOPS        how many proxies stand in front of the server
//   STORE_DIR               an owner-only directory that keeps the ledger, subjects and records
//                           across a restart (SQLite); unset, they live in memory
//
// Each answered request is logged as one JSON line on standard output, as `npm run serve` logs
// them (`RequestLog` in app.ts), with the wall-clock time: the demo's own clock is a fixed one.
//
// Fake adapters and made-up records only (script.ts). The Stripe webhook routes accept only the
// demo's published signing secret here, so this is not the server to point `stripe listen` at;
// `npm run serve` is.
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { randomIds } from "../../../src/index.ts";

import { createReferenceServer, logJsonLines, type RequestLog } from "./app.ts";
import { DemoRuns } from "./demo-runs.ts";
import { hostingFromEnv, selfBase, type Hosting } from "./hosting.ts";
import { guardLogStream, isProgram } from "./main.ts";
import { DEMO_CONNECT_SECRET, DEMO_SECRET, createDemoWorld, type DemoWorld } from "./script.ts";
import { openStoreDirectory } from "./sqlite-stores.ts";

export interface Ui {
  server: Server;
  world: DemoWorld;
  hosting: Hosting;
  /** Listens where `hosting` says, and sets the world's base URL to how this process reaches it. */
  listen(): Promise<string>;
  /** Closes the durable stores' database, with `STORE_DIR`; nothing to do without it. */
  closeStores(): void;
}

export interface UiOptions {
  /** Where each answered request's log entry goes. Absent means no logs; `npm run ui` passes `uiLog`. */
  log?: (entry: RequestLog) => void;
}

/**
 * The `log` of `npm run ui`: `npm run serve`'s JSON lines on standard output, with `time` taken
 * from the wall clock, since the demo world's clock is fixed and would stamp every line the same.
 */
export function uiLog(entry: RequestLog): void {
  logJsonLines({ ...entry, time: new Date().toISOString() });
}

/**
 * The demo UI's server, from the environment; a hosting setting that is wrong throws here, and so
 * does a `STORE_DIR` the stores cannot use. With `STORE_DIR` the engine's ids are random, since the
 * ledger outlives the process and a restarted `call_1` would collide with the last one's entries.
 */
export function createUi(env: Readonly<Record<string, string | undefined>>, options: UiOptions = {}): Ui {
  const hosting = hostingFromEnv(env);
  const stores = hosting.storeDir === undefined ? undefined : openStoreDirectory(hosting.storeDir);
  let world: DemoWorld;
  let server: Server;
  try {
    world = createDemoWorld(stores === undefined ? {} : { stores, ids: randomIds });
    server = createReferenceServer({
      engine: world.engine,
      clock: world.t.clock,
      stripeSecrets: { identity: [DEMO_SECRET], payments: [DEMO_SECRET], connect: [DEMO_CONNECT_SECRET] },
      ui: new DemoRuns(world),
      receiptLinks: world.receiptLinks,
      publicOrigins: hosting.publicOrigins,
      ...(hosting.trustProxy === undefined ? {} : { trustProxy: hosting.trustProxy }),
      ...(options.log === undefined ? {} : { log: options.log }),
    });
  } catch (error) {
    // The database is closed before the error goes up, so a caller that catches it holds nothing open.
    stores?.close();
    throw error;
  }
  const listen = () =>
    new Promise<string>((resolve, reject) => {
      server.once("error", reject);
      server.listen(hosting.port, hosting.host, () => {
        server.off("error", reject);
        // The scripted steps post their webhooks to this server: it reaches itself on loopback.
        world.base = selfBase(server.address() as AddressInfo);
        resolve(world.base);
      });
    });
  return { server, world, hosting, listen, closeStores: () => stores?.close() };
}

if (isProgram(process.argv[1], import.meta.url)) {
  guardLogStream(process.stdout, logJsonLines);
  const ui = createUi(process.env, { log: uiLog });
  for (const warning of ui.hosting.warnings) console.warn(warning);
  void ui.listen().then((base) => {
    const origins = ui.hosting.publicOrigins.length === 0 ? "" : `; also served on ${ui.hosting.publicOrigins.join(", ")}`;
    const extra = `${origins}${ui.hosting.storeDir === undefined ? "" : `; ledger and records kept in ${ui.hosting.storeDir}`}`;
    console.log(`District Assurance demo UI on ${base}/ (fake adapters${extra})`);
  });
}
