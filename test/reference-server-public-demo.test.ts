// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The demo UI on a public host: its Stripe webhook routes take only the secrets the process made
// for its own scripted events (#204), and each run is its starter's, read and stepped only with
// the key its start answered, with a per-visitor cap beside the shared pool (#205).
import { strict as assert } from "node:assert";
import { request } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it, type TestContext } from "node:test";

import { createReferenceServer } from "../examples/reference-server/src/app.ts";
import { DemoRuns, MAX_CALLS, MAX_LEDGER, type RunView, type StartedRun } from "../examples/reference-server/src/demo-runs.ts";
import { SCRIPTS, createDemoWorld, demoWebhookSecret } from "../examples/reference-server/src/script.ts";
import { createUi, type Ui } from "../examples/reference-server/src/ui.ts";
import { signStripePayload, type AuditEntry } from "../src/index.ts";

const PUBLIC = "https://demo.example.test";
/** The signing secrets the demo published before #204, which anyone could sign with. */
const PUBLISHED = ["whsec_demo_not_a_secret", "whsec_demo_connect_not_a_secret"];

/** A raw request, so the Host, Origin and X-Forwarded-For headers go out exactly as written. */
function raw(port: number, path: string, headers: Record<string, string>, method = "GET", body = ""): Promise<{ status: number; body: string }> {
  return new Promise((done, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method, headers, setHost: false }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => done({ status: res.statusCode!, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

/** `npm run ui` on a public origin behind one proxy, so `X-Forwarded-For` names the visitor. */
async function hostedUi(ctx: TestContext): Promise<{ ui: Ui; port: number }> {
  const ui = createUi({ HOST: "127.0.0.1", PORT: "0", PUBLIC_ORIGINS: PUBLIC, TRUST_PROXY_HOPS: "1" });
  ctx.after(async () => {
    await new Promise<void>((done) => ui.server.close(() => done()));
    await ui.world.close();
  });
  const base = await ui.listen();
  return { ui, port: Number(new URL(base).port) };
}

describe("the demo UI's Stripe webhooks (#204)", () => {
  it("makes each world its own random secrets, never the published ones", () => {
    const a = createDemoWorld();
    const b = createDemoWorld();
    for (const world of [a, b]) {
      const [payments] = world.stripeSecrets.payments;
      const [connect] = world.stripeSecrets.connect;
      assert.match(payments!, /^whsec_[A-Za-z0-9_-]{43}$/);
      assert.match(connect!, /^whsec_[A-Za-z0-9_-]{43}$/);
      assert.deepEqual(world.stripeSecrets.identity, [payments]);
      assert.notEqual(payments, connect);
      for (const published of PUBLISHED) assert.equal([payments, connect].includes(published), false);
    }
    assert.notEqual(a.stripeSecrets.payments[0], b.stripeSecrets.payments[0]);
    assert.notEqual(a.stripeSecrets.connect[0], b.stripeSecrets.connect[0]);
    assert.notEqual(demoWebhookSecret(), demoWebhookSecret());
  });

  it("refuses an event signed with the published secret, on the public origin and on loopback", async (ctx) => {
    const { ui, port } = await hostedUi(ctx);
    const now = Math.floor(ui.world.clock.now().getTime() / 1000);
    const payload = JSON.stringify({ id: "evt_forged", type: "checkout.session.completed", data: { object: { id: "cs_fake_1", payment_status: "paid" } } });
    for (const host of ["demo.example.test", `127.0.0.1:${port}`]) {
      for (const [route, secret] of [["payments", PUBLISHED[0]!], ["identity", PUBLISHED[0]!], ["connect", PUBLISHED[1]!]] as const) {
        const res = await raw(port, `/webhooks/stripe/${route}`, { host, "stripe-signature": signStripePayload(payload, secret, now) }, "POST", payload);
        assert.deepEqual([res.status, JSON.parse(res.body)], [400, { error: "signature", reason: "no_matching_signature" }], `${host} ${route}`);
      }
    }
    // The world's own secret is read: no call holds the session, so Stripe is asked to retry.
    const own = await raw(port, "/webhooks/stripe/payments", { host: "demo.example.test", "stripe-signature": signStripePayload(payload, ui.world.stripeSecrets.payments[0]!, now) }, "POST", payload);
    assert.deepEqual([own.status, JSON.parse(own.body)], [503, { received: true, applied: false, retry: true }]);
  });

  it("still runs the scripted deposits, whose events the world signs with its own secrets", async (ctx) => {
    const { port } = await hostedUi(ctx);
    const headers = { "content-type": "application/json", host: "demo.example.test", origin: PUBLIC };
    for (const flow of ["deposit", "deposit-connect"] as const) {
      const started = JSON.parse((await raw(port, "/demo/runs", headers, "POST", JSON.stringify({ flow }))).body) as StartedRun;
      let view: RunView | null = null;
      for (let i = 0; i < SCRIPTS[flow].length; i++) {
        const res = await raw(port, `/demo/runs/${started.runId}/next`, { ...headers, "x-run-key": started.runKey }, "POST", "{}");
        assert.equal(res.status, 200, res.body);
        view = JSON.parse(res.body) as RunView;
      }
      assert.equal(view!.done, true);
      assert.ok(view!.results.every((r) => r.ok), JSON.stringify(view!.results));
    }
  });
});

describe("the demo UI's runs (#205)", () => {
  it("reads and steps a run only with its key; an unknown run and a wrong key answer the same 404", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world);
      const mine = await runs.start("deposit", "198.51.100.1");
      const theirs = await runs.start("deposit", "198.51.100.2");
      assert.match(mine.runKey, /^[A-Za-z0-9_-]{43}$/);
      assert.notEqual(mine.runKey, theirs.runKey);
      const notFound = { ok: false, status: 404, error: "not_found" };
      for (const key of [undefined, "", theirs.runKey, mine.runKey.slice(1), `${mine.runKey}x`, "k".repeat(65), "é"]) {
        assert.deepEqual(await runs.view(mine.runId, key), notFound, String(key));
        assert.deepEqual(await runs.step(mine.runId, key), notFound, String(key));
      }
      assert.deepEqual(await runs.view("run_nope", mine.runKey), notFound);
      const view = await runs.view(mine.runId, mine.runKey);
      assert.ok(view.ok);
      assert.equal(view.view.next, 0, "no refused request ran a step");
      assert.equal("runKey" in view.view, false, "only the start answers the key");
      const stepped = await runs.step(mine.runId, mine.runKey);
      assert.ok(stepped.ok);
      assert.equal(stepped.view.next, 1);
      assert.equal("runKey" in stepped.view, false);
    } finally {
      await world.close();
    }
  });

  it("caps each visitor's runs by replacing their own oldest, and past the shared pool the oldest of all", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world, 20, SCRIPTS, 2);
      const other = await runs.start("entry", "198.51.100.2");
      const first = await runs.start("entry", "198.51.100.1");
      const second = await runs.start("entry", "198.51.100.1");
      const third = await runs.start("entry", "198.51.100.1");
      assert.deepEqual(await runs.view(first.runId, first.runKey), { ok: false, status: 404, error: "not_found" });
      for (const run of [second, third, other]) assert.equal((await runs.view(run.runId, run.runKey)).ok, true);
      // The shared pool still holds the newest `maxRuns` of all.
      const pooled = new DemoRuns(world, 2, SCRIPTS, 2);
      const a = await pooled.start("entry", "198.51.100.1");
      const b = await pooled.start("entry", "198.51.100.2");
      const c = await pooled.start("entry", "198.51.100.3");
      assert.deepEqual(await pooled.view(a.runId, a.runKey), { ok: false, status: 404, error: "not_found" });
      for (const run of [b, c]) assert.equal((await pooled.view(run.runId, run.runKey)).ok, true);
    } finally {
      await world.close();
    }
  });

  it("starts a limited number of calls for each visitor and in all, also when their runs are gone", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world, 20, SCRIPTS, 1, 2, 3);
      const firstStep = async (visitor: string) => {
        const run = await runs.start("entry", visitor);
        const { ledger } = world;
        const before = (await ledger.head()).seq;
        const answer = await runs.step(run.runId, run.runKey);
        return { answer: answer.ok ? "started" : answer, wrote: (await ledger.head()).seq > before, run };
      };
      const full = { ok: false, status: 429, error: "demo_full" };
      for (let i = 0; i < 2; i++) assert.equal((await firstStep("198.51.100.1")).answer, "started");
      const third = await firstStep("198.51.100.1");
      assert.deepEqual([third.answer, third.wrote], [full, false], "a visitor's third call is not started");
      const view = await runs.view(third.run.runId, third.run.runKey);
      assert.ok(view.ok);
      assert.deepEqual([view.view.next, view.view.done, view.view.callId], [0, false, null], "and the run is as it was");
      const other = await firstStep("198.51.100.2");
      assert.equal(other.answer, "started", "another visitor still has theirs");
      assert.deepEqual((await firstStep("198.51.100.3")).answer, full, "until all visitors together have had 3");
      assert.equal((await runs.step(other.run.runId, other.run.runKey)).ok, true, "a call that was started goes on");
    } finally {
      await world.close();
    }
  });

  it("starts no call once the ledger, which a restart may have kept, is full", async () => {
    const world = createDemoWorld();
    try {
      // Each `DemoRuns` is a server started on the same ledger, with its counts at 0.
      const firstStep = async (maxLedger: number) => {
        const runs = new DemoRuns(world, 20, SCRIPTS, 3, 500, 5000, maxLedger);
        const run = await runs.start("entry", "198.51.100.1");
        return { runs, run, answer: await runs.step(run.runId, run.runKey) };
      };
      assert.equal((await firstStep(1)).answer.ok, true);
      const { seq } = await world.ledger.head();
      const { runs, run, answer } = await firstStep(seq);
      assert.deepEqual(answer, { ok: false, status: 429, error: "demo_full" });
      assert.equal((await world.ledger.head()).seq, seq, "nothing was written");
      const view = await runs.view(run.runId, run.runKey);
      assert.ok(view.ok);
      assert.deepEqual([view.view.next, view.view.done, view.view.callId], [0, false, null], "and the run is as it was");
      assert.equal((await firstStep(seq + 1)).answer.ok, true);
    } finally {
      await world.close();
    }
  });

  it("has room in the ledger for every call it starts before a restart, of the longest script", async (ctx) => {
    const world = createDemoWorld();
    const runs = new DemoRuns(world);
    const server = createReferenceServer({ engine: world.engine, clock: world.t.clock, stripeSecrets: world.stripeSecrets, receiptLinks: world.receiptLinks, ui: runs });
    try {
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
      world.base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const wrote: Record<string, number> = {};
      for (const [flow, steps] of Object.entries(SCRIPTS)) {
        const before = (await world.ledger.head()).seq;
        const run = await runs.start(flow, "198.51.100.1");
        for (let i = 0; i < steps.length; i++) {
          const answer = await runs.step(run.runId, run.runKey);
          assert.ok(answer.ok && answer.view.results[i]!.ok, `${flow} ${i}: ${JSON.stringify(answer)}`);
        }
        wrote[flow] = (await world.ledger.head()).seq - before;
      }
      // Printed too, so that a script that grows is seen before it is over the limit.
      ctx.diagnostic(`ledger entries per call: ${JSON.stringify(wrote)}`);
      assert.ok(Math.max(...Object.values(wrote)) * MAX_CALLS < MAX_LEDGER, JSON.stringify(wrote));
    } finally {
      await new Promise<void>((done) => server.close(() => done()));
      await world.close();
    }
  });

  it("reads each ledger entry once for the chain and once for a run, however often a run is viewed", async () => {
    const world = createDemoWorld();
    try {
      const seed = async (n: number) => {
        for (let i = 0; i < n; i++) await world.ledger.append({ callId: "seed", actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: { i } });
      };
      await seed(300);
      let read = 0;
      let asked = 0;
      const list = world.ledger.list.bind(world.ledger);
      world.ledger.list = async (from?: number, limit?: number) => {
        const page = await list(from, limit);
        read += page.length;
        asked += 1;
        return page;
      };
      const runs = new DemoRuns(world);
      const run = await runs.start("entry", "198.51.100.1");
      assert.deepEqual(run.chain, { ok: true, entries: 300 });
      assert.equal((await runs.step(run.runId, run.runKey)).ok, true);
      await seed(5);
      const total = (await world.ledger.head()).seq;
      let first = 0;
      for (let i = 0; i < 10; i++) {
        const seen = await runs.view(run.runId, run.runKey);
        if (i === 0) first = asked;
        assert.ok(seen.ok);
        assert.deepEqual(seen.view.chain, { ok: true, entries: total });
        assert.deepEqual(seen.view.ledger, (await list()).filter((e) => e.callId === seen.view.callId));
      }
      assert.equal(read, total + (total - 300), "the whole ledger once, and what came after the run's start once more");
      assert.equal(asked, first, "a view with nothing new to read asks for nothing");
    } finally {
      await world.close();
    }
  });

  it("says so when an entry written later does not continue the chain, and keeps saying so", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world);
      const run = await runs.start("entry", "198.51.100.1");
      assert.equal((await runs.step(run.runId, run.runKey)).ok, true);
      const list = world.ledger.list.bind(world.ledger);
      await world.ledger.append({ callId: null, actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: {} });
      world.ledger.list = async (from?: number, limit?: number) => (await list(from, limit)).map((e) => ({ ...e, detail: { changed: true } }));
      const checked = (await world.ledger.head()).seq - 1;
      for (let i = 0; i < 2; i++) {
        const seen = await runs.view(run.runId, run.runKey);
        assert.ok(seen.ok);
        assert.deepEqual(seen.view.chain, { ok: false, entries: checked });
      }
    } finally {
      await world.close();
    }
  });

  it("says so when the ledger is shorter than what was checked, or ends in another entry, and shows what it holds now", async () => {
    for (const how of ["shorter", "another", "restored"] as const) {
      const world = createDemoWorld();
      try {
        const runs = new DemoRuns(world);
        await world.ledger.append({ callId: "seed", actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: {} });
        const run = await runs.start("entry", "198.51.100.1");
        const stepped = await runs.step(run.runId, run.runKey);
        assert.ok(stepped.ok);
        const checked = (await world.ledger.head()).seq;
        assert.deepEqual(stepped.view.chain, { ok: true, entries: checked });
        assert.ok(stepped.view.ledger.length > 1);
        // As after a restore from another copy: the ledger ends one entry earlier, has another last
        // entry, or has as many entries as before and all of this run's are others.
        const list = world.ledger.list.bind(world.ledger);
        const { callId } = stepped.view;
        const kept = {
          shorter: (all: AuditEntry[]) => all.slice(0, -1),
          another: (all: AuditEntry[]) => all.map((e) => (e.seq === checked ? { ...e, hash: "0".repeat(64) } : e)),
          restored: (all: AuditEntry[]) => all.map((e) => (e.callId === callId ? { ...e, detail: { restored: true }, hash: "1".repeat(64) } : e)),
        }[how](await list());
        world.ledger.list = async (from?: number, limit?: number) => kept.filter((e) => e.seq >= (from ?? 1)).slice(0, limit);
        world.ledger.head = async () => ({ seq: kept.at(-1)!.seq, hash: kept.at(-1)!.hash });
        for (let i = 0; i < 2; i++) {
          const seen = await runs.view(run.runId, run.runKey);
          assert.ok(seen.ok);
          assert.deepEqual(seen.view.chain, { ok: false, entries: checked }, how);
          assert.deepEqual(seen.view.ledger, kept.filter((e) => e.callId === callId), `${how}: the run shows the entries the ledger holds now`);
        }
      } finally {
        await world.close();
      }
    }
  });

  it("says so when the ledger hands back fewer entries than it holds", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world);
      const run = await runs.start("entry", "198.51.100.1");
      for (let i = 0; i < 3; i++) await world.ledger.append({ callId: "seed", actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: { i } });
      const list = world.ledger.list.bind(world.ledger);
      world.ledger.list = async (from?: number, limit?: number) => (await list(from, limit)).slice(0, -1);
      const seen = await runs.view(run.runId, run.runKey);
      assert.ok(seen.ok);
      assert.deepEqual(seen.view.chain, { ok: false, entries: 0 });
    } finally {
      await world.close();
    }
  });

  it("checks the chain one view after the other, so a break one of them found is not taken back", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world);
      const [a, b] = [await runs.start("entry", "198.51.100.1"), await runs.start("entry", "198.51.100.2")];
      await world.ledger.append({ callId: "seed", actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: {} });
      // The first read is slow and answers what was written; one that starts beside it is quick and answers a changed entry.
      const list = world.ledger.list.bind(world.ledger);
      let reads = 0;
      world.ledger.list = async (from?: number, limit?: number) => {
        const page = await list(from, limit);
        if (++reads > 1) return page.map((e) => ({ ...e, detail: { changed: true } }));
        await new Promise((resolve) => setTimeout(resolve, 20));
        return page;
      };
      const both = await Promise.all([runs.view(a.runId, a.runKey), runs.view(b.runId, b.runKey)]);
      const last = await runs.view(a.runId, a.runKey);
      const chains = [...both, last].map((answer) => (answer.ok ? answer.view.chain : null));
      const intact = { ok: true, entries: 1 };
      assert.deepEqual(chains, [intact, intact, intact]);
      assert.equal(reads, 1, "the entry was read once for all of them");
    } finally {
      await world.close();
    }
  });

  it("shows the run and the chain at one point of the ledger, also while others write to it", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world);
      const run = await runs.start("entry", "198.51.100.1");
      const list = world.ledger.list.bind(world.ledger);
      world.ledger.list = async (from?: number, limit?: number) => {
        await world.ledger.append({ callId: "seed", actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: {} });
        return list(from, limit);
      };
      const stepped = await runs.step(run.runId, run.runKey);
      assert.ok(stepped.ok);
      const own = (await list()).filter((e) => e.callId === stepped.view.callId);
      assert.deepEqual(stepped.view.ledger, own);
      assert.deepEqual(stepped.view.chain, { ok: true, entries: own.at(-1)!.seq });
    } finally {
      await world.close();
    }
  });

  it("refuses a limit that is not a whole number from 1", () => {
    const world = createDemoWorld();
    for (const cap of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => new DemoRuns(world, 20, SCRIPTS, cap), /maxPerVisitor must be a whole number from 1/, String(cap));
      assert.throws(() => new DemoRuns(world, 20, SCRIPTS, 3, cap), /maxCallsPerVisitor must be a whole number from 1/, String(cap));
      assert.throws(() => new DemoRuns(world, 20, SCRIPTS, 3, 500, cap), /maxCalls must be a whole number from 1/, String(cap));
      assert.throws(() => new DemoRuns(world, 20, SCRIPTS, 3, 500, 5000, cap), /maxLedger must be a whole number from 1/, String(cap));
    }
  });

  it("over HTTP: one visitor cannot read or step another's run, and each visitor holds 3 runs at most", async (ctx) => {
    const { port } = await hostedUi(ctx);
    const headers = (visitor: string, key?: string) => ({
      "content-type": "application/json",
      host: "demo.example.test",
      origin: PUBLIC,
      "x-forwarded-for": visitor,
      ...(key === undefined ? {} : { "x-run-key": key }),
    });
    const start = async (visitor: string) => {
      const res = await raw(port, "/demo/runs", headers(visitor), "POST", JSON.stringify({ flow: "entry" }));
      assert.equal(res.status, 201);
      return JSON.parse(res.body) as StartedRun;
    };
    const read = (visitor: string, runId: string, key?: string) => raw(port, `/demo/runs/${runId}`, headers(visitor, key));
    const step = (visitor: string, runId: string, key?: string) => raw(port, `/demo/runs/${runId}/next`, headers(visitor, key), "POST", "{}");

    const alice = await start("198.51.100.1");
    const bob = await start("198.51.100.2");
    // Bob knows Alice's run id, but not its key: with none, or with his own, it is not found.
    for (const key of [undefined, bob.runKey]) {
      for (const res of [await read("198.51.100.2", alice.runId, key), await step("198.51.100.2", alice.runId, key)]) {
        assert.deepEqual([res.status, JSON.parse(res.body)], [404, { error: "not_found" }]);
      }
    }
    const view = JSON.parse((await read("198.51.100.1", alice.runId, alice.runKey)).body) as RunView;
    assert.equal(view.next, 0, "Bob's tries ran nothing");
    assert.equal("runKey" in view, false);
    // The key works from wherever the visitor now is (a phone that changed networks).
    assert.equal((await step("203.0.113.9", alice.runId, alice.runKey)).status, 200);

    // Bob starts more runs: only his own oldest is replaced, and Alice's run stays.
    const more = [await start("198.51.100.2"), await start("198.51.100.2"), await start("198.51.100.2")];
    assert.equal((await read("198.51.100.2", bob.runId, bob.runKey)).status, 404, "Bob's oldest, past his 3");
    for (const run of more) assert.equal((await read("198.51.100.2", run.runId, run.runKey)).status, 200);
    assert.equal((await read("198.51.100.1", alice.runId, alice.runKey)).status, 200, "Alice's run is not Bob's to replace");
  });

  it("the page says that the demo starts no more calls, and does not offer to try again", async (ctx) => {
    const world = createDemoWorld();
    const server = createReferenceServer({ engine: world.engine, clock: world.t.clock, stripeSecrets: world.stripeSecrets, receiptLinks: world.receiptLinks, ui: new DemoRuns(world, 20, SCRIPTS, 3, 1) });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    world.base = base;
    const page = fakePage();
    const real = { fetch: globalThis.fetch, document: Reflect.get(globalThis, "document"), window: Reflect.get(globalThis, "window") };
    ctx.after(async () => {
      Object.assign(globalThis, real);
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await world.close();
    });
    const fetched: string[] = [];
    Object.assign(globalThis, {
      document: page.document,
      window: { setTimeout },
      fetch: (path: string, init?: RequestInit) => {
        fetched.push(path);
        return real.fetch(`${base}${path}`, init);
      },
    });
    await import(new URL("../examples/reference-server/public/app.js", import.meta.url).href);
    const announced = page.element("announce");
    const says = async (text: RegExp) => {
      for (let i = 0; i < 400 && !text.test(announced.textContent); i++) await new Promise((resolve) => setTimeout(resolve, 5));
      assert.match(announced.textContent, text);
    };

    page.fire("pick", "submit");
    await says(/^Run started: entry/);
    page.fire("next", "click");
    await says(/^Step 1 of/);
    page.fire("pick", "submit");
    await says(/^Run started: entry/);
    const stepButtons = () => ["next", "rest"].map((id) => page.element(id).disabled);
    assert.deepEqual(stepButtons(), [false, false]);
    fetched.length = 0;
    page.fire("next", "click");
    await says(/^This run cannot start: the demo has started as many calls as it allows/);
    assert.doesNotMatch(announced.textContent, /demo_full|Something went wrong/);
    assert.equal(fetched.length, 1, "nothing ran, so there is nothing to read back");
    assert.deepEqual(stepButtons(), [true, true], "and no step to try again");
    await page.fire("rest", "click");
    assert.equal(fetched.length, 1);
  });
});

/** An element for public/app.js: it keeps its text, its children and its listeners. */
class FakeElement {
  textContent = "";
  disabled = false;
  children: unknown[] = [];
  readonly listeners = new Map<string, (event: unknown) => unknown>();
  append(...nodes: unknown[]): void {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes: unknown[]): void {
    this.children = nodes;
  }
  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    this.listeners.set(type, listener);
  }
  setAttribute(): void {}
  focus(): void {}
}

/** As much of a page as public/app.js touches, with "entry" picked in its form. */
function fakePage() {
  const elements = new Map<string, FakeElement>();
  const element = (id: string) => {
    const known = elements.get(id) ?? new FakeElement();
    elements.set(id, known);
    return known;
  };
  return {
    element,
    fire: (id: string, type: string) => element(id).listeners.get(type)!({ preventDefault: () => undefined }),
    document: { getElementById: element, createElement: () => new FakeElement(), querySelector: () => ({ value: "entry" }), activeElement: null, body: null },
  };
}
