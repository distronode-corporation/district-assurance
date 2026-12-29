// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The demo UI on a public host: its Stripe webhook routes take only the secrets the process made
// for its own scripted events (#204), and each run is its starter's, read and stepped only with
// the key its start answered, with a per-visitor cap beside the shared pool (#205).
import { strict as assert } from "node:assert";
import { request } from "node:http";
import { describe, it, type TestContext } from "node:test";

import { DemoRuns, type RunView, type StartedRun } from "../examples/reference-server/src/demo-runs.ts";
import { SCRIPTS, createDemoWorld, demoWebhookSecret } from "../examples/reference-server/src/script.ts";
import { createUi, type Ui } from "../examples/reference-server/src/ui.ts";
import { signStripePayload } from "../src/index.ts";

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

  it("refuses first steps before they create state when cumulative admission is exhausted", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world, 20, SCRIPTS, 3, { maxLedgerEntries: 1, maxCalls: 1, maxCallsPerVisitor: 1 });
      const first = await runs.start("entry", "198.51.100.1");
      assert.equal((await runs.step(first.runId, first.runKey)).ok, true);
      assert.equal((await world.ledger.head()).seq, 1, "the admitted first step created its call");

      const sameVisitor = await runs.start("entry", "198.51.100.1");
      assert.deepEqual(await runs.step(sameVisitor.runId, sameVisitor.runKey), { ok: false, status: 429, error: "capacity" });
      const otherVisitor = await runs.start("entry", "198.51.100.2");
      assert.deepEqual(await runs.step(otherVisitor.runId, otherVisitor.runKey), { ok: false, status: 429, error: "capacity" });
      assert.equal((await world.ledger.head()).seq, 1, "neither refusal reached startCall");
      const untouched = await runs.view(otherVisitor.runId, otherVisitor.runKey);
      assert.ok(untouched.ok);
      assert.deepEqual([untouched.view.next, untouched.view.callId, untouched.view.ledger], [0, null, []]);
    } finally {
      await world.close();
    }
  });

  it("keeps the cumulative visitor quota separate while the durable global budget remains", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world, 20, SCRIPTS, 3, { maxLedgerEntries: 10, maxCalls: 2, maxCallsPerVisitor: 1 });
      const first = await runs.start("entry", "198.51.100.1");
      assert.equal((await runs.step(first.runId, first.runKey)).ok, true);
      const sameVisitor = await runs.start("entry", "198.51.100.1");
      assert.deepEqual(await runs.step(sameVisitor.runId, sameVisitor.runKey), { ok: false, status: 429, error: "capacity" });
      const otherVisitor = await runs.start("entry", "198.51.100.2");
      assert.equal((await runs.step(otherVisitor.runId, otherVisitor.runKey)).ok, true, "another visitor still has its legitimate admission");
      assert.equal((await world.ledger.head()).seq, 2);
      const afterGlobalCap = await runs.start("entry", "198.51.100.3");
      assert.deepEqual(await runs.step(afterGlobalCap.runId, afterGlobalCap.runKey), { ok: false, status: 429, error: "capacity" });
    } finally {
      await world.close();
    }
  });

  it("reserves cumulative capacity across concurrent first steps", async () => {
    const world = createDemoWorld();
    try {
      const runs = new DemoRuns(world, 20, SCRIPTS, 3, { maxLedgerEntries: 1, maxCallsPerVisitor: 2 });
      const a = await runs.start("entry", "198.51.100.1");
      const b = await runs.start("entry", "198.51.100.2");
      const answers = await Promise.all([runs.step(a.runId, a.runKey), runs.step(b.runId, b.runKey)]);
      assert.equal(answers.filter((answer) => answer.ok).length, 1, "only one first step reached startCall");
      assert.deepEqual(answers.find((answer) => !answer.ok), { ok: false, status: 429, error: "capacity" });
      assert.equal((await world.ledger.head()).seq, 1);
    } finally {
      await world.close();
    }
  });

  it("reads bounded chain pages and a bounded per-call page", async () => {
    const world = createDemoWorld();
    try {
      for (let n = 0; n < 300; n++) {
        await world.ledger.append({ callId: `seed_${n}`, actor: "system", event: "module.event", at: "2026-01-01T00:00:00.000Z", detail: { n } });
      }
      const chainPages: Array<[number | undefined, number | undefined]> = [];
      const callPages: Array<[string, number]> = [];
      const list = world.ledger.list.bind(world.ledger);
      const listCall = world.ledger.listCall.bind(world.ledger);
      world.ledger.list = async (from, limit) => {
        chainPages.push([from, limit]);
        return list(from, limit);
      };
      world.ledger.listCall = async (callId, limit) => {
        callPages.push([callId, limit]);
        return listCall(callId, limit);
      };

      const runs = new DemoRuns(world, 20, SCRIPTS, 3, { maxLedgerEntries: 1_000 });
      const run = await runs.start("entry", "visitor");
      assert.deepEqual(run.chain, { ok: true, entries: 300, verified: 256, complete: false });
      const caughtUp = await runs.view(run.runId, run.runKey);
      assert.ok(caughtUp.ok);
      assert.deepEqual(caughtUp.view.chain, { ok: true, entries: 300, verified: 300, complete: true });
      const stepped = await runs.step(run.runId, run.runKey);
      assert.ok(stepped.ok);
      assert.equal(stepped.view.ledgerComplete, true);
      assert.deepEqual(callPages, [[stepped.view.callId!, 257]], "the call view asks for only one bounded page plus its truncation sentinel");
      assert.deepEqual(chainPages, [[1, 256], [257, 256], [301, 256]], "each response advances at most one bounded chain page");
    } finally {
      await world.close();
    }
  });

  it("refuses a per-visitor cap that is not a whole number from 1", () => {
    const world = createDemoWorld();
    for (const cap of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => new DemoRuns(world, 20, SCRIPTS, cap), /maxPerVisitor must be a whole number from 1/, String(cap));
    }
    assert.throws(() => new DemoRuns(world, 20, SCRIPTS, 3, { maxLedgerEntries: 0 }), /maxLedgerEntries must be a whole number from 1/);
    assert.throws(() => new DemoRuns(world, 20, SCRIPTS, 3, { maxCalls: Number.POSITIVE_INFINITY }), /maxCalls must be a whole number from 1/);
    assert.throws(() => new DemoRuns(world, 20, SCRIPTS, 3, { maxCallsPerVisitor: 1.5 }), /maxCallsPerVisitor must be a whole number from 1/);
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
});
