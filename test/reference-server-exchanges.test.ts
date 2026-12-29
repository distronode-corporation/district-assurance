// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The reference server's exchanges at their edges: an upload that outlasts its deadline after
// claiming its link, a client that resets while its answer is pending, and a malformed request
// pipelined behind one still being answered.
import { strict as assert } from "node:assert";
import { connect, type AddressInfo } from "node:net";
import { describe, it, type TestContext } from "node:test";

import { ReceiptLinks, createReferenceServer, type ReferenceServerOptions, type RequestLog } from "../examples/reference-server/src/app.ts";
import { MemoryDocumentStore, createUploadLink, type Engine } from "../src/index.ts";
import { createTestEngine, type TestEngine } from "../src/testing/index.ts";

/** A server, closed when the test ends, passed or failed. */
async function serve(ctx: TestContext, options: Partial<ReferenceServerOptions>, t: TestEngine = createTestEngine()): Promise<{ base: string; port: number }> {
  const server = createReferenceServer({ engine: t.engine, stripeSecrets: { identity: [], payments: [] }, clock: t.clock, ...options });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  ctx.after(
    () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  const port = (server.address() as AddressInfo).port;
  return { base: `http://127.0.0.1:${port}`, port };
}

/** Writes `text` on a raw socket and answers everything read until the server closes it. */
function rawSocket(port: number, text: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, "127.0.0.1", () => socket.write(text));
    let answer = "";
    socket.on("data", (chunk: Buffer) => (answer += chunk.toString("utf8")));
    socket.on("close", () => resolve(answer));
    socket.on("error", reject);
  });
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const statuses = (answer: string) => [...answer.matchAll(/HTTP\/1\.1 (\d{3}) /g)].map((m) => Number(m[1]));

describe("an upload that outlasts its deadline", () => {
  const JPEG = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);

  async function setup(ctx: TestContext, limits: { activeMax?: number; timeoutMs?: number } = {}) {
    const t = createTestEngine();
    const documents = new MemoryDocumentStore();
    await t.records.putIntakeRecord({ recordId: "rec_1", workspaceId: t.engine.workspaceId, callId: "call_1", subjectKey: null, formId: "f", formVersion: "1", values: {}, digest: "0".repeat(64), confirmedBy: "voice", confirmedAt: "2026-01-01T00:00:00.000Z" });
    await t.records.confirmIntakeRecord(t.engine.workspaceId, "rec_1");
    let scans = 0;
    let finish: () => void = () => undefined;
    const entries: Array<PromiseWithResolvers<void>> = [];
    const entry = (i: number) => (entries[i] ??= Promise.withResolvers<void>());
    const scanner = {
      scan: () => {
        const entered = entry(scans++);
        return new Promise<{ clean: boolean }>((resolve) => {
          finish = () => resolve({ clean: true });
          entered.resolve();
        });
      },
    };
    const logs: RequestLog[] = [];
    const s = await serve(
      ctx,
      {
        uploads: { documents, scanner, ids: t.ids, ...(limits.activeMax === undefined ? {} : { activeMax: limits.activeMax }) },
        timeoutMs: limits.timeoutMs ?? 100,
        log: (e) => logs.push(e),
      },
      t,
    );
    const link = async () =>
      (await createUploadLink({ callId: "call_1", recordId: "rec_1" }, { workspaceId: t.engine.workspaceId, documents, clock: t.clock, records: t.records })).token;
    const token = await link();
    const send = async (selected = token) => {
      const body = new FormData();
      body.append("file", new Blob([JPEG], { type: "image/jpeg" }), "photo.jpg");
      const res = await fetch(`${s.base}/u/${selected}`, { method: "POST", body });
      return { status: res.status, retryAfter: res.headers.get("retry-after"), html: await res.text() };
    };
    return { t, documents, token, port: s.port, link, send, finish: () => finish(), entered: (i: number) => entry(i).promise, scans: () => scans, logs };
  }

  it("answers a retry with the same link the outcome it kept: 201 and the same document", async (ctx) => {
    const u = await setup(ctx);
    const first = await u.send();
    assert.equal(first.status, 503, "the deadline answers first");
    u.finish();
    await sleep(50);
    const retry = await u.send();
    assert.equal(retry.status, 201);
    const stored = u.documents.documents();
    assert.equal(stored.length, 1, "one document, stored once");
    const ref = stored[0]!.document.documentId;
    assert.match(retry.html, /Your document was received/);
    assert.ok(retry.html.includes(ref), "the page names the document it kept");
    const again = await u.send();
    assert.deepEqual([again.status, again.html.includes(ref)], [201, true], "and again, the same document");
    assert.equal(u.scans(), 1, "scanned once");
  });

  it("answers 503 with retry-after, and no second scan, while the first upload still runs", async (ctx) => {
    const u = await setup(ctx);
    assert.equal((await u.send()).status, 503);
    const during = await u.send();
    assert.deepEqual([during.status, during.retryAfter], [503, "1"]);
    assert.match(during.html, /still being checked/);
    assert.doesNotMatch(during.html, /<form/);
    assert.equal(u.scans(), 1, "never scanned twice");
    u.finish();
    await sleep(50);
    assert.equal((await u.send()).status, 201);
    assert.equal(u.documents.documents().length, 1);
  });

  it("reserves a token before its first body completes, so a concurrent body is only drained", async (ctx) => {
    const u = await setup(ctx, { timeoutMs: 10_000 });
    const opened = Promise.withResolvers<void>();
    const getUploadLink = u.documents.getUploadLink.bind(u.documents);
    u.documents.getUploadLink = async (workspaceId, tokenHash) => {
      const found = await getUploadLink(workspaceId, tokenHash);
      opened.resolve();
      return found;
    };
    const socket = connect(u.port, "127.0.0.1");
    socket.on("error", () => undefined);
    await new Promise<void>((resolve) => socket.once("connect", resolve));
    socket.write(
      [
        `POST /u/${u.token} HTTP/1.1`,
        "host: 127.0.0.1",
        "content-type: multipart/form-data; boundary=hold",
        "content-length: 1024",
        "connection: close",
        "",
        '--hold\r\ncontent-disposition: form-data; name="file"; filename="photo.jpg"\r\ncontent-type: image/jpeg\r\n\r\n',
      ].join("\r\n"),
    );
    await opened.promise;
    await new Promise<void>((resolve) => setImmediate(resolve));
    const during = await u.send();
    assert.deepEqual([during.status, during.retryAfter], [503, "10"]);
    assert.match(during.html, /still being checked/);
    assert.equal(u.scans(), 0, "the competing body never reaches the scanner");
    socket.destroy();
  });

  it("bounds active uploads across tokens and leaves a refused link reusable", async (ctx) => {
    const u = await setup(ctx, { activeMax: 1, timeoutMs: 1000 });
    const second = await u.link();
    const first = u.send();
    await u.entered(0);
    const refused = await u.send(second);
    assert.deepEqual([refused.status, refused.retryAfter], [503, "1"]);
    assert.match(refused.html, /cannot take your document right now/);
    assert.match(refused.html, /<form/, "the capacity refusal leaves the second link usable");
    assert.equal(u.scans(), 1, "only the admitted upload reaches the scanner");
    u.finish();
    assert.equal((await first).status, 201);
    const retried = u.send(second);
    await u.entered(1);
    u.finish();
    assert.equal((await retried).status, 201);
    assert.equal(u.documents.documents().length, 2);
  });

  it("answers a retry after the link's lifetime with the refusal any used link gets", async (ctx) => {
    const u = await setup(ctx);
    assert.equal((await u.send()).status, 503);
    u.finish();
    await sleep(50);
    u.t.clock.advance(30 * 60 * 1000);
    const late = await u.send();
    assert.equal(late.status, 410);
    assert.match(late.html, /expired or was already used/);
  });
});

describe("a client that resets while its answer is pending", () => {
  it("is not answered or logged when the deadline passes", async (ctx) => {
    const logs: RequestLog[] = [];
    const links = new ReceiptLinks();
    const token = links.issue("call_slow");
    const engine = { receipt: () => new Promise(() => undefined) } as unknown as Engine;
    const s = await serve(ctx, { engine, receiptLinks: links, timeoutMs: 100, log: (e) => logs.push(e) });
    const socket = connect(s.port, "127.0.0.1");
    socket.on("error", () => undefined);
    await new Promise<void>((resolve) => socket.once("connect", resolve));
    socket.write(`GET /r/${token}.json HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n`);
    await sleep(30);
    socket.resetAndDestroy();
    await sleep(250);
    assert.deepEqual(logs, []);
  });
});

describe("a malformed request pipelined behind one still being answered", () => {
  const slowNull = () => new Promise((resolve) => setTimeout(() => resolve(null), 80));

  it("is refused only after the earlier answer, so the 400 is never read as it", async (ctx) => {
    const logs: RequestLog[] = [];
    const links = new ReceiptLinks();
    const token = links.issue("call_slow");
    const s = await serve(ctx, { engine: { receipt: slowNull } as unknown as Engine, receiptLinks: links, log: (e) => logs.push(e) });
    const answer = await rawSocket(s.port, `GET /r/${token}.json HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\nNOT HTTP AT ALL\r\n\r\n`);
    assert.deepEqual(statuses(answer), [404, 400], answer);
    assert.deepEqual(
      logs.map((e) => [e.route, e.status]),
      [
        ["/r/:token.json", 404],
        ["unmatched", 400],
      ],
    );
  });

  it("waits for every earlier answer, in order", async (ctx) => {
    const links = new ReceiptLinks();
    const token = links.issue("call_slow");
    const s = await serve(ctx, { engine: { receipt: slowNull } as unknown as Engine, receiptLinks: links });
    const get = (path: string) => `GET ${path} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n`;
    const answer = await rawSocket(s.port, `${get(`/r/${token}.json`)}${get("/healthz")}NOT HTTP AT ALL\r\n\r\nMORE GARBAGE\r\n\r\n`);
    assert.deepEqual(statuses(answer), [404, 200, 400], answer);
  });

  it("still waits when the earlier answer is the deadline's 503", async (ctx) => {
    const links = new ReceiptLinks();
    const token = links.issue("call_slow");
    const engine = { receipt: () => new Promise(() => undefined) } as unknown as Engine;
    const s = await serve(ctx, { engine, receiptLinks: links, timeoutMs: 100 });
    const answer = await rawSocket(s.port, `GET /r/${token}.json HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\nNOT HTTP AT ALL\r\n\r\n`);
    assert.deepEqual(statuses(answer), [503, 400], answer);
  });
});

describe("a full store of kept upload outcomes", () => {
  const JPEG = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);

  async function setup(ctx: TestContext) {
    const t = createTestEngine();
    const documents = new MemoryDocumentStore();
    await t.records.putIntakeRecord({ recordId: "rec_1", workspaceId: t.engine.workspaceId, callId: "call_1", subjectKey: null, formId: "f", formVersion: "1", values: {}, digest: "0".repeat(64), confirmedBy: "voice", confirmedAt: "2026-01-01T00:00:00.000Z" });
    await t.records.confirmIntakeRecord(t.engine.workspaceId, "rec_1");
    // Each scan resolves its entry signal on entry, with the callback that finishes it, so a test
    // releases a scan only once the scanner holds it, however slow the request is to arrive.
    const finishes: Array<() => void> = [];
    const entries: Array<PromiseWithResolvers<() => void>> = [];
    const entry = (i: number) => (entries[i] ??= Promise.withResolvers<() => void>());
    const scanner = {
      scan: () =>
        new Promise<{ clean: boolean }>((resolve) => {
          const finish = () => resolve({ clean: true });
          entry(finishes.length).resolve(finish);
          finishes.push(finish);
        }),
    };
    const s = await serve(ctx, { uploads: { documents, scanner, ids: t.ids, keptMax: 1 }, timeoutMs: 100 }, t);
    const link = async () => (await createUploadLink({ callId: "call_1", recordId: "rec_1" }, { workspaceId: t.engine.workspaceId, documents, clock: t.clock, records: t.records })).token;
    const send = async (token: string) => {
      const body = new FormData();
      body.append("file", new Blob([JPEG], { type: "image/jpeg" }), "photo.jpg");
      const res = await fetch(`${s.base}/u/${token}`, { method: "POST", body });
      return { status: res.status, retryAfter: res.headers.get("retry-after"), html: await res.text() };
    };
    /** Resolves with the i-th scan's finish callback once the scanner has entered it. */
    const entered = (i: number) => entry(i).promise;
    return { t, documents, link, send, finishes, entered };
  }

  it("refuses a new upload before it claims its link, and the link works once room frees", async (ctx) => {
    const u = await setup(ctx);
    const first = await u.link();
    u.t.clock.advance(10 * 60 * 1000);
    const second = await u.link();
    const sent = u.send(first);
    (await u.entered(0))();
    assert.equal((await sent).status, 201);
    const refused = await u.send(second);
    assert.deepEqual([refused.status, refused.retryAfter], [503, String(20 * 60)], "until the first link's outcome expires");
    assert.match(refused.html, /cannot take your document right now/);
    assert.match(refused.html, /<form/, "the link is not spent: the page still offers the form");
    assert.equal(u.finishes.length, 1, "no scan");
    u.t.clock.advance(20 * 60 * 1000);
    const later = u.send(second);
    (await u.entered(1))();
    assert.equal((await later).status, 201);
    assert.equal(u.documents.documents().length, 2);
  });

  it("keeps a running upload's outcome when the store is full, so its retry gets the 201", async (ctx) => {
    const u = await setup(ctx);
    const first = await u.link();
    const second = await u.link();
    assert.equal((await u.send(first)).status, 503, "the deadline answers while the scan runs");
    assert.equal((await u.send(second)).status, 503, "no room for a second");
    assert.equal(u.finishes.length, 1, "the second was never scanned");
    u.finishes[0]!();
    await sleep(50);
    const retry = await u.send(first);
    assert.equal(retry.status, 201);
    assert.ok(retry.html.includes(u.documents.documents()[0]!.document.documentId));
  });

  it("refuses a cap that is not a whole number from 1", () => {
    const t = createTestEngine();
    for (const keptMax of [0, -1, 1.5, Number.NaN]) {
      assert.throws(
        () => createReferenceServer({ engine: t.engine, stripeSecrets: { identity: [], payments: [] }, clock: t.clock, uploads: { documents: new MemoryDocumentStore(), scanner: { scan: async () => ({ clean: true }) }, keptMax } }),
        /uploads.keptMax must be a whole number from 1/,
      );
    }
    for (const activeMax of [0, -1, 1.5, 5, Number.NaN]) {
      assert.throws(
        () => createReferenceServer({ engine: t.engine, stripeSecrets: { identity: [], payments: [] }, clock: t.clock, uploads: { documents: new MemoryDocumentStore(), scanner: { scan: async () => ({ clean: true }) }, activeMax } }),
        /uploads.activeMax must be a whole number from 1/,
      );
    }
  });
});
