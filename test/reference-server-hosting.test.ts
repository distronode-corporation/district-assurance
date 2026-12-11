// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Hosting the reference server beyond this machine's loopback (#195 to #199): the bind address,
// the demo UI's public origins (the Host and Origin checks behind a proxy and TLS), the opt-in
// trusted proxy for the rate limit, and the container image's contents.
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { request } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, relative, resolve } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";

import { createReferenceServer, isLocalHost, type ReferenceServerOptions, type RequestLog } from "../examples/reference-server/src/app.ts";
import { DemoRuns, type RunView } from "../examples/reference-server/src/demo-runs.ts";
import { DEFAULT_HOST, MAX_PROXY_HOPS, bindHost, hostingFromEnv, isLoopback, proxyTrust, publicOrigins, selfBase } from "../examples/reference-server/src/hosting.ts";
import { DEMO_CONNECT_SECRET, DEMO_SECRET, SCRIPTS, createDemoWorld } from "../examples/reference-server/src/script.ts";
import { createUi } from "../examples/reference-server/src/ui.ts";
import { FixedClock } from "../src/testing/index.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC = "https://demo.example.test";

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

async function serveUi(ctx: TestContext, extra: Partial<ReferenceServerOptions> = {}): Promise<number> {
  const world = createDemoWorld();
  const server = createReferenceServer({
    engine: world.engine,
    clock: world.t.clock,
    stripeSecrets: { identity: [DEMO_SECRET], payments: [DEMO_SECRET], connect: [DEMO_CONNECT_SECRET] },
    receiptLinks: world.receiptLinks,
    ui: new DemoRuns(world),
    ...extra,
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  world.base = selfBase(server.address() as AddressInfo);
  ctx.after(async () => {
    await new Promise<void>((done) => server.close(() => done()));
    await world.close();
  });
  return (server.address() as AddressInfo).port;
}

describe("hosting settings (#195)", () => {
  it("binds 127.0.0.1 unless HOST names an IP address", () => {
    assert.equal(bindHost(undefined), DEFAULT_HOST);
    assert.equal(bindHost(""), "127.0.0.1");
    for (const host of ["0.0.0.0", "::", "::1", "10.1.2.3", "2001:db8::1"]) assert.equal(bindHost(host), host);
    for (const host of ["localhost", "my-laptop", "0.0.0.0:80", "[::]", " 0.0.0.0", "*"]) assert.throws(() => bindHost(host), /HOST must be an IP address/, host);
  });

  it("knows loopback from everything else, IPv4-mapped included", () => {
    for (const a of ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1"]) assert.equal(isLoopback(a), true, a);
    for (const a of ["0.0.0.0", "::", "10.0.0.1", "128.0.0.1", "::2", "::ffff:10.0.0.1", "localhost", ""]) assert.equal(isLoopback(a), false, a);
  });

  it("reaches itself on loopback when bound to every interface, else on the address it bound", () => {
    assert.equal(selfBase({ address: "0.0.0.0", port: 8787 }), "http://127.0.0.1:8787");
    assert.equal(selfBase({ address: "::", port: 8787 }), "http://127.0.0.1:8787");
    assert.equal(selfBase({ address: "127.0.0.1", port: 1 }), "http://127.0.0.1:1");
    assert.equal(selfBase({ address: "::1", port: 2 }), "http://[::1]:2");
    assert.equal(selfBase({ address: "10.1.2.3", port: 3 }), "http://10.1.2.3:3");
    assert.equal(selfBase({ address: "::ffff:127.0.0.1", port: 4 }), "http://127.0.0.1:4", "the Host isLocalHost takes for a mapped address");
    assert.equal(selfBase({ address: "2001:db8::5", port: 5 }), "http://[2001:db8::5]:5");
  });

  it("reads the defaults from an empty environment, with nothing to warn about", () => {
    assert.deepEqual(hostingFromEnv({}), { host: "127.0.0.1", port: 8787, publicOrigins: [], warnings: [] });
    assert.deepEqual(hostingFromEnv({ PORT: "", HOST: "", PUBLIC_ORIGINS: " , ", TRUST_PROXY_ADDRESSES: "", TRUST_PROXY_HOPS: "" }), { host: "127.0.0.1", port: 8787, publicOrigins: [], warnings: [] });
    assert.equal(hostingFromEnv({ PORT: "0" }).port, 0);
    assert.equal(hostingFromEnv({ HOST: "::1" }).warnings.length, 0, "loopback over IPv6 is still this machine");
  });

  it("warns once it listens beyond this machine, or on a plain-http public origin", () => {
    const wide = hostingFromEnv({ HOST: "0.0.0.0", PORT: "8080", PUBLIC_ORIGINS: `${PUBLIC}, http://lan.example.test:8787`, TRUST_PROXY_HOPS: "1" });
    assert.deepEqual(wide.publicOrigins, [PUBLIC, "http://lan.example.test:8787"]);
    assert.deepEqual(wide.trustProxy, { hops: 1 });
    assert.equal(wide.port, 8080);
    assert.equal(wide.warnings.length, 2);
    assert.match(wide.warnings[0]!, /^HOST=0\.0\.0\.0: listening beyond this machine\. .*not hardened for production.*test-mode Stripe keys only/);
    assert.match(wide.warnings[1]!, /http:\/\/lan\.example\.test:8787 is plain http/);
    assert.deepEqual(hostingFromEnv({ TRUST_PROXY_ADDRESSES: "10.0.0.0/8, 192.0.2.1" }).trustProxy, { addresses: ["10.0.0.0/8", "192.0.2.1"] });
  });

  it("refuses a wrong setting before the server starts", () => {
    for (const [env, message] of [
      [{ PORT: "eighty" }, /PORT must be a whole number/],
      [{ PORT: "65536" }, /PORT must be/],
      [{ PORT: "-1" }, /PORT must be/],
      [{ PORT: "80.5" }, /PORT must be/],
      [{ HOST: "example.test" }, /HOST must be an IP address/],
      [{ PUBLIC_ORIGINS: "*" }, /public origin "\*" must be exactly/],
      [{ TRUST_PROXY_ADDRESSES: "10.0.0.0/8", TRUST_PROXY_HOPS: "1" }, /not both/],
      [{ TRUST_PROXY_HOPS: "0" }, /from 1 to 16/],
      [{ TRUST_PROXY_HOPS: "one" }, /from 1 to 16/],
      [{ TRUST_PROXY_HOPS: "17" }, /from 1 to 16/],
      [{ TRUST_PROXY_ADDRESSES: "proxy.example.test" }, /not an IP address or CIDR range/],
    ] as const) {
      assert.throws(() => hostingFromEnv(env), message, JSON.stringify(env));
    }
  });
});

describe("public origins (#196, #197)", () => {
  it("takes exactly scheme://host[:port], as a browser writes Origin", () => {
    assert.deepEqual(publicOrigins([PUBLIC, `${PUBLIC}/`, "http://demo.example.test:8443", "https://[2001:db8::1]", "http://192.0.2.10:8787"]), [
      PUBLIC,
      PUBLIC,
      "http://demo.example.test:8443",
      "https://[2001:db8::1]",
      "http://192.0.2.10:8787",
    ]);
    assert.deepEqual(publicOrigins([]), []);
  });

  it("refuses a wildcard, a path, credentials, a query, another scheme, a default port and upper case", () => {
    const refused: ReadonlyArray<readonly [string, RegExp]> = [
      ["*", /"\*" must be exactly scheme:\/\/host\[:port\]/],
      ["https://*.example.test", /no wildcard\)$/],
      ["https://demo.example.test/app", /such as https:\/\/demo\.example\.test$/],
      ["https://user:pass@demo.example.test", /such as https:\/\/demo\.example\.test$/],
      ["https://demo.example.test?x=1", /such as/],
      ["https://demo.example.test#x", /such as/],
      ["https://demo.example.test:443", /such as https:\/\/demo\.example\.test$/],
      ["https://Demo.Example.Test", /such as https:\/\/demo\.example\.test$/],
      ["demo.example.test", /must be exactly/],
      ["ftp://demo.example.test", /must be exactly .*no wildcard\)$/],
      ["file:///etc/passwd", /must be exactly/],
      ["", /must be exactly/],
    ];
    for (const [given, message] of refused) assert.throws(() => publicOrigins([given]), message, given);
  });

  it("is checked when the server is created", () => {
    const world = createDemoWorld();
    assert.throws(() => createReferenceServer({ engine: world.engine, clock: world.t.clock, stripeSecrets: { identity: [], payments: [] }, ui: new DemoRuns(world), publicOrigins: ["https://*.example.test"] }), /no wildcard/);
  });

  it("serves a listed public Host on every route, and still refuses any other", async (ctx) => {
    const port = await serveUi(ctx, { publicOrigins: [PUBLIC, "http://lan.example.test:8443"] });
    for (const host of ["demo.example.test", "DEMO.example.test", "lan.example.test:8443", `127.0.0.1:${port}`]) {
      for (const path of ["/", "/healthz", "/demo/flows", "/.well-known/receipt-keys.json"]) assert.equal((await raw(port, path, { host })).status, 200, `${host} ${path}`);
    }
    for (const host of ["evil.example.test", "demo.example.test:443", "demo.example.test:8443", "lan.example.test", "demo.example.test.evil.example", "x.demo.example.test", `demo.example.test:${port}`]) {
      const res = await raw(port, "/healthz", { host });
      assert.deepEqual([res.status, JSON.parse(res.body)], [403, { error: "host_not_allowed" }], host);
    }
  });

  it("without public origins, a public Host is refused as before", async (ctx) => {
    const port = await serveUi(ctx);
    assert.equal((await raw(port, "/healthz", { host: "demo.example.test" })).status, 403);
    assert.equal((await raw(port, "/healthz", { host: `127.0.0.1:${port}` })).status, 200);
  });

  it("starts and steps a run behind TLS only from the configured https origin", async (ctx) => {
    const port = await serveUi(ctx, { publicOrigins: [PUBLIC] });
    const json = { "content-type": "application/json" };
    const post = (path: string, headers: Record<string, string>, body = "{}") => raw(port, path, { ...json, ...headers }, "POST", body);
    const flow = JSON.stringify({ flow: "deposit" });
    for (const origin of ["http://demo.example.test", "https://evil.example.test", "https://demo.example.test:8443", "null", `http://127.0.0.1:${port}`]) {
      const res = await post("/demo/runs", { host: "demo.example.test", origin }, flow);
      assert.deepEqual([res.status, JSON.parse(res.body)], [403, { error: "cross_origin" }], origin);
    }
    const started = await post("/demo/runs", { host: "demo.example.test", origin: PUBLIC }, flow);
    assert.equal(started.status, 201);
    const { runId } = JSON.parse(started.body) as RunView;
    // The https origin is not this machine's: a page on 127.0.0.1 is plain http, as before.
    assert.equal((await post(`/demo/runs/${runId}/next`, { host: `127.0.0.1:${port}`, origin: PUBLIC })).status, 403);
    assert.equal((await post(`/demo/runs/${runId}/next`, { host: `127.0.0.1:${port}`, origin: `http://127.0.0.1:${port}` })).status, 200);
    // The rest of the flow from the public page, its webhooks posted to the server on loopback.
    let view: RunView | null = null;
    for (let i = 1; i < SCRIPTS.deposit.length; i++) {
      const res = await post(`/demo/runs/${runId}/next`, { host: "demo.example.test", origin: PUBLIC });
      assert.equal(res.status, 200, res.body);
      view = JSON.parse(res.body) as RunView;
    }
    assert.equal(view!.done, true);
    assert.ok(view!.results.every((r) => r.ok), JSON.stringify(view!.results));
    assert.match(view!.receiptLink!, /^\/r\/[A-Za-z0-9_-]{43}$/, "a relative link, so it opens on the page's own origin");
    assert.equal((await raw(port, `${view!.receiptLink!}.json`, { host: "demo.example.test" })).status, 200);
  });

  it("takes an http public origin on its own scheme only", async (ctx) => {
    const port = await serveUi(ctx, { publicOrigins: ["http://lan.example.test:8443", PUBLIC] });
    const post = (host: string, origin: string) => raw(port, "/demo/runs", { "content-type": "application/json", host, origin }, "POST", JSON.stringify({ flow: "deposit" }));
    assert.equal((await post("lan.example.test:8443", "http://lan.example.test:8443")).status, 201);
    assert.equal((await post("lan.example.test:8443", "https://lan.example.test:8443")).status, 403);
    assert.equal((await post("lan.example.test:8443", PUBLIC)).status, 403, "another listed origin is not this Host's");
  });
});

describe("this machine's own names (#195)", () => {
  const socket = (localAddress: string, localPort = 8787) => ({ localAddress, localPort });

  it("counts the IP address a connection arrived on, with the server's port, as this machine's", () => {
    assert.equal(isLocalHost("10.1.2.3:8787", socket("10.1.2.3")), true, "a container health check by the pod's address");
    assert.equal(isLocalHost("10.1.2.3:8787", socket("::ffff:10.1.2.3")), true, "IPv4 on a dual-stack socket");
    assert.equal(isLocalHost("[2001:db8::5]:8787", socket("2001:db8::5")), true);
    assert.equal(isLocalHost("[2001:DB8::5]:8787", socket("2001:db8::5")), true);
    assert.equal(isLocalHost("127.0.0.1:8787", socket("")), true);
  });

  it("refuses another address, another port, a name, and a socket that names no address", () => {
    assert.equal(isLocalHost("10.1.2.4:8787", socket("10.1.2.3")), false);
    assert.equal(isLocalHost("10.1.2.3:8788", socket("10.1.2.3")), false);
    assert.equal(isLocalHost("10.1.2.3", socket("10.1.2.3")), false);
    assert.equal(isLocalHost("rebound.example.test:8787", socket("10.1.2.3")), false);
    assert.equal(isLocalHost(":8787", socket("")), false);
  });
});

describe("trusted proxy (#198)", () => {
  it("never reads X-Forwarded-For by default: behind one proxy every visitor shares its window", async (ctx) => {
    const logs: RequestLog[] = [];
    const clock = new FixedClock(new Date("2026-01-01T00:00:00Z"));
    const port = await serveUi(ctx, { rateLimit: { requests: 1, windowMs: 60_000, clock }, log: (e) => logs.push(e) });
    const host = `127.0.0.1:${port}`;
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "198.51.100.7" })).status, 200);
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "198.51.100.8" })).status, 429, "the second visitor is limited by the first");
    assert.deepEqual(logs.map((e) => e.address), ["127.0.0.1", "127.0.0.1"]);
  });

  it("with the proxy's address trusted, counts each visitor on its own, and logs the visitor", async (ctx) => {
    const logs: RequestLog[] = [];
    const clock = new FixedClock(new Date("2026-01-01T00:00:00Z"));
    const port = await serveUi(ctx, { rateLimit: { requests: 1, windowMs: 60_000, clock }, log: (e) => logs.push(e), trustProxy: { addresses: ["127.0.0.0/8"] } });
    const host = `127.0.0.1:${port}`;
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "198.51.100.7" })).status, 200);
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "198.51.100.8" })).status, 200);
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "203.0.113.9, 198.51.100.7" })).status, 429, "a spoofed entry further left changes nothing");
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "2001:db8:1:2::1" })).status, 200);
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "2001:db8:1:2::ffff" })).status, 429, "IPv6 still counts by its /64");
    assert.deepEqual(logs.map((e) => e.address), ["198.51.100.7", "198.51.100.8", "198.51.100.7", "2001:db8:1:2::/64", "2001:db8:1:2::/64"]);
  });

  it("from an untrusted connection, the header is ignored", async (ctx) => {
    const clock = new FixedClock(new Date("2026-01-01T00:00:00Z"));
    const port = await serveUi(ctx, { rateLimit: { requests: 1, windowMs: 60_000, clock }, trustProxy: { addresses: ["10.0.0.0/8"] } });
    const host = `127.0.0.1:${port}`;
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "198.51.100.7" })).status, 200);
    assert.equal((await raw(port, "/healthz", { host, "x-forwarded-for": "198.51.100.8" })).status, 429, "a direct client cannot pick its own window");
  });

  it("by address: the last entry that is not a trusted proxy, and the socket when there is none", () => {
    const trust = proxyTrust({ addresses: ["10.0.0.0/8", "192.0.2.1", "2001:db8::/32"] });
    const cases: ReadonlyArray<readonly [string, string | undefined, string]> = [
      ["10.0.0.5", "198.51.100.7", "198.51.100.7"],
      ["10.0.0.5", "203.0.113.1, 198.51.100.7, 10.9.9.9, 192.0.2.1", "198.51.100.7"],
      ["::ffff:10.0.0.5", "198.51.100.7", "198.51.100.7"],
      ["2001:db8::1", "198.51.100.7", "198.51.100.7"],
      ["10.0.0.5", "10.1.1.1, 192.0.2.1", "10.0.0.5"],
      ["10.0.0.5", undefined, "10.0.0.5"],
      ["10.0.0.5", "", "10.0.0.5"],
      ["10.0.0.5", "garbage", "10.0.0.5"],
      ["10.0.0.5", "198.51.100.7, unknown", "10.0.0.5"],
      ["10.0.0.5", "198.51.100.7:4711", "10.0.0.5"],
      ["198.51.100.1", "203.0.113.1", "198.51.100.1"],
      ["unknown", "203.0.113.1", "unknown"],
    ];
    for (const [socket, header, caller] of cases) assert.equal(trust.caller(socket, header), caller, `${socket} ${header}`);
  });

  it("by hop count: that many entries from the end, and the socket when there are fewer", () => {
    const one = proxyTrust({ hops: 1 });
    assert.equal(one.caller("169.254.1.1", "198.51.100.7"), "198.51.100.7");
    assert.equal(one.caller("169.254.1.1", "203.0.113.1, 198.51.100.7"), "198.51.100.7");
    assert.equal(one.caller("169.254.1.1", undefined), "169.254.1.1");
    assert.equal(one.caller("169.254.1.1", "not-an-ip"), "169.254.1.1");
    const two = proxyTrust({ hops: 2 });
    assert.equal(two.caller("169.254.1.1", "198.51.100.7, 10.0.0.1"), "198.51.100.7");
    assert.equal(two.caller("169.254.1.1", "198.51.100.7"), "169.254.1.1");
    assert.equal(proxyTrust({ hops: MAX_PROXY_HOPS }).caller("s", Array.from({ length: MAX_PROXY_HOPS }, (_, i) => `192.0.2.${i}`).join(",")), "192.0.2.0");
  });

  it("refuses a setting that would trust nobody, or anything that is not an address", () => {
    for (const hops of [0, -1, 1.5, Number.NaN, MAX_PROXY_HOPS + 1]) assert.throws(() => proxyTrust({ hops }), /from 1 to 16/, String(hops));
    assert.throws(() => proxyTrust({ addresses: [] }), /at least one/);
    for (const bad of ["proxy.example.test", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/8/8", "10.0.0.0/", "10.0.0.0/x", "10.0.0.0/1234", "*", ""]) {
      assert.throws(() => proxyTrust({ addresses: [bad] }), /not an IP address or CIDR range/, bad);
    }
    assert.ok(proxyTrust({ addresses: ["0.0.0.0/0", "::/0", "192.0.2.1/32"] }));
  });
});

describe("npm run ui and npm run serve, hosted (#195)", () => {
  it("createUi reads the environment, serves the public origin, and reaches itself to post its webhooks", async (ctx) => {
    const ui = createUi({ HOST: "127.0.0.1", PORT: "0", PUBLIC_ORIGINS: PUBLIC, TRUST_PROXY_HOPS: "1" });
    ctx.after(async () => {
      await new Promise<void>((done) => ui.server.close(() => done()));
      await ui.world.close();
    });
    const base = await ui.listen();
    const port = Number(new URL(base).port);
    assert.equal(base, `http://127.0.0.1:${port}`);
    assert.equal(ui.world.base, base);
    assert.equal((await raw(port, "/healthz", { host: "demo.example.test" })).status, 200);
  });

  it("createUi refuses a wrong setting, and listen() rejects when the port is taken", async (ctx) => {
    assert.throws(() => createUi({ PUBLIC_ORIGINS: "https://demo.example.test/app" }), /such as https:\/\/demo\.example\.test/);
    const first = createUi({ PORT: "0" });
    ctx.after(async () => {
      await new Promise<void>((done) => first.server.close(() => done()));
      await first.world.close();
    });
    const port = new URL(await first.listen()).port;
    const second = createUi({ PORT: port });
    ctx.after(() => second.world.close());
    await assert.rejects(second.listen(), { code: "EADDRINUSE" });
  });

  for (const [script, banner] of [
    ["ui.ts", /^District Assurance demo UI on http:\/\/127\.0\.0\.1:(\d+)\/ \(fake adapters; also served on https:\/\/demo\.example\.test\)$/],
    ["main.ts", /^reference server on http:\/\/127\.0\.0\.1:(\d+) \(fake adapters\)$/],
  ] as const) {
    it(`${script} with HOST=0.0.0.0 listens on every interface, says it is a demo, and logs each request (#208)`, { timeout: 30_000 }, async (ctx) => {
      const env = { ...clean(process.env), HOST: "0.0.0.0", PORT: "0", PUBLIC_ORIGINS: PUBLIC };
      const child = spawn(process.execPath, [resolve(ROOT, "examples/reference-server/src", script)], { env, stdio: ["ignore", "pipe", "pipe"] });
      ctx.after(() => child.kill());
      let stderr = "";
      child.stderr.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
      let out = "";
      const waiters: Array<() => void> = [];
      child.stdout.on("data", (c: Buffer) => {
        out += c.toString("utf8");
        for (const wake of waiters.splice(0)) wake();
      });
      /** The `n`th line of standard output (0 is the first), once it is complete. */
      const lineAt = (n: number) =>
        new Promise<string>((done, reject) => {
          const check = () => {
            const lines = out.split("\n");
            if (lines.length > n + 1) return done(lines[n]!);
            waiters.push(check);
          };
          child.once("exit", () => reject(new Error(`exited early: ${stderr}`)));
          check();
        });
      const line = await lineAt(0);
      const port = Number(banner.exec(line)?.[1]);
      assert.ok(port > 0, line);
      const before = Date.now();
      assert.equal((await raw(port, "/healthz", { host: `127.0.0.1:${port}` })).status, 200);
      const entry = JSON.parse(await lineAt(1)) as RequestLog;
      assert.deepEqual({ method: entry.method, route: entry.route, status: entry.status, address: entry.address }, { method: "GET", route: "/healthz", status: 200, address: "127.0.0.1" });
      // The wall clock's time, for the demo UI too, whose world runs on a fixed clock.
      assert.ok(Math.abs(Date.parse(entry.time) - before) < 60_000, entry.time);
      assert.match(stderr, /HOST=0\.0\.0\.0: listening beyond this machine\. The reference server is a demo, not hardened for production/);
    });
  }

  it("npm run serve stops at once on a HOST that is not an IP address", { timeout: 30_000 }, async () => {
    const child = spawn(process.execPath, [resolve(ROOT, "examples/reference-server/src/main.ts")], { env: { ...clean(process.env), HOST: "example.test", PORT: "0" }, stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (c: Buffer) => (stderr += c.toString("utf8")));
    const code = await new Promise<number | null>((done) => child.once("exit", done));
    assert.notEqual(code, 0);
    assert.match(stderr, /HOST must be an IP address/);
  });
});

/** The environment without any hosting setting the test runner happens to have. */
function clean(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const out = { ...env };
  for (const name of ["HOST", "PORT", "PUBLIC_ORIGINS", "TRUST_PROXY_ADDRESSES", "TRUST_PROXY_HOPS", "STORE_DIR"]) delete out[name];
  return out;
}

describe("the container image (#199)", () => {
  // A Windows checkout may have CRLF line endings.
  const dockerfile = readFileSync(resolve(ROOT, "examples/reference-server/Dockerfile"), "utf8").replaceAll("\r\n", "\n");
  const ignore = readFileSync(resolve(ROOT, "examples/reference-server/Dockerfile.dockerignore"), "utf8").replaceAll("\r\n", "\n");
  const instructions = dockerfile
    .replace(/\\\n\s*/g, " ")
    .split("\n")
    .filter((line) => line.trim() !== "" && !line.startsWith("#"));
  const copied = instructions.filter((line) => line.startsWith("COPY ")).flatMap((line) => line.split(/\s+/).slice(1, -1));

  it("starts from a Node.js 24 image pinned by digest, at or above the engines floor", () => {
    const from = instructions.filter((line) => line.startsWith("FROM "));
    assert.equal(from.length, 1);
    const [, version] = /^FROM node:(24\.\d+\.\d+)-alpine[\d.]+@sha256:[0-9a-f]{64}$/.exec(from[0]!) ?? [];
    assert.ok(version !== undefined, from[0]);
    const [minor] = version.split(".").slice(1).map(Number);
    assert.ok(minor! >= 19, `engines is >=24.19, the image has ${version}`);
  });

  it("runs the demo UI as the non-root node user, on every interface, with no secret in it", () => {
    assert.ok(instructions.includes("USER node"));
    assert.ok(instructions.indexOf("USER node") > instructions.findIndex((line) => line.startsWith("COPY ")), "the sources stay root's");
    assert.equal(instructions.at(-1), 'CMD ["node", "examples/reference-server/src/ui.ts"]');
    assert.ok(instructions.includes("ENV NODE_ENV=production HOST=0.0.0.0 PORT=8787"));
    assert.doesNotMatch(instructions.join("\n"), /STRIPE|SECRET|TOKEN|KEY|PASSWORD|^ARG /im);
    // It asks the address the server bound, so any accepted HOST is healthy.
    assert.match(instructions.find((line) => line.startsWith("HEALTHCHECK "))!, /import\('\.\/examples\/reference-server\/src\/hosting\.ts'\).*selfBase\(\{ address: hostingFromEnv\(process\.env\)\.host, port: hostingFromEnv\(process\.env\)\.port \}\).*\/healthz/);
  });

  it("copies every file the entry points import, and the build context lets each one in", () => {
    const needed = new Set<string>();
    const visit = (file: string): void => {
      if (needed.has(file)) return;
      needed.add(file);
      const source = readFileSync(resolve(ROOT, file), "utf8");
      for (const [, spec] of source.matchAll(/^(?:import|export)\b[^;]*?\bfrom\s+"(\.{1,2}\/[^"]+)"/gms)) visit(relative(ROOT, resolve(ROOT, dirname(file), spec!)).split("\\").join("/"));
    };
    visit("examples/reference-server/src/ui.ts");
    visit("examples/reference-server/src/main.ts");
    assert.ok(needed.has("src/index.ts") && needed.has("examples/reference-server/src/hosting.ts"), [...needed].join(" "));
    // The page's files, which static.ts reads at start-up.
    needed.add("examples/reference-server/public/index.html");
    needed.add("package.json");
    for (const path of needed) {
      assert.ok(copied.some((source) => path === source || path.startsWith(source)), `${path} is not copied into the image`);
    }
    const allowed = ignore.split("\n").filter((line) => line.startsWith("!")).map((line) => line.slice(1));
    assert.equal(ignore.split("\n").find((line) => line !== "" && !line.startsWith("#")), "*", "the context is an allow-list");
    for (const source of copied) assert.ok(allowed.includes(source.replace(/\/$/, "")), `${source} is copied but kept out of the context`);
  });
});
