# Reference server

A small `node:http` server around one engine, for trying district-assurance end to end. It
imports the package sources directly and has no dependencies or `package.json` of its own; run it
from the repository root. Not hardened for production (ROADMAP.md, M8).

```sh
npm run demo    # owner-command, deposit in each mode and entry, on fake adapters and loopback servers, then exits
npm run ui      # the same scripted calls in a browser, one step at a time, on 127.0.0.1:8787
npm run serve   # the server on 127.0.0.1:8787 until stopped, for your own Stripe test events (PORT=0: any free port, named in the first line)
npm run demo:e2e  # the UI with a real Stripe Checkout in test mode (STRIPE_TEST_SECRET_KEY=sk_test_...)
```

## The demo UI

`npm run ui`, then open `http://127.0.0.1:8787/`. Pick a flow, then run its scripted steps one at
a time (or the rest in one go). After each step the page shows the call's session state, its
entries in the audit ledger, and whether the whole ledger's hash chain is intact. When a flow with
a `trace.receipt` step ends, the script issues the receipt's capability link (`/r/:token`; the
link store keeps only the token's hash, but the demo run itself holds the raw token in memory so
later views of the run can show the link, which a real host would not do), and the page fetches
the receipt from `/r/:token.json` and the key set from `/.well-known/receipt-keys.json` and checks
the ES256 signature itself, with Web Crypto, over its own canonical JSON of the body; a button
changes one character and checks again, which fails. The page also recomputes each ledger entry's
hash.

Plain HTML, CSS and JavaScript in `public/`: no framework, no build step, no dependency. Light and
dark follow the system setting. Step results are announced through a polite live region, focus
moves to the run when it starts and to the receipt when it ends, and everything works from the
keyboard.

The routes, on this server only (not on `npm run serve`); the server's own routes are listed in
the repository's README.md, "The reference server":

| Route | |
|---|---|
| `GET /`, `/app.js`, `/receipt-check.js`, `/style.css` | the page, from a fixed allow-list |
| `GET /demo/flows` | the flows and their step names |
| `POST /demo/runs` | `{"flow": "deposit"}` starts a run (`201`) and answers its `runKey`, once; nothing runs yet |
| `GET /demo/runs/:runId` | with the run's key in `X-Run-Key`: the run, its step results, session state, flow position, ledger entries |
| `POST /demo/runs/:runId/next` | with the run's key in `X-Run-Key`: runs the next step and answers the run (`409` when done or busy, `429` when the demo starts no more calls) |

How the page is kept small and safe:

- The script is fixed. A run can only replay `src/script.ts`; the browser sends a flow's name and
  nothing else that reaches the engine.
- The files are an allow-list read once at start-up (`src/static.ts`). A request path is a key into
  that list and never reaches the file system, so there is no traversal and no listing.
- A strict Content Security Policy: `default-src 'none'; script-src 'self'; style-src 'self';
  connect-src 'self'`, no inline script or style, no framing, plus `nosniff` and `no-referrer`.
  The page writes every value as text, never as markup.
- On every route, receipts, key set and webhooks included, only a Host of `127.0.0.1`,
  `localhost`, `[::1]` or the IP address the connection arrived on, with the server's own port, is
  served (a rebound DNS name or another port gets `403`), plus the exact public origins you list
  (below, "Hosting the reference server"); there is no wildcard. A run is started or stepped only
  by a JSON `POST` from the page's own origin (`http://` on this machine's names, the listed origin
  on a public one), which another site cannot send without a preflight this server never answers.
- No secret reaches the browser: it sees session states, ledger entries, the receipt and the public
  key set, all of which hold no values the caller keyed. The Stripe routes on this server accept
  only the signing secrets the process makes at start for its own scripted events, which nothing
  outside it knows, so point `stripe listen` at `npm run serve` instead.
- A run is its starter's: `POST /demo/runs` answers a run key once, the server keeps only the key's
  hash, and the run is read or stepped only with that key (a missing or wrong key answers `404`,
  as an unknown run does). The page holds the key in memory, so a reload starts over.
- The server keeps each visitor's newest 3 runs (the visitor is the caller the rate limit counts):
  a visitor who already holds 3 replaces their own oldest. Beyond that it keeps the newest 20 of
  all, so once the pool is full a new run replaces the oldest run, whoever started it. Like the
  rest of this server it is a local demo, not hardened for production.
- The calls of replaced runs stay in the ledger, so the server starts at most 500 calls for one
  visitor and 5,000 in all; then the first step of a run answers `429` (`demo_full`) until the
  server is restarted. A ledger kept in `STORE_DIR` outlives a restart, so no call starts either once
  it holds 200,000 entries, which is more than those 5,000 calls write: give the demo a new directory
  then. Behind a proxy without a `TRUST_PROXY_*` setting all visitors count as one.
- A view checks the ledger entries written since the last check, and that the ledger still ends
  where the checked entries end; an entry checked before is not checked again. The ledger kept in
  memory still goes through its whole array to select the new ones. Once the chain is broken, each
  view reads the run's entries from the ledger again, so it shows the ones the ledger holds now.
- The sample receiver of record deliveries (`POST /webhooks/records`) keeps the idempotency keys it
  has received in memory only, so a restart forgets them and a redelivered record is applied again.
  A real receiver must store them durably, and mark a key received in the same transaction that
  applies the record.

## Document uploads

With `uploads`, the server asks your `scanner` about each file it takes. A scan that has not
answered after 60 seconds counts as failed: the page says that the file could not be checked, the
link is spent, the upload's place among the `uploads.activeMax` is free again, and a later answer
changes nothing. The server cannot stop the scan itself, so the file stays in memory until your
scanner lets go of it.

## security.txt

`createReferenceServer({ ..., securityTxt })` serves `GET /.well-known/security.txt` (RFC 9116)
as `text/plain; charset=utf-8`, built from the host's own settings:

```ts
createReferenceServer({
  engine,
  clock,
  stripeSecrets,
  securityTxt: {
    contact: ["mailto:security@example.test", "https://example.test/report"], // one or more
    expires: new Date("2027-06-30T00:00:00Z"), // exactly one
    policy: "https://example.test/disclosure", // optional
    canonical: "https://example.test/.well-known/security.txt", // optional
  },
  warn: (message) => log.warn(message), // optional, default console.warn
});
```

- Without `securityTxt` there is no such route (`404`). There is no default: a security.txt speaks
  only for the domain it is served from, so it is never this project's address, and settings that
  name this project's own reporting address (its email or its GitHub repository) are refused at
  start. Reports about this code go through [SECURITY.md](../../SECURITY.md).
- A contact is a `mailto:`, `tel:` or `https:` URI; `policy` and `canonical` are `https:` URLs.
  Each must be one line of printable ASCII, so a value cannot add a field of its own. A `tel:`
  contact is a global number (RFC 3966): `+`, then digits and the separators `-`, `.`, `(` and
  `)`, with at least one digit, so a local number, a parameter, an escape or `tel:` alone is refused.
- The settings are checked when the server is created, on its clock. An `expires` that is not in
  the future, or more than a year ahead (the RFC's advice), is refused with an error, so the server
  does not start. One within 30 days starts with a warning through `warn`. A server that runs into
  the last 30 days warns once, on the first request for the file after that, and one still running
  when `expires` passes stops serving the file and warns once more. A `warn` that throws, or
  answers a promise that rejects, loses that warning and is not told it again; the route answers
  as it would have.
- RFC 9116 requires HTTPS. This server speaks plain HTTP, so the host's TLS front end serves the
  file to the world. Signing it (an OpenPGP cleartext signature, which the RFC recommends) is the
  host's too: this server serves the file unsigned, and a host that signs it serves its signed
  copy from the front end instead.

## Files

| File | |
|---|---|
| `src/app.ts` | `createReferenceServer({ engine, stripeSecrets, clock, ... })` (with the optional `receiptLinks`, `records`, `carriers`, `uploads`, `bodyLimits`, `securityTxt` and others): the routes, `ReceiptLinks`, the receipt and upload pages and the security.txt checks |
| `src/script.ts` | the scripted calls, one step at a time, and the demo's records, engines and door relay |
| `src/demo.ts` | `npm run demo`: every step in a row; `runDemo(false)` is also run by the test suite |
| `src/demo-runs.ts` | the UI's runs: one step per request, and the run's state, ledger and chain check |
| `src/static.ts` | the UI's file allow-list and its headers |
| `src/door-relay.ts` | an example door relay for Gate's `webhookRelay` adapter: checks the grant with Gate's public key and its workspace, refuses replays, works the door |
| `src/flows.ts` | the demo's FlowConfig: the `owner-command`, `deposit`, `deposit-connect`, `entry` and `visit` flows |
| `src/main.ts` | `npm run serve`: reads the environment, starts the server |
| `src/ui.ts` | `npm run ui`: the server with the demo UI (`createUi(env)`) |
| `src/hosting.ts` | the hosting settings: the bind address, the public origins and the trusted proxy, read from the environment (`hostingFromEnv`) |
| `Dockerfile` | the demo UI in a container image (below, "Hosting the reference server") |
| `public/` | the page: `index.html`, `style.css`, `app.js`, and `receipt-check.js` (no DOM, tested in Node) |
| `src/e2e.ts` | `npm run demo:e2e`: the UI, the door relay and a real Stripe Checkout in test mode; `owner-command` and `visit` |
| `src/stripe-adapters.ts` | `StripeCheckoutLinks`, a minimal PAY-1 Checkout adapter (test-mode keys only, platform mode, built-in fetch), and `StripeIdentityProvider`, the Stripe Identity adapter (VER-5) |
| `src/carrier-adapters.ts` | Twilio Lookup and Telnyx Number Lookup carrier signal adapters (VER-4) |
| `src/sqlite-stores.ts` | `openSqliteStores(path)`: optional persistent ledger and record store on `node:sqlite` (SRV-4); see below |
| `src/anchor-adapters.ts` | `TimestampAuthorityAnchor` (an RFC 3161 time-stamp authority) and `RekorAnchor` (a Rekor v2 log plus an authority), `Anchor` adapters for `anchorLedger` (PRV-9); proven once against DigiCert's TSA and Sigstore's Rekor v2 (SPEC.md, Anchors) |

## Hosting the reference server

By default the server binds `127.0.0.1`, the demo UI answers this machine's own names only, and
the rate limit counts each caller by its socket's address. To try the demo on a test host, a
container platform or behind a reverse proxy, each of those is opened on purpose, by environment
variable (`npm run ui` and `npm run serve`; `src/hosting.ts`), and a wrong value stops the server
before it listens:

| Variable | Default | |
|---|---|---|
| `PORT` | `8787` | the port; `0` takes any free one and names it in the first line |
| `HOST` | `127.0.0.1` | the bind address, an IP address only: `0.0.0.0` for every IPv4 interface, as a container needs, or `::`. Anything but loopback prints a warning that this is a demo |
| `PUBLIC_ORIGINS` | none | `npm run ui` only: comma-separated origins the page is served on, each exactly `scheme://host[:port]`, such as `https://demo.example.test`. A request with that Host is served, and a run is started or stepped only from that origin, so the page works behind TLS without trusting `X-Forwarded-Proto`. No wildcard, no path |
| `TRUST_PROXY_ADDRESSES` | none | comma-separated proxy addresses or CIDR ranges (`10.0.0.0/8`). On a connection from one of them, the rate limit and the log take the caller from `X-Forwarded-For`: its last entry that is not one of these proxies. A client that connects directly is counted by its own address, whatever header it sends |
| `TRUST_PROXY_HOPS` | none | instead of addresses: how many proxies stand in front of the server; the caller is that many entries from the end of `X-Forwarded-For`. Only where nothing can reach the server except through those proxies (a platform whose front end is the only way in), since a direct client could write the header itself |
| `STORE_DIR` | none | an absolute path to an existing directory that keeps the ledger, the subjects and the confirmed records across a restart, in `district-assurance.db` (the SQLite stores below). It must be owned by the server's user and owner-only (`chmod 700`), writable, and on a filesystem with hard links; the server checks each at start and stops with the reason. With it, the engine's ids are random, since the ledger outlives the process. Runs, receipt links and call sessions stay in memory |

`X-Forwarded-For` is never read unless one of the `TRUST_PROXY_*` settings is given, because any
client can send it. Without one, behind a proxy every visitor shares the proxy's address and its
one rate-limit window. Check what your proxy or platform appends before choosing a hop count.

**Checked behind nginx and Caddy** (#206). The image ran behind nginx 1.29 (`proxy_set_header
X-Forwarded-For $proxy_add_x_forwarded_for;`, which appends the connecting address to what the
client sent) and Caddy 2 (`reverse_proxy` with its defaults), each on its own address on a private
network, with its port also published straight to the client. Each client request carried a
forged `X-Forwarded-For: 203.0.113.9`. The address the server logged for each request:

| Setting | Through nginx | Through Caddy | Straight to the server's port |
|---|---|---|---|
| none | the proxy's address | the proxy's address | the client's address |
| `TRUST_PROXY_ADDRESSES=<nginx>,<caddy>` | the client's address | the client's address | the client's address |
| `TRUST_PROXY_HOPS=1` | the client's address | the client's address | `203.0.113.9`, the forged entry |

So behind a reverse proxy you run, give `TRUST_PROXY_ADDRESSES` the proxy's own address, or a
range that holds proxies only: then the forged entry is never read, whether the client goes
through the proxy or around it. A range shared with clients lets any client in it forge the
entry, since a connection from that range is taken to be a proxy's.
`TRUST_PROXY_HOPS` gives the same answer through the proxy, but a client that reaches the
server's port directly picks its own rate-limit window. Use it only where the platform's front
end is the one way in, which the server cannot check. A managed platform's front end (Cloud Run,
Fly.io and the like) has not been checked here: look at what it appends, from which address,
before you pick either setting.

From the first release after 1.0.0, each release publishes the image, built by the release
workflow from the tagged commit, as `ghcr.io/distronode-corporation/district-assurance-demo:X.Y.Z`
with a signed provenance attestation. Pull it by digest, not by tag, after checking the
attestation (the package's README, "Verify a release"); `<digest>` is the whole `sha256:...`
value:

```sh
docker pull ghcr.io/distronode-corporation/district-assurance-demo@<digest>
```

Or build it yourself (`Dockerfile`, from the repository root of a release tag's checkout, since
the npm package does not hold `examples/`):

```sh
docker build -f examples/reference-server/Dockerfile -t district-assurance-demo .
docker run --rm -p 8787:8787 district-assurance-demo        # then open http://127.0.0.1:8787/
docker run --rm -p 8787:8787 -e PUBLIC_ORIGINS=https://demo.example.test district-assurance-demo
```

Add `TRUST_PROXY_ADDRESSES` (or, only where the proxy is the one way in, `TRUST_PROXY_HOPS`) when
the container sits behind a proxy; a port published straight to the network, as above, takes
neither, since any client could then pick its own rate-limit window.

It runs `npm run ui` (fake adapters, made-up records) as the non-root `node` user with
`HOST=0.0.0.0`, from Node.js plus the sources the server imports: no install, no build step and no
secret. The health route is `GET /healthz`, which answers on `127.0.0.1`, the container's own
address and each public origin; the image's health check asks the address the server bound. Publish the container's port on the same number (`-p 8787:8787`),
or list the other one as an origin (`PUBLIC_ORIGINS=http://127.0.0.1:9000`), since the Host check
compares the port too.

Run it as one instance (scaling to zero is fine). Runs, receipt links and the rate-limit window are
in process memory, so a restart forgets every run and receipt link, and nothing is shared between
instances: a run started on one and stepped on another gets `404`, and each keeps its own rate
limit. The receipt signing key is also made at start, under the same key id each time, so after a
restart `/.well-known/receipt-keys.json` publishes a new key and a receipt signed before it no
longer checks against it. Both servers log each answered request as one JSON line on standard
output (`RequestLog` in `src/app.ts`: time, address, method, route, status, error code, ms), which
is the access log a platform collects. `STORE_DIR` (the SQLite stores, below) needs a writable,
owner-only directory on a POSIX file system with hard links, which a read-only container file
system is not. The checks cannot tell whether the storage outlives the container, so give it a
persistent volume owned by the image's `node` user:

```sh
docker run --rm -p 8787:8787 -v demo-store:/data -e STORE_DIR=/data district-assurance-demo
```

The image's `/data` is empty, owned by `node` and owner-only, and a new named volume mounted there
takes that owner and mode. A bind mount keeps the host directory's own, so make that one
owner-only and owned by the container's `node` user (uid 1000) first.

Before you put it anywhere public:

- It is a demo, not hardened for production (ROADMAP.md, M8). Serve it over TLS, and list the
  exact `https://` origin.
- The demo UI's Stripe webhook routes accept only the random secrets the process made at start for
  its own scripted events. It still runs on fake adapters and made-up records only; never give this
  server real data.
- Give `npm run serve` test-mode Stripe keys only (it refuses anything but `rk_test_...`), and
  never bake a key into an image: pass it at run time.
- Every visitor draws from the same pool of 20 runs, at most 3 each. Behind a proxy, set
  `TRUST_PROXY_ADDRESSES` or `TRUST_PROXY_HOPS`, or every visitor counts as the proxy and shares
  its 3. A run is read or stepped only with the key its start answered.
- `npm run demo:e2e` is local-only, and there is no container or hosted way to run it, by design: it
  needs a Stripe test secret key (`sk_test_`), and that key never goes on a public host, where
  every visitor would be spending it. It always binds `127.0.0.1` (`HOST` and `PUBLIC_ORIGINS` do
  not apply), and the image runs `npm run ui`, which needs no key (#209).
  Its server gives a request 20 minutes, not the usual 10 seconds, since the payment step waits for a
  person to pay. That is the server's limit only: a browser may stop waiting sooner.

## Persistent stores (SQLite)

`openSqliteStores(path)` keeps the ledger, the subjects and the confirmed records in one SQLite
file, so a restarted server keeps them. Both entry points open them with `STORE_DIR`
(`openStoreDirectory`, which checks the directory first: absolute, existing, owner-only, writable,
and with hard links).

**The file-backed stores are POSIX only. On Windows, `openSqliteStores` refuses a database file**:
mode 0600 sets no ACL there, so the file would be as readable as its folder, and there is no
option to allow it. A Windows host uses another store: its own `RecordStore` and `AuditLedger`
(checked with `recordStoreContract` and `auditLedgerContract`). `openSqliteStores(":memory:")`
opens on every platform but keeps nothing across a restart: it is for tests only.

The file holds subjects and records, so it is kept owner-only:

- A new file is created exclusively, with mode 0600, in a private folder beside it and hard-linked
  into place before SQLite opens it, so a new database file needs a filesystem with hard links
  (one without them, such as exFAT, is refused). An existing file, or a `-wal`,
  `-shm` or `-journal` file beside it, that group or others can read or write is refused (chmod 600
  first).
- A symbolic link, at the path or beside it, is refused: SQLite would use the files beside the
  link's target, not the ones checked. Give the target's own path.
- A database file with a second hard link is refused: SQLite names the WAL after the name it
  opens, so two names would keep two WALs for one database. The only second link allowed is the
  brief one while another opener creates the file (its private name, which it removes next).
- The checks read files by name before SQLite opens them, so the host must keep other accounts
  from changing the names in between, and this is enforced: **the database's directory must be
  owned by the server's user and not writable by group or others (chmod 700), and no directory
  above it may be writable by others unless it has the sticky bit** (as `/tmp` has). Otherwise the
  open is refused before any file is created.
- An existing file is checked by path, never opened outside SQLite, since closing a descriptor on
  it would drop the locks another SQLite connection in the process holds on it.
- A `file:` URI is refused, since its file would not get the mode.

The journal mode depends on the SQLite that Node bundles. SQLite's
[WAL-reset bug](https://sqlite.org/wal.html#walresetbug) (every version from 3.7.0 through
3.51.2) can corrupt a WAL-mode database when two connections in separate threads or processes
write or checkpoint at the same instant. So the file is in WAL mode only on a build with the fix
(3.51.3 or later, except the withdrawn 3.52.0, or the 3.44.6 and 3.50.7 backports); any
other one uses a rollback journal (`journal_mode = DELETE`), and
moves a file left in WAL mode back to one. Readers then wait for a writer, which is slower but safe.

## Trying it with your own Stripe test account

1. In the Stripe dashboard (test mode), or with `stripe listen`, get a signing secret for an
   endpoint that receives `identity.verification_session.*` events and one for `checkout.session.*`;
   for connect mode, also a Connect endpoint ("Events from: Connected accounts"), which has its
   own secret (`stripe listen --forward-connect-to localhost:8787/webhooks/stripe/connect`).
2. Start the server with them:

   ```sh
   STRIPE_IDENTITY_WEBHOOK_SECRET=whsec_... STRIPE_PAYMENTS_WEBHOOK_SECRET=whsec_... STRIPE_CONNECT_WEBHOOK_SECRET=whsec_... npm run serve
   stripe listen --forward-to localhost:8787/webhooks/stripe/payments
   stripe listen --forward-to localhost:8787/webhooks/stripe/identity   # in a second terminal, its own secret
   ```

3. Trigger a test event (`stripe trigger checkout.session.completed`). The server checks the
   signature and answers `503` with `{"received": true, "applied": false, "retry": true}`: the
   signature is good, and no call holds the session because `npm run serve` runs on fake adapters
   (for a real Checkout Session in test mode, use `npm run demo:e2e`), so the server asks Stripe to
   deliver it again, as it would for a link still being bound. A wrong secret
   answers `400` with the reason. Then prove the Connect side the same way, with a test connected
   account: `stripe trigger checkout.session.completed --stripe-account acct_...`, and check that
   `/webhooks/stripe/connect` (not `/payments`) answered it. Filter each listener to its own event
   types (`--events checkout.session.completed,...`), so an event never reaches an endpoint that
   does not handle it.

For a photo ID check that goes to Stripe Identity and back, applied to a call, follow "Trying
Stripe Identity with your own test account" in the repository's README.md.

Use test-mode keys only. Never commit a secret; the server reads them from the environment.

## Caller ID attestation

The host passes the call's STIR/SHAKEN result to `startCall({ attestation })` when the call
starts. The engine never reads a carrier's value itself; the host maps it as below. A value this
table does not list, a missing value and a value the host cannot read all map to `none`.

| Carrier value | `attestation` |
|---|---|
| Twilio `StirVerstat`: `TN-Validation-Passed-A`, `-B`, `-C` | `A`, `B`, `C` |
| Twilio `StirVerstat`: `TN-Validation-Failed-A`, `-B`, `-C`, `TN-Validation-Failed`, `NULL` | `failed` |
| Twilio `StirVerstat`: `TN-Validation-Failed-A-Diverted`, `-B-Diverted`, `-C-Diverted` | `failed` |
| Twilio `StirVerstat`: `TN-Validation-Failed-A-Passthrough`, `-B-Passthrough`, `-C-Passthrough` | `failed` |
| Twilio `StirVerstat`: `TN-Validation-Passed-A-Diverted`, `-B-Diverted`, `-C-Diverted` | `none` |
| Twilio `StirVerstat`: `TN-Validation-Passed-A-Passthrough`, `-B-Passthrough`, `-C-Passthrough` | `none` |
| Twilio `StirVerstat`: `No-TN-Validation`, or no `StirVerstat` | `none` |
| Telnyx SIP `verstat=TN-Validation-Passed` | `A` |
| Telnyx SIP `verstat=TN-Validation-Passed-B` | `B` |
| Telnyx SIP `verstat=TN-Validation-Passed-C` | `C` |
| Telnyx SIP `verstat=TN-Validation-Failed` | `failed` |
| Telnyx SIP `verstat=No-TN-Validation`, or no `verstat` | `none` |
| Telnyx TeXML `ShakenStirAttestation` `A`, `B`, `C` with `ShakenStirValidated` true | `A`, `B`, `C` |
| Telnyx TeXML `ShakenStirAttestation` with `ShakenStirValidated` false | `failed` |
| Telnyx TeXML without `ShakenStirAttestation` | `none` |

`A`, `B` or `C` means the receiving carrier's check of the signature passed; never pass a level
from a signature that was not checked, or whose check failed. A Twilio Passed value with
`-Diverted` is `none`: Twilio checked the diverting provider's signature on the forwarded call,
not the original signer's. A Passed value with `-Passthrough` is `none` as policy, though Twilio checked
the originating provider's signature: only the plain Passed values give a level. A level reported without its check
result, such as `shaken_stir_attestation` in the Voice API's `call.initiated` screening result,
is not listed here, so it maps to `none`; and a TeXML `ShakenStirAttestation` is never read
without `ShakenStirValidated`. The Telnyx rows follow Telnyx's SIP header parameters page
(`TN-Validation-Passed` is A, `-B` and `-C` are B and C) and its TeXML callback fields. Twilio
documents `StirVerstat` for the United States and France. Coverage for Canadian numbers is checked per carrier before it is
documented here.

In Canada and the United States, `C` or no attestation is common for genuine callers: calls from
abroad, and calls whose signature was lost on an older, non-IP part of the network. An attestation
speaks to the calling number only, never to who is speaking. That is why it is never a factor, and
why the policy has no `attestationCaps` by default (DECISIONS.md, ADR-26): a business that wants
them sets them, for example `{ "C": 2, "none": 2, "failed": 1 }`.

## Carrier signals

`src/carrier-adapters.ts` (VER-4) has two `CarrierSignals` adapters. They call the vendors' REST
APIs with `fetch`, and their tests replay fixture responses from a local fake server, never the
network. `CarrierSignals` is vendor-neutral, so another carrier (Sinch, for example) can be added
as its own adapter.

| Signal | Twilio Lookup v2 (`TwilioLookupSignals`) | Telnyx Number Lookup (`TelnyxNumberLookupSignals`) |
|---|---|---|
| SIM swap (`simSwapChecked`, `lastSimSwapHoursAgo`) | yes, the `sim_swap` field (`simSwapChecked: true`); needs Twilio's approval and the carrier's, per country | no: `simSwapChecked: false`, hours null, so a texted code never counts on this report alone |
| Porting (`lastPortHoursAgo`) | not used: always null | yes, `portability.ported_status` and `ported_date`; no approval |
| Identity match (`identityMatch`) | yes, the `identity_match` field, when the host gives the identity on file; needs Twilio's approval, per country | no: always `unavailable` |
| Carrier | not used | yes, name and line type, from `lookup()`, outside the report |
| Countries this account may use | `TWILIO_LOOKUP_COUNTRIES`, `US` by default | `TELNYX_LOOKUP_COUNTRIES`, `US` by default; list a country only once your account may look it up |

How the answers are read:

- **SIM swap:** hours since `last_sim_swap_date` (an ISO 8601 time only; anything else is no
  date), but when `swapped_in_period` is true never older than `swapped_period`, and 0 without a
  date that fits it; else, when it is false, the length of `swapped_period` (an ISO 8601 duration,
  refused when too long to be a number) as a lower bound.
  `swapped_period` is the window Twilio looked at, not the age of a change, so it is never read as
  one when the change fell inside it. Anything else is no answer.
- **Identity match:** `match` when `summary_score` is at least `identityMinScore` (1 to 100, 80
  by default; anything else throws when the adapter is built), else `no_match`; a
  `summary_score` outside 0 to 100 is no answer. The identity
  comes from the host's `identityFor(phoneNumber)`; without it only SIM Swap is asked. Twilio
  takes the identity in the query string.
- **Porting:** `N` is none known; `Y` gives the hours from the last moment the port date ends
  anywhere (Telnyx gives a day, with no time or zone, so noon UTC the next day), or 0 without a
  date; anything else is no answer.
- Hours are rounded down and never negative.

Every failure answers `checked: false` with nothing known, and never throws into the call: a
number that is not E.164, an answer for a country outside the allow-list, a timeout (`timeoutMs`,
3000 by default, over the whole exchange, the host's `identityFor` included), a network or HTTP
error, a field error (a feature the account is not approved for, or a country it does not cover), or an answer that cannot be read. A
Twilio report is `checked` only when every field asked for answered. The optional `onUnavailable`
listener hears why (`vendor`, `reason`, the HTTP `status` and the vendor's error `code`), never
the number, the identity or a credential; it may be async, and its errors, thrown or rejected, are
ignored without holding back the report.

A `baseUrl` override must be `https:`; plain `http:` is accepted only on a loopback host (a local
fake server), so credentials never cross a network in clear text (on loopback they stay on the
host, unencrypted). Any other origin throws when the adapter
is built, before a credential is used, and so does a `timeoutMs` that is not a whole number from 1
to 60000. A number on file that is not a string is not E.164.

Telnyx alone reports no SIM change, so its `checked: true` report says `simSwapChecked: false`, and
the policy never counts a texted code on it, whatever `trustTextCodeWithoutCarrierCheck` says. Its
port signal stays in the report. A host that turns texted codes on takes SIM swap from Twilio.

Credentials come from the environment only:

```sh
TWILIO_API_KEY=SK... TWILIO_API_SECRET=...       # or TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN
TELNYX_API_KEY=KEY...
```

`twilioLookupFromEnv()` and `telnyxLookupFromEnv()` return the adapter, or null when its
credentials are not set. The reference server itself still runs on the fake carrier.
