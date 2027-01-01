# Architecture

## Where it sits

```
  caller's phone
       |
  carrier + SIP + speech + model          <- the host: not in this repository
       |
  host code paths: keypad events, tool handlers, webhook routes (any process, any replica)
       |
  +----v----------------------------------------------------------------+
  | Engine (src/engine.ts): one per workspace, per process              |
  |                                                                     |
  |   core/: session state machine, policy and levels, redaction,       |
  |          module registry, FlowConfig and validateConfig, flows,     |
  |          canonical JSON, hashing, clock and ids, adapters           |
  |                                                                     |
  |   modules (on or off per FlowConfig):                               |
  |     Badge verify/   Dossier file/   Paylink pay/   Trace prove/     |
  |     Gate gate/      Step-up gate/step-up.ts                         |
  |     outside modules: engine.use()                                   |
  |                                                                     |
  |   webhooks/: Stripe and carrier signatures, Stripe event mapping    |
  +----+----------------------------------------------------------------+
       | EngineAdapters (src/core/runtime.ts), interfaces in src/core/adapters.ts
  ledger (AuditLedger)  sessions (SessionStore)  records (RecordStore)
  identity (IdentityProvider)  carrier (CarrierSignals)  messages (MessageSender)
  emails (EmailSender)  payments (PaymentLinks)  signer (ReceiptSigner)  pinVerifier (PinVerifier)
  amounts (AmountSource)  access (AccessController by name)
  accessSigner (ReceiptSigner)  stepUpSigner (ReceiptSigner)  codes (CodeStore)
  counters (AttemptCounters)  dialer (CallbackDialer)  notifier (Notifier)
  duressNotifier (DuressNotifier)  fieldCipher (FieldCipher)
  consents (ConsentStore)  anchor (Anchor)
       |
  the host's database and key store, Stripe, Twilio / Telnyx, door relays
```

The engine is a library. It holds no sockets and reads no environment. The host creates an
`Engine` per workspace with that workspace's FlowConfig, knowledge key and adapters, in every
process that handles the workspace's calls, and calls it from code. The model is never given the
engine, its inputs or its answers; it hears fixed lines the host speaks on the engine's results.

## The core

| Path | Holds |
|---|---|
| `src/core/session.ts` | `SessionState`, the events, `reduce` (pure) |
| `src/core/forwarding.ts` | `forwardingFor(state)`: the single place a host asks what it may forward (transcript, audio to speech-to-text, audio to the model, listen-in) |
| `src/core/policy.ts` | factor kinds, levels, `validatePolicy`, `evaluateAssurance`, scope floors |
| `src/core/level-two.ts` | what level 2 and above need of a factor set (internal: the policy, the config and the grant all ask it) |
| `src/core/redaction.ts` | `Redactor`, Luhn, card numbers in any script's digits and in English, French and Spanish number words, the SIN, health card and bank account redactors, `composeRedactors` |
| `src/core/live-detector.ts` | `LiveCardNumberDetector`: tells the host to interrupt once a run of digits is read |
| `src/core/keypad.ts` | `KeypadCollector`: a buffer for keypad tones that never shows a digit |
| `src/core/module.ts` | the module interface (`AssuranceModule`, `ModuleManifest`) and `ModuleRegistry` |
| `src/core/config.ts` | `FlowConfig`, `validateConfig`, `ConfigError` |
| `src/core/flow.ts` | the current step of a call, and the rule that only it may run |
| `src/core/runtime.ts` | `EngineAdapters`, the call record, `SUPPORTED_LOCALES`, and what the built-in modules see of the engine |
| `src/core/session-store.ts` | `MemorySessionStore`, the reference `SessionStore` |
| `src/core/adapters.ts` | the adapter interfaces and record types |
| `src/core/canonical.ts`, `hash.ts`, `clock.ts`, `errors.ts`, `events.ts`, `shape.ts` | canonical JSON, hashing, injected time and ids, `EngineError` and `NotImplementedError`, event names, input checks |
| `src/engine.ts` | `Engine`: the call lifecycle, compare-and-set writes, flow execution, the module facade |

## The modules

| Module | Path | Provides | Needs | Adapters |
|---|---|---|---|---|
| Badge | `src/verify/badge.ts`, `factors.ts`, `knowledge.ts`, `pin.ts`, `spoken.ts`, `text-code.ts`, `callback.ts`, `counters.ts`, `duress-flag.ts` | factors (`keypad_knowledge`, `spoken_knowledge`, `pin`, `carrier_identity_match`, `photo_id`, `text_code`, `callback`, plug-ins), the `badge.verify` step, grants, lockouts across calls, PIN enrolment and the duress PIN | | `records`; `counters` while a factor the caller enters is on; per factor: `carrier`; `identity` and `messages`; `messages` and `codes`; `dialer` and `counters`; `pinVerifier` in verifier mode, `duressNotifier` with a duress PIN |
| Dossier | `src/file/dossier.ts`, `intake.ts`, `readback.ts`, `delivery.ts`, `upload.ts` | the `dossier.collect` step, read-backs, records, encrypted sensitive fields, record delivery, document uploads | `intake.file` | `records`, and `fieldCipher` once a form has a sensitive field (delivery and uploads take their own stores as arguments) |
| Paylink | `src/pay/paylink.ts`, `payment.ts`, `amount.ts`, `refunds.ts`, `later.ts` | the `paylink.request` step, payments in `connect` or `platform` mode, amount read-backs, the engine's link deadline, refunds and disputes in platform mode, saved-card charges (PAY-4, off by default); `later.ts` holds the planned stub (PAY-6) | `payment.request`, `payment.saved_card` | `payments`, `messages`, `amounts` for a step with an `amountRef`, and `savedCards` while `savedCardCharges` is on |
| Trace | `src/prove/trace.ts`, `ledger.ts`, `receipt.ts`, `consent.ts`, `export.ts`, `anchor.ts`, `report.ts`, `subject.ts` | the ledger (always on), the `trace.consent` and `trace.receipt` steps, receipts and their key sets, consents and their revocation, ledger export, anchors, monthly reports, subject export and erasure | | `ledger`, `signer` while receipts are on, and optionally `consents` to revoke consents and `anchor` for `anchorLedger` |
| Gate | `src/gate/gate.ts`, `access.ts`, `relay.ts`, `seam.ts`, `vendors.ts`, `codes.ts` | the `gate.grant` step, signed access grants whose outcomes the engine records, the signed-webhook relay, Seam, Kisi and Verkada controllers, one-time access codes | `entry.open` | `access` (a map of controllers), `accessSigner` |
| Step-up | `src/gate/step-up.ts` | the `step-up.issue` step: a short-lived token a web sign-in exchanges once | `entry.sign_in` | `stepUpSigner` |

Each module is an object with a manifest and a few pure functions: `validateSettings`,
`requiredAdapters`, `validateStep`, `initCall` (its part of a new call record), `enterStep` and
`stepStatus` (where its current flow step stands), and optionally `stepLevel`, `stepGrants`,
`validateFlow` (a whole flow's problems, such as a per-call limit), `onUntrusted` and
`receiptPart`. The registry refuses a manifest whose name, steps or factors clash with an
installed module. The built-in modules' runtime functions (Badge's `submitFactor`,
Paylink's `requestPayment` and so on) take the engine's internal runtime; hosts reach them through
the `Engine` methods.

The flow simulator, `src/cli/simulate.ts` (the package's `bin`, `district-assurance simulate`),
sits outside the engine: it builds a `createTestEngine` engine on the fakes, refuses a config that
turns on an outside module or fails `validateConfig`, and drives one flow with a scripted caller,
printing each step, decision, event and the receipt. Nothing in `src/` imports it.

Module boundaries: the core imports no module. Badge and Dossier import only the core. Paylink
imports Badge's `matchedSubject`, because a payment link goes to the number on file that Badge
matched. Trace's subject requests import Badge's counter and duress flag keys, so an erasure clears
them. Gate imports Trace's `signDocument` and `verifyDocument` (one ES256 format for receipts and
grants), and its access codes share the send limits of Badge's texted codes. Step-up reads Badge's
part of the call for the verified subject. Like the other built-in modules, Gate and step-up run on
the engine's internal runtime, and no outside code can reach their part of a call (ADR-25).
`src/modules.ts` lists the built-in modules and the default config, and `src/engine.ts` composes
everything.

### Outside modules

A host installs its own module with `engine.use(module)` (or `modules: [...]` at construction) and
turns it on in the config. Its steps can appear in flows, its settings are checked by its own
validator, and `validateConfig` holds its steps to the scopes its manifest says they need. At run
time the host's code changes the module's part of a call with `engine.updateModule(callId, name,
fn)`, one compare-and-set write, and reads it with `engine.moduleState`. `fn` sees the session
state, the current step, the engine's clock and an id source, can ask whether a scope is
authorized, and can write `module.event` ledger entries; the engine holds every call to the
module's scopes whatever `fn` does (the current step's in a flow, all its manifest's outside one).
`fn` also says when its change changed contact details (`contactChanged`), so the call owes a
security notice. A running flow moves on when the module's `stepStatus` says its step is complete.
Built-in modules' parts are never reachable this way.

### Writing an outside module

`examples/modules/callback.ts` is a complete one: Callback books a time to call the caller back,
with a `callback.book` step that needs the `callback.book` scope. The rules:

1. **Manifest.** A name of your own (not a built-in's, not `core`, `engine`, `flow`, `module`);
   steps named `<name>.<snake_case>`; in `scopes.needs`, the scope each step needs, and in
   `scopes.classes` the class of any scope whose name does not imply one (`none` for scopes that
   move nothing). Not `alwaysOn`: only Trace holds the ledger.
2. **Validators.** `validateSettings` and `validateStep` get what came from storage or an
   operator's editor. Check every type and answer with sentences; never throw. `stepLevel` and
   `stepGrants` (only for a module that verifies) are asked even about a step with problems;
   `stepLevel` answers a level from 0 to 3, or null.
3. **The call record.** `initCall` returns the module's part of a new call as plain JSON, and
   copies in what the call must keep if the config changes mid-call (Callback keeps its window
   ids). `enterStep` returns a JSON mark, usually a count, so `stepStatus` counts only what
   happened during the step.
4. **Purity.** `initCall`, `enterStep`, `stepStatus` and the optional hooks change nothing they
   are given and keep nothing between calls. The engine calls `stepStatus` after every change to
   the call, from any process.
5. **Run time.** The host's code changes the part with `engine.updateModule`, through pure helpers
   the module exports (Callback's `bookCallback`). Ledger detail from `call.emit` carries what
   happened, never a value the caller gave, a phone number or a link.
6. **Check it.** `moduleContract(module, { settings, steps })` from `district-assurance/testing`
   returns the contract's cases, each with a `name` and a `run()`; it runs nothing itself, so
   register each case with your test runner, with sample settings and a sample of each step:

   ```ts
   for (const c of moduleContract(callbackModule, { settings, steps })) it(c.name, c.run);
   ```

   It checks the manifest against the built-in modules, feeds the validators garbage, and checks
   that `initCall` and `enterStep` return JSON and that `stepStatus` is pure. Of the optional
   hooks it calls `validateFlow` and `checkAdapters` (sentences, never a throw, on the sample
   settings and steps), `cannotRunStep`, `blocksEnd`, `onUntrusted` and `receiptPart`, each on
   frozen inputs. `test/module-contract.test.ts` runs it on Callback and on the built-in modules.

## One call, step by step

1. `startCall({ flow })` creates the call record in the SessionStore at version 1 and, with a flow,
   copies that flow's steps into the record and enters the first one.
2. Badge: `beginVerification` takes the keyed account number, or a subject key the host's code
   chose (for example the owner of the line). `openSensitive("keypad")` tells the host to pause its
   transcript and cut audio to speech-to-text and the model. The host does not read the flag
   itself: after each engine call it asks `forwardingFor(await engine.state(callId))`, the single
   place that says what it may forward, and forwards nothing when it cannot read the state.
3. `submitKeypad`, `submitPin` or `submitFactor` count the attempt in one write, judge it, and
   record one factor in the next. `checkCarrier` asks about the number on file; `startPhotoId`
   reserves the call's one link, creates the check and texts the link to the number on file, and
   the provider's webhook arrives at `applyIdentityOutcome`.
4. `finishVerification` computes the level from the factors the current step allows, and issues a
   grant with the scopes the level reaches (only those the step names, when it names them), valid
   for 15 minutes by default. The flow moves on.
5. Dossier: `startIntake(formId)`, `setIntakeField` and `confirmIntake` need `intake.file`;
   `intakeReadBack` builds what the host reads back, `confirmIntake` takes the digest of the
   read-back the caller heard, the record is stored through `RecordStore`, and its digest goes to
   the ledger and the receipt.
6. Paylink: `readBackPayment` builds the amount line the host speaks and `confirmPaymentAmount`
   records the caller's yes; `requestPayment` needs `payment.request` and that confirmation, for
   every link, and in a flow the step sets the amount. The link is texted to the number on file,
   or emailed to the verified address on file when a `paylink.channel` step (or
   `choosePaymentChannel`) had the caller choose email, the call enters `paying`, and `applyPaymentOutcome` settles it only on `paid`. The flow moves on
   when it is paid, and fails when it failed or expired. The link lives 15 minutes from the text
   by default; the host calls `expirePaymentLinks` at `expiresAt`, and the engine expires a link
   still open, at the provider first.
7. Trace: `recordConsent(purpose)` fingerprints the configured wording and stores the answer (in
   the host's `ConsentStore` too, when it has one); `revokeConsent` withdraws it later by voice,
   text or dashboard and writes `consent.revoked`. Gate: `grantAccess` needs `entry.open`; the
   engine reserves one grant, signs it, sends it once to the door's controller and records the
   controller's answer (delivered, refused or unknown). Step-up: `issueStepUpToken` needs
   `entry.sign_in`, and the site's `exchangeStepUpToken` takes the token once.
8. `endCall` closes the session (abandoning a flow still running, and settling an access grant not
   yet signed as unknown; it waits while a signed grant is at its door) and, when the call gets a
   receipt, takes the ledger head and signs it.

Every step appends to the `AuditLedger`, and the optional `onEvent` listener sees the same event.
While a flow runs, any work that is not the current step's is refused.

## Shared state across processes

A host whose voice agent and web backend are separate processes, or that runs several replicas,
gives every engine the same `SessionStore`. Each change to a call is one read, one pure change and
one compare-and-set write on the session's version; when another process wrote first, the change
is retried from a fresh read (five attempts, then `conflict`). Ledger entries for a change are
written only after its write succeeded. Work with side effects (a text, a provider call) is
reserved in one write and committed in another, so two processes cannot both send. Provider
references (identity sessions, payment links) are bound in the store, so a webhook can land on any
process.

## Trust boundaries

- **Model output** is untrusted: it never reaches an engine argument that decides anything. Text
  from business endpoints or documents is marked with `markUntrusted`, which drops the grant.
- **Webhooks** are untrusted until their signature verifies; the reference server checks it before
  parsing, applies each event id once within a bounded memory (4 days, 10,000 ids, longer than
  Stripe retries), and the engine applies each outcome once.
- **Config** is untrusted until `validateConfig` passes: it comes from the host's storage and an
  operator's editor, and is checked field by field.
- **Adapters and outside modules** are trusted to do what they say. A host's adapters and modules
  are part of the host's security model, not this one. `SECURITY-MODEL.md` lists what is left to
  the host.

## Dependencies

None at runtime: `node:crypto` does the hashing, HMAC and ES256. Development uses TypeScript,
`@types/node`, oxlint, c8 and fast-check, pinned exactly. `DECISIONS.md` says why.
