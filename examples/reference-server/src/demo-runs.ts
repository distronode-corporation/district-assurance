// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The browser UI's side of the demo: runs of script.ts, one step per request, and what each run
// looks like after it (the call's session state, its flow position, its ledger entries). A run
// can only replay its script; nothing a browser sends reaches the engine except the flow's name.
//
// Each run is the visitor's who started it (#205): starting one answers, once, a run key, and the
// run is read or stepped only with that key, so knowing a run's id is not enough. Only the key's
// hash is kept. Each visitor (the caller the rate limit counts) holds a few runs at most, beside
// the shared pool, so one visitor starting run after run replaces their own older ones, and takes
// at most that many places in the pool.
//
// Every call stays in the shared ledger after its run is gone, so the process starts a limited
// number of calls, for each visitor and in total, and a view asks for the entries written since the
// last one, not for the whole ledger every time. Once the chain is broken, it asks for all of them.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

import { EngineError, verifyChain, type AuditEntry, type FlowPosition, type SessionState } from "../../../src/index.ts";
import { SCRIPTS, type DemoWorld, type ScriptRun, type Scripts } from "./script.ts";

export interface StepResult {
  index: number;
  label: string;
  detail: string;
  ok: boolean;
  link?: { href: string; text: string };
}

export interface FlowView {
  flow: string;
  summary: string;
  steps: string[];
}

export interface RunView extends FlowView {
  runId: string;
  /** The index of the next step; equal to the number of steps once done. */
  next: number;
  /** Every step ran, or one threw. */
  done: boolean;
  results: StepResult[];
  callId: string | null;
  state: SessionState | null;
  position: FlowPosition | null;
  /** This call's entries, in order. */
  ledger: AuditEntry[];
  /**
   * The whole ledger's hash chain (every run's calls share one ledger), and how many entries were
   * found intact. Each entry is checked once, by the first view after it was written; every view
   * checks that the ledger still ends where the entries checked so far end.
   */
  chain: { ok: boolean; entries: number };
  /** The receipt's capability link (`/r/<token>`), once the call ended with a receipt. */
  receiptLink: string | null;
}

/** What starting a run answers: the run, and its key, which is never shown again. */
export interface StartedRun extends RunView {
  /** Sent back in the `x-run-key` header to read or step the run. */
  runKey: string;
}

/** The longest run key a request may send; longer is refused unread. */
const MAX_RUN_KEY_LENGTH = 64;

/** The default `maxCalls`: calls started before the process has to be restarted. */
export const MAX_CALLS = 5_000;

/** The default `maxLedger`: ledger entries, more than `MAX_CALLS` calls of the longest script write. */
export const MAX_LEDGER = 200_000;

export type RunAnswer = { ok: true; view: RunView } | { ok: false; status: 404 | 409 | 429; error: "not_found" | "busy" | "done" | "demo_full" };

interface Run {
  runId: string;
  /** SHA-256 of the run key. */
  keyHash: Buffer;
  /** Who started it: the caller the per-visitor cap counts. */
  visitor: string;
  flow: string;
  call: ScriptRun;
  results: StepResult[];
  /** This call's ledger entries up to `readTo`, the last entry this run has looked at. */
  entries: AuditEntry[];
  readTo: number;
  busy: boolean;
  failed: boolean;
  /** Steps and views of one run take turns, so a view never mixes a step's before and after. */
  turn: Promise<unknown>;
}

export class DemoRuns {
  readonly #world: DemoWorld;
  readonly #max: number;
  readonly #maxPerVisitor: number;
  readonly #maxCallsPerVisitor: number;
  readonly #maxCalls: number;
  readonly #maxLedger: number;
  readonly #scripts: Scripts;
  readonly #runs = new Map<string, Run>();
  /** Calls started since the process began, by visitor; a visitor is in it only with a call counted in `#calls`. */
  readonly #callsBy = new Map<string, number>();
  #calls = 0;
  /** The ledger's chain as far as it was checked; not checked further once it is broken. */
  #chain: { ok: boolean; head?: { seq: number; hash: string } } = { ok: true };
  /** Checks of the chain take turns: each goes on from where the last one ended. */
  #checking: Promise<unknown> = Promise.resolve();

  /**
   * Keeps the newest `maxRuns` runs (default 20), and each visitor's newest `maxPerVisitor` (default
   * 3); an older run answers 404. Starts at most `maxCallsPerVisitor` calls for one visitor (default
   * 500) and `maxCalls` in all (default 5,000) until the process restarts; the first step of a run
   * beyond that answers 429. So it does once the ledger holds `maxLedger` entries (default 200,000,
   * which a ledger that started empty does not reach before `maxCalls`): a ledger in `STORE_DIR`
   * outlives the process and its counts, and the first view after a start reads all of it.
   * `scripts` defaults to the demo's four flows.
   */
  constructor(world: DemoWorld, maxRuns = 20, scripts: Scripts = SCRIPTS, maxPerVisitor = 3, maxCallsPerVisitor = 500, maxCalls = MAX_CALLS, maxLedger = MAX_LEDGER) {
    for (const [name, value] of Object.entries({ maxPerVisitor, maxCallsPerVisitor, maxCalls, maxLedger })) {
      if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(`${name} must be a whole number from 1`);
    }
    this.#world = world;
    this.#max = maxRuns;
    this.#scripts = scripts;
    this.#maxPerVisitor = maxPerVisitor;
    this.#maxCallsPerVisitor = maxCallsPerVisitor;
    this.#maxCalls = maxCalls;
    this.#maxLedger = maxLedger;
  }

  /** Whether `flow` is one of these runs' scripts. */
  hasFlow(flow: string): boolean {
    return Object.hasOwn(this.#scripts, flow) && Object.hasOwn(this.#world.config.flows, flow);
  }

  flows(): FlowView[] {
    return Object.keys(this.#scripts)
      .filter((flow) => this.hasFlow(flow))
      .map((flow) => this.#describe(flow));
  }

  /**
   * Starts a run of `flow` for `visitor`, the caller the server counts, replacing that visitor's
   * oldest run once they hold `maxPerVisitor`, then the oldest of all once there are `maxRuns`.
   */
  async start(flow: string, visitor: string): Promise<StartedRun> {
    const runKey = randomBytes(32).toString("base64url");
    const run: Run = {
      runId: `run_${randomUUID()}`,
      keyHash: keyHash(runKey),
      visitor,
      flow,
      call: { callId: "", linkId: "", receipt: null, receiptToken: null },
      results: [],
      entries: [],
      readTo: (await this.#world.ledger.head()).seq,
      busy: false,
      failed: false,
      turn: Promise.resolve(),
    };
    // Map order is start order, so the first of a visitor's runs is their oldest.
    const own = [...this.#runs.values()].filter((other) => other.visitor === visitor);
    for (const old of own.slice(0, Math.max(0, own.length - this.#maxPerVisitor + 1))) this.#runs.delete(old.runId);
    this.#runs.set(run.runId, run);
    for (const old of this.#runs.keys()) {
      if (this.#runs.size <= this.#max) break;
      this.#runs.delete(old);
    }
    return { ...(await this.#view(run)), runKey };
  }

  /** The run, for the holder of its key; an unknown run and a wrong or missing key answer the same 404. */
  async view(runId: string, runKey: string | undefined): Promise<RunAnswer> {
    const run = this.#find(runId, runKey);
    return run === undefined ? { ok: false, status: 404, error: "not_found" } : { ok: true, view: await this.#inTurn(run, () => this.#view(run)) };
  }

  /**
   * Runs the next step, for the holder of the run's key. One step at a time per run: a second
   * request while one runs answers `busy`.
   */
  async step(runId: string, runKey: string | undefined): Promise<RunAnswer> {
    const run = this.#find(runId, runKey);
    if (run === undefined) return { ok: false, status: 404, error: "not_found" };
    if (run.busy) return { ok: false, status: 409, error: "busy" };
    const steps = this.#scripts[run.flow]!;
    const index = run.results.length;
    if (run.failed || index >= steps.length) return { ok: false, status: 409, error: "done" };
    run.busy = true;
    try {
      // In its turn from the start: a view asked for while the ledger is asked comes after the step too.
      return await this.#inTurn<RunAnswer>(run, async () => {
        // Every script's first step starts its call.
        if (index === 0 && ((await this.#world.ledger.head()).seq >= this.#maxLedger || !this.#countCall(run.visitor))) {
          return { ok: false, status: 429, error: "demo_full" };
        }
        return { ok: true, view: await this.#runStep(run, index) };
      });
    } finally {
      run.busy = false;
    }
  }

  /** The run, when `runKey` is its key; compared as hashes, in constant time. */
  #find(runId: string, runKey: string | undefined): Run | undefined {
    const run = this.#runs.get(runId);
    if (run === undefined || runKey === undefined || runKey.length > MAX_RUN_KEY_LENGTH) return undefined;
    return timingSafeEqual(keyHash(runKey), run.keyHash) ? run : undefined;
  }

  async #runStep(run: Run, index: number): Promise<RunView> {
    const step = this.#scripts[run.flow]![index]!;
    try {
      const outcome = await step.run(this.#world, run.call);
      run.results.push({ index, label: step.label, ...outcome });
      // A failed check ends the run: the next step may depend on it (no door before a payment).
      if (!outcome.ok) run.failed = true;
    } catch (error) {
      run.failed = true;
      const detail = error instanceof EngineError ? `refused: ${error.code}` : "failed: internal error";
      run.results.push({ index, label: step.label, detail, ok: false });
    }
    return this.#view(run);
  }

  /** Runs `fn` after everything already queued on this run; a failure is the caller's, not the queue's. */
  #inTurn<T>(run: Run, fn: () => Promise<T>): Promise<T> {
    const next = run.turn.then(fn);
    run.turn = next.catch(() => undefined);
    return next;
  }

  /** Counts one more call for `visitor`, unless they or all visitors together have had theirs. */
  #countCall(visitor: string): boolean {
    const own = this.#callsBy.get(visitor) ?? 0;
    if (own >= this.#maxCallsPerVisitor || this.#calls >= this.#maxCalls) return false;
    this.#callsBy.set(visitor, own + 1);
    this.#calls += 1;
    return true;
  }

  /**
   * Checks the entries written since the last check, once the checks before it are done. Answers the
   * chain, and the seq the ledger ended at.
   */
  #checkChain(): Promise<{ chain: RunView["chain"]; end: number }> {
    const next = this.#checking.then(() => this.#checkNext());
    this.#checking = next.catch(() => undefined);
    return next;
  }

  /**
   * The new entries must lead from the last one checked to the ledger's head. A ledger that is
   * shorter than what was checked, or that ends in another entry, has none that do, and is as broken
   * as one with a changed entry.
   */
  async #checkNext(): Promise<{ chain: RunView["chain"]; end: number }> {
    const { ledger } = this.#world;
    const end = await ledger.head();
    const { ok, head } = this.#chain;
    if (ok) {
      const from = head?.seq ?? 0;
      const check = verifyChain(end.seq > from ? await ledger.list(from + 1, end.seq - from) : [], head);
      const whole = check.ok && check.head.seq === end.seq && check.head.hash === end.hash;
      this.#chain = whole ? check : { ok: false, ...(head === undefined ? {} : { head }) };
    }
    return { chain: { ok: this.#chain.ok, entries: this.#chain.head?.seq ?? 0 }, end: end.seq };
  }

  /**
   * This run's call's entries up to `end`, where the ledger ended when its chain was checked; asks
   * only for what was written since the run's last view, while the chain is intact.
   */
  async #entries(run: Run, callId: string, end: number): Promise<AuditEntry[]> {
    if (end < run.readTo) {
      // The ledger no longer holds the entries after `end`: neither does the view.
      run.entries = run.entries.filter((entry) => entry.seq <= end);
      run.readTo = end;
    }
    if (end > run.readTo) {
      for (const entry of await this.#world.ledger.list(run.readTo + 1, end - run.readTo)) {
        if (entry.callId === callId) run.entries.push(entry);
        run.readTo = entry.seq;
      }
    }
    return structuredClone(run.entries);
  }

  async #view(run: Run): Promise<RunView> {
    const { engine } = this.#world;
    const callId = run.call.callId === "" ? null : run.call.callId;
    const state = callId === null ? null : await engine.state(callId);
    const position = callId === null ? null : await engine.flowPosition(callId);
    const { chain, end } = await this.#checkChain();
    if (!chain.ok) {
      // The ledger may hold other entries now, as many as before: show the ones it holds.
      run.entries = [];
      run.readTo = 0;
    }
    return {
      runId: run.runId,
      ...this.#describe(run.flow),
      next: run.results.length,
      done: run.failed || run.results.length === this.#scripts[run.flow]!.length,
      results: structuredClone(run.results),
      callId,
      state,
      position,
      ledger: callId === null ? [] : await this.#entries(run, callId, end),
      chain,
      receiptLink: run.call.receiptToken === null ? null : `/r/${run.call.receiptToken}`,
    };
  }

  #describe(flow: string): FlowView {
    return { flow, summary: this.#world.config.flows[flow]!.summary ?? "", steps: this.#scripts[flow]!.map((step) => step.label) };
  }
}

function keyHash(runKey: string): Buffer {
  return createHash("sha256").update(runKey, "utf8").digest();
}
