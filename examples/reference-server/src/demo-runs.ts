// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The browser UI's side of the demo: runs of script.ts, one step per request, and what each run
// looks like after it (the call's session state, its flow position, its ledger entries). A run
// can only replay its script; nothing a browser sends reaches the engine except the flow's name.
//
// Each run is the visitor's who started it (#205): starting one answers, once, a run key, and the
// run is read or stepped only with that key, so knowing a run's id is not enough. Only the key's
// hash is kept. Active runs, cumulative call admissions and every ledger read are bounded: evicting
// an active run therefore cannot let a public caller grow persistent state or per-response work
// without a limit.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

import { EngineError, ledgerBase, verifyChain, type AuditEntry, type FlowPosition, type SessionState } from "../../../src/index.ts";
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
  /** This call's first bounded page of entries, in order. */
  ledger: AuditEntry[];
  /** Whether `ledger` contains every entry for this scripted call. */
  ledgerComplete: boolean;
  /** Incremental verification of the shared ledger: each view checks at most one bounded page. */
  chain: { ok: boolean; entries: number; verified: number; complete: boolean };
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
/** One response never reads or hashes more unrelated history than this. */
const CHAIN_PAGE_ENTRIES = 256;
/** Scripted calls are small; unsafe future growth is reported and truncated at this boundary. */
const CALL_PAGE_ENTRIES = 256;
const DEFAULT_MAX_LEDGER_ENTRIES = 10_000;
const DEFAULT_MAX_CALLS = 1_000;
const DEFAULT_MAX_CALLS_PER_VISITOR = 100;

export type RunAnswer = { ok: true; view: RunView } | { ok: false; status: 404 | 409 | 429; error: "not_found" | "busy" | "done" | "capacity" };

export interface DemoRunLimits {
  /** No first step may create a call once the shared ledger reaches this durable sequence. */
  maxLedgerEntries?: number;
  /** Calls this server process may admit in total, even when a scripted start fails. */
  maxCalls?: number;
  /** Calls one visitor may start during this server process, even when old runs are evicted. */
  maxCallsPerVisitor?: number;
}

interface Run {
  runId: string;
  /** SHA-256 of the run key. */
  keyHash: Buffer;
  /** Who started it: the caller the per-visitor cap counts. */
  visitor: string;
  flow: string;
  call: ScriptRun;
  results: StepResult[];
  busy: boolean;
  failed: boolean;
  /** Steps and views of one run take turns, so a view never mixes a step's before and after. */
  turn: Promise<unknown>;
}

export class DemoRuns {
  readonly #world: DemoWorld;
  readonly #max: number;
  readonly #maxPerVisitor: number;
  readonly #maxLedgerEntries: number;
  readonly #maxCalls: number;
  readonly #maxCallsPerVisitor: number;
  readonly #scripts: Scripts;
  readonly #runs = new Map<string, Run>();
  readonly #callsByVisitor = new Map<string, number>();
  #calls = 0;
  /** Admission checks take turns across runs, so a concurrent burst cannot pass one ledger-head check. */
  #admissionTurn: Promise<unknown> = Promise.resolve();
  #ledgerReservations = 0;
  /** Views take turns advancing one bounded page of the shared chain summary. */
  #chainTurn: Promise<unknown> = Promise.resolve();
  #chainPoint: { seq: number; hash: string } | null = null;
  #chainOk = true;

  /**
   * Keeps the newest `maxRuns` runs (default 20), and each visitor's newest `maxPerVisitor` (default
   * 3); an older run answers 404. `scripts` defaults to the demo's four flows.
   */
  constructor(world: DemoWorld, maxRuns = 20, scripts: Scripts = SCRIPTS, maxPerVisitor = 3, limits: DemoRunLimits = {}) {
    if (!Number.isSafeInteger(maxPerVisitor) || maxPerVisitor < 1) throw new RangeError("maxPerVisitor must be a whole number from 1");
    const maxLedgerEntries = limits.maxLedgerEntries ?? DEFAULT_MAX_LEDGER_ENTRIES;
    const maxCalls = limits.maxCalls ?? DEFAULT_MAX_CALLS;
    const maxCallsPerVisitor = limits.maxCallsPerVisitor ?? DEFAULT_MAX_CALLS_PER_VISITOR;
    if (!Number.isSafeInteger(maxLedgerEntries) || maxLedgerEntries < 1) throw new RangeError("maxLedgerEntries must be a whole number from 1");
    if (!Number.isSafeInteger(maxCalls) || maxCalls < 1) throw new RangeError("maxCalls must be a whole number from 1");
    if (!Number.isSafeInteger(maxCallsPerVisitor) || maxCallsPerVisitor < 1) throw new RangeError("maxCallsPerVisitor must be a whole number from 1");
    this.#world = world;
    this.#max = maxRuns;
    this.#scripts = scripts;
    this.#maxPerVisitor = maxPerVisitor;
    this.#maxLedgerEntries = maxLedgerEntries;
    this.#maxCalls = maxCalls;
    this.#maxCallsPerVisitor = maxCallsPerVisitor;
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
      if (index === 0) {
        if (!(await this.#admitFirstStep(run))) return { ok: false, status: 429, error: "capacity" };
        try {
          return { ok: true, view: await this.#inTurn(run, () => this.#runStep(run, index)) };
        } finally {
          this.#ledgerReservations--;
        }
      }
      return { ok: true, view: await this.#inTurn(run, () => this.#runStep(run, index)) };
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

  /** Reserves one call admission under a global turn, before its script can call startCall. */
  #admitFirstStep(run: Run): Promise<boolean> {
    const next = this.#admissionTurn.then(async () => {
      const visitorCalls = this.#callsByVisitor.get(run.visitor) ?? 0;
      if (this.#calls >= this.#maxCalls || visitorCalls >= this.#maxCallsPerVisitor) return false;
      if ((await this.#world.ledger.head()).seq + this.#ledgerReservations >= this.#maxLedgerEntries) return false;
      // A failed scripted start still spends an admission: repeated failures must not bypass the
      // per-visitor cumulative bound, while a successful start advances the durable global bound.
      this.#callsByVisitor.set(run.visitor, visitorCalls + 1);
      this.#calls++;
      this.#ledgerReservations++;
      return true;
    });
    this.#admissionTurn = next.catch(() => undefined);
    return next;
  }

  async #view(run: Run): Promise<RunView> {
    const { engine, ledger } = this.#world;
    const callId = run.call.callId === "" ? null : run.call.callId;
    const callPage = callId === null ? [] : await ledger.listCall(callId, CALL_PAGE_ENTRIES + 1);
    return {
      runId: run.runId,
      ...this.#describe(run.flow),
      next: run.results.length,
      done: run.failed || run.results.length === this.#scripts[run.flow]!.length,
      results: structuredClone(run.results),
      callId,
      state: callId === null ? null : await engine.state(callId),
      position: callId === null ? null : await engine.flowPosition(callId),
      ledger: callPage.slice(0, CALL_PAGE_ENTRIES),
      ledgerComplete: callPage.length <= CALL_PAGE_ENTRIES,
      chain: await this.#chainView(),
      receiptLink: run.call.receiptToken === null ? null : `/r/${run.call.receiptToken}`,
    };
  }

  /** Advances the shared chain summary by one page, serialized across concurrent run views. */
  #chainView(): Promise<RunView["chain"]> {
    const next = this.#chainTurn.then(() => this.#advanceChain());
    this.#chainTurn = next.catch(() => undefined);
    return next;
  }

  async #advanceChain(): Promise<RunView["chain"]> {
    const { ledger } = this.#world;
    let point = this.#chainPoint ?? (this.#chainPoint = await ledgerBase(ledger));
    if (this.#chainOk) {
      const page = await ledger.list(point.seq + 1, CHAIN_PAGE_ENTRIES);
      const checked = verifyChain(page, point);
      if (checked.ok) point = this.#chainPoint = checked.head;
      else this.#chainOk = false;
    }
    const head = await ledger.head();
    if (this.#chainOk && (point.seq > head.seq || (point.seq === head.seq && point.hash !== head.hash))) this.#chainOk = false;
    return {
      ok: this.#chainOk,
      entries: head.seq,
      verified: point.seq,
      complete: this.#chainOk && point.seq === head.seq && point.hash === head.hash,
    };
  }

  #describe(flow: string): FlowView {
    return { flow, summary: this.#world.config.flows[flow]!.summary ?? "", steps: this.#scripts[flow]!.map((step) => step.label) };
  }
}

function keyHash(runKey: string): Buffer {
  return createHash("sha256").update(runKey, "utf8").digest();
}
