// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The monthly report counts only a ledger whose chain verifies, from its base to its head.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { AuditEntry, AuditInput } from "../src/core/adapters.ts";
import { MemoryAuditLedger } from "../src/prove/ledger.ts";
import { monthlyReport } from "../src/prove/report.ts";
import { rejects } from "./helpers.ts";

const AT = "2026-01-15T12:00:00.000Z";
let n = 0;
const entry = (event: string, detail: AuditInput["detail"]): AuditInput => ({
  eventId: JSON.stringify(["ws_test", "call_1", 1, n++]),
  callId: "call_1",
  actor: "system",
  event: event as AuditInput["event"],
  at: AT,
  detail,
});

/** A ledger whose reads are changed on the way out, as a store written to outside the engine would answer. */
class EditedLedger extends MemoryAuditLedger {
  readonly edit: (entries: AuditEntry[]) => AuditEntry[];
  constructor(edit: (entries: AuditEntry[]) => AuditEntry[]) {
    super();
    this.edit = edit;
  }
  override async list(fromSeq?: number, limit?: number): Promise<AuditEntry[]> {
    return this.edit(await super.list(fromSeq, limit));
  }
}

async function filled(ledger: MemoryAuditLedger): Promise<void> {
  await ledger.append(entry("call.started", {}));
  await ledger.append(entry("payment.link_sent", { paymentId: "pay_1", amountMinor: 100, currency: "cad" }));
  await ledger.append(entry("consent.recorded", { purpose: "texts", answer: "no" }));
}

describe("monthlyReport verifies the chain before it counts", () => {
  it("refuses a listing whose entries were changed in storage", async () => {
    const ledger = new EditedLedger((entries) => entries.map((e) => (e.event === "payment.link_sent" ? { ...e, detail: { ...e.detail, amountMinor: 999_999 } } : e)));
    await filled(ledger);
    await assert.rejects(monthlyReport({ ledger, workspaceId: "ws_test", month: "2026-01" }), rejects("precondition_failed", /does not verify at seq 2/));
  });

  it("refuses a listing that drops an entry, or stops short of the head", async () => {
    const dropped = new EditedLedger((entries) => entries.filter((e) => e.seq !== 2));
    await filled(dropped);
    await assert.rejects(monthlyReport({ ledger: dropped, workspaceId: "ws_test", month: "2026-01" }), rejects("precondition_failed", /does not verify at seq 3/));
    const short = new EditedLedger((entries) => entries.slice(0, -1));
    await filled(short);
    await assert.rejects(monthlyReport({ ledger: short, workspaceId: "ws_test", month: "2026-01" }), rejects("precondition_failed", /does not reach the ledger's head/));
  });

  it("refuses a listing whose entries were reordered in storage", async () => {
    const ledger = new EditedLedger((entries) => [entries[0]!, entries[2]!, entries[1]!]);
    await filled(ledger);
    await assert.rejects(monthlyReport({ ledger, workspaceId: "ws_test", month: "2026-01" }), rejects("precondition_failed", /does not verify at seq 3/));
  });

  it("refuses a listing whose entry at the head is not the head the ledger answers", async () => {
    const ledger = new MemoryAuditLedger();
    await filled(ledger);
    const real = await ledger.head();
    ledger.head = async () => ({ seq: real.seq, hash: "f".repeat(64) });
    await assert.rejects(monthlyReport({ ledger, workspaceId: "ws_test", month: "2026-01" }), rejects("precondition_failed", /does not reach the ledger's head/));
  });

  it("on a ledger pruned to its head, names the base only when it is the head the ledger answers", async () => {
    const pruned = (head: string) => {
      const ledger = new MemoryAuditLedger();
      ledger.base = async () => ({ seq: 3, hash: "a".repeat(64) });
      ledger.head = async () => ({ seq: 3, hash: head });
      return ledger;
    };
    await assert.rejects(monthlyReport({ ledger: pruned("b".repeat(64)), workspaceId: "ws_test", month: "2026-01" }), rejects("precondition_failed", /does not reach the ledger's head/));
    const report = await monthlyReport({ ledger: pruned("a".repeat(64)), workspaceId: "ws_test", month: "2026-01" });
    assert.deepEqual(report.ledger, { seq: 3, hash: "a".repeat(64) });
  });

  it("counts a ledger that verifies, and names its last entry as the point", async () => {
    const ledger = new MemoryAuditLedger();
    await filled(ledger);
    const report = await monthlyReport({ ledger, workspaceId: "ws_test", month: "2026-01" });
    assert.deepEqual(report.ledger, await ledger.head());
    assert.equal(report.payments.sent.totals.cad, 100);
    assert.deepEqual(report.consents.texts, { yes: 0, no: 1 });
  });

  it("counts an entry appended after the head was read, past it", async () => {
    const ledger = new MemoryAuditLedger();
    await filled(ledger);
    const head = ledger.head.bind(ledger);
    ledger.head = async () => {
      const answer = await head();
      await ledger.append(entry("call.ended", {}));
      return answer;
    };
    const report = await monthlyReport({ ledger, workspaceId: "ws_test", month: "2026-01" });
    assert.equal(report.ledger.seq, 4);
    assert.equal(report.calls.ended, 1);
  });
});
