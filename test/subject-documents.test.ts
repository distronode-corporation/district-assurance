// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Documents uploaded to a subject's records go with the subject: listed in their export, deleted
// with their records by an erasure (an upload link still open included), when the engine has the
// documents adapter.
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import type { DocumentScanner, DocumentStore } from "../src/core/adapters.ts";
import { MemoryDocumentStore, acceptUpload, createUploadLink } from "../src/file/upload.ts";
import { subjectKeyFor } from "../src/verify/knowledge.ts";
import { SequentialIds, TEST_KNOWLEDGE_KEY, createTestEngine, testSubject, type TestEngine } from "../src/testing/index.ts";
import { ACCOUNT, PHONE_ON_FILE, PIN, heard, rejects, setup, verifiedCall } from "./helpers.ts";

const SUBJECT = subjectKeyFor(TEST_KNOWLEDGE_KEY, ACCOUNT);
const request = { workspaceId: "ws_test", subjectKey: SUBJECT };
const JPEG = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]);
const clean: DocumentScanner = { scan: async () => ({ clean: true }) };

/** A confirmed record for the subject, on a call that matched them. */
async function filed(t: TestEngine): Promise<{ callId: string; recordId: string }> {
  const callId = await verifiedCall(t);
  await t.engine.startIntake(callId, "repair");
  await t.engine.setIntakeField(callId, "issue", "leak");
  const record = await t.engine.confirmIntake(callId, { confirmedBy: "voice", readBack: await heard(t, callId) });
  return { callId, recordId: record.recordId };
}

function uploads(t: TestEngine, documents: DocumentStore, scanner: DocumentScanner = clean) {
  const context = { workspaceId: "ws_test", documents, clock: t.clock, records: t.records, scanner, ids: new SequentialIds() };
  return {
    link: (callId: string, recordId: string) => createUploadLink({ callId, recordId }, context),
    upload: (token: string) => acceptUpload({ token, contentType: "image/jpeg", bytes: JPEG }, context),
  };
}

describe("a subject's uploaded documents, with the documents adapter", () => {
  it("are listed in the export without their bytes, then erased with their records, and a link open at the erase brings nothing in", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const u = uploads(t, documents);
    const uploaded = await u.upload((await u.link(callId, recordId)).token);
    assert.equal(uploaded.ok, true);
    const open = await u.link(callId, recordId);
    // Another workspace's document on a record of the same id stays.
    await documents.putDocument({ ...(uploaded as { document: Parameters<DocumentStore["putDocument"]>[0] }).document, documentId: "doc_other", workspaceId: "ws_other" }, JPEG);

    const exported = await t.engine.exportSubject(request);
    assert.deepEqual(exported.body.documents, [(uploaded as { document: unknown }).document]);
    assert.equal(JSON.stringify(exported.body).includes("bytes"), false);

    const erased = await t.engine.eraseSubject(request);
    assert.deepEqual(erased.recordIds, [recordId]);
    assert.deepEqual(
      documents.documents().map((d) => d.document.documentId),
      ["doc_other"],
    );
    assert.deepEqual(await u.upload(open.token), { ok: false, reason: "link_not_usable" });
    assert.deepEqual(documents.links(), []);
    assert.deepEqual((await t.engine.exportSubject(request)).body.documents, []);
  });

  it("are erased by a retried erasure whose document delete failed the first time", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const u = uploads(t, documents);
    await u.upload((await u.link(callId, recordId)).token);
    const real = documents.deleteRecordDocuments.bind(documents);
    documents.deleteRecordDocuments = async () => {
      documents.deleteRecordDocuments = real;
      throw new Error("store down");
    };
    await assert.rejects(t.engine.eraseSubject(request), /store down/);
    assert.equal(documents.documents().length, 1, "nothing deleted yet, the record kept too");
    assert.notEqual(await t.records.getIntakeRecord("ws_test", recordId), null);
    assert.equal((await t.engine.eraseSubject(request)).erased, true);
    assert.deepEqual(documents.documents(), []);
  });

  it("are not asked for when the subject has no record: a PIN alone is erased, and the export lists none", async () => {
    const documents = new MemoryDocumentStore();
    documents.listRecordDocuments = async () => assert.fail("no record, no listing");
    documents.deleteRecordDocuments = async () => assert.fail("no record, no delete");
    const t = setup({ adapters: { documents } });
    t.records.putSubject("ws_test", testSubject(TEST_KNOWLEDGE_KEY, { accountNumber: ACCOUNT, phoneOnFile: PHONE_ON_FILE, knowledge: {}, pin: PIN }));
    assert.deepEqual((await t.engine.exportSubject(request)).body.documents, []);
    const erased = await t.engine.eraseSubject(request);
    assert.deepEqual([erased.erased, erased.recordIds, erased.pinDigest], [true, [], true]);
  });

  it("are listed field by field: a store row's extra fields never reach the export", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const u = uploads(t, documents);
    await u.upload((await u.link(callId, recordId)).token);
    const real = documents.listRecordDocuments.bind(documents);
    documents.listRecordDocuments = async (w, ids) => (await real(w, ids)).map((d) => ({ ...d, bytes: "/9j/4A", path: "/srv/uploads/x" }));
    const [document] = (await t.engine.exportSubject(request)).body.documents;
    assert.deepEqual(Object.keys(document!).sort(), ["callId", "contentType", "digest", "documentId", "receivedAt", "recordId", "size", "workspaceId"]);
  });
});

describe("an upload in flight when its subject is erased", () => {
  it("stores nothing when the erasure lands while the document is scanned", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const scanner: DocumentScanner = {
      scan: async () => {
        await t.engine.eraseSubject(request);
        return { clean: true };
      },
    };
    const u = uploads(t, documents, scanner);
    assert.deepEqual(await u.upload((await u.link(callId, recordId)).token), { ok: false, reason: "link_not_usable" });
    assert.deepEqual(documents.documents(), []);
  });

  it("deletes the document when the erasure lands as it is stored", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const put = documents.putDocument.bind(documents);
    documents.putDocument = async (document, bytes) => {
      await put(document, bytes);
      await t.engine.eraseSubject(request);
    };
    const u = uploads(t, documents);
    assert.deepEqual(await u.upload((await u.link(callId, recordId)).token), { ok: false, reason: "link_not_usable" });
    assert.deepEqual(documents.documents(), []);
  });

  it("deletes a link stored as the erasure deletes the record, and refuses it", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const put = documents.putUploadLink.bind(documents);
    documents.putUploadLink = async (link) => {
      const stored = await put(link);
      await t.engine.eraseSubject(request);
      return stored;
    };
    await assert.rejects(uploads(t, documents).link(callId, recordId), rejects("precondition_failed"));
    assert.deepEqual(documents.links(), []);
  });

  it("deletes a link stored after the erasure deleted the record's documents but before its records", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const u = uploads(t, documents);
    let token = "";
    const real = t.records.deleteIntakeRecords.bind(t.records);
    t.records.deleteIntakeRecords = async (w, ids) => {
      token = (await u.link(callId, recordId)).token;
      return real(w, ids);
    };
    await t.engine.eraseSubject(request);
    assert.notEqual(token, "");
    assert.deepEqual(documents.links(), []);
    assert.deepEqual(await u.upload(token), { ok: false, reason: "link_not_usable" });
  });

  it("refuses a link on a standalone store that cannot delete by record, when the record was erased as it was stored", async () => {
    const store = new MemoryDocumentStore();
    const t = setup();
    const { callId, recordId } = await filed(t);
    const standalone: DocumentStore = {
      putUploadLink: async (link) => {
        const stored = await store.putUploadLink(link);
        await t.records.deleteIntakeRecords("ws_test", [recordId]);
        return stored;
      },
      getUploadLink: (w, hash) => store.getUploadLink(w, hash),
      claimUploadLink: (w, hash, at) => store.claimUploadLink(w, hash, at),
      purgeExpiredUploadLinks: (w, now) => store.purgeExpiredUploadLinks(w, now),
      putDocument: (document, bytes) => store.putDocument(document, bytes),
    };
    await assert.rejects(uploads(t, standalone).link(callId, recordId), rejects("precondition_failed"));
  });

  it("still stores a document whose link expired and was purged while it was scanned: only an erasure removes a live link", async () => {
    const documents = new MemoryDocumentStore();
    const t = setup({ adapters: { documents } });
    const { callId, recordId } = await filed(t);
    const scanner: DocumentScanner = {
      scan: async () => {
        t.clock.advance(31 * 60_000);
        await documents.purgeExpiredUploadLinks("ws_test", t.clock.now().toISOString());
        return { clean: true };
      },
    };
    const u = uploads(t, documents, scanner);
    assert.equal((await u.upload((await u.link(callId, recordId)).token)).ok, true);
    assert.equal(documents.documents().length, 1);
  });

  it("refuses on a standalone store that cannot delete by record, when the link was removed as the document was stored", async () => {
    const store = new MemoryDocumentStore();
    const t = setup();
    const { callId, recordId } = await filed(t);
    const links = new Map<string, Awaited<ReturnType<DocumentStore["getUploadLink"]>>>();
    let stored = false;
    const standalone: DocumentStore = {
      putUploadLink: (link) => store.putUploadLink(link),
      getUploadLink: async (w, hash) => (stored ? null : store.getUploadLink(w, hash).then((l) => (links.set(hash, l), l))),
      claimUploadLink: (w, hash, at) => store.claimUploadLink(w, hash, at),
      purgeExpiredUploadLinks: (w, now) => store.purgeExpiredUploadLinks(w, now),
      putDocument: async (document, bytes) => {
        await store.putDocument(document, bytes);
        stored = true;
      },
    };
    const u = uploads(t, standalone);
    assert.deepEqual(await u.upload((await u.link(callId, recordId)).token), { ok: false, reason: "link_not_usable" });
    assert.equal(links.size, 1);
  });
});

describe("the documents adapter", () => {
  it("is refused when it cannot list or delete a record's documents", () => {
    const partial = Object.fromEntries(["putUploadLink", "getUploadLink", "claimUploadLink", "purgeExpiredUploadLinks", "putDocument"].map((m) => [m, async () => undefined]));
    const hostile = Object.defineProperty({ ...partial, listRecordDocuments: async () => [] }, "deleteRecordDocuments", {
      get() {
        throw new Error("no");
      },
    });
    for (const [documents, missing] of [
      [partial, "listRecordDocuments, deleteRecordDocuments"],
      [hostile, "deleteRecordDocuments"],
      [null, "listRecordDocuments, deleteRecordDocuments"],
    ] as const) {
      assert.throws(() => createTestEngine({ adapters: { documents: documents as never } }), rejects("invalid_input", new RegExp(`the documents adapter is missing ${missing}`)));
    }
    assert.equal(createTestEngine({ adapters: { documents: new MemoryDocumentStore() } }).engine.workspaceId, "ws_test");
  });

  it("without it, the export lists no document and says the host holds them", async () => {
    const t = setup();
    await filed(t);
    const { body } = await t.engine.exportSubject(request);
    assert.deepEqual(body.documents, []);
    assert.ok(body.limits.some((l) => /documents adapter/.test(l) && /host's to find and delete/.test(l)));
  });
});
