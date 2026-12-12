// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The published test knowledge key, and the one way an engine takes it: built by
// `createTestEngine`. Not exported from any entry point but `district-assurance/testing`, which
// re-exports the key only.

/** A key anyone can read in the package: digests keyed with it can be recomputed by anyone. */
export const TEST_KNOWLEDGE_KEY = "test-knowledge-key-not-a-secret";

const TEST_KEY_BYTES = Buffer.from(TEST_KNOWLEDGE_KEY);

/** The engine options `createTestEngine` built, by identity: only these may carry the test key. */
const testOptions = new WeakSet<object>();

/** Marks options built by `createTestEngine`, which may carry the test key. */
export function allowTestKnowledgeKey<T extends object>(options: T): T {
  testOptions.add(options);
  return options;
}

/** Whether a string or byte key is the test key, and the options were not built by `createTestEngine`. */
export function refusedTestKnowledgeKey(key: string | Uint8Array, options: object): boolean {
  const bytes = typeof key === "string" ? Buffer.from(key) : key;
  return TEST_KEY_BYTES.equals(bytes) && !testOptions.has(options);
}
