// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// What level 2 and above need of a set of factors: a step the caller takes on this call, and
// something about the caller beyond the number on file. This is the one place that answers it. A
// policy's factor sets (`validatePolicy`), the level a verification reaches (`evaluateAssurance`)
// and the level a grant still counts for, also when a PIN is chosen (`grantLevel`, badge.ts), all
// ask here, so they cannot differ.
import type { VerificationPolicy } from "./policy.ts";

/**
 * Factors that are a step the caller takes, beyond what they know: reading a texted code, showing
 * photo ID, answering the callback. Level 2 and above need one of them. The carrier match compares
 * two records about the number on file and never involves the caller, so it only adds to a set.
 */
export const CALLER_STEP_FACTORS: readonly string[] = ["text_code", "photo_id", "callback"];

/**
 * Factors that prove possession of the number on file, and share its weaknesses (a SIM swap, a
 * port-out, call forwarding, someone else answering). Never a set on their own, and discounted by
 * the carrier rule (`textCodeTrusted`).
 */
export const NUMBER_POSSESSION_FACTORS: readonly string[] = ["text_code", "callback"];

/**
 * What a set lacks for level 2 and above, or null when it has both:
 * - `caller_step`: none of its factors is a step the caller takes;
 * - `knowledge_or_photo_id`: all of them are about the number on file (possession of it, and the
 *   carrier's word on whose it is), and say no more about the caller. Something the caller knows,
 *   which every plug-in counts as, or photo ID has to stand beside them.
 */
export function missingForLevelTwo(factors: readonly string[]): "caller_step" | "knowledge_or_photo_id" | null {
  if (!factors.some((kind) => CALLER_STEP_FACTORS.includes(kind))) return "caller_step";
  if (factors.every((kind) => kind === "carrier_identity_match" || NUMBER_POSSESSION_FACTORS.includes(kind))) return "knowledge_or_photo_id";
  return null;
}

/** The codes of the problems `validatePolicy` reports for a set that lacks one of the two. */
export const LEVEL_TWO_CODES: readonly string[] = ["policy.factor_set_caller_step", "policy.factor_set_knowledge_or_photo_id"];

/** A policy without the factor sets that lack something level 2 and above need. */
export function withoutRefusedSets(policy: VerificationPolicy): VerificationPolicy {
  return { ...policy, levels: policy.levels.map((rule) => ({ ...rule, anyOf: rule.anyOf.filter((set) => rule.level < 2 || missingForLevelTwo(set) === null) })) };
}
