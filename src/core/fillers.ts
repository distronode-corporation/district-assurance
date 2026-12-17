// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// The hesitation sounds digit runs read past (redaction.ts and live-detector.ts). Internal: not
// exported from the package, so the list can grow in any release.
import type { Locale } from "./runtime.ts";

/**
 * Hesitation sounds a caller may say inside a number ("4111 um 1111"). One of these between two
 * parts of a run, with only separators on each side, does not end the run (digitRuns). Sounds
 * only: a word, the connectors "and", "et" and "y" outside a number included, still ends a run.
 */
export const FILLER_WORDS: Record<Locale, readonly string[]> = {
  en: ["um", "umm", "uh", "uhh", "uhm", "er", "erm", "hm", "hmm", "mm", "mmm", "ah"],
  fr: ["euh", "heu", "hum", "bah", "ben"],
  es: ["eh", "em", "ehm", "mmm"],
};
