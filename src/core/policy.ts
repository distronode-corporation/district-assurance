// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

// Assurance levels and the policy that decides what a verified caller may do.
//
// The model never takes part in this: factors are results recorded by code, the level is computed
// from them here, and a scope is allowed only when the level reaches the scope's minimum. Caller
// ID is not a factor kind at all, so no policy can count it, and no factor plug-in may take a name
// that means it (FORBIDDEN_FACTOR_KINDS).
import { CALLER_STEP_FACTORS, NUMBER_POSSESSION_FACTORS, missingForLevelTwo, withoutRefusedSets } from "./level-two.ts";
import { problem, type StructuredProblem } from "./module.ts";
import { isDenseArray, isIntegerIn, isObject, isStringArray, unknownKeys } from "./shape.ts";

export { CALLER_STEP_FACTORS, NUMBER_POSSESSION_FACTORS };

export type AssuranceLevel = 0 | 1 | 2 | 3;

export const FACTOR_KINDS = [
  /** Digits keyed on the phone keypad and compared with the record on file (account number, date of birth). */
  "keypad_knowledge",
  /** A spoken answer, normalised and compared exactly, for values a keypad cannot enter. */
  "spoken_knowledge",
  /** A one-time code texted to the number on file, sent only after the keypad checks match. */
  "text_code",
  /** The carrier confirms that the number on file belongs to the person on record. */
  "carrier_identity_match",
  /** A keypad PIN, compared against a keyed hash on file or by the host's own PIN verifier. */
  "pin",
  /** A government photo ID plus a selfie, checked by an identity provider through a texted link. */
  "photo_id",
  /**
   * The business calls back the number on file and the person who answers keys a confirmation. It
   * proves possession of that line, like a texted code, and is recorded on the callback call only.
   */
  "callback",
] as const;

export type BuiltInFactorKind = (typeof FACTOR_KINDS)[number];

/** A built-in kind, or the kind of a factor plug-in a host added to Badge. */
export type FactorKind = BuiltInFactorKind | (string & {});

/** Names no factor may take: the calling number is never evidence of who is calling. */
export const FORBIDDEN_FACTOR_KINDS: readonly string[] = ["caller_id", "calling_number", "ani", "cli"];

export interface FactorResult {
  kind: FactorKind;
  passed: boolean;
  /** ISO 8601. */
  at: string;
}

/** What a carrier said about the number on file. Never about the calling number. */
export interface CarrierSignalReport {
  /** False when the carrier could not answer (no coverage, no approval, an error). */
  checked: boolean;
  /**
   * True only when the carrier was asked about SIM changes and answered. A carrier that cannot
   * report them (Telnyx Number Lookup, for example) answers false, and a texted code never counts
   * on its report: there `lastSimSwapHoursAgo` is null because nothing was asked, not because none
   * is known.
   */
  simSwapChecked: boolean;
  /** Hours since the last SIM change, or null when none is known (or, without `simSwapChecked`, not asked). */
  lastSimSwapHoursAgo: number | null;
  /** Hours since the number was last ported, or null when none is known. */
  lastPortHoursAgo: number | null;
  identityMatch: "match" | "no_match" | "unavailable";
}

export interface LevelRule {
  level: 1 | 2 | 3;
  /** The level is reached when every factor in at least one of these sets has passed. */
  anyOf: FactorKind[][];
}

export interface VerificationPolicy {
  version: string;
  levels: LevelRule[];
  /** Scope key to the minimum level. A scope that is not listed is refused. */
  scopes: Record<string, AssuranceLevel>;
  /** The keypad fields judged together as one keypad_knowledge factor, for example ["dob"]. */
  keypadFields: string[];
  /** Keypad attempts allowed per call before the line stops judging. */
  maxKeypadAttemptsPerCall: number;
  /** A SIM change or port this recent makes a texted code worthless. */
  simSwapWindowHours: number;
  /** When the carrier could not answer, whether a texted code still counts. Default policy: no. */
  trustTextCodeWithoutCarrierCheck: boolean;
  /**
   * Where a texted code may go: E.164 country calling codes, digits only (`"1"`, `"33"`), or a
   * longer prefix that narrows one (`"1204"`, one area code), matched against the number on file.
   * Absent, no code is texted anywhere, and a `badge.verify` step that uses `text_code` is refused.
   */
  textCodeCountryCodes?: string[];
  /**
   * The class of each scope whose name does not imply one (SCOPE_PREFIX_CLASSES), for example
   * `{ "owner.command": "none" }`. A scope with no class is refused, so a new money scope cannot
   * slip under the floor by its name. A class here can make a scope stricter, never looser.
   */
  scopeClasses?: Record<string, ScopeClass>;
  /** The spoken fields judged together as one spoken_knowledge factor. Without them, spoken answers are never judged. */
  spoken?: SpokenPolicy;
  /**
   * The highest level a call can reach, per caller ID attestation, for example
   * `{ "C": 2, "none": 2, "failed": 1 }`. A cap only lowers a level. Default: no caps, so the
   * attestation is recorded and changes nothing.
   */
  attestationCaps?: Partial<Record<Attestation, AssuranceLevel>>;
  /** The business's time zone (IANA, for example `America/Toronto`), for step-up rules on the time of day. */
  timeZone?: string;
  /** Rules that raise a scope's minimum for one request: a large amount, after hours, a signal the host raised (VER-13). */
  stepUp?: StepUpRule[];
}

/**
 * Raises one scope's minimum level when its condition holds. A rule has exactly one condition.
 * Rules only raise: `validatePolicy` refuses a rule whose level is not above the scope's minimum,
 * so no rule brings a level below the policy's floors.
 */
export interface StepUpRule {
  /** snake_case, unique in the policy. Written to the ledger when the rule applies; its values never are. */
  name: string;
  scope: string;
  level: 1 | 2 | 3;
  /**
   * Currency (lower-case ISO 4217) to a threshold in minor units: the rule holds for an amount over
   * it. A currency not listed, or an amount that is not known, counts as over. Money scopes only.
   */
  amountOverMinor?: Record<string, number>;
  /**
   * `HH:MM` to `HH:MM` in the policy's `timeZone`, from included, to excluded. When `from` is later
   * than `to` the window runs past midnight (`{ from: "18:00", to: "08:00" }` is after hours).
   */
  localTime?: { from: string; to: string };
  /** A signal the host's code raises on the call (`Engine.raiseSignal`). Raised signals are never cleared. */
  signal?: string;
}

/**
 * What a step-up rule is judged on: the amount the request moves (undefined when not known, which
 * counts as over every amount rule; null when no amount is asked yet, which skips amount rules),
 * the time, the call's signals.
 */
export interface StepUpFacts {
  amount?: StepUpAmount | undefined | null;
  at: Date;
  signals: readonly string[];
}

export interface StepUpAmount {
  amountMinor: number;
  currency: string;
}

/** A scope's minimum on one request, and the rules that raised it above the policy's (empty when none did). */
export interface RaisedMinimum {
  level: AssuranceLevel;
  rules: Array<{ name: string; level: 1 | 2 | 3 }>;
}

/** The formats a spoken answer is normalised to (src/verify/spoken.ts). */
export const SPOKEN_FORMATS = ["ca_postal_code", "us_zip_code", "reference"] as const;
export type SpokenFormat = (typeof SPOKEN_FORMATS)[number];

export interface SpokenPolicy {
  /** Field name to its format, for example `{ "postal_code": "ca_postal_code" }`. Never a keypad field too. */
  fields: Record<string, SpokenFormat>;
  /** Spoken attempts allowed per call before the line stops judging, 1 to 5. */
  maxAttemptsPerCall: number;
}

/**
 * The caller ID attestation a call started with (STIR/SHAKEN), as the host's carrier reported it:
 * `A`, `B` or `C` only when the receiving carrier's check of the signature passed, `failed` when it
 * failed, `none` when there was no signature or no result. It speaks to the calling number only,
 * never to who is speaking, so it is never a factor: it can only cap a level (`attestationCaps`).
 */
export const ATTESTATIONS = ["A", "B", "C", "failed", "none"] as const;
export type Attestation = (typeof ATTESTATIONS)[number];

/**
 * What a scope does, which sets its floor. Money movement, contact changes and access are never
 * below level 2, whatever the business sets. `none` is for scopes that move nothing (reading a
 * status, filing a request, an owner's own command); its floor is 0.
 */
export const SCOPE_CLASSES = ["money", "contact", "access", "none"] as const;
export type ScopeClass = (typeof SCOPE_CLASSES)[number];

export const CLASS_FLOORS: Readonly<Record<ScopeClass, AssuranceLevel>> = { money: 2, contact: 2, access: 2, none: 0 };

/** Scope name prefixes and the class their name implies. A name can only make a class stricter. */
export const SCOPE_PREFIX_CLASSES: ReadonlyArray<readonly [prefix: string, cls: ScopeClass]> = [
  ["payment.", "money"],
  ["payout.", "money"],
  ["refund.", "money"],
  ["transfer.", "money"],
  ["charge.", "money"],
  ["contact.", "contact"],
  ["entry.", "access"],
  ["access.", "access"],
  ["status.", "none"],
  ["intake.", "none"],
];

/**
 * Factors that are not something the caller knows. Level 2 and above need more than one of these:
 * a step the caller takes (`CALLER_STEP_FACTORS`), and something they know or photo ID.
 */
export const NON_KNOWLEDGE_FACTORS: readonly string[] = ["text_code", "carrier_identity_match", "photo_id", "callback"];

/** A destination prefix in `textCodeCountryCodes`: digits that start with an assigned country code. */
const COUNTRY_CODE = /^[1-9][0-9]{0,5}$/;

/**
 * The country calling codes ITU-T has assigned to countries and geographic areas (ITU-T
 * Recommendation E.164, "List of ITU-T Recommendation E.164 assigned country codes", the complement
 * ITU publishes with its Operational Bulletin). Spare and withdrawn codes are left out, and so are
 * the codes for global services (800, 808, 870, 878, 881, 882, 883, 888, 979, and the trial code
 * 991), which no number on file for a person's country carries: a texted code is never sent to
 * one. 379, reserved for Vatican City with no numbers issued under it, is left out too. The list
 * is prefix-free, as E.164 requires.
 *
 * Checked 2026-11-19 against Google libphonenumber's country-code map, which tracks ITU-T E.164
 * assignments; re-check when ITU assigns or withdraws a code.
 */
export const E164_COUNTRY_CODES: readonly string[] = [
  "1", "7", "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45",
  "46", "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63",
  "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98", "211", "212",
  "213", "216", "218", "220", "221", "222", "223", "224", "225", "226", "227", "228", "229", "230",
  "231", "232", "233", "234", "235", "236", "237", "238", "239", "240", "241", "242", "243", "244",
  "245", "246", "247", "248", "249", "250", "251", "252", "253", "254", "255", "256", "257", "258",
  "260", "261", "262", "263", "264", "265", "266", "267", "268", "269", "290", "291", "297", "298",
  "299", "350", "351", "352", "353", "354", "355", "356", "357", "358", "359", "370", "371", "372",
  "373", "374", "375", "376", "377", "378", "380", "381", "382", "383", "385", "386", "387",
  "389", "420", "421", "423", "500", "501", "502", "503", "504", "505", "506", "507", "508", "509",
  "590", "591", "592", "593", "594", "595", "596", "597", "598", "599", "670", "672", "673", "674",
  "675", "676", "677", "678", "679", "680", "681", "682", "683", "685", "686", "687", "688", "689",
  "690", "691", "692", "850", "852", "853", "855", "856", "880", "886", "960", "961", "962", "963",
  "964", "965", "966", "967", "968", "970", "971", "972", "973", "974", "975", "976", "977", "992",
  "993", "994", "995", "996", "998",
];

/** Whether a destination prefix starts with an assigned country code: "44" and "4420" do, "4" and "42" do not. */
export function isAssignedCountryPrefix(prefix: string): boolean {
  return COUNTRY_CODE.test(prefix) && E164_COUNTRY_CODES.some((code) => prefix.startsWith(code));
}

/** The policy's limit on keypad attempts per call, like the PIN's. */
export const MAX_KEYPAD_ATTEMPTS = 5;

/** A conservative starting policy. Contact and payout changes need the photo ID tier. */
export function defaultVerificationPolicy(): VerificationPolicy {
  return {
    version: "default-2",
    levels: [
      { level: 1, anyOf: [["keypad_knowledge"]] },
      {
        level: 2,
        anyOf: [
          ["keypad_knowledge", "text_code"],
          ["pin", "text_code"],
        ],
      },
      { level: 3, anyOf: [["keypad_knowledge", "photo_id"]] },
    ],
    scopes: {
      "status.read": 1,
      "intake.file": 1,
      "payment.request": 2,
      "contact.update": 3,
      "payout.update": 3,
    },
    keypadFields: ["dob"],
    maxKeypadAttemptsPerCall: 2,
    simSwapWindowHours: 72,
    trustTextCodeWithoutCarrierCheck: false,
  };
}

/**
 * Every problem with a policy, as sentences, in one pass: a malformed part is reported and the
 * rest is still checked. An empty list means the policy can be used. `knownFactors` is every
 * factor kind the installed modules provide; `declaredClasses` the scope classes their manifests
 * declare.
 */
export function validatePolicy(
  policy: unknown,
  knownFactors: readonly string[] = FACTOR_KINDS,
  declaredClasses: Readonly<Record<string, ScopeClass>> = {},
): StructuredProblem[] {
  if (typeof policy !== "object" || policy === null || Array.isArray(policy)) return [problem("policy.shape", "must be an object")];
  const p = policy as Record<string, unknown>;
  const errors: StructuredProblem[] = [];
  if (typeof p.version !== "string" || p.version === "") errors.push(problem("policy.version", "version must be a non-empty string"));
  if (!Array.isArray(p.levels)) errors.push(problem("policy.levels_shape", "levels must be a list of { level, anyOf: [[factor, ...], ...] }"));
  const seen = new Set<unknown>();
  for (const [index, rule] of (Array.isArray(p.levels) ? p.levels : []).entries()) {
    const r = (typeof rule === "object" && rule !== null ? rule : {}) as Record<string, unknown>;
    // Dense lists only: `every` skips a hole, which would then be read as a factor set.
    const sets = isDenseArray(r.anyOf) && r.anyOf.every(isStringArray) ? (r.anyOf as string[][]) : null;
    if (typeof r.level !== "number" || sets === null) {
      errors.push(problem("policy.level_shape", `levels[${index}] must be { level, anyOf: [[factor, ...], ...] }`, { index }));
      continue;
    }
    if (![1, 2, 3].includes(r.level)) errors.push(problem("policy.level_not_123", `level ${r.level} is not 1, 2 or 3`, { level: r.level }));
    if (seen.has(r.level)) errors.push(problem("policy.level_duplicate", `level ${r.level} is defined twice`, { level: r.level }));
    seen.add(r.level);
    if (sets.length === 0) errors.push(problem("policy.level_sets_empty", `level ${r.level} has no factor sets`, { level: r.level }));
    for (const set of sets) errors.push(...checkFactorSet(r.level, set, knownFactors, p.spoken !== undefined));
  }
  const classes = p.scopeClasses;
  const classesOk = classes === undefined || (typeof classes === "object" && classes !== null && !Array.isArray(classes));
  if (!classesOk) errors.push(problem("policy.scope_classes_shape", "scopeClasses must map scope names to money, contact, access or none"));
  const policyClasses = (classesOk ? (classes ?? {}) : {}) as Record<string, unknown>;
  for (const [scope, cls] of Object.entries(policyClasses)) {
    if (!(SCOPE_CLASSES as readonly unknown[]).includes(cls)) errors.push(problem("policy.scope_class", `scopeClasses.${scope} must be money, contact, access or none`, { scope }));
  }
  if (typeof p.scopes !== "object" || p.scopes === null || Array.isArray(p.scopes)) {
    errors.push(problem("policy.scopes_shape", "scopes must map scope names to levels"));
  } else {
    for (const [scope, level] of Object.entries(p.scopes)) {
      if (!([0, 1, 2, 3] as unknown[]).includes(level)) {
        // Never coerce the value: an object with no usable toString would throw.
        errors.push(
          problem(
            "policy.scope_level",
            `scope ${scope} has level ${typeof level === "number" ? level : `of type ${level === null ? "null" : typeof level}`}, not 0 to 3`,
            { scope, ...(typeof level === "number" ? { level } : { type: level === null ? "null" : typeof level }) },
          ),
        );
      }
      const cls = scopeClass(scope, policyClasses, declaredClasses);
      if (cls === null) {
        errors.push(problem("policy.scope_class_missing", `scope ${scope} has no class: name it in scopeClasses (money, contact, access or none)`, { scope }));
        continue;
      }
      const floor = CLASS_FLOORS[cls];
      if (typeof level === "number" && level < floor) errors.push(problem("policy.scope_floor", `scope ${scope} is ${cls}, and below its floor of level ${floor}`, { scope, cls, floor }));
    }
  }
  if (!isStringArray(p.keypadFields)) {
    errors.push(problem("policy.keypad_fields_shape", "keypadFields must be a list of field names"));
  } else {
    if (p.keypadFields.length === 0) errors.push(problem("policy.keypad_fields_empty", "keypadFields is empty"));
    if (new Set(p.keypadFields).size !== p.keypadFields.length) errors.push(problem("policy.keypad_fields_duplicates", "keypadFields has duplicates"));
  }
  const attempts = p.maxKeypadAttemptsPerCall;
  if (!Number.isInteger(attempts) || (attempts as number) < 1 || (attempts as number) > MAX_KEYPAD_ATTEMPTS) {
    errors.push(problem("policy.keypad_attempts", `maxKeypadAttemptsPerCall must be an integer from 1 to ${MAX_KEYPAD_ATTEMPTS}`, { max: MAX_KEYPAD_ATTEMPTS }));
  }
  if (p.spoken !== undefined) errors.push(...spokenErrors(p.spoken, Array.isArray(p.keypadFields) ? p.keypadFields : []));
  if (typeof p.simSwapWindowHours !== "number" || !(p.simSwapWindowHours > 0)) errors.push(problem("policy.sim_swap_window", "simSwapWindowHours must be a positive number"));
  if (typeof p.trustTextCodeWithoutCarrierCheck !== "boolean") errors.push(problem("policy.trust_text_code", "trustTextCodeWithoutCarrierCheck must be true or false"));
  const countries = p.textCodeCountryCodes;
  if (countries !== undefined) {
    if (!isStringArray(countries) || countries.length === 0 || !countries.every((c) => isAssignedCountryPrefix(c))) {
      errors.push(problem("policy.text_code_countries", "textCodeCountryCodes must list assigned E.164 country calling codes (or longer prefixes of one), 1 to 6 digits without the +"));
    } else if (new Set(countries).size !== countries.length) {
      errors.push(problem("policy.text_code_countries_duplicates", "textCodeCountryCodes has duplicates"));
    }
  }
  errors.push(...attestationCapErrors(p.attestationCaps));
  errors.push(...checkStepUp(p, isObject(p.scopeClasses) ? p.scopeClasses : {}, declaredClasses));
  return errors;
}

function attestationCapErrors(caps: unknown): StructuredProblem[] {
  if (caps === undefined) return [];
  if (typeof caps !== "object" || caps === null || Array.isArray(caps)) return [problem("policy.attestation_caps_shape", "attestationCaps must map A, B, C, failed or none to a level from 0 to 3")];
  const errors: StructuredProblem[] = [];
  for (const [attestation, cap] of Object.entries(caps)) {
    if (!(ATTESTATIONS as readonly string[]).includes(attestation)) errors.push(problem("policy.attestation_cap_name", `attestationCaps.${attestation} is not an attestation (A, B, C, failed or none)`, { attestation }));
    if (!([0, 1, 2, 3] as unknown[]).includes(cap)) errors.push(problem("policy.attestation_cap_level", `attestationCaps.${attestation} must be a level from 0 to 3`, { attestation }));
  }
  return errors;
}

/** The spoken fields, each with a known format and none a keypad field too, and the attempt limit. */
function spokenErrors(spoken: unknown, keypadFields: readonly unknown[]): StructuredProblem[] {
  if (!isObject(spoken)) return [problem("policy.spoken_shape", "spoken must be { fields, maxAttemptsPerCall }")];
  const errors = unknownKeys(spoken, ["fields", "maxAttemptsPerCall"]).map((k) => problem("policy.spoken_unknown_setting", `spoken.${k} is not a spoken setting`, { key: k }));
  const formats = SPOKEN_FORMATS.join(", ");
  if (!isObject(spoken.fields) || Object.keys(spoken.fields).length === 0) {
    errors.push(problem("policy.spoken_fields_shape", `spoken.fields must map at least one field name to a format (${formats})`));
  } else {
    for (const [field, format] of Object.entries(spoken.fields)) {
      if (!(SPOKEN_FORMATS as readonly unknown[]).includes(format)) errors.push(problem("policy.spoken_field_format", `spoken.fields.${field} must be one of ${formats}`, { field }));
      if (keypadFields.includes(field)) errors.push(problem("policy.spoken_field_keypad", `spoken.fields.${field} is also a keypad field`, { field }));
    }
  }
  if (!isIntegerIn(spoken.maxAttemptsPerCall, 1, 5)) errors.push(problem("policy.spoken_attempts", "spoken.maxAttemptsPerCall must be an integer from 1 to 5"));
  return errors;
}

function checkFactorSet(level: number, set: string[], knownFactors: readonly string[], hasSpoken: boolean): StructuredProblem[] {
  const errors: StructuredProblem[] = [];
  const label = `level ${level} set [${set.join(", ")}]`;
  const at = { level, factors: set.join(", ") };
  if (set.length === 0) return [problem("policy.factor_set_empty", `level ${level} has an empty factor set`, { level })];
  for (const kind of set) {
    if (!knownFactors.includes(kind)) errors.push(problem("policy.factor_set_unknown", `${label}: unknown factor ${kind}`, { ...at, factor: kind }));
  }
  if (new Set(set).size !== set.length) errors.push(problem("policy.factor_set_duplicate", `${label}: a factor is repeated`, at));
  if (level >= 2 && new Set(set).size < 2) errors.push(problem("policy.factor_set_two", `${label}: level 2 and above need two different factors`, at));
  const onlyPossession = set.every((kind) => NUMBER_POSSESSION_FACTORS.includes(kind));
  const missing = level >= 2 ? missingForLevelTwo(set) : null;
  if (missing === "caller_step") {
    const accepted = CALLER_STEP_FACTORS.join(", ");
    if (set.some((kind) => NON_KNOWLEDGE_FACTORS.includes(kind))) {
      errors.push(problem("policy.factor_set_caller_step", `${label}: a carrier match does not replace a step the caller takes, so add one of ${accepted}`, { ...at, accepted }));
    } else {
      errors.push(problem("policy.factor_set_non_knowledge", `${label}: level 2 and above need a factor that is not something the caller knows (${accepted})`, at));
    }
  }
  if (missing === "knowledge_or_photo_id" && !onlyPossession) {
    const accepted = [...knownFactors.filter((kind) => !NON_KNOWLEDGE_FACTORS.includes(kind)), "photo_id"].join(", ");
    errors.push(problem("policy.factor_set_knowledge_or_photo_id", `${label}: these are all about the number on file, so add something the caller knows or photo ID (${accepted})`, { ...at, accepted }));
  }
  if (onlyPossession) {
    errors.push(problem("policy.factor_set_number_possession", `${label}: possession of the number on file (${NUMBER_POSSESSION_FACTORS.join(", ")}) is never a factor on its own`, at));
  }
  // A spoken answer counts on its own only at level 1: above it, the rules before this one need a
  // second factor, and one that is not something the caller knows.
  if (set.includes("spoken_knowledge") && !hasSpoken) errors.push(problem("policy.factor_set_needs_spoken", `${label}: spoken_knowledge needs the policy's spoken fields`, at));
  if (level === 3 && !set.includes("photo_id")) errors.push(problem("policy.factor_set_photo_id", `${label}: level 3 needs photo_id`, at));
  return errors;
}

const STRICTNESS: Readonly<Record<ScopeClass, number>> = { none: 0, access: 1, contact: 2, money: 3 };

/**
 * A scope's class: the strictest of what its name implies, what a module's manifest declares and
 * what the policy says. Null when none of them says anything.
 */
export function scopeClass(
  scope: string,
  policyClasses: Readonly<Record<string, unknown>> = {},
  declaredClasses: Readonly<Record<string, ScopeClass>> = {},
): ScopeClass | null {
  const found: ScopeClass[] = [];
  for (const [prefix, cls] of SCOPE_PREFIX_CLASSES) if (scope.startsWith(prefix)) found.push(cls);
  if (Object.hasOwn(declaredClasses, scope)) found.push(declaredClasses[scope]!);
  const own = Object.hasOwn(policyClasses, scope) ? policyClasses[scope] : undefined;
  if ((SCOPE_CLASSES as readonly unknown[]).includes(own)) found.push(own as ScopeClass);
  if (found.length === 0) return null;
  return found.reduce((a, b) => (STRICTNESS[b] > STRICTNESS[a] ? b : a));
}

const RULE_NAME = /^[a-z][a-z0-9_]{0,63}$/;
const CLOCK_TIME = /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/;
const CURRENCY = /^[a-z]{3}$/;
const RULE_FIELDS = ["name", "scope", "level", "amountOverMinor", "localTime", "signal"];
const CONDITIONS = ["amountOverMinor", "localTime", "signal"];

/** Every problem with the time zone and the step-up rules. A rule only ever raises its scope's minimum. */
function checkStepUp(p: Record<string, unknown>, policyClasses: Readonly<Record<string, unknown>>, declaredClasses: Readonly<Record<string, ScopeClass>>): StructuredProblem[] {
  const errors: StructuredProblem[] = [];
  if (p.timeZone !== undefined && !isTimeZone(p.timeZone)) errors.push(problem("policy.time_zone", "timeZone must be an IANA time zone, for example America/Toronto"));
  if (p.stepUp === undefined) return errors;
  if (!isDenseArray(p.stepUp)) return [...errors, problem("policy.step_up_shape", "stepUp must be a list of rules")];
  const scopes = isObject(p.scopes) ? p.scopes : {};
  const names = new Set<unknown>();
  p.stepUp.forEach((rule, index) => {
    const at = `stepUp[${index}]`;
    if (!isObject(rule)) {
      errors.push(problem("policy.step_up_rule_shape", `${at} must be { name, scope, level } and one of amountOverMinor, localTime or signal`, { index }));
      return;
    }
    const named = typeof rule.name === "string" && RULE_NAME.test(rule.name);
    const label = named ? `stepUp ${rule.name as string}` : at;
    const ruleAt = { rule: named ? (rule.name as string) : index };
    if (!named) errors.push(problem("policy.step_up_rule_name", `${at}: name must be 1 to 64 of a-z, 0-9 and _, starting with a letter`, { index }));
    else if (names.has(rule.name)) errors.push(problem("policy.step_up_rule_duplicate", `${label} is defined twice`, ruleAt));
    names.add(rule.name);
    for (const key of unknownKeys(rule, RULE_FIELDS)) errors.push(problem("policy.step_up_rule_field", `${label}: ${key} is not a step-up rule field`, { ...ruleAt, key }));
    const scope = typeof rule.scope === "string" && Object.hasOwn(scopes, rule.scope) ? rule.scope : null;
    if (scope === null) errors.push(problem("policy.step_up_rule_scope", `${label}: scope must be a scope the policy lists`, ruleAt));
    const base = scope === null ? undefined : scopes[scope];
    if (!isIntegerIn(rule.level, 1, 3)) errors.push(problem("policy.step_up_rule_level", `${label}: level must be 1, 2 or 3`, ruleAt));
    else if (typeof base === "number" && rule.level <= base) errors.push(problem("policy.step_up_rule_raises", `${label}: level ${rule.level} does not raise ${scope} above its minimum of ${base}; a rule only raises`, { ...ruleAt, level: rule.level, scope: scope!, minimum: base }));
    if (CONDITIONS.filter((key) => rule[key] !== undefined).length !== 1) errors.push(problem("policy.step_up_rule_condition", `${label}: needs exactly one of amountOverMinor, localTime or signal`, ruleAt));
    if (rule.amountOverMinor !== undefined) {
      const limits = rule.amountOverMinor;
      if (!isObject(limits) || Object.keys(limits).length === 0 || !Object.entries(limits).every(([c, v]) => CURRENCY.test(c) && Number.isSafeInteger(v) && (v as number) >= 0)) {
        errors.push(problem("policy.step_up_rule_amounts", `${label}: amountOverMinor must map lower-case currency codes to whole amounts in minor units`, ruleAt));
      }
      if (scope !== null && scopeClass(scope, policyClasses, declaredClasses) !== "money") errors.push(problem("policy.step_up_rule_money_scope", `${label}: an amount rule applies only to a money scope`, ruleAt));
    }
    if (rule.localTime !== undefined) {
      const window = rule.localTime;
      if (!isObject(window) || unknownKeys(window, ["from", "to"]).length > 0 || !isClockTime(window.from) || !isClockTime(window.to) || window.from === window.to) {
        errors.push(problem("policy.step_up_rule_local_time", `${label}: localTime must be { from: "HH:MM", to: "HH:MM" }, two different times`, ruleAt));
      }
      if (p.timeZone === undefined) errors.push(problem("policy.step_up_rule_needs_time_zone", `${label}: a localTime rule needs the policy's timeZone`, ruleAt));
    }
    if (rule.signal !== undefined && !(typeof rule.signal === "string" && RULE_NAME.test(rule.signal))) {
      errors.push(problem("policy.step_up_rule_signal", `${label}: signal must be 1 to 64 of a-z, 0-9 and _, starting with a letter`, ruleAt));
    }
  });
  return errors;
}

function isClockTime(value: unknown): boolean {
  return typeof value === "string" && CLOCK_TIME.test(value);
}

function isTimeZone(value: unknown): boolean {
  if (typeof value !== "string") return false;
  try {
    return new Intl.DateTimeFormat("en-GB", { timeZone: value }).resolvedOptions().timeZone !== "";
  } catch {
    return false;
  }
}

/**
 * A scope's minimum for one request: the policy's, raised by every step-up rule on the scope whose
 * condition holds. Never lower than the policy's minimum, so never below a floor. The scope must
 * be one the policy lists.
 */
export function raiseMinimum(policy: VerificationPolicy, scope: string, facts: StepUpFacts): RaisedMinimum {
  const rules = (policy.stepUp ?? []).filter((rule) => rule.scope === scope && ruleHolds(policy, rule, facts)).map((rule) => ({ name: rule.name, level: rule.level }));
  return { level: rules.reduce<AssuranceLevel>((max, rule) => (rule.level > max ? rule.level : max), policy.scopes[scope]!), rules };
}

function ruleHolds(policy: VerificationPolicy, rule: StepUpRule, facts: StepUpFacts): boolean {
  if (rule.amountOverMinor !== undefined) return facts.amount !== null && amountOver(rule.amountOverMinor, facts.amount);
  if (rule.localTime !== undefined) return withinLocalTime(rule.localTime, policy.timeZone!, facts.at);
  return facts.signals.includes(rule.signal!);
}

/**
 * Whether an amount is over a rule's threshold. A currency the rule does not list, or an amount not
 * known, counts as over, and so does anything a host passes that is not `{ amountMinor, currency }`
 * with a number and a string.
 */
export function amountOver(limits: Readonly<Record<string, number>>, amount: StepUpAmount | undefined): boolean {
  if (!isObject(amount)) return true;
  // Read once: the amount and currency type-checked are the ones compared with the limit.
  const { amountMinor, currency } = amount;
  if (typeof amountMinor !== "number" || typeof currency !== "string" || !Object.hasOwn(limits, currency)) return true;
  return !(amountMinor <= limits[currency]!);
}

/** Whether an instant falls in a daily window of local times, `from` included, `to` excluded, wrapping past midnight. */
export function withinLocalTime(window: { from: string; to: string }, timeZone: string, at: Date): boolean {
  const local = new Intl.DateTimeFormat("en-GB", { timeZone, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(at);
  return window.from < window.to ? window.from <= local && local < window.to : local >= window.from || local < window.to;
}

/** The amount a flow step moves, when it names one (`amountMinor` and `currency`); an `amountRef` step's is not known yet. */
export function stepAmount(step: Readonly<Record<string, unknown>> | null): StepUpAmount | undefined {
  return step !== null && typeof step.amountMinor === "number" && typeof step.currency === "string" ? { amountMinor: step.amountMinor, currency: step.currency } : undefined;
}

/** The floor for a scope key by its name alone: the class its prefix implies, or 0. */
export function scopeFloor(scope: string): AssuranceLevel {
  const cls = scopeClass(scope);
  return cls === null ? 0 : CLASS_FLOORS[cls];
}

/**
 * Whether possession of the number on file (a texted code, a callback) can be trusted, given what
 * the carrier said about that number: not after a SIM change or a port inside the window, and not
 * without an answer unless the policy says so. An answer that did not cover SIM changes never
 * trusts one, whatever the policy says about having no answer at all; checked with `!== true`, so
 * an adapter that leaves the field out fails closed.
 */
export function textCodeTrusted(policy: VerificationPolicy, report: CarrierSignalReport | null): boolean {
  if (report === null || !report.checked) return policy.trustTextCodeWithoutCarrierCheck;
  if (report.simSwapChecked !== true) return false;
  const recent = (hours: number | null) => hours !== null && hours <= policy.simSwapWindowHours;
  return !recent(report.lastSimSwapHoursAgo) && !recent(report.lastPortHoursAgo);
}

export interface AssuranceResult {
  level: AssuranceLevel;
  /** The passed factor kinds that counted, sorted. */
  counted: FactorKind[];
  /** Passed factors that did not count, and why. */
  discounted: Array<{ kind: FactorKind; reason: "carrier_signal" }>;
}

/**
 * The level a set of recorded factors reaches under a policy. A set without a step the caller
 * takes, or with nothing beyond the number on file, never reaches level 2 or above, also under a
 * policy nobody validated.
 */
export function evaluateAssurance(
  policy: VerificationPolicy,
  factors: readonly FactorResult[],
  carrier: CarrierSignalReport | null,
): AssuranceResult {
  const passed = new Set(factors.filter((f) => f.passed).map((f) => f.kind));
  const discounted: AssuranceResult["discounted"] = [];
  const trusted = textCodeTrusted(policy, carrier);
  for (const kind of NUMBER_POSSESSION_FACTORS) {
    if (passed.has(kind) && !trusted) {
      passed.delete(kind);
      discounted.push({ kind, reason: "carrier_signal" });
    }
  }
  let level: AssuranceLevel = 0;
  for (const rule of withoutRefusedSets(policy).levels) {
    if (rule.level > level && rule.anyOf.some((set) => set.every((kind) => passed.has(kind)))) level = rule.level;
  }
  return { level, counted: [...passed].sort(), discounted };
}

/**
 * A level under the policy's cap for the call's attestation: the lower of the two. A cap never
 * raises a level, and with no cap for the attestation the level is unchanged.
 */
export function capLevel(policy: VerificationPolicy, level: AssuranceLevel, attestation: Attestation): AssuranceLevel {
  const cap = policy.attestationCaps?.[attestation];
  return cap !== undefined && cap < level ? cap : level;
}

/**
 * A call's level under its attestation's cap. A call stored before VER-10 has no attestation and
 * reads as none; a callback leg the engine dialled (`attestationExempt`) is never capped.
 */
export function capCallLevel(policy: VerificationPolicy, level: AssuranceLevel, call: { attestation?: Attestation; attestationExempt?: true }): AssuranceLevel {
  return call.attestationExempt === true ? level : capLevel(policy, level, call.attestation ?? "none");
}

/** The scopes a level unlocks, sorted. Scopes at level 0 need no verification and are included. */
export function scopesForLevel(policy: VerificationPolicy, level: AssuranceLevel): string[] {
  return Object.entries(policy.scopes)
    .filter(([, min]) => min <= level)
    .map(([scope]) => scope)
    .sort();
}
