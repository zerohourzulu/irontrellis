import { readonlyMap, readonlySet } from "./readonly-collections.js";
// ---------------------------------------------------------------- events
/** Frozen at runtime as well as in its type (KNOWN-ISSUES r2.2 59): the list cannot be changed by a caller. */
export const EVENT_TYPES = Object.freeze([
    "DEPLOYMENT_INITIALIZED",
    "PRINCIPAL_CREATED",
    "AGENT_CREATED",
    "ROLE_CREATED",
    "SUCCESSION_RULE_DECLARED",
    "AGENT_APPOINTED",
    "AGENT_UNAPPOINTED",
    "ROLE_TRANSFERRED",
    "RUNTIME_SESSION_ADMITTED",
    "CONTROL_EPOCH_ADVANCED",
    "AUTHORITY_GRANTED",
    "AUTHORITY_REVOKED",
    "TRANSACTION_INTENT_DECLARED",
    "TRANSACTION_INTENT_ADMITTED",
    "TRANSACTION_INTENT_CONSUMED",
    "TRANSACTION_OUTCOME_RECORDED",
    "RECEIPT_RECORDED",
    "OBLIGATION_CREATED",
    "OBLIGATION_PERFORMANCE_ASSIGNED",
    "OBLIGATION_STATUS_RECORDED",
    "AGENT_TERMINATED",
    "OUTCOME_OBSERVATION_RECORDED",
    "ATTEMPT_DUTY_CREATED",
    "ATTEMPT_DUTY_ASSIGNED",
    "ATTEMPT_DUTY_REVIEW_CLOSED",
    /** Format 1 only. */
    "ANCHOR_RECORDED",
    /** Format 1 only: opens a new owner key epoch (a new key set, or the same set with a next-key commitment). */
    "OWNER_KEYS_ROTATED",
    /** Format 1 only: binds remote witnesses to the history, with the policy minimum they are checked under. */
    "WITNESSES_BOUND",
    /** Format 1 only: unbinds remote witnesses (optionally recording an accepted loss), with the policy minimum after it. */
    "WITNESSES_UNBOUND",
    // Format 2 only (SPEC §5; the index is the projection type code of §12). 29–31 are ported from Continuity preview.10.2 (§13).
    "ATTEMPT_DUTY_POLICY_ACTIVATED",
    "ATTEMPT_DUTY_DISPOSITION_RECORDED",
    "ATTEMPT_DUTY_CONTEST_RECORDED",
    "BUDGET_DECLARED",
    "BUDGET_UPDATED",
    "BUDGET_CLOSED",
    "STATE_CHECKPOINT",
    "COUNTERPARTY_REGISTERED",
    "COUNTERPARTY_RETIRED",
    "REQUEST_REFUSED",
    "EFFECT_RECORDED",
    "COUNTERPARTY_RECEIPT_RECORDED",
    // A-71 (post-E5): projection type code 42; code 41 is unassigned (`EVENT_TYPE_CODES`).
    "RECONCILIATION_OBSERVED",
    // Format-2.2 histories only: projection type code 43; signed counts of refusals A-23 did not record one by one.
    "REFUSALS_RATE_LIMITED",
    // Projection type code 44; the owner-signed, one-way upgrade to a later version set (2.2, or 2.3 from 1.0.0-rc.3).
    "HISTORY_VERSION_UPGRADED",
    // Format-2.3 histories only: projection type code 45; an operator's owner-signed disposition of an override (4ge/4gf).
    "OVERRIDE_DISPOSITION_RECORDED",
    "ADMISSION_LAPSE_RECORDED",
    // Version set 2.4 (design 02): projection type code 47, an owner-recorded storage recovery generation of a gateway's
    // attempt storage; code 48, the owner's signed retention policy for recorded-call files (inert until packing exists).
    "STORAGE_GENERATION_ADVANCED",
    "RECORD_RETENTION_POLICY_SET",
    // Format-2.4 relay events, projection codes 49–52.
    "RELAY_POLICY_SET", "RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "RELAY_COMPENSATION_RECORDED",
]);
/** SPEC §5 / §12.1: the projection type code of every type — its index in `EVENT_TYPES`, except that code 41 is unassigned and `RECONCILIATION_OBSERVED` is 42 (A-71.0). */
export const EVENT_TYPE_CODES = readonlyMap(EVENT_TYPES.map((type, index) => [type, index < 41 ? index : index + 1]));
/** Control events: in format 1 they must carry `data.controlAuthorization` signed by an owner key. */
export const CONTROL_EVENT_TYPES = readonlySet([
    "PRINCIPAL_CREATED",
    "AGENT_CREATED",
    "ROLE_CREATED",
    "SUCCESSION_RULE_DECLARED",
    "AGENT_APPOINTED",
    "AGENT_UNAPPOINTED",
    "ROLE_TRANSFERRED",
    "RUNTIME_SESSION_ADMITTED",
    "CONTROL_EPOCH_ADVANCED",
    "AUTHORITY_GRANTED",
    "AUTHORITY_REVOKED",
    "AGENT_TERMINATED",
    "ANCHOR_RECORDED",
    "OWNER_KEYS_ROTATED",
    "WITNESSES_BOUND",
    "WITNESSES_UNBOUND",
    // Format 2 (SPEC §5): budgets, checkpoints and counterparty registrations are owner-signed too.
    "BUDGET_DECLARED",
    "BUDGET_UPDATED",
    "BUDGET_CLOSED",
    "STATE_CHECKPOINT",
    "COUNTERPARTY_REGISTERED",
    "COUNTERPARTY_RETIRED",
    // The one-way version-set upgrade is owner-signed under the policy in force (M_eff follows `threshold`).
    "HISTORY_VERSION_UPGRADED",
    // Version set 2.3: an override's disposition is owner-signed like any control event (◆).
    "OVERRIDE_DISPOSITION_RECORDED",
    "ADMISSION_LAPSE_RECORDED",
    // Version set 2.4: storage recovery generations and the retention policy are owner-signed control events (◆).
    "STORAGE_GENERATION_ADVANCED",
    "RECORD_RETENTION_POLICY_SET", "RELAY_POLICY_SET",
]);
/**
 * The power-reducing types of the G1 header (A-22.3, A-24.1): written at `max(now, head.canonicalTime)` by the owner API
 * (reported as CLOCK_BEHIND_HEAD), and never refused by MAX_UNWITNESSED.
 */
export const POWER_REDUCING_TYPES = readonlySet([
    "AUTHORITY_REVOKED", "CONTROL_EPOCH_ADVANCED", "AGENT_TERMINATED", "AGENT_UNAPPOINTED", "BUDGET_UPDATED", "BUDGET_CLOSED", "COUNTERPARTY_RETIRED", "WITNESSES_UNBOUND",
]);
/**
 * A-24.1 as amended by A-176.2: the witness option `MAX_UNWITNESSED` never refuses a power-reducing control event or a
 * `STATE_CHECKPOINT` (the L12 route of A-119.2 stays open under lapse). `POWER_REDUCING_TYPES` stays the A-22.3 set.
 */
export const MAX_UNWITNESSED_EXEMPT_TYPES = readonlySet([...POWER_REDUCING_TYPES, "STATE_CHECKPOINT"]);
/** Session-signed event types (SPEC §6.2, ◇): `TRANSACTION_INTENT_DECLARED` only in format 2 (format 1 declarations are unsigned). */
export const SESSION_SIGNED_EVENT_TYPES = readonlySet([
    "TRANSACTION_INTENT_DECLARED", "TRANSACTION_INTENT_ADMITTED", "REQUEST_REFUSED", "EFFECT_RECORDED", "COUNTERPARTY_RECEIPT_RECORDED",
    // A-51 / A-51.6: format-2 types 14–16 are ◇ session-signed; their projection rows set flag bit 1 per type (native and migrated histories alike).
    "TRANSACTION_INTENT_CONSUMED", "TRANSACTION_OUTCOME_RECORDED", "RECEIPT_RECORDED",
    // A-71.5: type 42 is ◇ (flag bit 1).
    "RECONCILIATION_OBSERVED",
    // Type 43 is ◇, signed by the counting actor's runtime session (or the hook's connector session).
    "REFUSALS_RATE_LIMITED",
    "RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "RELAY_COMPENSATION_RECORDED",
]);
/** Event types a legacy (`continuity-event/0.2`) history may not carry (`UNSUPPORTED_EVENT_TYPE`). */
export const TRELLIS_ONLY_EVENT_TYPES = readonlySet(["ANCHOR_RECORDED", "OWNER_KEYS_ROTATED", "WITNESSES_BOUND", "WITNESSES_UNBOUND"]);
/** Event types only a format-2 history may carry (SPEC §5: types 29–40 and 42; `UNSUPPORTED_EVENT_TYPE` in legacy and format-1 histories). */
export const FORMAT2_ONLY_EVENT_TYPES = readonlySet(EVENT_TYPES.slice(29));
/** Events that the capacity policy always admits, even when a history is full. */
export const ALWAYS_ADMITTED_EVENT_TYPES = readonlySet([
    "AUTHORITY_REVOKED",
    "AGENT_TERMINATED",
    "AGENT_UNAPPOINTED",
    "CONTROL_EPOCH_ADVANCED",
    "ROLE_TRANSFERRED",
    "OBLIGATION_STATUS_RECORDED",
    "OBLIGATION_PERFORMANCE_ASSIGNED",
    "TRANSACTION_INTENT_CONSUMED",
    "TRANSACTION_OUTCOME_RECORDED",
    "ADMISSION_LAPSE_RECORDED",
    "RECEIPT_RECORDED",
    "OUTCOME_OBSERVATION_RECORDED",
    "ATTEMPT_DUTY_REVIEW_CLOSED",
    "ANCHOR_RECORDED",
    /** A key compromise response (or the commitment that makes one possible) must never be blocked by a full history. */
    "OWNER_KEYS_ROTATED",
    /** Nor a change of the remote witnesses that guard the history. */
    "WITNESSES_BOUND",
    "WITNESSES_UNBOUND",
    /** Format 2 (SPEC §5.2): control events are never refused by a declared capacity. */
    "BUDGET_DECLARED",
    "BUDGET_UPDATED",
    "BUDGET_CLOSED",
    "STATE_CHECKPOINT",
    "COUNTERPARTY_REGISTERED",
    "COUNTERPARTY_RETIRED",
]);
//# sourceMappingURL=types.js.map