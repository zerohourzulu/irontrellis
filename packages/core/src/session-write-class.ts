// SESSION-WITNESS-GATE (Astra-Sec 20261109T200931Z, option 2): the explicit classification of writes made WITHOUT the
// owner key (runtime session and other non-owner-keyed writers). While a remote witness's sticky head refusal fails the
// two-gate test (QUORUM-REFUSAL), such a write that creates authority or can begin a new external effect is refused,
// exactly as an owner-keyed consequential write is; a write that records what already happened (or reduces power) always
// goes through, so no evidence of a dispatched call is lost.
//
// The table is deliberately NOT the owner's exemption set (MAX_UNWITNESSED_EXEMPT_TYPES): several evidence events are not
// power-reducing types yet must stay appendable, and (Astra-Sec 20261109T205550Z) several legacy "power-reducing" types can
// expand power by their effect, so they initiate here. Type-only by her ruling: no event- or state-aware classifier.
// It is a Record over every EventType, so a new type does not compile until it is classified here, and the runtime check fails closed for anything not marked RECORDS (an unknown type, or a batch
// whose types were not given).
import type { EventType, HistoryHead, ReplayState } from "./types.ts";
import { IronTrellisError, requireCondition } from "./input.ts";

/** Relay-only prefix fence, also used after a definite conflicting append. */
export function assertSessionWritePrefix(state: ReplayState, expected: HistoryHead): void {
  if (state.head.position < expected.position || state.eventHistoryHashes[expected.position] !== expected.hash) {
    throw new IronTrellisError("ROLLBACK_DETECTED", false, "the history no longer contains the prefix this relay write signed", {
      reason: "SIGNED_PREFIX_CHANGED",
      expectedHead: { hash: expected.hash, position: expected.position },
      observedHead: { hash: state.head.hash, position: state.head.position },
    });
  }
}

/** A changed append-only head is retryable; a lost signed prefix is not.
 * The optional fence is internal and selected only by relay row writers. */
export function assertSessionWriteUnchanged(state: ReplayState, expected: HistoryHead, requireSignedPrefix = false): void {
  if (requireSignedPrefix) assertSessionWritePrefix(state, expected);
  requireCondition(state.head.hash === expected.hash && state.head.position === expected.position &&
    state.head.canonicalTime === expected.canonicalTime, "HISTORY_CONFLICT");
}

/** INITIATES: creates authority or can begin a new external effect (refused under a failing witness head refusal). RECORDS: never refused by it. */
export type NonOwnerWriteClass = "INITIATES" | "RECORDS";

export const NON_OWNER_WRITE_CLASS: Readonly<Record<EventType, NonOwnerWriteClass>> = Object.freeze({
  // The execution boundaries: a new intent and its admission (Astra-Sec: gate intent declaration and admission).
  TRANSACTION_INTENT_DECLARED: "INITIATES",
  TRANSACTION_INTENT_ADMITTED: "INITIATES",
  // Records of a call that may already have been dispatched, and evidence: never refused.
  TRANSACTION_INTENT_CONSUMED: "RECORDS",
  TRANSACTION_OUTCOME_RECORDED: "RECORDS",
  RECEIPT_RECORDED: "RECORDS",
  EFFECT_RECORDED: "RECORDS",
  COUNTERPARTY_RECEIPT_RECORDED: "RECORDS",
  RECONCILIATION_OBSERVED: "RECORDS",
  OUTCOME_OBSERVATION_RECORDED: "RECORDS",
  REQUEST_REFUSED: "RECORDS",
  REFUSALS_RATE_LIMITED: "RECORDS",
  ADMISSION_LAPSE_RECORDED: "RECORDS",
  // Administrative runtime writes that create duties (Astra-Sec: gated).
  OBLIGATION_CREATED: "INITIATES",
  OBLIGATION_PERFORMANCE_ASSIGNED: "INITIATES",
  ATTEMPT_DUTY_CREATED: "INITIATES",
  ATTEMPT_DUTY_ASSIGNED: "INITIATES",
  ATTEMPT_DUTY_POLICY_ACTIVATED: "INITIATES",
  // ... and the ones that record (Astra-Sec: always permitted).
  OBLIGATION_STATUS_RECORDED: "RECORDS",
  ATTEMPT_DUTY_REVIEW_CLOSED: "RECORDS",
  ATTEMPT_DUTY_DISPOSITION_RECORDED: "RECORDS",
  ATTEMPT_DUTY_CONTEST_RECORDED: "RECORDS",
  OVERRIDE_DISPOSITION_RECORDED: "RECORDS",
  // Version set 2.4 (design 02). A storage recovery generation re-opens dispatch for a gateway's attempt storage, so it is
  // gated like any write that enables effects; a retention policy only records the owner's choice (inert until packing).
  STORAGE_GENERATION_ADVANCED: "INITIATES",
  RELAY_POLICY_SET: "INITIATES",
  RELAY_INTENT_RECORDED: "RECORDS",
  RELAY_RESULT_RECORDED: "INITIATES",
  RELAY_COMPENSATION_RECORDED: "RECORDS",
  // Astra-Sec 20261110T041837Z: INITIATES (PRUNE_AFTER_DAYS activates future evidence deletion; a type-only gate cannot
  // tell it from KEEP_ALL).
  RECORD_RETENTION_POLICY_SET: "INITIATES",
  ANCHOR_RECORDED: "RECORDS",
  // Control events written without the owner key in force (presigned elsewhere). Astra-Sec 20261109T205550Z: classified
  // by EFFECT, not by the legacy POWER_REDUCING_TYPES writer exemption (the spec warns the two sets differ).
  CONTROL_EPOCH_ADVANCED: "RECORDS",
  COUNTERPARTY_RETIRED: "RECORDS",
  STATE_CHECKPOINT: "RECORDS",
  // A valid new budget is always a stop rule: it only reduces power (prEffective is unconditionally true for this type).
  BUDGET_DECLARED: "RECORDS",
  // Legacy "power-reducing" types that can EXPAND power by their effect, so they initiate:
  AGENT_UNAPPOINTED: "INITIATES",   // can stop a budget matching through that role
  AUTHORITY_REVOKED: "INITIATES",   // revoking a prohibition expands power
  AGENT_TERMINATED: "INITIATES",    // terminating a prohibition anchor-path actor can expand power
  WITNESSES_UNBOUND: "INITIATES",   // removes rollback detection, and could remove the refusing member itself
  BUDGET_UPDATED: "INITIATES",      // raising caps, narrowing subjects or moving expiry earlier expands power
  BUDGET_CLOSED: "INITIATES",       // closing a budget removes a stop rule
  DEPLOYMENT_INITIALIZED: "INITIATES",
  PRINCIPAL_CREATED: "INITIATES",
  AGENT_CREATED: "INITIATES",
  ROLE_CREATED: "INITIATES",
  SUCCESSION_RULE_DECLARED: "INITIATES",
  AGENT_APPOINTED: "INITIATES",
  ROLE_TRANSFERRED: "INITIATES",
  RUNTIME_SESSION_ADMITTED: "INITIATES",
  AUTHORITY_GRANTED: "INITIATES",
  OWNER_KEYS_ROTATED: "INITIATES",
  WITNESSES_BOUND: "INITIATES",
  COUNTERPARTY_REGISTERED: "INITIATES",
  HISTORY_VERSION_UPGRADED: "INITIATES",
});

/**
 * True when a non-owner-keyed batch must pass the witness head-refusal gate: any type not classified RECORDS (fail
 * closed: an unknown type, or no types given at all).
 */
export function nonOwnerWriteInitiates(types: readonly EventType[]): boolean {
  if (types.length === 0) return true;
  return types.some((type) => !Object.prototype.hasOwnProperty.call(NON_OWNER_WRITE_CLASS, type) || NON_OWNER_WRITE_CLASS[type] !== "RECORDS");
}
