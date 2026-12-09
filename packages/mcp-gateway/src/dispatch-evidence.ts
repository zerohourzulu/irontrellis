import { hasAdmissionDispatchEvidence, type ReplayState } from "@ramex-labs/irontrellis";

/** Existing history evidence wins over the local absence of an attempt marker. */
export function hasHistoryDispatchEvidence(state: ReplayState, intentId: string): boolean {
  if (!state.intentAdmissions.has(intentId)) return false;
  // The Core indexes cover effects, receipts, observations and matched admissions.
  return state.intentConsumptions.has(intentId) || state.intentOutcomeStates.has(intentId) || hasAdmissionDispatchEvidence(state, intentId);
}
