/**
 * Operator tools around one case (a history file plus a private record
 * directory): the host lease, dead-host recovery, content-free diagnostics,
 * offline snapshots with verification, and authority revocation.
 */
export type { Json } from "./data.ts";
export { captureSnapshotReplayInputs } from "./command-replay-inputs.ts";
export {
  type CaseLocation,
  type CaseDiagnostic,
} from "./operations-case.ts";
export {
  type RelayOperatorInput,
  type RelayQueueLocation,
  type RelayQueueQuery,
  type RelayQueueResult,
  relayQueue,
  type RelayCommandResult,
  relayCancel,
  relayHold,
  relayRelease,
  relayReschedule,
} from "./operations-relay.ts";
export {
  LOCK_FILE,
  CANDIDATE_REMOVED,
  CANDIDATE_REMOVED_UNCONFIRMED,
  CANDIDATE_NOT_REMOVED,
  candidateOutcomeWords,
  withCandidateOutcomeOf,
  LEFTOVER_MESSAGE_ASIDE_KEPT,
  LEFTOVER_NEXT_STEP_ASIDE_KEPT,
  LEFTOVER_MESSAGE_TWO_NAMES,
  LEFTOVER_NEXT_STEP_TWO_NAMES,
  LEFTOVER_MESSAGE_TWO_NAMES_GUARD,
  LEFTOVER_NEXT_STEP_TWO_NAMES_GUARD,
  LEFTOVER_MESSAGE_PAIR_UNVERIFIED,
  LEFTOVER_MESSAGE_PAIR_UNVERIFIED_GUARD,
  LEFTOVER_NEXT_STEP_PAIR_UNVERIFIED,
  LEFTOVER_MESSAGE_UNDETERMINED,
  LEFTOVER_NEXT_STEP_UNDETERMINED,
  ROLLBACK_INCOMPLETE_DETAIL,
  type HostLease,
  HOST_OWNED_MESSAGE,
  HOST_OWNED_NEXT_STEP_SAME_HOST,
  HOST_OWNED_NEXT_STEP_RUNNING,
  HOST_OWNED_NEXT_STEP_UNPROVEN,
  HOST_OWNED_NEXT_STEP_OTHER_PLACE,
  HOST_OWNED_NEXT_STEP_OTHER_BOOT,
  HOST_OWNED_NEXT_STEP_OTHER_HOST,
  HOST_OWNED_MESSAGE_UNVERIFIABLE,
  HOST_OWNED_NEXT_STEP_UNVERIFIABLE,
  type HostOwnedProjection,
  HOST_OWNED_MESSAGE_LEFTOVER,
  HOST_OWNED_NEXT_STEP_LEFTOVER,
  LEFTOVER_LEASE,
  GUARD_FILE,
  HOST_OWNED_MESSAGE_NOT_ESTABLISHED,
  HOST_OWNED_NEXT_STEP_NOT_ESTABLISHED,
  GUARD_MESSAGE_NOT_ESTABLISHED,
  GUARD_NEXT_STEP_NOT_ESTABLISHED,
  hostOwnedProjection,
  sameExactIdentity,
  HOST_OWNED_MESSAGE_EMPTY,
  HOST_OWNED_NEXT_STEP_EMPTY,
  HOST_OWNED_MESSAGE_RECORD_INVALID,
  HOST_OWNED_NEXT_STEP_RECORD_INVALID,
  HOST_OWNED_MESSAGE_UNREADABLE,
  HOST_OWNED_NEXT_STEP_UNREADABLE,
  HOST_OWNED_NEXT_STEP_PROPERTY,
  HOST_OWNED_MESSAGE_NOT_EXAMINED,
  HOST_OWNED_NEXT_STEP_NOT_EXAMINED,
  HOST_OWNED_MESSAGE_CHANGED,
  HOST_OWNED_NEXT_STEP_CHANGED,
  LEFTOVER_MESSAGE_UNREADABLE,
  LEFTOVER_NEXT_STEP_UNREADABLE,
  LEASE_UNFINISHED_NEXT_STEP,
  EXCLUSIVE_ACCESS_DETAIL,
  EXCLUSIVE_ACCESS_NEXT_STEP,
  EXCLUSION_UNPROVEN_MESSAGE,
  EXCLUSION_UNPROVEN_NEXT_STEP,
  RECOVERY_INCOMPLETE_DETAIL,
  acquireHostLease,
  type RecoverDeadHostOptions,
  recoverDeadHost,
  CLAIM_HOLDER_LIFETIME_MS,
  claimHolderEnvironment,
  startClaimHolder,
  exclusiveClaimDetectsHandles,
} from "./operations-lease.ts";
export {
  packCase,
  packCaseWithLease,
  provePackedAtOpen,
  PACK_AT_CLOSE_BUDGET_MS,
  packAtCloseWithLease,
} from "./operations-pack.ts";
export {
  reconcileFencedAdmission,
} from "./operations-reconcile.ts";
export {
  recoverAttemptStorage,
} from "./operations-recovery.ts";
export {
  type RevocationRequest,
  type RevocationResult,
  revokeAuthority,
} from "./operations-revoke.ts";
export {
  inspectCase,
  inspectCaseWithExperimentalMemory,
} from "./operations-inspect.ts";
export {
  captureSnapshotCommandTableBytes,
  captureCommandCollectionInputs,
  snapshotCase,
  attemptSnapshotCase,
  attemptSnapshotCaseAwaited,
  verifySnapshot,
} from "./operations-snapshot.ts";
