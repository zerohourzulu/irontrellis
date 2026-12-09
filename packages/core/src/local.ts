/**
 * `@ramex-labs/irontrellis/local`: the privileged host surface — owner handles,
 * signed runtime/simulation/execution handles and the evidence tool. Keep every
 * handle, history path, clock and signer callback outside agent control.
 */
import { publicStateAnswers } from "./replay-generation.ts";
import * as ownerApi from "./owner.ts";
import * as refusalCountsApi from "./refusal-counts.ts";
import * as observationApi from "./observation.ts";
import * as capacityApi from "./capacity.ts";

export {
  recoveryDispositionLocalKeys, recoveryRequester, rotationDispositionLocalKeys, createLocalOwner, createLocalAttemptOwner,
  createLocalReviewOwner, openLocalOwner, createLocalDomain, verifyHistory, verifyHistoryAsync, verifyHistoryWithWitnesses,
  POLICY_VERSIONS, POLICY, NEXT_KEY_ON_HOST_WARNING, authorizeControlEvent, SUCCESSION_EXEMPT_TYPES, committedFinding, type
  HistoryUpgradePlan,
} from "./owner.ts";
export const {
  requireBoundWitnessForLoss, witnessAddSigningRounds, witnessLossSigningRounds, counterpartyRebindSigningRounds,
  nextKeyCommitmentSigningRounds, ownerRotationSigningRounds, recoveryDispositionSigningRounds, ownerKeyStatusOf,
  successionsInProgress, successionBlockFailure, checkpointDue, rotationCheckpointMissing, historyUpgradePlan,
}: typeof ownerApi = publicStateAnswers(ownerApi);
export type {
  LocalOwner, LocalOwnerOptions, WriteResult, Grant, Delegation, Prohibition, Appointment, Unappointment, Termination, RuntimeAdmission, Succession,
  HandoverReport, RuntimeSessionView, OwnerVerification, VerifyHistoryOptions, Signer, OwnerKeyRotation, OwnerKeyRotationResult, PostAppendOutcome, KeyEventBundleOutcome, PreparedOwnerKeyRotation, OwnerRecovery, OwnerRecoveryPlan, PreparedOwnerRecovery, OwnerRecoveryResult, NextKeyCommitment, NextKeyCommitmentResult, KeyEventExport, OwnerKeyStatus, OwnerKeyWarning, KeyCustody, NextKeyFileState, WitnessPolicyUpdate, WitnessChange, AddWitnessOptions, RemoveWitnessOptions, VerifyHistoryWithWitnessesOptions,
  CheckpointResult, CheckpointRoot, EnsureCheckpointResult, StateRootReport, BudgetDeclaration, BudgetUpdate, CounterpartyKey, HeadroomInput, Headroom,
  PreparedControlEvent, ControlAuthorizationEntry, ControlAuthorizer, SuccessionInProgress, OwnerPolicyRotation,
} from "./owner.ts";
export type { RefusalInput, RecordRefusalOptions, RefusalResult, RefusalNotRecorded, RefusalNotRecordedReason, RefusalPolicy, HostFieldOmitted, EffectInput, CounterpartyEnvelope, CounterpartyReceiptInput, ObservationInput, ObservationResult, SessionWrites } from "./session-writes.ts";
export { REFUSAL_NOT_RECORDED_REASONS, REFUSAL_POLICY_DEFAULTS, DERIVED_ID_LITERALS, derivedId } from "./session-writes.ts";
export { REFUSAL_SPOOL_VERSION, refusalSpoolPathFor, refusalSideLogPathFor, spooledRefusalCount, boundedRefusal, drainRefusalSpool } from "./refusal-spool.ts";
export {
  RATE_COUNT_PENDING_VERSION, rateCountPendingPathFor, flushRateCounts, pendingRateCounts, rateCountsWaiting,
  countIfRateLimited, rateCountOverflow, type RateCountOverflow, type RateCountAccess, type RateCountBatch, type
  RateCountFlush, type RateCountSummary,
} from "./refusal-counts.ts";
export const { rateCountsOf }: typeof refusalCountsApi = publicStateAnswers(refusalCountsApi);
export { openLocalRuntime } from "./runtime.ts";
export type { LocalRuntime, LocalRuntimeOptions, Obligation, Assignment } from "./runtime.ts";
export { openLocalSimulation, createSimulatedAdapter, commitTerms } from "./simulation.ts";
export type { LocalSimulation, LocalSimulationOptions, SimulationOperation, SimulatedAdapter, SimulatedAdapterAttempt } from "./simulation.ts";
export { openLocalExecution, MAX_CLOCK_SKEW_MS, clockAheadOfReader } from "./execution.ts";
export type { RunRefusalReport } from "./execution.ts";
export type { LocalExecution, LocalExecutionOptions, LocalOperation, ExecutionMode, SignHash, ExecutionDispatchContext, ExecutionDispatchDecision, LocalExecutionDispatchHooks } from "./execution.ts";
export { openLocalEvidenceTool, selectEvidence } from "./evidence.ts";
export type { LocalEvidenceTool, EvidenceToolOptions, EvidenceSelection, EvidenceRequest } from "./evidence.ts";
export { openLocalAttemptRecorder, inspectAttemptHistory } from "./attempts.ts";
export type { LocalAttemptRecorder, OutcomeObservation, AttemptDuty, AttemptDutyAssignment, AttemptDutyReview } from "./attempts.ts";
export { openLocalDutyPolicy } from "./duties.ts";
export type {
  LocalDutyPolicy, LocalDutyPolicyOptions, DutyFindingSigner, DutyPolicySelection, DutyPolicyActivation, DutyDisposition, DutyContest, DutyChecklist, DutyCriterion,
  DutyDescription, DutyWriteResult, DutyInspection, PreparedDutyOperation, DutyPolicyDescriptor, DutyPolicyView,
} from "./duties.ts";
export { capturePolicy, evaluatePolicy } from "./policy.ts";
export type { AdditionalPolicy, PolicyRequest, PolicyDecision, PolicyEvidence } from "./policy.ts";
export { observeHistory, captureHistory, replayHistory } from "./observation.ts";
export const { observeState }: typeof observationApi = publicStateAnswers(observationApi);
export type { Action, Decision, Observation, ObservationOptions } from "./observation.ts";
export { CAPACITY_PROFILE, LEGACY_CAPACITY_PROFILE } from "./capacity.ts";
export const { capacityOf, assertCapacityTransition }: typeof capacityApi = publicStateAnswers(capacityApi);
export type { CapacityReport, CapacityProfile } from "./capacity.ts";
export { migrateHistory } from "./migrate.ts";
export type { MigrationOptions, MigrationResult } from "./migrate.ts";
export { IronTrellisError, ContinuityError } from "./input.ts";
export type { IronTrellisErrorCode, ContinuityErrorCode } from "./input.ts";

export type { ResumeInvocationRequest, ResumeInvocationResult } from "./coordinators.ts";
