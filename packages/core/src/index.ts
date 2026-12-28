/**
 * `@ramex-labs/irontrellis`: the engine surface (the Core 0.2 names without
 * the `Portable` prefix), the store, signing and anchoring layer, and the local
 * host API. Reading a captured history needs nothing beyond `replay`,
 * `authorizePortable`, `whyPortable` / `responsiblePortable` / `survivesPortable`
 * and `observeHistory`.
 */
import { publicStateAnswers } from "./replay-generation.ts";
import * as sessionAuthApi from "./session-auth.ts";
import * as stateApi from "./state.ts";
import * as verifyNotesApi from "./verify-notes.ts";
import * as stateRecordsApi from "./state-records.ts";
import * as budgetsApi from "./budgets.ts";
import * as exportViewApi from "./export-view.ts";
import * as dutyPolicyApi from "./duty-policy.ts";
import * as capacityApi from "./capacity.ts";
import * as replayApi from "./replay.ts";
import * as authorityApi from "./authority.ts";
import * as queriesApi from "./queries.ts";
import * as admissionApi from "./admission.ts";
import * as receiptsApi from "./receipts.ts";
import * as administrationApi from "./administration.ts";
import * as coordinatorsApi from "./coordinators.ts";
import * as ownerKeysApi from "./owner-keys.ts";
import * as ownerPolicyApi from "./owner-policy.ts";
import * as historyIdentityApi from "./history-identity.ts";
import * as anchorRecordingApi from "./anchor-recording.ts";
import * as anchorDisclosureApi from "./anchor-disclosure.ts";
import * as anchorRecoveryApi from "./anchor-recovery.ts";
import * as anchorApi from "./anchor.ts";
import * as rotationPendingApi from "./rotation-pending.ts";
import * as witnessSessionApi from "./witness-session.ts";
import * as ownerApi from "./owner.ts";
import * as refusalCountsApi from "./refusal-counts.ts";
import * as witnessDisclosureApi from "./witness-disclosure.ts";

// ---------------------------------------------------------------- shared vocabulary
export * from "./types.ts";
export { EngineError } from "./errors.ts";

// ---------------------------------------------------------------- canonical form, hashing, crypto
export {
  canonicalEncode, captureValue, compareProtocolStrings, CanonicalError, LIMITS, isIdentifier, isProtocolString, codePointLength, isU53, isAmount, isAmountString, parseAmountString, amountOf, wireAmounts, AMOUNT_STRING, RESERVED_KEY_PREFIX, isContentHash, isEthereumAddress, isChainId,
  sortedIdentifiers, jsonStringifyWithBigints, jsonParseWithBigints,
} from "./canonical.ts";
export { hashCanonical, hashEventHistory, hashEventHistoryPrefixes, hashBytes, sha256Hex, historyHashAlgorithm, HistoryHasher, RecordChain, createHistoryHasher, historyIdOfGenesis, eventHash, recordHash, RECORD_CHAIN_VERSION } from "./hash.ts";
export type { PrefixHasher } from "./hash.ts";
export { suiteFor, eip191Digest, generateKeyPair, keyPairFromPrivateKey, signHashWith, recoverContentHashSigner } from "./crypto/suites.ts";
export type { SignatureSuite, KeyPair } from "./crypto/suites.ts";
/** The Ed25519 public-key test (SPEC §3.3: on the curve, canonical, not small order, in the prime subgroup). */
export { ed25519KeyCheck } from "./crypto/ed25519-point.ts";
export type { KeyCheck } from "./crypto/ed25519-point.ts";

// ---------------------------------------------------------------- events, replay
export {
  LEGACY_FORMAT, TRELLIS_FORMAT, TRELLIS2_FORMAT, isTrellis, isFormat2, LEGACY_VERSIONS, TRELLIS_VERSIONS, FORMAT2_VERSIONS, expectedVersionsOf, ROOT_RECOGNITION_POLICY,
  CONTROL_AUTHORIZATION_VERSION, CONTROL_AUTHORIZATION_VERSION_2, controlAuthorizationVersionOf, INTENT_DECLARATION_VERSION, LIFECYCLE_AUTHORIZATION_VERSION, STATE_DERIVATION_VERSION, PROJECTION_VERSION,
  COUNTERPARTY_RECEIPT_VERSION, DUTY_POLICY_VERSION, DUTY_POLICY_RULES_HASH, DUTY_FINDING_VERSION, DUTY_CRITERIA, SIGNATURE_SCHEMES, ADMINISTRATIVE_EVENT_TYPES,
  FORMAT2_ADMINISTRATIVE_EVENT_TYPES, administrativeEventTypesOf, DUTY_POLICY_EVENT_TYPES, LEGACY_DUTY_POLICY_EVENTS,
  OBLIGATION_STATUSES, ANCHOR_NAMES, MAX_BOUND_WITNESSES, ADAPTER_POLICY_HASHES, validateEvent, validateGenesis, isEventType, isControlEvent, hashAlgorithmOf, formatOfSchemaVersion,
  controlEffect, signedControlEffect, controlEffectHash, ADDITIONAL_CONTROL_AUTHORIZATIONS, controlAuthorizationChallenge, controlAuthorizationHash, sessionCredential, OBSERVATION_UNSUPPLIABLE,
} from "./events.ts";
export {
  sessionFailureCode, intentDeclarationChallenge, intentDeclarationHash, lifecycleChallenge, lifecycleAuthorizationHash,
  lifecycleEffectHash, CHALLENGE_PROFILES, challengeProfile, setChallengeProfile, refusalChallenge, effectChallenge,
  counterpartyRecordChallenge, envelopeDigest, envelopeSigningHash, RECONCILIATION_AUTHORIZATION_VERSION,
  reconciliationChallenge, OBSERVATION_ID_VERSION, derivedObservationId,
} from "./session-auth.ts";
export const { sessionAuthorizationFailure, sessionExpiredAt }: typeof sessionAuthApi = publicStateAnswers(sessionAuthApi);
export type { SessionBinding, IntentDeclarationFields, LifecycleAuthorization, SessionAuthorizationOutcome } from "./session-auth.ts";
export {
  MAX_OUTCOMES_PER_INTENT, MAX_OBSERVATIONS_PER_INTENT, MAX_ASSIGNMENTS_PER_DUTY, MAX_REVIEWS_PER_DUTY,
  MAX_RECEIPTS_PER_INTENT,
} from "./state.ts";
export const { receiptCountOf, observationIndexOf }: typeof stateApi = publicStateAnswers(stateApi);
export { TIME_LISTING_SKEW_MS, type SessionTimeAdvance, type OwnerEventAtHeadTime } from "./verify-notes.ts";
export const { observationNotes, timeListings }: typeof verifyNotesApi = publicStateAnswers(verifyNotesApi);
export {
  STATE_RECORD_KINDS, recordKey, positionKey, leafOf, rootOfLeaves, stateRootOfRecords, projectionFields, projectionRow,
  projectionHeadAfter, projectionHeadsOf, eventRecord, reconciliationCursorKey,
} from "./state-records.ts";
export const { deriveRecord, deriveAllRecords, stateRecordsOf, stateRootOf, rootAt, projectionHeadAt }: typeof stateRecordsApi = publicStateAnswers(stateRecordsApi);
export type { StateRecordKind } from "./state-records.ts";
export { rebuildReplayState, recomputeRoot } from "./state-rebuild.ts";
export type { RecordInput, RebuildOptions } from "./state-rebuild.ts";
export { AMOUNT_PATHS, convertAmounts, markerOutsideAmountPaths, transcribeData, invertTranscription } from "./transcription.ts";
export type { AmountDirection } from "./transcription.ts";
export { periodIndex, MAX_AMOUNT, MAX_MATCHING_BUDGETS } from "./budgets.ts";
export const {
  budgetCheckAfterAllow, headroom, carryIn, remainingAmount, budgetMatches, matchingBudgets, rolesHeldBy, chargedUsage,
}: typeof budgetsApi = publicStateAnswers(budgetsApi);
export type { BudgetVerdict, BudgetRecord, BudgetUsageRecord, BudgetPeriod } from "./budgets.ts";
export { exportView, verifyExportView, EXPORT_VERSION } from "./export-view.ts";
export const { exportViewState }: typeof exportViewApi = publicStateAnswers(exportViewApi);
export type { ExportView, ExportViewInput, ExportViewContext, ExportEnd, ExportedRecord, ExportedEvent, ExportAttestation, ExportAttestations, ExportKeyEvent, ExportVerification, ExportVerificationOptions, ExportEndAuthentication } from "./export-view.ts";
// ---------------------------------------------------------------- SPEC §13 (E4): the ported duty-policy machinery (pure state API)
export {
  DUTY_POLICY_RULES, DUTY_VIEW_VERSION, DUTY_EVIDENCE_INDEX_VERSION, DUTY_CRITERIA_PROFILE, DUTY_DISPOSITION_LIMIT,
  DUTY_CONTEST_LIMIT, ACTIVATE_DUTY_POLICY_ACTION, ATTEST_DUTY_FINDING_ACTION, RECORD_DUTY_DISPOSITION_ACTION,
  DUTY_POLICY_RULES_HASH_ALGORITHM, dutyPolicyRulesHashIsPinned, dutyPolicyActivationProofMatches, dutyFindingRequestOf,
} from "./duty-policy.ts";
export const {
  deriveDutyPolicyDescriptor, buildDutyPolicyDescriptor, dutyPolicyActivationRequirements, deriveDutyEvidenceIndex,
  dutyRequirements, dutySessionEligible, dutyOperationEligible, deriveDutyFinding, validateDutyFinding,
  validateDutyFreshEligibility, dutyDispositionProjection, inspectDutyPolicyState, inspectDutyPolicyOf, dutyRecordsOf,
}: typeof dutyPolicyApi = publicStateAnswers(dutyPolicyApi);
export type {
  DutyDocumentDigest, DutyPolicySelection, DutyPolicyDescriptor, DutyPolicyActivatedEffect, DutyPolicyActivation, DutyDispositionRef, DutyCriterion, DutyChecklist,
  DutyDispositionOperation, DutyContestOperation, DutyOperation, DutyTransitionType, DutyFindingChallenge, DutyFinding, DutyDispositionEffect, DutyFindingRequest,
  DutyUnsignedTransition, DutyEvidenceIndex, DutyDispositionView, DutyLastRecordedDisposition, DutyPolicyView,
} from "./duty-policy.ts";
export { MAX_BUDGETS, MAX_EFFECTS_PER_INTENT } from "./state.ts";
export { POWER_REDUCING_TYPES, enforcementWarning, OWNER_POLICY_RECOVERY_NO_WRITER } from "./owner.ts";
export { MAX_UNWITNESSED_EXEMPT_TYPES } from "./types.ts";
export {
  MAX_STATE_RECORDS, MAX_FILE_BYTES, RESERVED_STATE_RECORDS, RESERVED_FILE_BYTES, DUTY_DISPOSITION_QUOTA, DUTY_CONTEST_QUOTA,
  capacityLimits, formatTwoLineBytes, HARD_RECORDS, HARD_BYTES, RESERVE_THRESHOLD_RECORDS, RESERVE_THRESHOLD_BYTES,
  RESERVE_CLASS, ALWAYS_ADMITTED_NON_CONTROL, newCapacityLedger,
} from "./capacity.ts";
export const { capacityVerdict, boundedCapacityVerdict, accountCapacity, reservationDelta }: typeof capacityApi = publicStateAnswers(capacityApi);
export type { CapacityLimits, CapacityLedger } from "./capacity.ts";
export type { EventValidation, ControlAuthorizationInput } from "./events.ts";
// Read-only reader for Continuity 0.3 directory stores (old histories; docs/reference/history-storage.md).
export { CONTINUITY_DIRECTORY_FORMAT, CONTINUITY_DIRECTORY_PROFILE, CONTINUITY_MIGRATED_MARKER_VERSION, CONTINUITY_EXPOSED_WARNING, isContinuityDirectoryHistory, readContinuityDirectoryHistory, continuityLegacyFileText } from "./continuity-directory.ts";
export type { ContinuityDirectoryHistory, ContinuityHead } from "./continuity-directory.ts";
export { REPLAY_VERSION, replay, detectFormat, createReplayState, defaultReplayHooks, EMPTY_HEAD } from "./replay.ts";
export const { replayFrom, applyEvent, withProspectiveEvent, forkReplayState }: typeof replayApi = publicStateAnswers(replayApi);
export type { ApplyResult, ProspectiveResult, MutableReplayState, ReplayHooks, TransitionFailure } from "./replay.ts";

// ---------------------------------------------------------------- authority, queries, admission, receipts, administration
export {
  AUTHORIZATION_VERSION, AUTHORITY_EVALUATION_VERSION, AUTHORIZATION_PROOF_VERSION, RUNTIME_AUTHORIZATION_VERSION,
  AUTHORIZATION_PROOF_VERSION_2, RUNTIME_AUTHORIZATION_VERSION_2, authorizePortable, evaluateAuthorityPath,
  createRuntimeAuthorizationChallenge, hashRuntimeAuthorizationChallenge, verifyRuntimeAuthorizationSignature,
  normalizedGrant, normalizedConstraints, constraintsAreAttenuated, combineConstraints, sameDomain,
  administrativeTransitionEffect,
} from "./authority.ts";
/**
 * `authorizeState` answers for the supplied state and evaluation time only, and it reserves nothing. Before acting, authorize
 * the exact request against the current trusted history and time, including the current session, role tenure and remaining
 * budget. A request that is not `consequential` is answered without looking at the session or the tenure. For work that
 * consumes a limit use a recording path (`openLocalExecution(...).run`), which decides again before it records.
 */
export const {
  authorizeState, evaluateReceiptPolicy, createAdministrativePolicyProof, validateIntentAdmissionTransition,
  validateAdministrativeTransition,
}: typeof authorityApi = publicStateAnswers(authorityApi);
export type { AuthorizeBody, AuthorizeOptions, RuntimeChallengeInput, ReceiptPolicyEvaluation } from "./authority.ts";
export {
  QUERY_VERSION, QUERY_EXTERNAL_ASSUMPTIONS, RESPONSIBILITY_KINDS, QUERY_ANSWER_FIELD_PATHS, QUERY_ANSWER_FIELD_PATHS_2,
  FORMAT2_ANSWER_FIELD_PATHS, DUTY_QUERY_FIELD_PATHS, queryAnswerFieldPaths, publicQueryDisclosure, whyPortable,
  responsiblePortable, survivesPortable,
} from "./queries.ts";
export const {
  whyState, responsibleState, survivesState, deriveResponsibility, deriveSurvives, attemptDutyReviewStatus,
}: typeof queriesApi = publicStateAnswers(queriesApi);
export type {
  QueryKind, QueryFailureCode, Disclosure, QueryIdentity, QueryScope, PartialQueryScope, EstablishedQueryEnvelope, NonEstablishedQueryEnvelope, QueryEvidenceReference,
  WhyInput, ResponsibleInput, SurvivesInput, WhyStateInput, ResponsibleStateInput, SurvivesStateInput, QueryAuthorization, WhyAnswer, ResponsibleAnswer, SurvivesAnswer,
  WhyQueryResult, ResponsibleQueryResult, SurvivesQueryResult, ResponsibilityKind, ResponsibilityAttribution, RoleTenureProjection, IntentProjection,
  AdapterOutcomeProjection, ObligationProjection, PerformanceAssignmentProjection, AuthorityDependencyProjection,
} from "./queries.ts";
export {
  INTENT_ADMISSION_VERSION, proposeIntentAdmission, inspectAdmittedIntent, deriveAdapterIdentity, sameHead, isDomain, isHead,
} from "./admission.ts";
export const {
  proposeIntentAdmissionState, inspectAdmittedIntentState, deriveAdapterIdentityState, admissionControlIsCurrent,
}: typeof admissionApi = publicStateAnswers(admissionApi);
export type { IntentAdmissionInput, IntentAdmissionEvent, IntentAdmissionResult, AdapterIdentityInput, AdapterIdentityResult, AdmittedIntentInspection, ReplayFn } from "./admission.ts";
export {
  RECEIPT_VERIFICATION_VERSION, RECEIPT_RECORD_ADMISSION_VERSION, RECEIPT_ARTIFACT_COMMITMENT_TAG,
  RECEIPT_ARTIFACT_COMMITMENT_TAG_2, RECEIPT_SCHEMA_VERSION_2, RECEIPT_LIMITATIONS, RECEIPT_AXIS_CODES,
  validateReceiptArtifact, receiptArtifactCommitment, verifyReceipt, proposeReceiptRecord, createReceipt,
} from "./receipts.ts";
export const { verifyReceiptState, proposeReceiptRecordState, createReceiptState }: typeof receiptsApi = publicStateAnswers(receiptsApi);
export type {
  ReceiptArtifact, ReceiptPayload, ReceiptAxis, ReceiptAxisStatus, ReceiptAxisCode, ReceiptLimitation, ReceiptVerificationInput, ReceiptVerificationResult,
  ReceiptVerificationEvaluated, ReceiptVerificationIndeterminate, ReceiptRecordAdmissionInput, ReceiptRecordAdmissionResult, ReceiptRecordProposal, CreateReceiptInput, ReceiptSigner, ReceiptHistoryOptions,
} from "./receipts.ts";
export {
  ADMINISTRATIVE_AUTHORIZATION_VERSION, AdministrativeProducerError, prepareAdministrativeEvent,
  attachAdministrativeSignature, produceAdministrativeEvent,
} from "./administration.ts";
export const {
  deriveAdministrativeRequirements, prepareAdministrativeEventState, attachAdministrativeSignatureState,
  produceAdministrativeEventState, prepareDutyFinding, attachDutyFinding,
}: typeof administrationApi = publicStateAnswers(administrationApi);
export type {
  AdministrativeChallenge, AdministrativeAuthorization, PreparedAdministrativeEvent, ProducedAdministrativeEvent, AdministrativeEventType, UnsignedTransition,
  AdministrativeProducerPhase, AdministrativeProducerCode, DutyFindingInput, PreparedDutyFinding, DutyFindingAdministrativeInput,
} from "./administration.ts";

// ---------------------------------------------------------------- adapter editions, coordinators
export {
  ADAPTER_IDEMPOTENCY_VERSION, ADAPTER_SUBMISSION_VERSION, ADAPTER_NO_EFFECT_VERSION, ADAPTER_ACKNOWLEDGMENT_VERSION, ADAPTER_POLICY_SCHEMA_VERSION,
  SIMULATED_ADAPTER_ID, LOCAL_EVIDENCE_PACKET_ADAPTER_ID, LOCAL_SYNTHETIC_ENDPOINT_STATE_ADAPTER_ID, LOCAL_SYNTHETIC_ENDPOINT_STATE_ACKNOWLEDGMENT_VERSION,
  LOCAL_DOCUMENT_RELEASE_ADAPTER_ID, LOCAL_DOCUMENT_RELEASE_ACKNOWLEDGMENT_VERSION, REMOTE_SERVICE_REPORT_ADAPTER_ID, REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION,
  ATTEMPT_OBSERVATION_DUTY_EXTENSION, ATTEMPT_DUTY_REVIEW_EXTENSION, ADAPTER_DESCRIPTORS, ADAPTER_POLICY_HASH, ADAPTER_POLICY_E2_HASH, ADAPTER_POLICY_E3_HASH,
  ADAPTER_POLICY_E4_HASH, ADAPTER_POLICY_E5_HASH, ADAPTER_POLICY_E6_HASH, resolveAdapterPolicy, approvedAdapterProfileForPolicy, approvedAdapterProfile,
  validateAdapterProfile, validateAdapterProfileForPolicy, isLocalPacketManifestReference, createAdapterAcknowledgment, createAdapterNoEffect,
  createLocalSyntheticEndpointStateAcknowledgment, createLocalDocumentReleaseAcknowledgment, createRemoteServiceReportAcknowledgment,
  adapterAcknowledgmentTransactionReference, validateAdapterAcknowledgment, validateAdapterNoEffect, validateAdapterAcknowledgmentShape, validateAdapterNoEffectShape,
  adapterAcknowledgmentEvidence, adapterNoEffectEvidence, hashAlgorithmForDomain,
} from "./adapter-editions.ts";
export type { AdapterId, AdapterEdition, AdapterDescriptor, AdapterPolicy, AdapterIdentity, AdapterExternalEvidence, AdapterAcknowledgment, AdapterNoEffect } from "./adapter-editions.ts";
export {
  DurableAdmissionCoordinator, DurableReceiptCoordinator, StoreConflictError, captureDisposition, admittedSubmissionIdentity,
} from "./coordinators.ts";
export const { currentAdmittedDenial }: typeof coordinatorsApi = publicStateAnswers(coordinatorsApi);
export const { visibleAdmissionLapses, hasAdmissionDispatchEvidence, hasRecordedIntentEffect }: typeof stateApi = publicStateAnswers(stateApi);
export type {
  EventStore, EventStoreWriter, TransactionAdapter, AdmittedTransactionSubmission, AdmittedSubmissionFields, AdapterSubmissionResult, PreparedDurableAdmission, AdmittedInvocationCapability,
  AdmittedResult, DurableAdmissionCommitResult, InvocationResult, DurableAdmissionResult, DurableReceiptRecordResult, ResumeInvocationRequest, ResumeInvocationResult,
} from "./coordinators.ts";

// ---------------------------------------------------------------- store, signer, anchors (layer 2)
export { openHistoryStore, createHistoryStore, quarantineRotationBatch, withRotationRepairCustody, repairRotationBatch, inspectRotationBatch } from "./store-public.ts";
export { snapshotReaderCoverage } from "./cache-coverage.ts";
export type { SnapshotReaderCoverage } from "./cache-coverage.ts";
// CHECKPOINT-READER-PINS (design 01): explicit per-reader pin co-signing (cache only, never .head) and per-key coverage.
export { readerPinCoverage } from "./cache-coverage.ts";
export type { ReaderPinCoverage } from "./cache-coverage.ts";
export { cosignReaderPin } from "./reader-pins-cosign.ts";
export type { CosignReaderPinOptions, CosignReaderPinResult } from "./reader-pins-cosign.ts";
export { readGenesisLine, reportHistoryLines, type HistoryLineFinding, type HistoryLineReport, HISTORY_FILE_LIMITS, FORMAT_READ_ONLY_DEFAULT, MIGRATED_MARKER_VERSION, migratedMarkerPathFor, readMigratedMarker, markerTargetPath, canonicalPath } from "./store.ts";
export type { TrustMode, MigratedMarker } from "./store.ts";
export { SNAPSHOT_VERSION, SNAPSHOT_JOURNAL_LIMIT, SNAPSHOT_MAX_BYTES_DEFAULT, SNAPSHOT_MAX_ENTRIES, setSnapshotMaxBytes, snapshotPathFor, journalPathFor, readSnapshotBase, readSnapshotFiles } from "./snapshot.ts";
export { parseStrictJson, strictJsonProblem, StrictJsonError, STRICT_JSON_MAX_DEPTH } from "./strict-json.ts";
export { migrationStatus, MIGRATION_PLAN_VERSION, migrationPlanPathFor } from "./migrate.ts";
export type { MigrationPlan, MigrationStatus, MigrationPhase } from "./migrate.ts";
export { setDefaultVerifyThreads, verifyThreads } from "./crypto/parallel-verify.ts";
export type { HistoryStore, StoreFormat, StoreOptions, RepinOptions, RemoteVerifyOptions, PinnedHead, HeadAttestation } from "./store.ts";
export {
  createOwnerKeyFile, loadOwnerKeyFile, ownerKeyPathFor, pendingOwnerKeyPathFor, retiredOwnerKeyPathFor, retiredOwnerKeyFilesFor, retiredOwnerKeyFilesForStrict, signControlEvent, attestHead, attestHeadSync, verifyHeadAttestation,
  headAttestationHash, headAttestationBody2, HEAD_ATTESTATION_VERSION, HEAD_ATTESTATION_VERSION_2,
  createNextOwnerKeyFile, loadNextOwnerKeyFile, promoteNextOwnerKeyFile, nextOwnerKeyPathFor, pendingNextOwnerKeyPathFor, OWNER_KEY_VERSION, OWNER_NEXT_KEY_VERSION,
} from "./signer.ts";
export type { Signer, SignContext, SignerCustody, AttestationCommitment } from "./signer.ts";
export { writeKeyReferenceFile, keyFileHolder, readKeyReferenceFile, inspectKeyFile } from "./signer.ts";
// ---------------------------------------------------------------- owner-key custody (docs/CUSTODY.md); also `@ramex-labs/irontrellis/custody`
export {
  OWNER_KEY_REF_VERSION, OWNER_NEXT_KEY_REF_VERSION, parseKeyReference, keyReference, keyReferenceText, withReferenceVersion, referenceSigner, publicKeySigner, parsePublicKey, sshPublicKeyOf,
  registerSignerBackend, signerBackend, signerBackendKinds, SIGN_PURPOSES, agentSocketPath, listAgentIdentities, parseSshPublicKey, sshPublicKeyLine, openSshPrivateKey, WINDOWS_AGENT_PIPE,
  SIGN_REQUEST_VERSION, DEFAULT_COMMAND_TIMEOUT_MS, DEFAULT_AGENT_TIMEOUT_MS,
  DEFAULT_VAULT_MOUNT, DEFAULT_VAULT_TIMEOUT_MS, normalizeVaultAddress, readVaultKey, checkVaultKey, vaultTokenSource, vaultCaFile,
} from "./custody/index.ts";
export { shownValue } from "./custody/shown.ts";
export type { OwnerKeyReference, KeyReferenceVersion, SignerBackend, SignerSpec, SignPurpose, ReferencedKey, AgentIdentity, VaultKeyInfo } from "./custody/index.ts";
// MR-466: a file the operator names as trusted (a co-signer's base): one open, decided on the opened object, no redirectable path.
export { openTrustedInput, trustedInputRefusal, readTrustedInputSync, trustedPathRefusal, trustedInputProfileRule, setWitnessPolicyReader, witnessPolicyReader, witnessPolicyRefusal, posixTrustedAncestry, posixFolderAuthority, closeTrustedInput, trustedInputHook, TRUSTED_INPUT_REASONS } from "./trusted-input.ts";
export type { TrustedInputReason, TrustedInputRefusal, TrustedInputOptions, PosixAncestry, WitnessPolicyReader, WitnessPolicyReason } from "./trusted-input.ts";
export {
  ownerKeyRotationFailure, controlSignatureFailure, checkpointAuthorizationFailure, resumeRootFailure, verifyRotationEvent,
  ownerKeyDigest, ownerKeyEventTransition, keepsEveryOwnerKey, OWNER_KEY_DIGEST_VERSION, controlQuorum, controlQuorumFailure,
  admissibleKeys, isRecoveryRotation, recoverySignerKey, isRestoration, eligibleSigners, humanClassCount,
} from "./owner-keys.ts";
export const {
  ownerKeysAt, ownerKeyInForce, unqualifiedHeadSigner, verifyHeadAttestationAt, verifyHeadAttestationFacts, ownerKeyEpochAt,
  ownerPolicyAt, ownerKeyRotationCounts, epochOpenedAt, controlRuleAt, singleSignerTimeFailure, attestationExpiryFailure,
}: typeof ownerKeysApi = publicStateAnswers(ownerKeysApi);
export {
  DEFAULT_OWNER_POLICY, MAX_ADDITIONAL_CONTROL_AUTHORIZATIONS, effectiveThreshold, rotationThreshold, ownerKeyClass,
  ownerPolicyFailure, sameOwnerPolicy, isDefaultOwnerPolicy, PR_TYPES, LOW_TYPES, HUMAN_ATTESTATION_VERSION, MAX_TIME,
  humanAttestationHash, signerClass, attestationHorizon, isAttestedPolicy, statementOf, attestationFailure,
  checkpointPolicyListings,
} from "./owner-policy.ts";
export const { prEffective, controlThreshold }: typeof ownerPolicyApi = publicStateAnswers(ownerPolicyApi);
export type { SignerClass, PolicySetting, CheckpointPolicyListing } from "./owner-policy.ts";
// Decision 4cb (KNOWN-ISSUES 69): the published history identity and its comparison (verify options expectHistoryId / expectOwnerKeys).
export { expectedIdentityOf, identityMismatches, identityReport, identityCredentials } from "./history-identity.ts";
export const { historyIdentityOf }: typeof historyIdentityApi = publicStateAnswers(historyIdentityApi);
export type { HistoryIdentity, ExpectedIdentity, IdentityMismatch, IdentityReport, IdentityExpectations } from "./history-identity.ts";
export type {
  ControlSigner, ControlQuorumFailure, QuorumRule,
} from "./owner-keys.ts";
export type {
  ControlSignatureContext, RotationContext, RotationVerification, KeyEventContext, KeyEventVerification, OwnerKeyEventContext, OwnerKeyEventOutcome, HeadAttestationFacts,
} from "./owner-keys.ts";
// ---------------------------------------------------------------- anchoring: the local anchor log and anchor targets (docs/HISTORY-FORMAT.md §10)
export const { anchorRecordEffects, anchorRecordVisits, signAnchorRecord }: typeof anchorRecordingApi = publicStateAnswers(anchorRecordingApi);
export type { AnchorRecord } from "./anchor-recording.ts";
export {
  abandonLostAnchorJournal, abandonAnchorAttempt, publicAnchorEndpoint, anchorTransport, anchorJournalId, anchorRoundSigners,
} from "./anchor-disclosure.ts";
export const { pendingAnchorAttempt, prepareAnchorDisclosure, approveAnchorDisclosure, anchorApprovalQuorum }: typeof anchorDisclosureApi = publicStateAnswers(anchorDisclosureApi);
export type { AnchorDisclosure } from "./anchor-disclosure.ts";
export { anchorReceiptPath } from "./anchor-recovery.ts";
export const { prepareAnchorReceipt, readAnchorReceipt }: typeof anchorRecoveryApi = publicStateAnswers(anchorRecoveryApi);
export { appendAgainstAnchorIntents } from "./dispositions.ts";
export { localAnchorLog, rekorAnchor, anchorRecordedEvent, anchorHead, anchorsPathFor, contextKeysAt } from "./anchor.ts";
export const { verifyRekorAnchors, anchorContextOf }: typeof anchorApi = publicStateAnswers(anchorApi);
export type { RekorAnchorOptions, RekorAnchorCheck, LocalAnchorReceiptCheck } from "./anchor.ts";
export const { checkLocalAnchorReceipts }: typeof anchorApi = publicStateAnswers(anchorApi);
// Rekor v2 anchoring (docs/reference/anchoring-rekor.md): pinned log keys, checkpoint and inclusion verification, the publisher key.
export {
  rekorLogKey, verifyRekorReceipt, rekorReceiptFormat, verifyCheckpointNote, guardRekorUrl, rekorArtifactOf,
  loadRekorPublisherKey, rekorPublisherKeyFromPem, createRekorPublisherKey, freshRekorPublisherKey, rekorPublisherKeyPathFor, publisherSpkiOf, REKOR_V2_RECEIPT_VERSION, REKOR_PUBLISHER_SCHEME,
} from "./rekor.ts";
export type { RekorLogKey, RekorReceiptReport, RekorReceiptFormat, RekorVerifyInput } from "./rekor.ts";
// The public Sigstore Rekor v2 logs, resolved from pinned TUF documents (conformance/sigstore-trust/).
export { SIGSTORE_ENVIRONMENTS, sigstoreRekorLogs, sigstoreRekorWriteLog, sigstoreTrustSource, sigstoreTimestampAuthorities, sigstoreTimestampAuthority } from "./sigstore-trust.ts";
// Rekor part (d): consistency proofs from tiles (C2SP tlog-tiles, RFC 9162 §2.1.4).
export {
  tilePath as rekorTilePath, tileReader as rekorTileReader, tileWidthAt as rekorTileWidthAt, consistencyProofFromTiles as rekorConsistencyProofFromTiles,
  verifyConsistency as verifyRekorConsistency, httpTileFetcher as rekorHttpTileFetcher, TILE_WIDTH as REKOR_TILE_WIDTH,
} from "./rekor-tiles.ts";
export type { TileFetcher as RekorTileFetcher, TileFetchLike as RekorTileFetchLike } from "./rekor-tiles.ts";
export type { RekorConsistency, RekorWitnessing, RekorTimestamping, RekorTimestamps } from "./anchor.ts";
// Rekor part (f): RFC 3161 timestamps verified to a pinned chain.
export { timeStampRequest, tokenOfResponse, verifyTimeStampToken, checkPinnedChain } from "./rfc3161.ts";
export type { PinnedTsa, VerifiedTimestamp } from "./rfc3161.ts";
// Rekor part (e): witness cosignatures (C2SP cosignature/v1) and the staging witnesses this release names.
export { rekorWitnessKey, verifyCosignatures, SIGSTORE_STAGING_WITNESSES, sigstoreStagingWitnessKeys } from "./rekor-witness.ts";
export type { RekorWitnessKey, Cosignature } from "./rekor-witness.ts";
export type { SigstoreEnvironment, SigstoreRekorLog, SigstoreTrustSource, SigstoreTimestampAuthority } from "./sigstore-trust.ts";
// A-183.1 / A-195.2: the closed anchoring-profile class table, shared by the outbox, the gateway and verify.
export { anchoringProfileClass, ANCHORING_PROFILE_CLASSES, PRODUCTION_ANCHORING_PROFILE, TEST_ANCHORING_PROFILE, TEST_PROFILE_LABEL, TEST_TRUSTED_NODE_BARRIER_LABEL } from "./anchoring-profiles.ts";
export type { AnchoringProfileClass, AnchoringProfilePair } from "./anchoring-profiles.ts";
// ---------------------------------------------------------------- remote witness client (docs/WITNESS.md)
export {
  remoteWitness, normalizeWitnessPolicy, normalizeWitnessConfig, normalizeWitnessUrl, isLoopbackHost, memoryCheckpointTracker, witnessesToConsult, WITNESS_PROTOCOL_VERSION,
  DEFAULT_WITNESS_TIMEOUT_MS, DEFAULT_MAX_UNWITNESSED_EVENTS, DEFAULT_WITNESS_CACHE_MS, MAX_REMOTE_WITNESSES,
} from "./witness-client.ts";
export type {
  RemoteWitness, RemoteWitnessConfig, WitnessPolicy, ResolvedWitnessPolicy, WitnessMode, WitnessFetch, CheckpointTracker, StoredCheckpoint, VerifiedCheckpoint,
  RemoteWitnessedHead, WitnessHistoryInfo, SubmitResult as WitnessSubmitResult, WitnessInfo,
  KeyEventResult as WitnessKeyEventResult, KeyEventDelivery as WitnessKeyEventDelivery,
} from "./witness-client.ts";
export { PENDING_ROTATION_VERSION, pendingRotationPathFor, readPendingRotation } from "./rotation-pending.ts";
export const { assertRotationAuthorityAvailable, judgePendingRotation }: typeof rotationPendingApi = publicStateAnswers(rotationPendingApi);
export type { PendingRotationRecord, PendingRotationJudgement } from "./rotation-pending.ts";
export { witnessStatePathFor, readWitnessState, minimumWitnessPolicy, WITNESS_POLICY_ENV, WITNESS_STATE_VERSION, WITNESS_CACHE_SEAL_VERSION } from "./witness-state.ts";
export type {
  WitnessStateDoc, StoredPolicy as StoredWitnessPolicy, StoredWitnessConfig, PendingItem as PendingWitnessItem, CachedLatest as CachedWitnessLatest, MinimumWitnessPolicy,
} from "./witness-state.ts";
export {
  EQUIVOCATION_WARNING, SUPERSEDE_WARNING, NO_COMMITMENT_WARNING, bindingPolicyOf, witnessBindingEvent,
} from "./witness-session.ts";
export const { boundWitnessesOf, boundRegistrationOf, boundPolicyOf, signStatement, verifySignedStatement }: typeof witnessSessionApi = publicStateAnswers(witnessSessionApi);
export type { PendingWitnessRotation, RemoteWitnessReport, RemoteWitnessStatus, WitnessStatusReport, WitnessView, WitnessBindingAction, BindingWitness, AcceptedLossRecord } from "./witness-session.ts";
export type { AnchorTarget, AnchorKind, AnchorContext, AnchorLogEntry, AnchorLogHead, AnchorLogStatus, AnchorResult, VerifyOptions, PinnedHeadStatus, VerificationReport } from "./anchor.ts";

// Core's lines for the operator go to the function a program gives here (docs/reference/api-runtime.md).
export { setOperatorOutput } from "./operator-output.ts";
export type { OperatorOutput } from "./operator-output.ts";

// ---------------------------------------------------------------- local host API, capacity, migration
export {
  requireBoundWitnessForLoss, witnessAddSigningRounds, witnessLossSigningRounds, counterpartyRebindSigningRounds, nextKeyCommitmentSigningRounds, ownerRotationSigningRounds, recoveryDispositionSigningRounds, recoveryDispositionLocalKeys, recoveryRequester, rotationDispositionLocalKeys, createLocalOwner, createLocalAttemptOwner, createLocalReviewOwner, openLocalOwner, createLocalDomain, verifyHistory, verifyHistoryAsync, verifyHistoryWithWitnesses, POLICY_VERSIONS, POLICY,
  ownerKeyStatusOf, NEXT_KEY_ON_HOST_WARNING, authorizeControlEvent, successionsInProgress, successionBlockFailure, SUCCESSION_EXEMPT_TYPES, checkpointDue, rotationCheckpointMissing, committedFinding, historyUpgradePlan, type HistoryUpgradePlan,
  openLocalRuntime, openLocalSimulation, createSimulatedAdapter, commitTerms, openLocalExecution, openLocalEvidenceTool, selectEvidence,
  openLocalAttemptRecorder, inspectAttemptHistory, openLocalDutyPolicy, capturePolicy, evaluatePolicy, observeHistory, observeState, captureHistory, replayHistory,
  capacityOf, assertCapacityTransition, CAPACITY_PROFILE, LEGACY_CAPACITY_PROFILE, migrateHistory, IronTrellisError, ContinuityError,
  REFUSAL_NOT_RECORDED_REASONS, REFUSAL_POLICY_DEFAULTS, DERIVED_ID_LITERALS, derivedId, REFUSAL_SPOOL_VERSION, refusalSpoolPathFor, refusalSideLogPathFor, spooledRefusalCount, boundedRefusal, drainRefusalSpool, MAX_CLOCK_SKEW_MS, clockAheadOfReader,
} from "./local.ts";
export type {
  LocalOwner, LocalOwnerOptions, WriteResult, Grant, Delegation, Prohibition, Appointment, Unappointment, Termination, RuntimeAdmission, Succession, HandoverReport, RuntimeSessionView, OwnerVerification, VerifyHistoryOptions,
  CheckpointResult, CheckpointRoot, EnsureCheckpointResult, StateRootReport, BudgetDeclaration, BudgetUpdate, CounterpartyKey, HeadroomInput, Headroom, RefusalInput, RecordRefusalOptions, RefusalResult, RefusalNotRecorded, RefusalNotRecordedReason, RefusalPolicy, HostFieldOmitted, RunRefusalReport, EffectInput, CounterpartyEnvelope, CounterpartyReceiptInput, ObservationInput, ObservationResult, SessionWrites,
  OwnerKeyRotation, OwnerKeyRotationResult, PostAppendOutcome, KeyEventBundleOutcome, PreparedOwnerKeyRotation, OwnerRecovery, OwnerRecoveryPlan, PreparedOwnerRecovery, OwnerRecoveryResult, NextKeyCommitment, NextKeyCommitmentResult, KeyEventExport, OwnerKeyStatus, OwnerKeyWarning, KeyCustody, NextKeyFileState, WitnessPolicyUpdate, WitnessChange, AddWitnessOptions, RemoveWitnessOptions, VerifyHistoryWithWitnessesOptions,
  PreparedControlEvent, ControlAuthorizationEntry, ControlAuthorizer, SuccessionInProgress, OwnerPolicyRotation,
  LocalRuntime, LocalRuntimeOptions, Obligation, Assignment, LocalSimulation, LocalSimulationOptions, SimulationOperation, SimulatedAdapter, SimulatedAdapterAttempt,
  LocalExecution, LocalExecutionOptions, LocalOperation, ExecutionMode, SignHash, ExecutionDispatchContext, ExecutionDispatchDecision, LocalExecutionDispatchHooks, LocalEvidenceTool, EvidenceToolOptions, EvidenceSelection, EvidenceRequest,
  LocalAttemptRecorder, OutcomeObservation, AttemptDuty, AttemptDutyAssignment, AttemptDutyReview as AttemptDutyReviewInput, AdditionalPolicy, PolicyRequest, PolicyDecision, PolicyEvidence,
  LocalDutyPolicy, LocalDutyPolicyOptions, DutyFindingSigner, DutyDisposition, DutyContest, DutyPolicyActivation as DutyPolicyActivationInput, DutyDescription, DutyWriteResult, DutyInspection, PreparedDutyOperation,
  Action, Decision as ObservationDecision, Observation, ObservationOptions, CapacityReport, CapacityProfile, MigrationOptions, MigrationResult, IronTrellisErrorCode, ContinuityErrorCode,
} from "./local.ts";
// Which release first reads each format and version label (docs/reference/format-releases.md).
export {
  IRONTRELLIS_RELEASE, FIRST_PUBLIC_RELEASE, FORMAT_RELEASES, FORMAT_LABELS_NOT_READ, FORMAT_LABELS_CONSTRUCTED, FORMAT_LABEL_GRAMMAR, FORMAT_LABEL_MAX_BYTES,
  isEchoableFormatLabel, knownFormatLabel, formatReleaseOf, releaseText, formatLabelNote, formatLabelSentence, formatLabelMessage,
  isKnownFormatLabel, privateFormatLabelMessage,
} from "./format-releases.ts";
export type { FormatLabelKind, FormatRelease, FormatLabelNote } from "./format-releases.ts";
export { createPacketExecutor, selectInput } from "./adapters/packet-executor.ts";
export type { PacketExecutor, PacketExecutorOptions, PacketInspection } from "./adapters/packet-executor.ts";

// ---------------------------------------------------------------- transparency: witness wire formats (docs/WITNESS.md §9)
// Also available as `@ramex-labs/irontrellis/transparency`, under the same names.
export {
  MERKLE_HASH_SIZE, emptyRoot, leafHash, nodeHash, rootOf, MerkleTree, verifyInclusion, verifyConsistency,
  ALG_ED25519, MAX_NOTE_SIGNATURES, NoteError, isValidNoteKeyName, noteKeyHash, verifierKey, parseVerifierKey, noteSignerFromSeed, noteSignerFromKeyObject,
  parseSignerKey, formatSignerKey, generateNoteKey, signNote, openNote, formatCheckpoint, parseCheckpoint,
  HEAD_STATEMENT_VERSION, validateHeadStatement, headStatementHash, signHeadStatement, signHeadStatementSync, validateSignedHeadStatement, verifySignedHeadStatement,
  WITNESS_ENTRY_VERSION, WITNESS_ENTRY_KINDS, encodeEntry, entryLeafHash, validateEntry, WITNESS_RECEIPT_VERSION, buildReceipt, verifyWitnessReceipt, encodeBase64, decodeBase64,
  LATEST_NOTE_VERSION, isValidNonce, newNonce, formatLatestNote, parseLatestNote, verifyLatestNote,
  KEY_EVENT_BUNDLE_VERSION, validateKeyEventBundle, keyEventBundlePathFor,
} from "./transparency/index.ts";
export type {
  NoteSigner, NoteErrorCode, ParsedVerifierKey, OpenedNote, Checkpoint, HeadStatement, SignedHeadStatement, StatementHead, StatementPrevious, SignedHeadStatementVerification,
  WitnessEntry, WitnessEntryKind, RegisteredEntry, HeadEntry, RotatedEntry, EquivocationEntry, SupersededEntry, KeyEventBundle,
  WitnessReceipt, WitnessReceiptFailure, WitnessReceiptVerification, LatestNote, LatestNoteFailure, LatestNoteVerification,
} from "./transparency/index.ts";
// ---------------------------------------------------------------- end transparency
// SPEC §5.1.1: the format-2.1 version set (renamed query-envelope and remote-report acknowledgment literals).
export { QUERY_ENVELOPE_VERSION_2, FORMAT2_1_VERSIONS, FORMAT2_VERSION_SETS, isFormat2_1Versions } from "./events.ts";
export const { acceptsRateCounts, historyVersionSetOf }: typeof stateApi = publicStateAnswers(stateApi);
export { FORMAT2_2_VERSIONS, isFormat2_2Versions, REFUSAL_ACCOUNTING_VERSION, MAX_RATE_COUNT_BATCHES, RATE_COUNT_BATCH_ID } from "./events.ts";
// Version set 2.3 (HISTORY-FORMAT §1; 4ge/4gf): the owner-signed disposition of an override, accept or force path.
export { FORMAT2_3_VERSIONS, isFormat2_3Versions, OVERRIDE_DISPOSITION_VERSION, OVERRIDE_DISPOSITION_OUTCOMES, OVERRIDE_HISTORY_PATHS, OVERRIDE_REASON_MAX_CHARS } from "./events.ts";
export const { acceptsOverrideDispositions }: typeof stateApi = publicStateAnswers(stateApi);
// Version set 2.4 (design 02): storage recovery generations and the (inert) retention policy.
export { FORMAT2_4_VERSIONS, isFormat2_4Versions, STORAGE_GENERATION_EVENT_VERSION, RECORD_RETENTION_VERSION } from "./events.ts";
export {
  STORAGE_ID_LIMIT, RETENTION_POLICY_LIMIT, RETENTION_MINIMUM_DAYS, type StorageGenerationView, type
  StorageGenerationRecordView,
} from "./state.ts";
export const { versionSetAtLeast, storageGenerationView, admittedSince }: typeof stateApi = publicStateAnswers(stateApi);
export { OVERRIDE_NOTICES, noticeForPath, noticeSha256, resolveNotice, type OverrideNotice, type NoticeResolution } from "./notices.ts";
// SAME_APPEND for a writer that signs its own control event under the writer lock (the CLI's anchor).
export { type SameAppendDisposition } from "./owner.ts";
export const { signedWithSameAppendDisposition }: typeof ownerApi = publicStateAnswers(ownerApi);
// The local disposition log (`irontrellis-disposition-log/1`), which the CLI writes before and after every override.
export {
  DISPOSITION_LOG_SCHEMA, REASON_MAX_CHARS, appendIntent, appendOutcome, checkReason, dispositionLogPathFor, identityWords, intentAbandoned, openIntents,
  inspectWitnessRegistration, readDispositionLog, reconcile as reconcileDispositions, recordedArgs, repairTornTail, reportedOperator, scrubUrl, lineSignatureStatus, logImports,
  checkDisclosureIntents, displayComment, intentSameAppend, type LineSignature, type LogImport, type LogImportOptions,
  type AppendOptions as DispositionAppendOptions, type DispositionHistoryRef, type DispositionKeyRole, type DispositionLine, type DispositionOperator,
  type IntentInput, type LogView as DispositionLogView, type OutcomeResult, type RecordedArg,
} from "./dispositions.ts";
export { RATE_COUNT_AUTHORIZATION_VERSION, rateCountChallenge } from "./session-auth.ts";
export {
  RATE_COUNT_PENDING_VERSION, rateCountPendingPathFor, MAX_PENDING_BATCHES, MAX_PENDING_BYTES, noteRateLimited,
  runningRateCount, flushRateCounts, pendingRateCounts, rateCountsWaiting, countIfRateLimited, rateCountOverflow, type
  RateCountOverflow, type RateCountAccess, type RateCountBatch, type RateCountFlush, type RateCountSummary,
} from "./refusal-counts.ts";
export const { rateCountsOf }: typeof refusalCountsApi = publicStateAnswers(refusalCountsApi);
export { QUERY_VERSION_2, QUERY_VERSIONS, isQueryEnvelopeVersion, queryEnvelopeVersionOf } from "./query-codec.ts";
export type { QueryEnvelopeVersion } from "./query-codec.ts";
export {
  REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION_2, REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSIONS, REMOTE_SERVICE_REPORT_PROFILE_2,
  ADAPTER_POLICY_E7_HASH, ADAPTER_POLICY_E8_HASH, ADAPTER_POLICY_E9_HASH, RENAMED_ADAPTER_POLICY_HASHES, renamedAdapterPolicyHash,
  adapterPolicyAllowedForVersionSet, knownAdapterProfileTuple, policyEnablesAttemptDuties, policyEnablesAttemptReviews, policyIsAttemptDutyEdition, remoteServiceReportProfileFor,
} from "./adapter-editions.ts";
export { DEFAULT_FORMAT2_VERSION_SET, FORMAT2_VERSION_SET_NAMES, IRONTRELLIS_WRITTEN_BY } from "./owner.ts";
export type { Format2VersionSet } from "./owner.ts";
export type { WrittenBy } from "./types.ts";

export { relayCommandRowId } from "./events.ts";

// f24 (SPEC-F24-06): the Windows rotation publication helper's refusal table, its approval commands and doctor's findings.
export {
  WINDOWS_HELPER_PROMPT_PATH, ROTATION_BLOCKED_TEXT, ROTATION_BLOCKED_EFFECT, AUDIT_SETTING, rotationBlockedText, windowsHelperStatus, windowsApproveHelper, windowsDoctorFindings,
  type RotationBlockedDetail, type RotationBlockedToken, type RotationStage, type HelperStatus, type ApprovalStepFailure, type WindowsDoctorFinding,
} from "./windows-rotation.ts";

export {
  checkWitnessesBeforeRegistration, witnessRegistrationJournalId, registerApprovedWitness, witnessDisclosureInput,
  witnessDisclosureSigners, type WitnessDisclosureInput, type WitnessDisclosureRequest,
} from "./witness-disclosure.ts";
export const {
  signWitnessRequester, verifyWitnessRequester, outstandingWitnessApprovals, prepareWitnessDisclosure,
  approveWitnessDisclosure, verifyWitnessDisclosure,
}: typeof witnessDisclosureApi = publicStateAnswers(witnessDisclosureApi);
