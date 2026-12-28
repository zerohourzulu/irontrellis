/**
 * Trusted integration-host interface (port of Core 0.3 `adapter.ts`): the
 * engine functions an adapter author needs, without the `Portable` prefix.
 * Never expose these handles as agent tools.
 */
import { publicStateAnswers } from "./replay-generation.ts";
import * as admissionApi from "./admission.ts";
import * as authorityApi from "./authority.ts";
import * as observationApi from "./observation.ts";
import * as capacityApi from "./capacity.ts";
import * as outboxRelayApi from "./outbox-relay.ts";

export {
  ADAPTER_POLICY_E5_HASH, REMOTE_SERVICE_REPORT_ADAPTER_ID, approvedAdapterProfileForPolicy, createRemoteServiceReportAcknowledgment, adapterAcknowledgmentEvidence,
  policyEnablesAttemptDuties, policyEnablesAttemptReviews, policyIsAttemptDutyEdition, remoteServiceReportProfileFor,
} from "./adapter-editions.ts";
export type { AdapterAcknowledgment as RemoteServiceReportAcknowledgment } from "./adapter-editions.ts";
export { canonicalEncode, captureValue as immutableProtocolValue } from "./canonical.ts";
export { hashCanonical } from "./hash.ts";
export { deriveAdapterIdentity } from "./admission.ts";
export const { admissionControlIsCurrent }: typeof admissionApi = publicStateAnswers(admissionApi);
export const { evaluateReceiptPolicy }: typeof authorityApi = publicStateAnswers(authorityApi);
// Independent review step 5b §0: the adapter subpath hands out the public store (format 2 writes only, A-185.3), never store.ts.
export { openHistoryStore, createHistoryStore } from "./store-public.ts";
export type { HistoryStore } from "./store.ts";
export type { TransactionAdapter, AdmittedTransactionSubmission, AdapterSubmissionResult } from "./coordinators.ts";
export { openLocalExecution, createLocalExecutionPool } from "./execution.ts";
// The ordinary Hooks host may bind an omitted domain while Core retains its one store.
export { openHistoryBoundLocalOwner } from "./owner.ts";
export type { HistoryBoundLocalOwnerOptions } from "./owner.ts";
// Trusted gateway hosts receive one opaque owner, never a boundary-mode raw store.
export { openGatewaySharedCore, openRelayOperator } from "./store.ts";
export { historyCheckOf, type HistoryCheck } from "./store.ts";
export type { RelayOperator, RelayOperatorOptions, RelayOperatorHost, RelayOperatorInput, RelayOperatorRecordResult } from "./relay-operator.ts";
export type { SharedCore, SharedCoreOptions, SharedStorageBinding, SharedOperationFacts, SharedInspectionFacts, SharedPermissionRequest, SharedPermissionFacts, SharedTransactionAdapter, SharedDispatchHooks, SharedRecording, RelayStepWriter, RelayStepResult, RelayDispatchFacts } from "./execution.ts";
export type { RelayRowReceipt, RelayRowWriteResult } from "./session-writes.ts";
export type { RecordReadSelector, RecordReadFacts, RelayRecordReadFacts, RelayHostFacts } from "./record-read-facts.ts";
export { relayCommittedReceiptOf } from "./session-writes.ts";
export type { PackedItemFacts, PackedItemRequest, PackedItemRetention } from "./packed-item-facts.ts";
export type { LocalExecutionPool } from "./execution.ts";
export type { LocalExecutionOptions } from "./execution.ts";
export { captureHistory, replayHistory, observeHistory } from "./observation.ts";
export const { observeState }: typeof observationApi = publicStateAnswers(observationApi);
export { captureData, record, identifier, requireCondition } from "./input.ts";
export type { AuthorizationDomain, CanonicalEvent, HistoryHead, ReplayState } from "./types.ts";
// Storage on format 2: the configured store, the state, and history transfer through the export view.
export {
  HISTORY_PROFILE, openConfiguredEventStore, stateOf, TRANSFER_VERSION, TRANSFER_STORAGE_LIMITS, createHistoryTransfer, openCheckpointStorage,
} from "./adapter-storage.ts";
export type {
  HistoryLocation, ConfiguredEventStore, ExportViewHeader, TransferSegment, TransferManifest, HistoryTransfer, VerifiedHistory, CheckpointStorage, CheckpointStorageHooks, TransferErrorCode,
} from "./adapter-storage.ts";
export { EXPORT_VERSION, exportView, verifyExportView } from "./export-view.ts";
export type { ExportView, ExportViewInput, ExportVerification } from "./export-view.ts";
export { CAPACITY_PROFILE } from "./capacity.ts";
export const { capacityOf }: typeof capacityApi = publicStateAnswers(capacityApi);
export type { CapacityReport } from "./capacity.ts";

// Pure relay decisions and bounded data; no history/store capability.
export {
  relayCallDecision, relayAnchoredProposal, confirmRelay, classifyRelayWrite, relayQueueRow, relayApplyRowEffect,
  relayCodeMessage, RELAY_CODES,
} from "./outbox-relay.ts";
export const { relayLogDataOf, relayRecordOf }: typeof outboxRelayApi = publicStateAnswers(outboxRelayApi);
export type { RelayLogQuery, RelayLogData, RelayRecord, RelayAdmissionData, RelayPolicyData, RelayRowSummary, RelayStorageState, RelayCallContext, RelayCallDecision, RelayAnchorReport, RelayAnchoredDecision, RelayQueueInput, RelayQueueRow, RelayWriteClassification, RelayCodeUse } from "./outbox-relay.ts";

// Held-descriptor read-only facts; never exported from the package main entry.
export {openHistoryFacts} from './history-facts.ts';
export type {HistoryFacts,HistoryFactsInput} from './history-facts.ts';
