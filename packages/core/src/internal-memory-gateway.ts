/** Internal MEM bridge for the separately packaged Gateway. Not a stable public API.
 * Explicit consumed symbols only; no root-index expansion or test/writer capability exports. */
import { publicStateAnswers } from "./replay-generation.ts";
import * as recordReadFactsApi from "./record-read-facts.ts";
import * as storeApi from "./store.ts";

export { captureAdmittedCallsInput } from "./admitted-call-pages.ts";
export type { AdmittedCallRow, AdmittedCallsInput, AdmittedCallsPage } from "./admitted-call-pages.ts";
export type { AnchorEntrySequence, AnchorTarget, PinnedHeadStatus } from "./anchor.ts";
export { openCombinedReplaySession } from "./combined-replay-session.ts";
export type { CombinedReplaySession } from "./combined-replay-session.ts";
export { entityRuntime } from "./entity-runtime.ts";
export { EngineError } from "./errors.ts";
export { permissionSnapshotLimit } from "./input.ts";
// MR-417, MR-476 D: the gateway's exit waits for a command signer's pending tree kill (Windows) and says each one it could not confirm.
export { treeKillOutcomes, type TreeKillOutcome } from "./custody/command.ts";
export { ABSOLUTE_PATH, historyReaderText, INTERNAL_INVARIANT_STEP, INVALID_HISTORY_REASONS, LINE_REFUSAL_TEMPLATES } from "./history-reader-text.ts";
export { assembleExperimentalOrdinaryCommandMemory } from "./experimental-command-memory.ts";
export type { ExperimentalOrdinaryMemoryReport } from "./experimental-command-memory.ts";
export { openInspectAnchorBacking, snapshotAnchorChunks, snapshotBorrowedAnchors } from "./history-facts-anchor-stream.ts";
export type { InspectAnchorSnapshot } from "./history-facts-anchor-stream.ts";
export { openHeldHistoryFacts } from "./history-facts-held-owner.ts";
export { withNativeOwner } from "./native-buffer-owner.ts";
export { capturePositionPage, capturePositions } from "./history-facts-inputs.ts";
export { openPreparedFactsReplay } from "./history-facts-prepared-replay.ts";
export { createHistoryFactsQueries } from "./history-facts-queries.ts";
export { assertHistoryFactsMayOpen, enterOrdinaryReaderTenure } from "./history-facts-writer-fence.ts";
export { finishCommandMemoryReport } from "./history-memory-report.ts";
export type { CommandMemoryReport } from "./history-memory-report.ts";
export { IronTrellisError, captureData, contentHash, identifier, record, time } from "./input.ts";
export { CompactAnchorJsonText } from "./inspect-anchor-json-text.ts";
export { InspectMetadataWork, InspectSequenceSet } from "./inspect-metadata-work.ts";
export type { MetadataKey, MetadataTable } from "./inspect-metadata-work.ts";
export { finishOrdinaryMemoryReport, openOrdinaryHeldReplay } from "./ordinary-held-replay.ts";
export type { OrdinaryHeldReplay, OrdinaryMemoryReport } from "./ordinary-held-replay.ts";
export { OwnerMemoryLedger } from "./owner-memory-ledger.ts";
export { allocationOriginReader, dedicatedArray, dedicatedBuffer, dedicatedBytes, dedicatedRead, stagingBuffer, storeOf } from "./staging-buffer.ts";
export { BackingVersion } from "./backing-version.ts";
export { captureRecordReadSelector } from "./record-read-facts.ts";
export const { projectRecordReadFacts }: typeof recordReadFactsApi = publicStateAnswers(recordReadFactsApi);
export type { RecordReadFacts, RecordReadSelector } from "./record-read-facts.ts";
export { parseInspectPin, readHeldHistoryFormat, takeExperimentalOrdinaryStoreMemoryReport } from "./store.ts";
export const { judgeInspectReplay }: typeof storeApi = publicStateAnswers(storeApi);
export type { ContentHash, Format2VersionSet } from "./types.ts";
export { openOfflineFactsWitnessSession } from "./witness-session.ts";
// f22 step 2 (LAYER-DESIGN-02 §2): the pure refusal helpers (safe tokens, the closed errno list, own data reads, effect sentences).
export { refusalShape } from "./refusal-shape.ts";
export type { FileErrno, RefusalEffect, RefusalRow } from "./refusal-shape.ts";
// f24 (MR-225, MR-226): the Windows approve step that HELPER_NOT_APPROVED names, for the surfaces that pin it; not public.
export { WINDOWS_APPROVE_STEP } from "./windows-rotation.ts";
export type { WitnessSession } from "./witness-session.ts";
export { inspectMinimumPolicyMetadata, inspectMinimumPolicyPath, inspectMinimumPolicyReadFailure, parseInspectMinimumPolicy, parseInspectWitnessReadEvidence, parseInspectWitnessReadParts, parseInspectWitnessReadSource, parseInspectWitnessState } from "./witness-state.ts";
export type { MinimumWitnessPolicy, WitnessStateDoc } from "./witness-state.ts";
