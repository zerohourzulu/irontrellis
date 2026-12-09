/**
 * `@ramex-labs/irontrellis/store` and the package root's store entry points (A-185.3): `openHistoryStore` refuses
 * `readOnlyFormats: false` and `createHistoryStore` refuses a legacy or format-1 genesis. The format-1-era writer is test
 * tooling (`@ramex-labs/irontrellis/internal-format1`). TEST-SEAMS-01 (Astra-Sec 131736Z finding 2): the fence lives in
 * store.ts's writers themselves, so this module re-exports them; a deep import of dist/store.js meets the same fence.
 */

// Step 5d (P2-2): an explicit list, not `export *`, so a module-internal export of store.ts (witnessSessionOf, which can change the
// persisted witness side file) is never published by accident.
export {
  FORMAT_READ_ONLY_DEFAULT, MIGRATED_MARKER_VERSION, migratedMarkerPathFor, canonicalPath, markerTargetOf, markerTargetPath, readMigratedMarker,
  PINNED_HEAD_VERSION, LOCK_STALE_MS, HISTORY_FILE_LIMITS, readGenesisLine,
  SPECULATIVE_REPLAY_MIN_RECORDS,
} from "./store.ts";
export type { StoreFormat, HeadAttestation, PinnedHead, StoreOptions, TrustMode, MigratedMarker, RemoteVerifyOptions, RepinOptions, HistoryStore } from "./store.ts";
export { openHistoryStore, createHistoryStore, quarantineRotationBatch, withRotationRepairCustody, repairRotationBatch, inspectRotationBatch } from "./store.ts";
