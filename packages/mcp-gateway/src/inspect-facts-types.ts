/** Private read consumer surface; acquisition/issuance lives only in the actual owner factory. */
import type { ContentHash, HistoryHead, StorageGenerationView, AuthorizationDomain } from '@ramex-labs/irontrellis';
import type { RecordReadFacts, RecordReadSelector } from "@ramex-labs/irontrellis/internal-memory/gateway";
export type InspectPassIdentity = Readonly<{ historyId: ContentHash; head: HistoryHead; bytes: number; sha256: string; events: number; admissions: number; format: string }>;
/** Identity of bytes actually judged by a completed format-2 factory, not a caller-provided receipt. */
export type CompanionByteIdentity=Readonly<{bytes:number;sha256:string}>;
export type HistoryFactsIdentity=InspectPassIdentity&Readonly<{
  versionSet: import("@ramex-labs/irontrellis/internal-memory/gateway").Format2VersionSet;
  domain:AuthorizationDomain;
  companions:Readonly<{pin?:CompanionByteIdentity;anchors?:CompanionByteIdentity;witness?:CompanionByteIdentity;migrated?:CompanionByteIdentity}>;
  pinnedHeadStatus:import("@ramex-labs/irontrellis/internal-memory/gateway").PinnedHeadStatus;
  remoteWitnessCheck:'NOT_REQUIRED'|'SKIPPED';loadedBy:'FULL_REPLAY';
}>;
export type PositionBatch = Readonly<{ pass: InspectPassIdentity; rows: readonly Readonly<{ position: number; hash: ContentHash | null }>[] }>;
export interface InspectPackedFacts {
  readonly identity: InspectPassIdentity;
  storage(slot: string): StorageGenerationView;
  positions(positions: readonly number[]): PositionBatch;
  /** Explicit opt-in proposed bounded page: at most 64 total occurrences, including duplicates. */
  positionsPage(positions: readonly number[]): PositionBatch;
  issued(batch: unknown): boolean;
}

/** SPEC §5.3: a captured row, not the live relay envelope and not an authority flag. */
export type InspectRecordReadRow = Readonly<{ selector: RecordReadSelector; operation: RecordReadFacts }>;
export type InspectRecordReadBatch = Readonly<{
  scope: 'OFFLINE_COMPLETED_PASS';
  pass: Readonly<{ historyId: ContentHash; head: HistoryHead; bytes: number; sha256: string; batch: number }>;
  rows: readonly InspectRecordReadRow[];
}>;
