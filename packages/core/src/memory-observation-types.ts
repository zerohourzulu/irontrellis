// Raw owner views for the conditional test reader. All iterables are borrowed synchronously.
import type {BackingLine, OwnerMemoryLedger} from './owner-memory-ledger.ts';
import type {EntityRuntime} from './entity-runtime.ts';

type Views = Iterable<{readonly buffer: ArrayBufferLike}>;
export type AllocationReader = (sink: {
  provider(name: PropertyKey, line: BackingLine, views: Views): void;
  scope(line: BackingLine, views: Views, textUnits: number): void;
  text(line: BackingLine, bytes: number): void;
}) => void;

export type MemoryObservation = Readonly<{
  auditStagingPolls?:boolean;
  buffers?: (owner: OwnerMemoryLedger, read: AllocationReader) => ((
    current: Readonly<Record<BackingLine, number>>,
    withText: Readonly<Record<BackingLine, number>>
  ) => void) | undefined;
  commit?: (owner: OwnerMemoryLedger, runtime: EntityRuntime, position: number) => void;
  pass?: (owner: OwnerMemoryLedger, counts: () => Readonly<Record<string,number>>) => void;
  budgets?: Readonly<{bodyBudgetBytes: number; entityCacheBudgetBytes: number; eventCacheEntries: number}>;
}>;
