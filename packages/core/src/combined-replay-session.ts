import type {BackingLine} from './owner-memory-ledger.ts';
/** Private Stage-1 session over the SAME completed Stage-2 owner.
 * Not a FileHistoryStore loader, HistoryFacts issuer, or public State capability.
 * fd stays caller-owned; table offsets refer to the owner's re-encoded spool, or on the held event backing's eligible route
 * (MEM-01 3C C2, the facts bridge only) to the held history itself.
 */
import { EngineError } from './errors.ts';
import { replayHeldWithCombinedOwner } from './replay-held-combined-owner.ts';
import type { CombinedReplayOptions } from './replay-held-combined-owner.ts';
import type { Format2MemoryInputs } from './replay-held-combined-owner.ts';
import { applyEvent } from './replay.ts';
import { admittedCallsFromRecords, type AdmittedCallsInput, type AdmittedCallsPage } from './admitted-call-pages.ts';
import { forkReplayState, forkReplayStatePrivate } from './state.ts';
import type { MutableReplayState } from './state.ts';
import type { CanonicalEvent, ContentHash } from './types.ts';
import type { PositionRow, ScanResult } from './s1/foundation.ts';
import type { WorkFile } from './s1/work-file.ts';

import {summarizeDutiesInReads} from "./history-facts-duty-summary.ts";

type Direct = ReturnType<typeof replayHeldWithCombinedOwner>;
export type ForkKind = 'private' | 'public';
export interface CombinedSessionFork {
  readonly kind: ForkKind;
  readonly isClosed: boolean;
  withRead<T>(operation: (state: Readonly<MutableReplayState>) => T): T;
  apply(event: unknown): ReturnType<typeof applyEvent>;
  root(position?: number): ContentHash | undefined;
  close(): void;
}
export interface CombinedReplaySession {
  readonly scan: Extract<ScanResult, { disposition: 'FORMAT2' }>;
  readonly isClosed: boolean;
  /** Trusted synchronous borrow. State/references must not escape or be mutated. */
  withRead<T>(operation: (state: Readonly<MutableReplayState>) => T): T;
  /** PRIVATE native Store-only idle apply scope. No State/reference may escape. */
  withMutation<T>(operation: (state: MutableReplayState, preparedRead: <R>(projection: (state: Readonly<MutableReplayState>) => R) => R) => T): T;
  /** Scalar private logical index frontier; no authenticated body read. */
  mutationRows(): number;
  event(position: number): CanonicalEvent | undefined;
  eventMetadata(position: number): PositionRow;
  dutySummary(): ReturnType<typeof summarizeDutiesInReads>;
  /** Detached canonical rows from this same owner; no raw store capability. */
  admittedCalls(input: AdmittedCallsInput): AdmittedCallsPage;
  root(position?: number): ContentHash | undefined;
  /** Both Core fork forms borrow the immutable host. Close at callback exit. */
  withFork<T>(kind: ForkKind, operation: (fork: CombinedSessionFork | undefined) => T): T;
  withMemoryProvider<T>(provider: () => Iterable<{ readonly buffer: ArrayBufferLike }>, operation: () => T, line?: BackingLine): T;
  /** Private partial scalar telemetry after a completed read; never a memory/1 report. */
  memoryInputs(): Format2MemoryInputs;
  /** Separate physical Core-file diagnostic; not command-wide live/compaction totals. */
  workFileInputs(): ReturnType<Direct['workFileInputs']>;
  /** The work files the completed owner's components hold (none once closed), for the seal registry's OPEN and CLOSE
   * cross-check. No guard runs: it reads ownership only. */
  workFiles(): Iterable<WorkFile>;
  close(): void;
}
export type CombinedSessionResult =
  | Readonly<{ kind: 'FORMAT2'; session: CombinedReplaySession }>
  | Readonly<{ kind: 'ORDINARY' | 'EMPTY'; scan: ScanResult }>;

const closed = (field: string) => new EngineError('READ_UNAVAILABLE', 'combined session is closed', { reason: 'FACTS_CLOSED', field });
const invalid = (field: string) => new EngineError('INVALID_INPUT', 'synchronous combined session operation required', { field });
function synchronous<T>(result: T): T {
  if (result !== null && (typeof result === 'object' || typeof result === 'function') && typeof (result as { then?: unknown }).then === 'function') throw invalid('asyncCallback');
  return result;
}

/** Never attaches a second event reader, record view, root log, frame or ledger. */
export function openCombinedReplaySession(fd: number, options: CombinedReplayOptions = {}): CombinedSessionResult {
  let direct: Direct | undefined = replayHeldWithCombinedOwner(fd, options);
  if (direct.scan.disposition !== 'FORMAT2') {
    // Preserve the existing real ordinary/empty handoff. No caller-supplied
    // completion flag and no pretend compact acceptance for other formats.
    return Object.freeze({ kind: direct.scan.disposition, scan: direct.scan });
  }
  const scan = direct.scan;
  let isClosed = false, failed = false, primary: unknown, depth = 0;
  const forks = new Set<CombinedSessionFork>();
  const open = (): Direct & { state: MutableReplayState } => {
    if (isClosed || direct?.state === undefined) throw closed('session');
    if (failed) throw primary;
    return direct as Direct & { state: MutableReplayState };
  };
  const poison = (error: unknown): never => {
    if (!failed) { failed = true; primary = error; }
    throw primary;
  };
  const read = <T>(operation: (state: MutableReplayState) => T): T => {
    const owner = open();
    try {
      return owner.withRead(() => {
        depth++;
        try { const result = synchronous(operation(owner.state)); if (failed) throw primary; return result; }
        finally { depth--; }
      });
    } catch (error) { return poison(error); }
  };
  const session: CombinedReplaySession = Object.freeze({
    scan,
    get isClosed() { return isClosed; },
    withRead: read,
    mutationRows: () => open().table.length,
    // PRIVATE native Store scope: idle applyEvent, never nested in runtime.read.
    withMutation<T>(operation: (state: MutableReplayState, preparedRead: <R>(projection: (state: Readonly<MutableReplayState>) => R) => R) => T): T {
      const owner = open();
      if (depth !== 0) return poison(invalid('mutationDuringBorrow'));
      depth++;
      try {
        const result = synchronous(operation(owner.state, projection => owner.withRead(() => synchronous(projection(owner.state)))));
        if (failed) throw primary;
        return result;
      } catch (error) { return poison(error); }
      finally { depth--; }
    },
    event: (position: number) => read(state => state.events[position]),
    eventMetadata: (position: number) => read(() => open().table.get(position)),
    dutySummary() {
      const owner = open();
      try { return summarizeDutiesInReads(owner.state, visit => read(visit)); }
      catch (error) { return poison(error); }
    },
    admittedCalls: (input: AdmittedCallsInput) => read(() => {
      const store = open().store;
      if (store === undefined) throw closed('canonicalRecords');
      return admittedCallsFromRecords(store, input, scan.lineCount);
    }),
    root: (position?: number) => read(state => state.stateRoots[position ?? state.events.length - 1]),
    withFork<T>(kind: ForkKind, operation: (fork: CombinedSessionFork | undefined) => T): T {
      if (kind !== 'private' && kind !== 'public') throw invalid('fork.kind');
      return read(host => {
        let state = kind === 'private' ? forkReplayStatePrivate(host) : forkReplayState(host);
        if (state === undefined) return synchronous(operation(undefined));
        let forkClosed = false, forkFailed = false, forkPrimary: unknown;
        const forkOpen = (): MutableReplayState => {
          open();
          if (forkClosed || state === undefined) throw closed('fork');
          if (forkFailed) throw forkPrimary;
          return state;
        };
        const use = <U>(body: (value: MutableReplayState) => U): U => {
          const current = forkOpen();
          try { const result = synchronous(body(current)); if (forkFailed) throw forkPrimary; return result; }
          catch (error) { if (!forkFailed) { forkFailed = true; forkPrimary = error; } throw forkPrimary; }
        };
        const fork: CombinedSessionFork = Object.freeze({
          kind,
          get isClosed() { return isClosed || forkClosed; },
          withRead: use,
          apply: (event: unknown) => use(current => applyEvent(current, event)),
          root: (position?: number) => use(current => current.stateRoots[position ?? current.events.length - 1]),
          close() { if (forkClosed) return; forkClosed = true; state = undefined; forks.delete(fork); },
        });
        forks.add(fork);
        try { return synchronous(operation(fork)); }
        finally { fork.close(); }
      });
    },
    withMemoryProvider<T>(provider: () => Iterable<{ readonly buffer: ArrayBufferLike }>, operation: () => T, line: BackingLine = 'unclassified'): T {
      const owner = open();
      try {
        return owner.withMemoryProvider(provider, () => {
          depth++;
          try { const result = synchronous(operation()); if (failed) throw primary; return result; } finally { depth--; }
        }, line);
      } catch (error) { return poison(error); }
    },
    memoryInputs() {
      const owner=open();
      if(depth!==0)return poison(invalid('memoryDuringBorrow'));
      try{return owner.memoryInputs();}catch(error){return poison(error);}
    },
    workFiles(): Iterable<WorkFile> { const owner = direct; return isClosed || owner === undefined ? [] : owner.workFiles(); },
    workFileInputs(){const owner=open();if(depth!==0)return poison(invalid('workFileInputsDuringBorrow'));try{return owner.workFileInputs();}catch(error){return poison(error);}},
    close() {
      if (isClosed) return;
      if (depth !== 0) throw invalid('closeDuringBorrow');
      isClosed = true;
      for (const fork of forks) fork.close();
      const owner = direct; direct = undefined;
      owner?.recordView?.close();
    },
  });
  return Object.freeze({ kind: 'FORMAT2', session });
}
