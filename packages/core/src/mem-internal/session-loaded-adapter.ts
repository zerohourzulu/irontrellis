import { tightOwnedLastLine } from './owned-tail-copy.ts';
/** Private Loader boundary. Only the bound Root factory can create its session.
 * A source FD transfers to LoadedSessionOwner only on SESSION success; errors
 * and ordinary handoffs leave it with the caller.
 */
import { createHash } from 'node:crypto';
import { fstatSync, readSync } from 'node:fs';
import { LoadedSessionOwner, type OriginalIdentity, type OriginalSnapshot, type ReadSession } from './loaded-session-owner.ts';

const FIELDS = ['dev', 'ino', 'size', 'mode', 'uid', 'gid', 'nlink', 'mtimeNs', 'ctimeNs'] as const;
const CHUNK = 1_048_576, LINE = 8_388_608;
export type SourceSnapshot = Readonly<{ format: string; bytes: number; events: number; sha256: string; identity: OriginalIdentity }>;
export interface SourceReadSession<State> extends ReadSession<State> { readonly source: SourceSnapshot; }
type FactoryResult<State, Scan> = Readonly<{ kind: 'SESSION'; replay: SourceReadSession<State> }> | Readonly<{ kind: 'ORDINARY_HANDOFF'; scan: Scan }>;
export type ErrorFactory = (code: 'READ_UNAVAILABLE' | 'HISTORY_CONFLICT', message: string, detail: Readonly<Record<string, unknown>>) => Error;

function attachCleanup(first: unknown, cleanup: unknown): void {
  if (first instanceof Error && Object.isExtensible(first)) {
    try {
      const prior = Object.getOwnPropertyDescriptor(first, 'cleanupError');
      if (prior === undefined || 'value' in prior) {
        Object.defineProperty(first, 'cleanupError', { value: prior === undefined ? cleanup : new AggregateError([prior.value, cleanup], 'LOADED_SOURCE_CLEANUP_FAILURES'), configurable: true });
        return;
      }
    } catch {}
  }
  throw new AggregateError([first, cleanup], 'LOADED_SOURCE_AND_CLEANUP_FAILURE');
}

/** Original bytes only. Root spool positions/digests never select FD ranges. */
function originalSnapshot(fd: number, expected: SourceSnapshot, error: ErrorFactory): OriginalSnapshot {
  const conflict = () => error('HISTORY_CONFLICT', 'original source changed during Loaded handoff', { reason: 'CHANGED_DURING_RUN' });
  const stat = () => {
    try {
      const s = fstatSync(fd, { bigint: true });
      if (!s.isFile() || s.size < 0n || s.size > BigInt(Number.MAX_SAFE_INTEGER)) throw conflict();
      return s;
    } catch (cause) {
      if (cause instanceof Error && (cause as { code?: unknown }).code === 'HISTORY_CONFLICT') throw cause;
      throw error('READ_UNAVAILABLE', 'cannot stat original source', { reason: 'SOURCE_METADATA_IO', cause });
    }
  };
  const before = stat();
  if (!Number.isSafeInteger(expected.bytes) || expected.bytes < 1 || before.size !== BigInt(expected.bytes) || !FIELDS.every(field => before[field] === expected.identity[field])) throw conflict();
  const read = (bytes: Buffer, offset: number, length: number, position: number): number => {
    try { return readSync(fd, bytes, offset, length, position); }
    catch (cause) { throw error('READ_UNAVAILABLE', 'cannot read original source', { reason: 'SOURCE_METADATA_IO', cause }); }
  };
  const hash = createHash('sha256'), chunk = Buffer.allocUnsafeSlow(Math.min(CHUNK, expected.bytes));
  for (let at = 0; at < expected.bytes;) {
    const n = read(chunk, 0, Math.min(chunk.length, expected.bytes - at), at);
    if (n === 0) throw conflict();
    hash.update(chunk.subarray(0, n)); at += n;
  }
  if (hash.copy().digest('hex') !== expected.sha256) throw conflict();
  const tail = Buffer.allocUnsafeSlow(Math.min(LINE + 2, expected.bytes));
  for (let at = 0; at < tail.length;) {
    const n = read(tail, at, Math.min(CHUNK, tail.length - at), expected.bytes - tail.length + at);
    if (n === 0) throw conflict();
    at += n;
  }
  if (tail[tail.length - 1] !== 10) throw conflict();
  const previous = tail.lastIndexOf(10, tail.length - 2);
  if (previous === -1 && tail.length !== expected.bytes) throw conflict();
  const lastLine = tightOwnedLastLine(tail.subarray(previous + 1));
  if (lastLine.length > LINE + 1) throw conflict();
  const after = stat();
  if (!FIELDS.every(field => before[field] === after[field])) throw conflict();
  const identity = Object.freeze(Object.fromEntries(FIELDS.map(field => [field, before[field]]))) as OriginalIdentity;
  return Object.freeze({ format: expected.format, size: expected.bytes, sha256: expected.sha256, runningHash: hash, identity, lastLine });
}

export function openPrivateLoaded<State, Scan>(
  fd: number,
  open: (fd: number) => FactoryResult<State, Scan>,
  error: ErrorFactory,
): Readonly<{ kind: 'SESSION'; owner: LoadedSessionOwner<State>; replaySource: SourceSnapshot }> | Readonly<{ kind: 'ORDINARY_HANDOFF'; scan: Scan }> {
  const result = open(fd);
  if (result.kind === 'ORDINARY_HANDOFF') return result;
  try {
    const source = originalSnapshot(fd, result.replay.source, error);
    const owner = new LoadedSessionOwner(result.replay, fd, source);
    return Object.freeze({ kind: 'SESSION', owner, replaySource: result.replay.source });
  } catch (primary) {
    try { result.replay.close(); } catch (cleanup) { attachCleanup(primary, cleanup); }
    throw primary;
  }
}
