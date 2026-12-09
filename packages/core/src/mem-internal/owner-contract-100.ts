/** Shared types for the private loaded owner; no runtime state or exports. */
import type { Hash } from 'node:crypto';
/** Synchronous replay-session contract consumed by the private owner. */
export interface ReadSession<State> {
    readonly source: Readonly<{ events: number }>;
    withMutation<Result>(work: (state: State, preparedRead: <R>(projection: (state: Readonly<State>) => R) => R) => Result): Result;
    mutationRows(): number;
    withRead<Result>(work: (state: Readonly<State>) => Result): Result;
    materializeOrdinary(): State;
    readonly isClosed: boolean;
    close(): void;
}
export type OriginalIdentity = Readonly<{
    dev: bigint;
    ino: bigint;
    size: bigint;
    mode: bigint;
    uid: bigint;
    gid: bigint;
    nlink: bigint;
    mtimeNs: bigint;
    ctimeNs: bigint;
}>;
/** Constructed by actual original-FD scanning, never Root spool metadata.
 * The source loader retains its SHA continuation separately. These are fixed
 * metadata and a bounded native tail copy, not a second replay/index owner.
 */
export type OriginalSnapshot = Readonly<{
    format: string;
    size: number;
    sha256: string;
    runningHash: Hash;
    identity: OriginalIdentity;
    lastLine: Buffer | undefined;
}>;
export type SourceTailShape = Readonly<{ bytes: number; byteOffset: number; backingBytes: number }>;
export type TailReadFacts = Readonly<{ previousSize: number; requestedSize: number; bytesRead: number; readAttempts: number; prefixVerifiedBytes: number }>;
export type OriginalTailObservation = Readonly<{ status: 'READ_COMPLETE'; previousSize: number; tailBytes: number; size: number; sha256: string; lastLine: (SourceTailShape & Readonly<{sha256: string}>) | undefined; readAttempts: number; prefixVerifiedBytes: number }>;
/** Only the actual native Store consumes these callback-scoped controls/buffers. */
export interface PrivateTailControls<State> {
    read(requestedOriginalSize: number): Buffer;
    observation(bytes: Buffer): OriginalTailObservation;
    apply<Result>(bytes: Buffer, work: (state: State, preparedRead: <R>(projection: (state: Readonly<State>) => R) => R) => Result): Result;
}
