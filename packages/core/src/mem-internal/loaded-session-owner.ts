/** Typed restoration of the retained private owner implementation. */
import type { ReadSession, OriginalSnapshot, OriginalIdentity, OriginalTailObservation, TailReadFacts, PrivateTailControls } from './owner-contract-100.ts';
export type { ReadSession, OriginalIdentity, OriginalSnapshot, OriginalTailObservation, TailReadFacts, SourceTailShape, PrivateTailControls } from './owner-contract-100.ts';
import { tightOwnedLastLine, tailShape } from './owned-tail-copy.ts';
/** Private ownership component. No Root module import or public store export.
 * The real Root facade is supplied only by the eventual isolated loader.
 */
import { createHash } from 'node:crypto';
import { closeSync, fstatSync, statSync, readSync, type BigIntStats } from 'node:fs';
import { EngineError } from '../errors.ts';
export class LoadedLifetimeError extends Error {
    readonly reason: 'CLOSED' | 'ACTIVE_BORROW' | 'ASYNC_BORROW' | 'ACTIVE_COMMAND' | 'INVALID_RECEIPT' | 'MISSING_RECEIPT';
    constructor(reason: LoadedLifetimeError['reason']) {
        super(`private Loaded session ${reason.toLowerCase()}`);
        this.reason = reason;
    }
}
function attachCleanup(first: unknown, secondary: unknown): void {
    if (first instanceof Error && Object.isExtensible(first)) {
        try {
            const prior = Object.getOwnPropertyDescriptor(first, 'cleanupError');
            if (prior === undefined || 'value' in prior) {
                const value = prior === undefined ? secondary : new AggregateError([prior.value, secondary], 'LOADED_MULTIPLE_CLEANUP_FAILURES');
                Object.defineProperty(first, 'cleanupError', { value, configurable: true });
                return;
            }
        }
        catch { }
    }
    throw new AggregateError([first, secondary], 'LOADED_PRIMARY_AND_CLEANUP_FAILURE');
}
type AppendPending = { token: object; receipt: Readonly<{token: object; source: OriginalSnapshot}> | undefined };
type TailObserved = { token: object; bytes: Buffer; source: OriginalSnapshot; observation: OriginalTailObservation };
type TailPending = { token: object; readAttempts: number; observed: TailObserved | undefined; applied: boolean; failed: boolean; primary: unknown; stagedSource: OriginalSnapshot | undefined; stagedRows: number | undefined };
/** Takes exclusive ownership of a successful Root session plus caller-opened
 * original FD. The Root contract never owns that FD. No external reference to
 * session may continue borrowing/closing it after this ownership transfer.
 * RootState and borrowed FD must not escape synchronous callbacks. Metadata
 * receipts are detached copies (hash/identity/tail); those may be retained.
 * JS cannot revoke escaped references; no RootState exception is granted.
 */
export class LoadedSessionOwner<State> {
    #session: ReadSession<State> | undefined;
    #fd: number | undefined;
    #source: OriginalSnapshot | undefined;
    #sourceTailBeforeCopy: import('./owner-contract-100.ts').SourceTailShape | undefined;
    #borrows = 0;
    #pending: AppendPending | TailPending | undefined;
    #revision = 0;
    #initialSha: string;
    #publishedRows: number;
    #logicalRows: number;
    #currentPath: string | undefined;
    #checkPending() {
        if (this.#pending !== undefined) throw new LoadedLifetimeError('ACTIVE_COMMAND');
    }
    #same(a: OriginalIdentity, b: OriginalIdentity, fields: ReadonlyArray<keyof OriginalIdentity> = ['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs']) {
        return fields.every(field => a[field] === b[field]);
    }
    #sourceGuard(path: string) {
        const held = fstatSync(this.#fd!, { bigint: true });
        const named = statSync(path, { bigint: true });
        if (!this.#same(held, this.#source!.identity) || !this.#same(held, named))
            throw new EngineError('HISTORY_CONFLICT', 'original source changed before command', { reason: 'CHANGED_DURING_RUN' });
    }
    // Opaque token and expected bytes are created/consumed only in this synchronous
    // Store call. No caller Boolean/hash dictionary can authorize publication.
    // The generic read-session ABI is retained. Native mutation callbacks supply
    // replay states whose events view owns the logical row count; the localized
    // assertions below express that existing internal invariant without changing reads.
    withAppend<Result>(path: string, operation: (state: State, confirm: (bytes: Buffer) => void, preparedRead: <R>(projection: (state: Readonly<State>) => R) => R) => Result): Result {
        this.#open(); this.#checkPending();
        if (this.#borrows !== 0) throw new LoadedLifetimeError('ACTIVE_BORROW');
        this.#sourceGuard(path);
        const token = Object.freeze({});
        const pending: AppendPending = { token, receipt: undefined };
        this.#pending = pending;
        try {
            const value = this.#session!.withMutation((state, preparedRead) => {
                this.#logicalRows = (state as State & { events: readonly unknown[] }).events.length;
                const result = operation(state, bytes => {
                    if (this.#pending !== pending || pending.receipt !== undefined)
                        throw new LoadedLifetimeError('INVALID_RECEIPT');
                    try {
                        const before = this.#source!.identity;
                        const held = fstatSync(this.#fd!, { bigint: true });
                        const named = statSync(path, { bigint: true });
                        if (!this.#same(held, named) || !this.#same(held, before, ['dev','ino','mode','uid','gid','nlink']) ||
                            held.size !== BigInt(this.#source!.size + bytes.length)) throw new Error('original append identity/size mismatch');
                        const hash = this.#source!.runningHash.copy();
                        const chunk = Buffer.allocUnsafeSlow(Math.min(1024 * 1024, Math.max(1, bytes.length)));
                        for (let offset = 0; offset < bytes.length;) {
                            const length = Math.min(chunk.length, bytes.length - offset);
                            const got = readSync(this.#fd!, chunk, 0, length, this.#source!.size + offset);
                            if (got <= 0 || !chunk.subarray(0, got).equals(bytes.subarray(offset, offset + got))) throw new Error('original append bytes mismatch');
                            hash.update(chunk.subarray(0, got)); offset += got;
                        }
                        const after = fstatSync(this.#fd!, { bigint: true });
                        if (!this.#same(after, held) || !this.#same(after, statSync(path, { bigint: true }))) throw new Error('original append changed during confirmation');
                        const start = bytes.lastIndexOf(10, bytes.length - 2) + 1;
                        pending.receipt = Object.freeze({ token, source: Object.freeze({ ...this.#source!,
                            size: Number(after.size), sha256: hash.copy().digest('hex'), runningHash: hash,
                            identity: Object.freeze(Object.fromEntries((['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs'] as const).map(field => [field, after[field]]))) as OriginalIdentity,
                            lastLine: tightOwnedLastLine(bytes.subarray(start)) }) });
                    } catch (error) {
                        throw new EngineError('WRITE_UNCONFIRMED', 'original append verification failed', { mayHaveCommitted: true, reason: 'POST_APPEND_VERIFICATION_FAILED', cause: (error as { code?: unknown } | null | undefined)?.code });
                    }
                }, preparedRead);
                this.#logicalRows = (state as State & { events: readonly unknown[] }).events.length;
                return result;
            });
            if (pending.receipt?.token !== token) throw new LoadedLifetimeError('MISSING_RECEIPT');
            try {
                const final = fstatSync(this.#fd!, { bigint: true });
                if (!this.#same(final, pending.receipt.source.identity) || !this.#same(final, statSync(path, { bigint: true }))) throw new Error('original append changed before publication');
            } catch (error) {
                throw new EngineError('WRITE_UNCONFIRMED', 'original append verification failed', { mayHaveCommitted: true, reason: 'POST_APPEND_VERIFICATION_FAILED', cause: (error as { code?: unknown } | null | undefined)?.code });
            }
            this.#source = pending.receipt.source;
            this.#publishedRows = this.#logicalRows;
            this.#revision++;
            this.#currentPath = path;
            return value;
        } finally { this.#pending = undefined; }
    }
    #lastTailRead: TailReadFacts | undefined;
    tailProbe(path: string, expectedSize: number): boolean {
        this.#open(); this.#checkPending();
        const held = fstatSync(this.#fd!, { bigint: true }), named = statSync(path, { bigint: true });
        return Number.isSafeInteger(expectedSize) && expectedSize >= this.#source!.size &&
            held.size === BigInt(expectedSize) && this.#same(held, named) &&
            this.#same(held, this.#source!.identity, ['dev','ino','mode','uid','gid','nlink']);
    }
    /** PRIVATE native tail controls. Raw buffers/receipt tokens never leave Store.
     * Prefix verification is additional O(prefix) IO, not a native-tail memory bound.
     */
    withTail<Result>(path: string, operation: (control: PrivateTailControls<State>) => Result, canPublish: () => void): Result {
        this.#open(); this.#checkPending();
        if (this.#borrows !== 0) throw new LoadedLifetimeError('ACTIVE_BORROW');
        const original = this.#source!;
        const token = Object.freeze({});
        const pending: TailPending = { token, readAttempts: 0, observed: undefined, applied: false, failed: false, primary: undefined, stagedSource: undefined, stagedRows: undefined };
        this.#lastTailRead = undefined;
        this.#pending = pending;
        const conflict = (reason: string) => new EngineError('HISTORY_CONFLICT', 'original source changed during tail acceptance', { reason });
        const identity = (stat: BigIntStats): OriginalIdentity => Object.freeze(Object.fromEntries((['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs'] as const).map(field => [field, stat[field]]))) as OriginalIdentity;
        const rejectToken = () => {
            if (!pending.failed) { pending.failed = true; pending.primary = new LoadedLifetimeError('INVALID_RECEIPT'); }
            throw pending.primary;
        };
        const requireObserved = (bytes: Buffer): TailObserved => {
            if (pending.failed) throw pending.primary;
            if (this.#pending !== pending || pending.observed?.token !== token || pending.observed.bytes !== bytes)
                return rejectToken();
            return pending.observed;
        };
        try {
            const value = operation(Object.freeze({
                read: (requestedSize: number) => {
                    if (pending.failed) throw pending.primary;
                    if (this.#pending !== pending || pending.applied) return rejectToken();
                    pending.readAttempts++;
                    const facts = { previousSize: original.size, requestedSize,
                        bytesRead: 0, readAttempts: pending.readAttempts, prefixVerifiedBytes: 0 };
                    try {
                        const before = fstatSync(this.#fd!, { bigint: true }), named = statSync(path, { bigint: true });
                        if (!Number.isSafeInteger(requestedSize) || requestedSize < original.size || before.size !== BigInt(requestedSize) ||
                            !this.#same(before, named) || !this.#same(before, original.identity, ['dev','ino','mode','uid','gid','nlink']))
                            throw conflict('TAIL_SOURCE_CHANGED');
                        // Native incremental read guards only its old lastLine. The private
                        // raw-SHA continuation additionally authenticates the whole old prefix.
                        const prefix = createHash('sha256');
                        const chunk = Buffer.allocUnsafeSlow(Math.min(1_048_576, Math.max(1, original.size)));
                        for (let at = 0; at < original.size;) {
                            const n = readSync(this.#fd!, chunk, 0, Math.min(chunk.length, original.size - at), at);
                            if (n === 0) throw new EngineError('INVALID_HISTORY', 'history file shrank during read', { reason: 'FILE_SHRANK' });
                            prefix.update(chunk.subarray(0, n)); at += n;
                        }
                        if (prefix.digest('hex') !== original.sha256) throw conflict('TAIL_PREFIX_CHANGED');
                        facts.prefixVerifiedBytes = original.size;
                        const bytes = Buffer.alloc(requestedSize - original.size);
                        while (facts.bytesRead < bytes.length) {
                            const n = readSync(this.#fd!, bytes, facts.bytesRead, bytes.length - facts.bytesRead, original.size + facts.bytesRead);
                            if (n === 0) throw new EngineError('INVALID_HISTORY', 'history file shrank during read', { reason: 'FILE_SHRANK' });
                            facts.bytesRead += n;
                        }
                        const after = fstatSync(this.#fd!, { bigint: true });
                        if (!this.#same(before, after) || !this.#same(after, statSync(path, { bigint: true }))) throw conflict('TAIL_SOURCE_CHANGED');
                        const hash = original.runningHash.copy().update(bytes);
                        const line = bytes.length === 0 ? tightOwnedLastLine(original.lastLine)
                            : tightOwnedLastLine(bytes.subarray(bytes.lastIndexOf(10, bytes.length - 2) + 1));
                        const source = Object.freeze({ ...original, size: requestedSize, sha256: hash.copy().digest('hex'),
                            runningHash: hash, identity: identity(after), lastLine: line });
                        const observation = Object.freeze({ status: 'READ_COMPLETE', previousSize: original.size,
                            tailBytes: bytes.length, size: requestedSize, sha256: source.sha256,
                            lastLine: line === undefined ? undefined : Object.freeze({ ...tailShape(line)!, sha256: createHash('sha256').update(line).digest('hex') }),
                            readAttempts: pending.readAttempts, prefixVerifiedBytes: facts.prefixVerifiedBytes });
                        pending.observed = { token, bytes, source, observation };
                        this.#lastTailRead = Object.freeze({ ...facts });
                        return bytes;
                    } catch (error) {
                        if (!pending.failed) { pending.failed = true; pending.primary = error; }
                        throw pending.primary;
                    } finally { this.#lastTailRead = Object.freeze({ ...facts }); }
                },
                observation: (bytes: Buffer) => requireObserved(bytes).observation,
                apply: <R>(bytes: Buffer, work: (state: State, preparedRead: <T>(projection: (state: Readonly<State>) => T) => T) => R): R => {
                    const observed = requireObserved(bytes);
                    if (pending.applied) return rejectToken();
                    pending.applied = true;
                    let result;
                    try { result = this.#session!.withMutation((state, preparedRead) => {
                        this.#logicalRows = (state as State & { events: readonly unknown[] }).events.length;
                        try {
                            const value = work(state, preparedRead);
                            const final = fstatSync(this.#fd!, { bigint: true });
                            if (!this.#same(final, observed.source.identity) || !this.#same(final, statSync(path, { bigint: true }))) throw conflict('TAIL_SOURCE_CHANGED');
                            canPublish();
                            this.#logicalRows = (state as State & { events: readonly unknown[] }).events.length;
                            return value;
                        } finally { this.#logicalRows = (state as State & { events: readonly unknown[] }).events.length; }
                    }); } catch (error) {
                        if (!pending.failed) { pending.failed = true; pending.primary = error; }
                        throw pending.primary;
                    }
                    pending.stagedSource = observed.source;
                    pending.stagedRows = this.#logicalRows;
                    return result;
                },
            }));
            if (pending.failed) throw pending.primary;
            if (value !== null && (typeof value === 'object' || typeof value === 'function') && typeof (value as { then?: unknown }).then === 'function')
                throw new LoadedLifetimeError('ASYNC_BORROW');
            if (pending.stagedSource !== undefined) {
                const final = fstatSync(this.#fd!, { bigint: true });
                if (!this.#same(final, pending.stagedSource.identity) || !this.#same(final, statSync(path, { bigint: true }))) throw conflict('TAIL_SOURCE_CHANGED');
                canPublish();
                this.#source = pending.stagedSource;
                this.#publishedRows = pending.stagedRows!;
                this.#revision++;
            }
            return value;
        } catch (error) {
            if (pending.failed) throw pending.primary;
            throw error;
        } finally { this.#pending = undefined; }
    }
    tailReadFailure() { return this.#lastTailRead; }
    #terminal = false;
    #sessionCloseAttempts = 0;
    #sessionCloseReturned = false;
    #sourceCloseAttempts = 0;
    #sourceCloseReturned = false;
    constructor(session: ReadSession<State>, originalFd: number, source: OriginalSnapshot) {
        this.#initialSha = source.sha256;
        this.#publishedRows = session.source.events;
        this.#logicalRows = this.#publishedRows;
        this.#sourceTailBeforeCopy = tailShape(source.lastLine);
        this.#session = session;
        this.#fd = originalFd;
        this.#source = Object.freeze({ ...source, runningHash: source.runningHash.copy(), identity: Object.freeze({ ...source.identity }), lastLine: tightOwnedLastLine(source.lastLine) });
    }
    #open() { if (this.#terminal)
        throw new LoadedLifetimeError('CLOSED'); }
    withRead<Result>(work: (state: Readonly<State>) => Result): Result {
        this.#open(); this.#checkPending();
        this.#borrows++;
        try {
            return this.#session!.withRead(work);
        }
        finally {
            this.#borrows--;
        }
    }
    /** Source-only borrow; it neither authenticates bytes nor grants Root State. */
    withOriginalSource<Result>(work: (fd: number, source: OriginalSnapshot) => Result): Result {
        this.#open(); this.#checkPending();
        this.#borrows++;
        try {
            const source = this.#source!;
            const copy = Object.freeze({ ...source, runningHash: source.runningHash.copy(), identity: Object.freeze({ ...source.identity }), lastLine: tightOwnedLastLine(source.lastLine) });
            const result = work(this.#fd!, copy);
            if (result !== null && (typeof result === 'object' || typeof result === 'function') && typeof (result as { then?: unknown }).then === 'function')
                throw new LoadedLifetimeError('ASYNC_BORROW');
            return result;
        }
        finally {
            this.#borrows--;
        }
    }
    /** Root terminal ordinary materialization is the ONLY raw-state escape.
     * It is not a fork commit or a second backing installed on the compact State.
     * The source FD is closed independently even when promotion/cleanup fails.
     */
    materializeOrdinary() {
        this.#open(); this.#checkPending();
        if (this.#borrows !== 0)
            throw new LoadedLifetimeError('ACTIVE_BORROW');
        const session = this.#session!, fd = this.#fd!;
        const source = this.#source!;
        this.#terminal = true;
        this.#session = undefined;
        this.#fd = undefined;
        this.#source = undefined;
        const failures = [];
        let ordinary, detachedSource;
        try {
            detachedSource = Object.freeze({ ...source, runningHash: source.runningHash.copy(), identity: Object.freeze({ ...source.identity }), lastLine: tightOwnedLastLine(source.lastLine) });
            ordinary = session.materializeOrdinary();
        }
        catch (error) {
            failures.push(error);
        }
        this.#sessionCloseAttempts++;
        try {
            session.close();
            this.#sessionCloseReturned = true;
        }
        catch (error) {
            failures.push(error);
        }
        this.#sourceCloseAttempts++;
        try {
            closeSync(fd);
            this.#sourceCloseReturned = true;
        }
        catch (error) {
            failures.push(error);
        }
        if (failures.length > 1)
            attachCleanup(failures[0], failures.length === 2 ? failures[1] : new AggregateError(failures.slice(1), 'LOADED_PROMOTION_CLEANUP_FAILURES'));
        if (failures.length > 0)
            throw failures[0];
        return Object.freeze({ kind: 'ORDINARY' as const, loaded: ordinary as State, source: detachedSource as OriginalSnapshot });
    }
    /** Mark terminal before either disposal operation, including throw undefined.
     * A reentrant close refuses BEFORE detaching either resource; the caller can
     * then dispose after the synchronous borrow exits.
     */
    close() {
        this.#checkPending();
        if (this.#terminal)
            return;
        if (this.#borrows !== 0)
            throw new LoadedLifetimeError('ACTIVE_BORROW');
        this.#terminal = true;
        const session = this.#session!, fd = this.#fd!;
        this.#session = undefined;
        this.#fd = undefined;
        this.#source = undefined;
        const failures = [];
        this.#sessionCloseAttempts++;
        try {
            session.close();
            this.#sessionCloseReturned = true;
        }
        catch (error) {
            failures.push(error);
        }
        this.#sourceCloseAttempts++;
        try {
            closeSync(fd);
            this.#sourceCloseReturned = true;
        }
        catch (error) {
            failures.push(error);
        }
        if (failures.length > 1)
            attachCleanup(failures[0], failures[1]);
        if (failures.length > 0)
            throw failures[0];
    }
    diagnostics() {
        return Object.freeze({ terminal: this.#terminal, activeBorrows: this.#borrows,
            pendingCommand: this.#pending !== undefined, receiptRevision: this.#revision,
            initialOriginalSha256: this.#initialSha, currentOriginalSize: this.#source?.size,
            currentOriginalSha256: this.#source?.sha256, currentOriginalTail: tailShape(this.#source?.lastLine),
            logicalRows: this.#pending === undefined ? this.#logicalRows : this.#session!.mutationRows(), publishedRows: this.#publishedRows, sourceTailBeforeCopy: this.#sourceTailBeforeCopy, retainedSourceTail: tailShape(this.#source?.lastLine),
            sessionCloseAttempts: this.#sessionCloseAttempts, sessionCloseReturned: this.#sessionCloseReturned,
            sourceCloseAttempts: this.#sourceCloseAttempts, sourceCloseReturned: this.#sourceCloseReturned });
    }
}

/** Private result discriminants retained for internal callers. */
export type PrivateLoaded<State, Ordinary> = Readonly<{
    kind: 'SESSION';
    owner: LoadedSessionOwner<State>;
}> | Readonly<{
    kind: 'ORDINARY';
    loaded: Ordinary;
}> | Readonly<{
    kind: 'EMPTY';
    source: OriginalSnapshot;
}>;
