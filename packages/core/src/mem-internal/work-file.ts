// Typed restoration of the retained runtime, including later identity-checked cleanup.
import * as fs from 'node:fs';
import {dedicatedBuffer} from '../staging-buffer.ts';
import { newRun, newWorkParent, recoverWorkFiles, verifyWorkRun } from '../s1/work-file-recovery.ts';
import { lstatWorkParent, removeWithRetrySync, WINDOWS_O_TEMPORARY, windowsBuildTooOld, windowsFileRules, windowsFinalPathIs, windowsParentToken, windowsWorkToken } from '../platform.ts';
export { newWorkParent, releaseWorkParent, takeWorkCleanupStops } from '../s1/work-file-recovery.ts';
export { windowsWorkToken } from '../platform.ts';
import * as path from 'node:path';
// Match the actual dist/store.js caller's constructor, not a distinct strip-types src/errors.ts class.
import { EngineError } from "../errors.ts";
import { throwWithCleanup } from './cleanup-error.ts';
export type WorkOperation = 'create' | 'unlink' | 'write' | 'read' | 'close' | 'seal';
export type WorkContext = Readonly<{
    fd?: number;
    offset?: number;
    length?: number;
}>;
export type WorkHooks = Readonly<{
    fault?: (operation: WorkOperation, context: WorkContext) => void | {
        maximumBytes: number;
    };
    wrote?: (fd: number, offset: number, length: number) => void;
}>;
export type ReadReason = 'WORK_SPACE_UNAVAILABLE' | 'WORK_FILE_MISMATCH' | 'WORK_FILE_IO' | 'FACTS_CLOSED' | 'FACTS_UNAVAILABLE';

const TOKENS = new Set(['EIO', 'ENOSPC', 'EDQUOT', 'EFBIG', 'EMFILE', 'ENFILE', 'EACCES', 'EROFS']);
const SPACE = new Set(['ENOSPC', 'EDQUOT', 'EFBIG']);
export class RecordStoreError extends EngineError {
    override readonly code = 'READ_UNAVAILABLE';
    override readonly detail: Readonly<{ reason: ReadReason; token?: string }>;
    constructor(reason: ReadReason, token?: string) {
        super('READ_UNAVAILABLE', reason);
        this.name = 'RecordStoreError';
        this.detail = Object.freeze(token === undefined ? { reason } : { reason, token });
    }
}
function token(error: unknown): string {
    const value = (error as { code?: unknown } | null | undefined)?.code;
    return typeof value === 'string' && TOKENS.has(value) ? value : 'OTHER';
}
function translate(error: unknown, creation = false): never {
    if (error instanceof RecordStoreError)
        throw error;
    // f21 section 7.3: a Windows cause (ENOTSUP, ENOSYS, EBUSY, EPERM) is set directly, never mapped from a system error.
    const windows = windowsWorkToken(error);
    if (windows !== undefined) {
        const failure = new RecordStoreError('WORK_SPACE_UNAVAILABLE', windows);
        Object.defineProperty(failure, 'cause', { value: error, configurable: true });
        throw failure;
    }
    const value = token(error);
    const failure = new RecordStoreError(creation || SPACE.has(value) ? 'WORK_SPACE_UNAVAILABLE' : 'WORK_FILE_IO', value);
    Object.defineProperty(failure, 'cause', { value: error, configurable: true });
    throw failure;
}
/** Descriptor-only fallback: unlink before the first write, also on Linux.
 * On Windows (f21) the same order, in folders restricted with icacls.exe and checked; the body is opened delete-on-close,
 * and the open refuses before any byte unless the body has no name left.
 */
export class WorkFile {
    readonly hooks: WorkHooks;
    #parent: string | undefined;
    #fd: number | undefined;
    #closed = false;
    length = 0;
    reads = 0;
    #onWritten: (bytes: number) => void;
    #onRead: () => void;
    constructor(options: WorkHooks & { tempParent?: string; onWritten?: (bytes: number) => void; onRead?: () => void } = {}) {
        this.hooks = options;
        this.#parent = options.tempParent;
        this.#onWritten = options.onWritten ?? (() => { });
        this.#onRead = options.onRead ?? (() => { });
    }
    #checkParent(parent: string): fs.BigIntStats {
        // MR-453: on Windows a parent behind a link Windows did not follow is ENOFOLLOW (lstatWorkParent); POSIX: plain lstat.
        const s = lstatWorkParent(parent);
        if (windowsFileRules()) {
            // f21 G2: a folder, not a link Node can see, its final path where it was reached; then its ACL (section 3A).
            // MR-453: a link at or above it is ENOFOLLOW, anything else EACCES (windowsParentToken).
            if (!s.isDirectory() || s.isSymbolicLink() || !windowsFinalPathIs(parent, path.resolve(parent)))
                throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', windowsParentToken(parent, s));
            return s;
        }
        if (!s.isDirectory() || s.isSymbolicLink() || s.uid !== (process.getuid === undefined ? undefined : BigInt(process.getuid())) ||
            (s.mode & 511n) !== 448n || fs.realpathSync(parent) !== path.resolve(parent)) {
            throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
        }
        return s;
    }
    #open(): number {
        if (this.#closed)
            throw new RecordStoreError('FACTS_CLOSED');
        if (this.#fd !== undefined)
            return this.#fd;
        const windows = windowsFileRules();
        let directory: string | undefined, filename: string | undefined, ownedParent: string | undefined, parent: string | undefined;
        let fd: number | undefined, parentIdentity: fs.BigIntStats | undefined, directoryIdentity: fs.BigIntStats | undefined, fileIdentity: fs.BigIntStats | undefined, ownedParentIdentity: fs.BigIntStats | undefined;
        let unlinkAttempted = false, directoryRemoveAttempted = false, parentRemoveAttempted = false;
        const sameName = (name: string | undefined, identity: fs.BigIntStats | undefined, directory: boolean) => {
            if (name === undefined || identity === undefined)
                throw new RecordStoreError('WORK_FILE_MISMATCH');
            const now = fs.lstatSync(name, { bigint: true });
            // f21 G11 (Windows): no owner or mode to compare; the same device and file id, not a visible link.
            if (windows) {
                if (now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino || (directory ? !now.isDirectory() : !now.isFile() || now.nlink !== 1n || now.size !== 0n))
                    throw new RecordStoreError('WORK_FILE_MISMATCH');
                return now;
            }
            if (now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino || now.uid !== identity.uid ||
                (now.mode & 511n) !== (directory ? 448n : 384n) || (directory ? !now.isDirectory() : !now.isFile() || now.nlink !== 1n || now.size !== 0n))
                throw new RecordStoreError('WORK_FILE_MISMATCH');
            return now;
        };
        try {
            this.hooks.fault?.('create', {});
            if (this.#parent !== undefined) this.#checkParent(this.#parent);
            recoverWorkFiles(this.#parent, this);
            parent = this.#parent ?? (ownedParent = newWorkParent('work'));
            if (ownedParent !== undefined)
                ownedParentIdentity = fs.lstatSync(ownedParent, { bigint: true });
            parentIdentity = this.#checkParent(parent);
            directory = newRun(parent);
            directoryIdentity = this.#checkParent(directory);
            // f21 section 3A (Windows): the run (and its parent) read back before the body is created; no verdict is kept.
            if (windows)
                verifyWorkRun(parent, directory, ownedParent !== undefined);
            filename = path.join(directory, 'body');
            if (windows) {
                // f21 section 3 steps 6 to 12: exclusive, delete-on-close (never no-sharing), the name removed, then no name left.
                fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | WINDOWS_O_TEMPORARY, 0o600);
                const s = fileIdentity = fs.fstatSync(fd, { bigint: true });
                if (!s.isFile() || s.nlink !== 1n || s.size !== 0n)
                    throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
                // MR-212 L7: the parent and the run at those paths are still the folders that were verified, and the body's name
                // there is the file this descriptor holds (one identity re-check after the create).
                sameName(parent, parentIdentity, true);
                sameName(directory, directoryIdentity, true);
                sameName(filename, s, false);
                this.hooks.fault?.('unlink', { fd });
                unlinkAttempted = true;
                const body = filename;
                removeWithRetrySync(() => fs.unlinkSync(body));
                filename = undefined;
                const now = fs.fstatSync(fd, { bigint: true });
                if (!now.isFile() || now.dev !== s.dev || now.ino !== s.ino || now.nlink !== 0n)
                    throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', windowsBuildTooOld() ? 'ENOSYS' : 'ENOTSUP');
                directoryRemoveAttempted = true;
                const run = directory;
                removeWithRetrySync(() => fs.rmdirSync(run));
                directory = undefined;
                if (ownedParent !== undefined) {
                    parentRemoveAttempted = true;
                    const owned = ownedParent;
                    removeWithRetrySync(() => fs.rmdirSync(owned));
                    ownedParent = undefined;
                }
                this.#fd = fd;
                return fd;
            }
            // Node/libuv opens descriptors close-on-exec. Never expose this fd except the explicit test seam.
            fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
            const s = fileIdentity = fs.fstatSync(fd, { bigint: true });
            if (!s.isFile() || s.nlink !== 1n || s.uid !== (process.getuid === undefined ? undefined : BigInt(process.getuid())) || (s.mode & 511n) !== 384n || s.size !== 0n) {
                throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
            }
            this.hooks.fault?.('unlink', { fd });
            unlinkAttempted = true;
            fs.unlinkSync(filename);
            filename = undefined;
            directoryRemoveAttempted = true;
            fs.rmdirSync(directory);
            directory = undefined;
            if (ownedParent !== undefined) {
                parentRemoveAttempted = true;
                fs.rmdirSync(ownedParent);
                ownedParent = undefined;
            }
            this.#fd = fd;
            return fd;
        }
        catch (error) {
            // A failed creation cannot be retried through this object after uncertain cleanup.
            this.#closed = true;
            const cleanup: unknown[] = [];
            const attempt = (operation: () => void) => { try {
                operation();
            }
            catch (failure) {
                cleanup.push(failure);
            } };
            const remove = (name: string, operation: () => void) => {
                // Absence is already released; replacement/unknown identity is left untouched.
                try {
                    fs.lstatSync(name);
                }
                catch (failure) {
                    if ((failure as { code?: unknown } | null | undefined)?.code === 'ENOENT')
                        return;
                    throw failure;
                }
                operation();
            };
            if (fd !== undefined)
                attempt(() => fs.closeSync(fd!));
            if (filename !== undefined && !unlinkAttempted)
                attempt(() => remove(filename!, () => {
                    sameName(parent, parentIdentity, true);
                    sameName(directory, directoryIdentity, true);
                    sameName(filename, fileIdentity, false);
                    fs.unlinkSync(filename!);
                }));
            if (directory !== undefined && !directoryRemoveAttempted)
                attempt(() => remove(directory!, () => {
                    sameName(parent, parentIdentity, true);
                    sameName(directory, directoryIdentity, true);
                    fs.rmdirSync(directory!);
                }));
            if (ownedParent !== undefined && !parentRemoveAttempted)
                attempt(() => remove(ownedParent!, () => {
                    sameName(ownedParent, ownedParentIdentity, true);
                    fs.rmdirSync(ownedParent!);
                }));
            let primary: unknown;
            try {
                translate(error, true);
            }
            catch (translated) {
                primary = translated;
            }
            throwWithCleanup(primary, cleanup, 'WORK_FILE_CREATE_AND_CLEANUP_FAILED');
        }
    }
    append(bytes: Uint8Array): number {
        const fd = this.#open();
        const start = this.length;
        try {
            let done = 0;
            while (done < bytes.byteLength) {
                const request = bytes.byteLength - done;
                const control = this.hooks.fault?.('write', { fd, offset: this.length, length: request });
                const limit = control?.maximumBytes === undefined ? request : Math.min(request, control.maximumBytes);
                if (!Number.isSafeInteger(limit) || limit <= 0)
                    throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
                const n = fs.writeSync(fd, bytes, done, limit, this.length);
                if (n <= 0)
                    throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
                const offset = this.length;
                this.length += n;
                done += n;
                this.#onWritten(n);
                this.hooks.wrote?.(fd, offset, n);
            }
            return start;
        }
        catch (error) {
            translate(error);
        }
    }
    read(offset: number, length: number): Buffer {
        if (this.#closed)
            throw new RecordStoreError('FACTS_CLOSED');
        if (this.#fd === undefined)
            throw new RecordStoreError('WORK_FILE_MISMATCH');
        try {
            const control = this.hooks.fault?.('read', { fd: this.#fd, offset, length });
            const limit = control?.maximumBytes === undefined ? length : Math.min(length, control.maximumBytes);
            if (!Number.isSafeInteger(limit) || limit < 0)
                throw new RecordStoreError('WORK_FILE_MISMATCH');
            const bytes = dedicatedBuffer(length);
            const n = fs.readSync(this.#fd, bytes, 0, limit, offset);
            this.reads += 1;
            this.#onRead();
            if (n !== length)
                throw new RecordStoreError('WORK_FILE_MISMATCH');
            return bytes;
        }
        catch (error) {
            translate(error);
        }
    }
    close(): void {
        if (this.#closed)
            return;
        this.#closed = true;
        if (this.#fd === undefined)
            return;
        const fd = this.#fd;
        this.#fd = undefined;
        let failed = false, first: unknown;
        const secondary: unknown[] = [];
        try {
            this.hooks.fault?.('close', { fd });
        }
        catch (error) {
            failed = true;
            first = error;
        }
        try {
            fs.closeSync(fd);
        }
        catch (error) {
            if (failed)
                secondary.push(error);
            else {
                failed = true;
                first = error;
            }
        }
        if (failed) {
            let translated: unknown;
            try {
                translate(first);
            }
            catch (error) {
                translated = error;
            }
            throwWithCleanup(translated, secondary, 'WORK_FILE_CLOSE_FAILED');
        }
    }
}
