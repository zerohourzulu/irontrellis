// Test support (MEM-01 3B commit 8, F1 model tests of the resident tier): the fcab393 source of packages/core/src/s1/work-file.ts, vendored
// unchanged except that imports outside this folder point at the current src. It is the head class the resident-tier
// model tests run against. Do not edit; regenerate with git show fcab393:packages/core/src/s1/work-file.ts.
import * as fs from 'node:fs';
import {dedicatedBuffer} from '../staging-buffer.ts';
import * as os from 'node:os';
import * as path from 'node:path';
// Match the actual dist/store.js caller's constructor, not a distinct strip-types src/errors.ts class.
import { EngineError } from '../../../../src/errors.ts';
import { throwWithCleanup } from '../../../../src/mem-internal/cleanup-error.ts';

export type WorkOperation = 'create' | 'unlink' | 'write' | 'read' | 'close';
export type WorkContext = Readonly<{ fd?: number; offset?: number; length?: number }>;
export type WorkHooks = Readonly<{
  fault?: (operation: WorkOperation, context: WorkContext) => void | { maximumBytes: number };
  wrote?: (fd: number, offset: number, length: number) => void;
}>;
/** One actual owner, no path/ID registry and no invented logical-live count. */
export interface WorkFileAccountingOwner {
  registerWorkFile(read: () => Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>): Readonly<{changed():void;closed(length:number):void;uncertain():void}>;
}
export type WorkFileOptions=WorkHooks & {tempParent?:string;onWritten?:(bytes:number)=>void;onRead?:()=>void;memoryLedger?:WorkFileAccountingOwner|undefined};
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
  const value = (error as { code?: unknown } | null)?.code;
  return typeof value === 'string' && TOKENS.has(value) ? value : 'OTHER';
}
function translate(error: unknown, creation = false): never {
  if (error instanceof RecordStoreError) throw error;
  const value = token(error);
  const failure = new RecordStoreError(creation || SPACE.has(value) ? 'WORK_SPACE_UNAVAILABLE' : 'WORK_FILE_IO', value);
  Object.defineProperty(failure, 'cause', { value: error, configurable: true });
  throw failure;
}
const PREFIX = 'mem01-record-work-';

/** Descriptor-only fallback: unlink before the first write, also on Linux.
 * Windows named-file lifetime/cleanup is deliberately not claimed by this slice.
 */
export class WorkFile {
  readonly hooks: WorkFileOptions;
  #parent: string | undefined;
  #fd: number | undefined;
  #closed = false;
  length = 0;
  reads = 0;
  #dependencyLiveBytes:number|undefined;
  /** Semantic dependencies belong to this file, including after owner swaps. */
  setDependencyLiveBytes(bytes:number):void {
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    if(!Number.isSafeInteger(bytes)||bytes<0||bytes>this.length)throw new RecordStoreError('FACTS_UNAVAILABLE');
    this.#dependencyLiveBytes=bytes;this.#accounting?.changed();
  }
  #onWritten: (bytes: number) => void;
  #onRead: () => void;
  readonly #accounting:ReturnType<WorkFileAccountingOwner['registerWorkFile']>|undefined;
  #accountingIdentity:fs.BigIntStats|undefined;
  constructor(options: WorkFileOptions = {}) {
    this.hooks = options;
    this.#parent = options.tempParent;
    this.#onWritten = options.onWritten ?? (() => {});
    this.#onRead = options.onRead ?? (() => {});
    this.#accounting=options.memoryLedger?.registerWorkFile(()=>this.#physicalLength());
  }
  #physicalLength():Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>{
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    const length=this.length,fd=this.#fd;
    if(fd===undefined){if(length!==0)throw new RecordStoreError('WORK_FILE_MISMATCH');return{length:0,opened:false,...(this.#dependencyLiveBytes===undefined?{}:{dependencyLiveBytes:this.#dependencyLiveBytes})};}
    const old=this.#accountingIdentity;let now:fs.BigIntStats;
    try{now=fs.fstatSync(fd,{bigint:true});}catch(error){return translate(error);}
    if(old===undefined||!now.isFile()||now.nlink!==0n||now.size!==BigInt(length)||now.dev!==old.dev||now.ino!==old.ino||now.mode!==old.mode||now.uid!==old.uid||now.gid!==old.gid||this.#closed||this.#fd!==fd||this.length!==length)throw new RecordStoreError('WORK_FILE_MISMATCH');
    return{length,opened:true,...(this.#dependencyLiveBytes===undefined?{}:{dependencyLiveBytes:this.#dependencyLiveBytes})};
  }
  #checkParent(parent: string): fs.BigIntStats {
    const s = fs.lstatSync(parent, {bigint:true});
    if (!s.isDirectory() || s.isSymbolicLink() || s.uid !== (process.getuid === undefined ? undefined : BigInt(process.getuid())) ||
        (s.mode & 0o777n) !== 0o700n || fs.realpathSync(parent) !== path.resolve(parent)) {
      throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
    }
    return s;
  }
  #open(): number {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#fd !== undefined) return this.#fd;
    if (process.platform === 'win32') throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'OTHER');
    let directory: string | undefined, filename: string | undefined, ownedParent: string | undefined, parent: string | undefined;
    let fd: number | undefined, parentIdentity: fs.BigIntStats | undefined, directoryIdentity: fs.BigIntStats | undefined, fileIdentity: fs.BigIntStats | undefined, ownedParentIdentity: fs.BigIntStats | undefined;
    let unlinkAttempted = false, directoryRemoveAttempted = false, parentRemoveAttempted = false;
    const sameName = (name: string | undefined, identity: fs.BigIntStats | undefined, directory: boolean): fs.BigIntStats => {
      if (name === undefined || identity === undefined) throw new RecordStoreError('WORK_FILE_MISMATCH');
      const now = fs.lstatSync(name, {bigint:true});
      if (now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino || now.uid !== identity.uid ||
          (now.mode & 0o777n) !== (directory ? 0o700n : 0o600n) || (directory ? !now.isDirectory() : !now.isFile() || now.nlink !== 1n || now.size !== 0n)) throw new RecordStoreError('WORK_FILE_MISMATCH');
      return now;
    };
    try {
      this.hooks.fault?.('create', {});
      parent = this.#parent ?? (ownedParent = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'mem01-record-parent-')));
      if (ownedParent !== undefined) ownedParentIdentity = fs.lstatSync(ownedParent, {bigint:true});
      parentIdentity = this.#checkParent(parent); // Shared parents may contain another live creator. Only clean up our own identities.
      directory = fs.mkdtempSync(path.join(parent, PREFIX));
      directoryIdentity = this.#checkParent(directory);
      filename = path.join(directory, 'body');
      // Node/libuv opens descriptors close-on-exec. Never expose this fd except the explicit test seam.
      fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
      const s = fileIdentity = fs.fstatSync(fd, {bigint:true});
      if (!s.isFile() || s.nlink !== 1n || s.uid !== (process.getuid === undefined ? undefined : BigInt(process.getuid())) || (s.mode & 0o777n) !== 0o600n || s.size !== 0n) {
        throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
      }
      this.hooks.fault?.('unlink', { fd });
      unlinkAttempted = true; fs.unlinkSync(filename); filename = undefined;
      directoryRemoveAttempted = true; fs.rmdirSync(directory); directory = undefined;
      if (ownedParent !== undefined) { parentRemoveAttempted = true; fs.rmdirSync(ownedParent); ownedParent = undefined; }
      this.#fd = fd;this.#accountingIdentity=fileIdentity;
      return fd;
    } catch (error) {
      // A failed creation cannot be retried through this object after uncertain cleanup.
      this.#closed = true;
      this.#accounting?.uncertain();
      const cleanup: unknown[] = [];
      const attempt = (operation: () => void): void => { try { operation(); } catch (failure) { cleanup.push(failure); } };
      const remove = (name: string, operation: () => void): void => {
        // Absence is already released; replacement/unknown identity is left untouched.
        try { fs.lstatSync(name); } catch (failure) { if ((failure as {code?: unknown} | null)?.code === 'ENOENT') return; throw failure; }
        operation();
      };
      if (fd !== undefined) attempt(() => fs.closeSync(fd!));
      if (filename !== undefined && !unlinkAttempted) attempt(() => remove(filename!, () => {
        sameName(parent, parentIdentity, true); sameName(directory, directoryIdentity, true); sameName(filename, fileIdentity, false); fs.unlinkSync(filename!);
      }));
      if (directory !== undefined && !directoryRemoveAttempted) attempt(() => remove(directory!, () => {
        sameName(parent, parentIdentity, true); sameName(directory, directoryIdentity, true); fs.rmdirSync(directory!);
      }));
      if (ownedParent !== undefined && !parentRemoveAttempted) attempt(() => remove(ownedParent!, () => {
        sameName(ownedParent, ownedParentIdentity, true); fs.rmdirSync(ownedParent!);
      }));
      let primary: unknown;
      try { translate(error, true); } catch (translated) { primary = translated; }
      throwWithCleanup(primary, cleanup, 'WORK_FILE_CREATE_AND_CLEANUP_FAILED');
    }
  }
  append(bytes: Uint8Array): number {
    const fd = this.#open(); const start = this.length;
    try {
      let done = 0;
      while (done < bytes.byteLength) {
        const request = bytes.byteLength - done;
        const control = this.hooks.fault?.('write', { fd, offset: this.length, length: request });
        const limit = control?.maximumBytes === undefined ? request : Math.min(request, control.maximumBytes);
        if (!Number.isSafeInteger(limit) || limit <= 0) throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
        const n = fs.writeSync(fd, bytes, done, limit, this.length);
        if (n <= 0) throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
        const offset = this.length; this.length += n; done += n;this.#accounting?.changed(); this.#onWritten(n);
        this.hooks.wrote?.(fd, offset, n);
      }
      return start;
    } catch (error) { translate(error); }
  }
  /** Replace an existing authenticated-page extent. Caller poisons its owner on failure. */
  overwrite(offset:number,bytes:Uint8Array):void {
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    if(this.#fd===undefined||!Number.isSafeInteger(offset)||offset<0||offset+bytes.byteLength>this.length)throw new RecordStoreError('WORK_FILE_MISMATCH');
    const fd=this.#fd;
    try {
      this.#physicalLength();
      let done=0;
      while(done<bytes.byteLength){
        const request=bytes.byteLength-done;
        const control=this.hooks.fault?.('write',{fd,offset:offset+done,length:request});
        const limit=control?.maximumBytes===undefined?request:Math.min(request,control.maximumBytes);
        if(!Number.isSafeInteger(limit)||limit<=0)throw new RecordStoreError('WORK_FILE_IO','OTHER');
        const n=fs.writeSync(fd,bytes,done,limit,offset+done);
        if(n<=0)throw new RecordStoreError('WORK_FILE_IO','OTHER');
        this.#onWritten(n);this.hooks.wrote?.(fd,offset+done,n);done+=n;
      }
      this.#accounting?.changed();
    }catch(error){translate(error);}
  }
  read(offset: number, length: number): Buffer {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#fd === undefined) throw new RecordStoreError('WORK_FILE_MISMATCH');
    try {
      const control = this.hooks.fault?.('read', { fd: this.#fd, offset, length });
      const limit = control?.maximumBytes === undefined ? length : Math.min(length, control.maximumBytes);
      if (!Number.isSafeInteger(limit) || limit < 0) throw new RecordStoreError('WORK_FILE_MISMATCH');
      const bytes = dedicatedBuffer(length);
      const n = fs.readSync(this.#fd, bytes, 0, limit, offset); this.reads += 1; this.#onRead();
      if (n !== length) throw new RecordStoreError('WORK_FILE_MISMATCH');
      return bytes;
    } catch (error) { translate(error); }
  }
  /** Bounded positional read into caller-owned scratch. No allocation or retry on a short read. */
  readInto(offset: number, buffer: Uint8Array, length = buffer.byteLength): void {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#fd === undefined) throw new RecordStoreError('WORK_FILE_MISMATCH');
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) ||
        length < 0 || length > buffer.byteLength) throw new RecordStoreError('WORK_FILE_MISMATCH');
    try {
      const control = this.hooks.fault?.('read', { fd: this.#fd, offset, length });
      const limit = control?.maximumBytes === undefined ? length : Math.min(length, control.maximumBytes);
      if (!Number.isSafeInteger(limit) || limit < 0) throw new RecordStoreError('WORK_FILE_MISMATCH');
      const n = fs.readSync(this.#fd, buffer, 0, limit, offset); this.reads += 1; this.#onRead();
      if (n !== length) throw new RecordStoreError('WORK_FILE_MISMATCH');
    } catch (error) { translate(error); }
  }
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#fd === undefined) {this.#accounting?.closed(this.length);return;}
    const fd = this.#fd; this.#fd = undefined;
    let failed = false, first: unknown;
    const secondary: unknown[] = [];
    try { this.hooks.fault?.('close', { fd }); } catch (error) { failed = true; first = error; }
    let physicallyClosed=false;
    try { fs.closeSync(fd);physicallyClosed=true; } catch (error) { if (failed) secondary.push(error); else { failed = true; first = error; } }
    try{if(physicallyClosed)this.#accounting?.closed(this.length);else this.#accounting?.uncertain();}catch(error){if(failed)secondary.push(error);else{failed=true;first=error;}}
    if (failed) {
      let translated: unknown;
      try { translate(first); } catch (error) { translated = error; }
      throwWithCleanup(translated, secondary, 'WORK_FILE_CLOSE_FAILED');
    }
  }
}