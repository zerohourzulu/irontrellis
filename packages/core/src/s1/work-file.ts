import * as fs from 'node:fs';
import {createHash,type Hash} from 'node:crypto';
import type {OwnerMemoryLedger} from '../owner-memory-ledger.ts';
import {dedicatedBuffer,storeOf} from '../staging-buffer.ts';
import {bytesToHex} from '../hash.ts';
import { newRun, newWorkParent, recoverWorkFiles, verifyWorkRun, workPass } from './work-file-recovery.ts';
import { lstatWorkParent, removeWithRetrySync, WINDOWS_O_TEMPORARY, windowsBuildTooOld, windowsFileRules, windowsFinalPathIs, windowsParentToken, windowsWorkToken, type WindowsScratch } from '../platform.ts';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
// Match the actual dist/store.js caller's constructor, not a distinct strip-types src/errors.ts class.
import { EngineError } from '../errors.ts';
import { throwWithCleanup } from '../mem-internal/cleanup-error.ts';

export type WorkOperation = 'create' | 'unlink' | 'write' | 'read' | 'close' | 'seal';
export type WorkContext = Readonly<{ fd?: number; offset?: number; length?: number }>;
export type WorkHooks = Readonly<{
  fault?: (operation: WorkOperation, context: WorkContext) => void | { maximumBytes: number };
  wrote?: (fd: number, offset: number, length: number) => void;
}>;
/** How the seal registry checks one file. APPEND: every byte against the SHA-256 of the bytes actually written, in order.
 * PAGED: whole aligned pages, each against its owner's resident page digest. */
export type WorkFileSealMode='APPEND'|'PAGED';
/** The registry's view of one file: its mode and, for a sweep, its physical identity and its bytes. */
export type WorkFileSealSource=Readonly<{mode:WorkFileSealMode;identity():fs.BigIntStats|undefined;confirm(before:fs.BigIntStats|undefined):void;sweep(scratch:Buffer,read:(bytes:number)=>void):void;readonly length:number}>;
/** The file's handle on its seal entry (a stage-3A ledger only). write() runs before every write syscall and refuses a
 * poisoned entry or an exhausted counter; wrote() records positive progress (its byte count, and whether those bytes were
 * hashed as written); poison() marks the entry, the owner and the registry failed; retire() verifies the files of one replacement or disposal before they are released. */
export type WorkFileSealHandle=Readonly<{write():void;wrote(bytes:number,hashed:boolean):void;poison():void;retire(group:readonly WorkFileSealHandle[]):void}>;
/** One actual owner, no path/ID registry and no invented logical-live count. */
export interface WorkFileAccountingOwner {
  readonly stage3A?:boolean;
  withScratch?:OwnerMemoryLedger['withScratch'];
  registerWorkFile(read: () => Readonly<{length:number;opened:boolean;dependencyLiveBytes?:number}>,kind?:'core'|'gateway-metadata',seal?:WorkFileSealSource): Readonly<{changed():void;closed(length:number):void;uncertain():void;seal?:WorkFileSealHandle}>;
}
/** paged: the file holds whole pages of pageBytes, written only as an aligned full-page append at the end or an overwrite
 * inside the existing extent; anchor(page) supplies the page digest. Set dedicatedAnchors only when its producer
 * owns dedicated backing that can be charged in full while the native hex conversion reads it. */
export type WorkFilePaging=Readonly<{pageBytes:number;anchor:(page:number)=>Uint8Array;dedicatedAnchors?:true}>;
export type WorkFileOptions=WorkHooks & { [workPass]?:object;tempParent?:string;onWritten?:(bytes:number)=>void;onBeforeWrite?:()=>void;onRead?:()=>void;memoryLedger?:WorkFileAccountingOwner|undefined;paged?:WorkFilePaging|undefined};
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
// Node exposes O_DIRECTORY but not Linux's __O_TMPFILE bit. O_EXCL prevents
// a later link of the anonymous inode. libuv supplies close-on-exec.
function openUnnamed(parent: string): number | undefined {
  const linuxTmpfileBit = 0o20000000;
  try {
    return fs.openSync(parent, linuxTmpfileBit | fs.constants.O_DIRECTORY | fs.constants.O_RDWR |
      fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EOPNOTSUPP' || code === 'ENOTSUP' || code === 'EISDIR') return undefined;
    throw error;
  }
}

/** The flag word of a body open on Windows (f21 section 3 step 6): exclusive, delete-on-close, never no-sharing. */
export const windowsBodyFlags = (): number => fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | WINDOWS_O_TEMPORARY;
/** Opens a body by the Windows rules (exported for test 8's twin file: the same helper, the same flags). */
export function openWindowsBody(filename: string): number { return fs.openSync(filename, windowsBodyFlags(), 0o600); }

/** Private body storage. On filesystems requiring a name, unlink before the first write. On Windows (f21) the same order,
 * in folders restricted with icacls.exe, the body opened delete-on-close and refused unless it has no name left. */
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
  /** f17 F17-1: called once before each append or overwrite writes (the descriptor is open), so an owner can compare the
   * file with what its own last write left before this write changes it. */
  #onBeforeWrite: () => void;
  #onRead: () => void;
  readonly #accounting:ReturnType<WorkFileAccountingOwner['registerWorkFile']>|undefined;
  #accountingIdentity:fs.BigIntStats|undefined;
  /** The seal entry (stage-3A ledgers only). #sealHash: for APPEND, the running SHA-256 of the bytes actually written, kept
   * on every APPEND file (MR-242: an owner's digest check, verifyAppended, also uses it where no seal entry exists). */
  readonly #seal:WorkFileSealHandle|undefined;
  readonly #paging:WorkFilePaging|undefined;
  #sealHash:Hash|undefined;
  constructor(options: WorkFileOptions = {}) {
    this.hooks = options;
    this.#parent = options.tempParent;
    this.#onWritten = options.onWritten ?? (() => {});
    this.#onBeforeWrite = options.onBeforeWrite ?? (() => {});
    this.#onRead = options.onRead ?? (() => {});
    const paging=options.paged;
    if(paging!==undefined&&(!Number.isSafeInteger(paging.pageBytes)||paging.pageBytes<=0||typeof paging.anchor!=='function'))throw new RecordStoreError('FACTS_UNAVAILABLE');
    this.#paging=paging;
    const self=this;
    const source:WorkFileSealSource=Object.freeze({mode:paging===undefined?'APPEND' as const:'PAGED' as const,get length(){return self.length;},identity:()=>this.#sealIdentity(),confirm:(before:fs.BigIntStats|undefined)=>this.#sealConfirm(before),sweep:(scratch:Buffer,read:(bytes:number)=>void)=>this.#sealSweep(scratch,read)});
    this.#accounting=options.memoryLedger?.registerWorkFile(()=>this.#physicalLength(),undefined,source);
    this.#seal=this.#accounting?.seal;
  }
  /** f17 (MR-123 (b)): the descriptor's fstat now (size, ctime, mtime, inode, device), for an owner's external-change
   * signal; undefined before the file is opened. A failed fstat is translated as every other descriptor error is. */
  changeStamp():Readonly<{size:bigint;ctimeNs:bigint;mtimeNs:bigint;ino:bigint;dev:bigint}>|undefined{
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    const fd=this.#fd;if(fd===undefined)return undefined;
    let now:fs.BigIntStats;try{now=fs.fstatSync(fd,{bigint:true});}catch(error){return translate(error);}
    return Object.freeze({size:now.size,ctimeNs:now.ctimeNs,mtimeNs:now.mtimeNs,ino:now.ino,dev:now.dev});
  }
  /** For tests: the seal entry's view of this file (undefined without a stage-3A ledger). The digest is the SHA-256 of
   * the bytes actually written (APPEND). */
  sealState():Readonly<{mode:WorkFileSealMode;length:number;digest:string|undefined}>|undefined{
    if(this.#seal===undefined)return undefined;
    return Object.freeze({mode:this.#paging===undefined?'APPEND' as const:'PAGED' as const,length:this.length,digest:this.#paging===undefined?(this.#sealHash?.copy().digest('hex')??createHash('sha256').digest('hex')):undefined});
  }
  /** The registry's handle for a file an owner claims to hold (undefined: not a WorkFile, or no stage-3A ledger). The OPEN
   * and CLOSE cross-check reads it; nothing else may use it. */
  static sealHandleOf(file:unknown):WorkFileSealHandle|undefined{return typeof file==='object'&&file!==null&&#seal in file?(file as WorkFile).#seal:undefined;}
  /** Verifies this file now (one RETIRE) when its owner releases or replaces it; a later close then needs no sweep. */
  retire():void{WorkFile.retireAll([this]);}
  /** One RETIRE over the old files of a replacement, before the switch: a failure leaves them with their owner. */
  static retireAll(files:readonly WorkFile[]):void{
    const handles:WorkFileSealHandle[]=[];for(const file of files)if(file.#seal!==undefined&&!file.#closed)handles.push(file.#seal);
    if(handles.length!==0)handles[0]!.retire(handles);
  }
  /** A seal violation refuses before any byte is written, and the entry can no longer seal. */
  #refuseSealed():never{this.#seal?.poison();throw new RecordStoreError('WORK_FILE_MISMATCH');}
  /** The physical identity before a sweep: the descriptor it opened, unlinked, at the recorded length. An unopened file
   * has none and must have recorded nothing. */
  #sealIdentity():fs.BigIntStats|undefined{
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    const fd=this.#fd;if(fd===undefined){if(this.length!==0)throw new RecordStoreError('WORK_FILE_MISMATCH');return undefined;}
    const old=this.#accountingIdentity;let now:fs.BigIntStats;
    try{now=fs.fstatSync(fd,{bigint:true});}catch(error){return translate(error);}
    if(old===undefined||!now.isFile()||now.nlink!==0n||now.size!==BigInt(this.length)||now.dev!==old.dev||now.ino!==old.ino||now.mode!==old.mode||now.uid!==old.uid||now.gid!==old.gid)throw new RecordStoreError('WORK_FILE_MISMATCH');
    return now;
  }
  /** The same identity after the last chunk (and again after the whole phase): descriptor, length and ctime unchanged. */
  #sealConfirm(before:fs.BigIntStats|undefined):void{
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    const fd=this.#fd;if(before===undefined){if(fd!==undefined||this.length!==0)throw new RecordStoreError('WORK_FILE_MISMATCH');return;}
    if(fd===undefined)throw new RecordStoreError('WORK_FILE_MISMATCH');
    let now:fs.BigIntStats;try{now=fs.fstatSync(fd,{bigint:true});}catch(error){return translate(error);}
    if(!now.isFile()||now.nlink!==0n||now.dev!==before.dev||now.ino!==before.ino||now.size!==before.size||now.size!==BigInt(this.length)||now.ctimeNs!==before.ctimeNs)throw new RecordStoreError('WORK_FILE_MISMATCH');
  }
  /** Reads exactly length bytes at offset into buffer for a sweep. A short positive count continues; no progress before
   * the end is a premature end of file. read is told each positive count (the sweep's own I/O counter). */
  #sealRead(fd:number,offset:number,buffer:Buffer,length:number,read:(bytes:number)=>void):void{
    let got=0;
    try{
      while(got<length){
        const request=length-got;
        const control=this.hooks.fault?.('seal',{fd,offset:offset+got,length:request});
        const limit=control?.maximumBytes===undefined?request:Math.min(request,control.maximumBytes);
        if(!Number.isSafeInteger(limit)||limit<0)throw new RecordStoreError('WORK_FILE_MISMATCH');
        const n=fs.readSync(fd,buffer,got,limit,offset+got);
        if(n<=0)throw new RecordStoreError('WORK_FILE_MISMATCH');
        got+=n;read(n);
      }
    }catch(error){translate(error);}
  }
  /** Every byte, dead bytes included: APPEND against the running digest of what was written; PAGED page by page against
   * the owner's resident digests, at an exact whole-page length. */
  #sealSweep(scratch:Buffer,read:(bytes:number)=>void):void{
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    const fd=this.#fd,length=this.length;if(fd===undefined){if(length!==0)throw new RecordStoreError('WORK_FILE_MISMATCH');return;}
    const paging=this.#paging;
    if(paging!==undefined){
      const size=paging.pageBytes;if(length%size!==0||scratch.length<size)throw new RecordStoreError('WORK_FILE_MISMATCH');
      const page=scratch.subarray(0,size);
      for(let p=0;p<length/size;p++){
        this.#sealRead(fd,p*size,page,size,read);
        const anchor=paging.anchor(p),owner=this.hooks.memoryLedger;
        const digest=createHash('sha256').update(page).digest('hex');
        const nativeHex=()=>Buffer.from(anchor.buffer,anchor.byteOffset,anchor.byteLength).toString('hex');
        const expected=paging.dedicatedAnchors&&owner?.stage3A&&owner.withScratch
          ? owner.withScratch('',[storeOf(anchor)],nativeHex,'tables') : bytesToHex(anchor);
        if(digest!==expected)throw new RecordStoreError('WORK_FILE_MISMATCH');
      }
      return;
    }
    const hash=createHash('sha256');
    for(let at=0;at<length;){const want=Math.min(scratch.length,length-at);this.#sealRead(fd,at,scratch,want,read);hash.update(scratch.subarray(0,want));at+=want;}
    const expected=this.#sealHash?.copy().digest('hex')??createHash('sha256').digest('hex');
    if(hash.digest('hex')!==expected)throw new RecordStoreError('WORK_FILE_MISMATCH');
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
  /** f21 (MR-191 item 1): section 3A's read-back bytes, shown to this file's stage-3A ledger while they are read. */
  #windowsScratch(): WindowsScratch | undefined {
    const owner = this.hooks.memoryLedger;
    return owner?.stage3A && owner.withScratch ? (buffers, use) => owner.withScratch!('', buffers, use, 'buffers') : undefined;
  }
  #checkParent(parent: string): fs.BigIntStats {
    // MR-453: on Windows a parent behind a link Windows did not follow is ENOFOLLOW (lstatWorkParent); POSIX: plain lstat.
    const s = lstatWorkParent(parent);
    if (windowsFileRules()) {
      // f21 G2: a folder, not a link Node can see, its final path where it was reached; then its ACL (section 3A).
      // MR-453: a link at or above it is ENOFOLLOW, anything else EACCES (windowsParentToken).
      if (!s.isDirectory() || s.isSymbolicLink() || !windowsFinalPathIs(parent, path.resolve(parent))) throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', windowsParentToken(parent, s));
      return s;
    }
    if (!s.isDirectory() || s.isSymbolicLink() || s.uid !== (process.getuid === undefined ? undefined : BigInt(process.getuid())) ||
        (s.mode & 0o777n) !== 0o700n || fs.realpathSync(parent) !== path.resolve(parent)) {
      throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
    }
    return s;
  }
  #open(): number {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#fd !== undefined) return this.#fd;
    const windows = windowsFileRules();
    let directory: string | undefined, filename: string | undefined, ownedParent: string | undefined, parent: string | undefined;
    let fd: number | undefined, parentIdentity: fs.BigIntStats | undefined, directoryIdentity: fs.BigIntStats | undefined, fileIdentity: fs.BigIntStats | undefined, ownedParentIdentity: fs.BigIntStats | undefined;
    let unlinkAttempted = false, directoryRemoveAttempted = false, parentRemoveAttempted = false;
    const sameName = (name: string | undefined, identity: fs.BigIntStats | undefined, directory: boolean): fs.BigIntStats => {
      if (name === undefined || identity === undefined) throw new RecordStoreError('WORK_FILE_MISMATCH');
      const now = fs.lstatSync(name, {bigint:true});
      // f21 G11 (Windows): no owner or mode to compare; the same device and file id, not a visible link.
      if (windows ? now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino || (directory ? !now.isDirectory() : !now.isFile() || now.nlink !== 1n || now.size !== 0n) :
          now.isSymbolicLink() || now.dev !== identity.dev || now.ino !== identity.ino || now.uid !== identity.uid ||
          (now.mode & 0o777n) !== (directory ? 0o700n : 0o600n) || (directory ? !now.isDirectory() : !now.isFile() || now.nlink !== 1n || now.size !== 0n)) throw new RecordStoreError('WORK_FILE_MISMATCH');
      return now;
    };
    try {
      this.hooks.fault?.('create', {});
      if (this.#parent !== undefined) this.#checkParent(this.#parent);
      recoverWorkFiles(this.#parent, this.hooks[workPass] ?? this.hooks.memoryLedger ?? this);
      if (process.platform === 'linux') {
        fd = openUnnamed(this.#parent ?? fs.realpathSync(tmpdir()));
        if (fd !== undefined) {
          const stat = fs.fstatSync(fd, {bigint:true});
          if (!stat.isFile() || stat.nlink !== 0n || stat.uid !== BigInt(process.getuid!()) ||
              (stat.mode & 0o777n) !== 0o600n || stat.size !== 0n) {
            throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
          }
          // Same post-creation boundary for the fault/kill observer on either route.
          this.hooks.fault?.('unlink', { fd });
          this.#accountingIdentity = stat;
          this.#fd = fd;
          return fd;
        }
      }
      const scratch = windows ? this.#windowsScratch() : undefined;
      parent = this.#parent ?? (ownedParent = newWorkParent('work', scratch));
      if (ownedParent !== undefined) ownedParentIdentity = fs.lstatSync(ownedParent, {bigint:true});
      parentIdentity = this.#checkParent(parent);
      directory = newRun(parent, scratch);
      directoryIdentity = this.#checkParent(directory);
      // f21 section 3A (Windows): the run (and its parent) read back before the body is created; no verdict is kept.
      if (windows) verifyWorkRun(parent, directory, ownedParent !== undefined, scratch);
      filename = path.join(directory, 'body');
      if (windows) {
        // f21 section 3 steps 6 to 12. libuv opens descriptors not inheritable on Windows too.
        fd = openWindowsBody(filename);
        const s = fileIdentity = fs.fstatSync(fd, {bigint:true});
        if (!s.isFile() || s.nlink !== 1n || s.size !== 0n) throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'EACCES');
        // MR-212 L7: the parent and the run at those paths are still the folders that were verified, and the body's name there
        // is the file this descriptor holds (one identity re-check after the create).
        sameName(parent, parentIdentity, true); sameName(directory, directoryIdentity, true); sameName(filename, s, false);
        this.hooks.fault?.('unlink', { fd });
        unlinkAttempted = true; const body = filename; removeWithRetrySync(() => fs.unlinkSync(body)); filename = undefined;
        // The no-name check: the open refuses before any byte unless the file has no name left (G5).
        const now = fs.fstatSync(fd, {bigint:true});
        if (!now.isFile() || now.dev !== s.dev || now.ino !== s.ino || now.nlink !== 0n) throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', windowsBuildTooOld() ? 'ENOSYS' : 'ENOTSUP');
        directoryRemoveAttempted = true; const run = directory; removeWithRetrySync(() => fs.rmdirSync(run)); directory = undefined;
        if (ownedParent !== undefined) { parentRemoveAttempted = true; const owned = ownedParent; removeWithRetrySync(() => fs.rmdirSync(owned)); ownedParent = undefined; }
        this.#fd = fd;this.#accountingIdentity=fileIdentity;
        return fd;
      }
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
  /** Appends at the end. A PAGED file takes one aligned full page. On a sealed file every positive count is hashed as
   * written (APPEND) and counted; any failure, a partial write included, poisons the entry. */
  append(bytes: Uint8Array): number {
    const fd = this.#open(); const start = this.length, seal = this.#seal, paging = this.#paging;
    if (paging !== undefined && (bytes.byteLength !== paging.pageBytes || start % paging.pageBytes !== 0)) this.#refuseSealed();
    this.#onBeforeWrite();
    try {
      let done = 0;
      while (done < bytes.byteLength) {
        const request = bytes.byteLength - done;
        const control = this.hooks.fault?.('write', { fd, offset: this.length, length: request });
        const limit = control?.maximumBytes === undefined ? request : Math.min(request, control.maximumBytes);
        if (!Number.isSafeInteger(limit) || limit <= 0) throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
        seal?.write();
        const n = fs.writeSync(fd, bytes, done, limit, this.length);
        if (n <= 0) throw new RecordStoreError('WORK_FILE_IO', 'OTHER');
        const offset = this.length; this.length += n;
        if (paging === undefined) (this.#sealHash ??= createHash('sha256')).update(bytes.subarray(done, done + n));
        if (seal !== undefined) seal.wrote(n, paging === undefined);
        done += n;this.#accounting?.changed(); this.#onWritten(n);
        this.hooks.wrote?.(fd, offset, n);
      }
      return start;
    } catch (error) { seal?.poison(); translate(error); }
  }
  /** Replace an existing authenticated-page extent: one aligned full page of a PAGED file, inside its extent. Caller
   * poisons its owner on failure; a sealed entry is poisoned here too. */
  overwrite(offset:number,bytes:Uint8Array):void {
    if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');
    if(this.#fd===undefined||!Number.isSafeInteger(offset)||offset<0||offset+bytes.byteLength>this.length)throw new RecordStoreError('WORK_FILE_MISMATCH');
    const paging=this.#paging,seal=this.#seal;
    if(paging===undefined||offset%paging.pageBytes!==0||bytes.byteLength!==paging.pageBytes)this.#refuseSealed();
    const fd=this.#fd;
    this.#onBeforeWrite();
    try {
      this.#physicalLength();
      let done=0;
      while(done<bytes.byteLength){
        const request=bytes.byteLength-done;
        const control=this.hooks.fault?.('write',{fd,offset:offset+done,length:request});
        const limit=control?.maximumBytes===undefined?request:Math.min(request,control.maximumBytes);
        if(!Number.isSafeInteger(limit)||limit<=0)throw new RecordStoreError('WORK_FILE_IO','OTHER');
        seal?.write();
        const n=fs.writeSync(fd,bytes,done,limit,offset+done);
        if(n<=0)throw new RecordStoreError('WORK_FILE_IO','OTHER');
        seal?.wrote(n,false);
        this.#onWritten(n);this.hooks.wrote?.(fd,offset+done,n);done+=n;
      }
      this.#accounting?.changed();
    }catch(error){seal?.poison();translate(error);}
  }
  read(offset: number, length: number): Buffer {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#fd === undefined) throw new RecordStoreError('WORK_FILE_MISMATCH');
    try {
      const control = this.hooks.fault?.('read', { fd: this.#fd, offset, length });
      const limit = control?.maximumBytes === undefined ? length : Math.min(length, control.maximumBytes);
      if (!Number.isSafeInteger(limit) || limit < 0) throw new RecordStoreError('WORK_FILE_MISMATCH');
      const bytes = dedicatedBuffer(length);
      const owner=this.hooks.memoryLedger,fd=this.#fd;
      const read=()=>fs.readSync(fd,bytes,0,limit,offset);
      const n=owner?.stage3A&&owner.withScratch?owner.withScratch('',[bytes],read,'buffers'):read(); this.reads += 1; this.#onRead();
      if (n !== length) throw new RecordStoreError('WORK_FILE_MISMATCH');
      return bytes;
    } catch (error) { translate(error); }
  }
  /** MR-242: an APPEND file's bytes, read once in order, against the running SHA-256 of every byte appended
   * (WORK_FILE_MISMATCH on a difference; a read failure as every read's). Catches a change
   * by another writer that leaves size, ctime and mtime as they were (the same file-system clock step as the owner's last
   * write). false: no running digest (a PAGED file); the owner checks another way. The 64 KiB read buffer is shown to a
   * stage-3A ledger while it is held. */
  verifyAppended(): boolean {
    if (this.#closed) throw new RecordStoreError('FACTS_CLOSED');
    if (this.#paging !== undefined) return false;
    const fd = this.#fd, length = this.length;
    if (fd === undefined) { if (length !== 0) throw new RecordStoreError('WORK_FILE_MISMATCH'); return true; }
    if (length === 0) return true;
    const scratch = dedicatedBuffer(Math.min(64 * 1024, length));
    const check = (): void => {
      const hash = createHash('sha256');
      for (let at = 0; at < length;) { const want = Math.min(scratch.length, length - at); this.readInto(at, scratch, want); hash.update(scratch.subarray(0, want)); at += want; }
      if (this.#sealHash === undefined || hash.digest('hex') !== this.#sealHash.copy().digest('hex')) throw new RecordStoreError('WORK_FILE_MISMATCH');
    };
    const owner = this.hooks.memoryLedger;
    if (owner?.stage3A && owner.withScratch) owner.withScratch('', [scratch], check, 'buffers'); else check();
    return true;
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
  /** On a sealed file a healthy release verifies the file first (one RETIRE, or QUERY for gateway query metadata) unless a
   * passed phase still covers it. A failed check stays primary; the file is still closed, unverified, as a failed
   * owner's files are (a replacement verifies its old files before the switch instead: retireAll). Only a failure of the
   * descriptor's own close is translated to a store error; the check's failure, a memory-ledger sample inside it included,
   * and the ledger's accounting failure are thrown as they are. */
  close(): void {
    if (this.#closed) return;
    let failed = false, first: unknown, fromDescriptor = false;
    const secondary: unknown[] = [];
    if (this.#seal !== undefined && this.#fd !== undefined) try { this.#seal.retire([this.#seal]); } catch (error) { failed = true; first = error; }
    this.#closed = true;
    if (this.#fd === undefined) {this.#accounting?.closed(this.length);return;}
    const fd = this.#fd; this.#fd = undefined;
    try { this.hooks.fault?.('close', { fd }); } catch (error) { if (failed) secondary.push(error); else { failed = true; first = error; fromDescriptor = true; } }
    let physicallyClosed=false;
    try { fs.closeSync(fd);physicallyClosed=true; } catch (error) { if (failed) secondary.push(error); else { failed = true; first = error; fromDescriptor = true; } }
    // a close fault fails the seal entry even when its record had qualified.
    if (failed) this.#seal?.poison();
    try{if(physicallyClosed)this.#accounting?.closed(this.length);else this.#accounting?.uncertain();}catch(error){if(failed)secondary.push(error);else{failed=true;first=error;}}
    if (failed) {
      let primary: unknown = first;
      if (fromDescriptor) try { translate(first); } catch (error) { primary = error; }
      throwWithCleanup(primary, secondary, 'WORK_FILE_CLOSE_FAILED');
    }
  }
}
