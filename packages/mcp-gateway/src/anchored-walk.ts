import {borrowCommandBuffers,borrowCommandText,lendCommandReadBuffer} from './command-buffer-accounting.ts';
/**
 * The no-follow walk of snapshot /2 (SNAPSHOT2-CHOICES-04 D3, -05 route A). Two resolution modes, reported as `walk`:
 *
 * - "linux-proc-fd": every child is opened relative to its held parent through /proc/self/fd/<parent>/<name>, which the
 *   kernel resolves against the held directory itself, so a parent component swapped afterwards is never followed.
 * - "macos-private-ancestry" (route A; NOT descriptor-relative, NOT an openat equivalent): every ancestor of every root, from
 *   "/", must be a directory that is not a link, owned by root or this user, with no group- or other-write bit and no sticky
 *   bit; each is held. Children are opened by path, O_NOFOLLOW. The residual: a process of the same user could swap a
 *   component and restore it between two checks; any swap that is not restored is caught.
 *
 * In both modes, and on both sides (the record directory and the snapshot), a file's fstat is bound to an lstat of the same
 * name (device, inode, type, owner, mode, size, nlink == 1) right after the open and again after it is hashed or copied
 * (`confirmFile`), with the held chain rechecked each time. On either platform a link anywhere in a root's ancestry refuses.
 * Refusals: PRIVATE_FILE_INVALID (a link, a non-regular, non-private or hard-linked entry, an oversize file, a non-private
 * ancestor, named, with the remedy) and WALK_CHANGED (a component replaced during the walk).
 */
import { throwWithCleanup } from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
import { HISTORY_FILE_LIMITS } from '@ramex-labs/irontrellis';
import { dedicatedBuffer, readHeldHistoryFormat } from '@ramex-labs/irontrellis/internal-memory/gateway';
import { closeSync, constants, existsSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, opendirSync, readSync, writeSync, type BigIntStats, type Stats } from "node:fs";
import { createHash } from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import { dirname, join, parse, resolve, sep } from "node:path";
import { openNewFileAtName, windowsFileRules, windowsFinalPathIs } from "@ramex-labs/irontrellis/platform";
import { GatewayError, historySizeError, isPrivateMode, check, checkAt, codeOf, describeError, explained, withFields, withOperatorStep } from "./data.ts";
import { WALK } from "#test-seams";

function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const d = Object.getOwnPropertyDescriptor(seams, key);
  return d !== undefined && Object.hasOwn(d, "value") ? (d.value as T[K]) : undefined;
}
const PROC_AVAILABLE = process.platform === "linux" && existsSync("/proc/self/fd");
/** Linux's descriptor-relative route, unless a test forces route A through the walk seam (inert when published). */
const proc = (): boolean => PROC_AVAILABLE && ownSeam(WALK, "ancestry") !== true;
/** A test's hook between two steps of the walk (inert when published). */
const between = (stage: string, path: string): void => { ownSeam(WALK, "between")?.(stage, path); };
/** f21 section 6 change 6: "windows-ancestry" on Windows, which checks links and final paths, not owners or modes. */
export const walkMode = (): "linux-proc-fd" | "macos-private-ancestry" | "windows-ancestry" => (proc() ? "linux-proc-fd" : windowsFileRules() ? "windows-ancestry" : "macos-private-ancestry");
/** f21 section 6 change 3: on Windows a folder's final path must be the path it was reached by (a hidden junction, a subst or
 * mapped drive, an 8.3 short name refuse). */
const finalPathRefusal = (path: string): GatewayError => unsafe(path, "is reached through a link, a mapped drive or a short name; give its full path on a local disk");
const assertFinalPath = (path: string): void => { if (windowsFileRules() && !windowsFinalPathIs(path)) throw finalPathRefusal(path); };
const DIR_FLAGS = constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | constants.O_NOFOLLOW;
const FILE_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const euid = (): number | undefined => (typeof process.geteuid === "function" ? process.geteuid() : process.getuid?.());
type WalkStat = Stats | BigIntStats;
const owned = (s: WalkStat): boolean => { const me = euid(); return me === undefined || Number(s.uid) === me; };
const unsafe = (path: string, why: string): GatewayError => new GatewayError("PRIVATE_FILE_INVALID", false, `${path} ${why}`);
const changed = (path: string): GatewayError => new GatewayError("WALK_CHANGED", false, `${path} changed during the walk; nothing further was read or written. Run the command again with every writer of this directory stopped.`);
const OPEN_NOT_POSSIBLE: ReadonlySet<string> = new Set(["EMFILE", "ENFILE", "ENOMEM", "EACCES", "EPERM", "EIO"]);
/** A system error of the look itself (no descriptor or memory left, no permission, a disk error): it says nothing about the entry. */
export const lookFailed = (error: unknown): boolean => !(error instanceof GatewayError) && OPEN_NOT_POSSIBLE.has(codeOf(error) ?? "");
/** Why an open failed: the system's own error when the look failed; anything else is unsafe as before. O_NOFOLLOW gives a link its
 * own error (ELOOP or ENOTDIR), which is none of those codes. Windows has no O_NOFOLLOW: there the lstat after the open refuses a link. */
const openRefusal = (error: unknown, path: string, why: string): unknown => lookFailed(error) ? error : unsafe(path, why);
/** A name that can be one path segment. */
export const segmentSafe = (name: string): boolean => name.length > 0 && name !== "." && name !== ".." && !/[/\\\u0000]/.test(name);

export type HeldDirectory = Readonly<{ fd: number; path: string; dev: bigint; ino: bigint; role: "ancestor" | "walk"; chain: readonly HeldDirectory[] }>;

/** Route A's test of one ancestor (macOS); on Linux only "a directory, not a link". */
function ancestorOk(s: WalkStat): boolean {
  if (!s.isDirectory() || s.isSymbolicLink()) return false;
  // f21 section 6 change 2: where modes mean nothing (Windows), "a directory, not a link Node can see", as on Linux.
  if (proc() || windowsFileRules()) return true;
  const me = euid(), mode = Number(s.mode);
  return (Number(s.uid) === 0 || me === undefined || Number(s.uid) === me) && (mode & 0o022) === 0 && (mode & 0o1000) === 0;
}
const BIGINT_STAT = { bigint: true } as const;

// Node exposes unsigned IDs as signed 64-bit BigInts or unsigned Numbers.
// Only nonnegative safe IDs have the same exact value in both representations.
function recheckDirectory(held: HeldDirectory): void {
  const dev = Number(held.dev), ino = Number(held.ino);
  let s: WalkStat;
  try {
    s = dev >= 0 && ino >= 0 && Number.isSafeInteger(dev) && Number.isSafeInteger(ino)
      ? lstatSync(held.path)
      : lstatSync(held.path, BIGINT_STAT);
  } catch { throw changed(held.path); }
  if (s.dev != held.dev || s.ino != held.ino || (held.role === "ancestor" ? !ancestorOk(s) : !s.isDirectory() || s.isSymbolicLink() || !isPrivateMode(Number(s.mode)) || !owned(s))) throw changed(held.path);
}

function recheck(dir: HeldDirectory): void {
  for (const ancestor of dir.chain) recheckDirectory(ancestor);
  recheckDirectory(dir);
}
const childPath = (parent: HeldDirectory, name: string): string => (proc() ? `/proc/self/fd/${parent.fd}/${name}` : join(parent.path, name));

const UPPER_FOLDER_STEP = "This command opens every folder above the files it uses, so a folder that lets this user only pass through is not enough. Give this user read access to the folder in path, without write access for group or others (for a folder of root, ask its administrator), or use a place whose upper folders this user can read. Then run the command again.";
/** Open one ancestor. The refusal names it, and says what a folder above needs, not what a file of the case needs. */
const openAncestor = (path: string): number => explained("the upper folder named in path", () => {
  try { return openSync(path, DIR_FLAGS); }
  catch (error) { throw withOperatorStep(withFields(error as Error, { path }), codeOf(error) === "EACCES" ? UPPER_FOLDER_STEP : undefined); }
});

/**
 * The held ancestry of `path` (its parent directories from "/"), checked as above. Refuses, naming the first ancestor that
 * fails and the remedy, before the caller creates or reads anything below it.
 */
export function holdAncestry(path: string): readonly HeldDirectory[] {
  // f21 section 6 change 1: on Windows the first ancestor is the path's own root (C:\), not a lone separator.
  const absolute = resolve(path), top = windowsFileRules() ? parse(absolute).root : sep;
  const parts = absolute.slice(windowsFileRules() ? top.length : 0).split(sep).filter((p) => p.length > 0), chain: HeldDirectory[] = [];
  try {
    // The ancestors of `path`: "/" and every prefix up to its parent (the path itself is the caller's to open).
    for (let i = 0; i < parts.length; i += 1) {
      const current = i === 0 ? top : join(top, ...parts.slice(0, i));
      const s = lstatSync(current, { bigint: true });
      if (!ancestorOk(s)) {
        throw unsafe(current, proc() || windowsFileRules()
          ? "is a link or not a directory; give the path without links"
          : "is not a private ancestor (a link, or writable by group or others, or sticky, or owned by another user). Move the case to a private location. Leave permissions on shared system folders such as /tmp unchanged");
      }
      const fd = openAncestor(current), f = fstatSync(fd, { bigint: true });
      if (f.dev !== s.dev || f.ino !== s.ino) { closeSync(fd); throw changed(current); }
      chain.push(Object.freeze({ fd, path: current, dev: s.dev, ino: s.ino, role: "ancestor", chain: Object.freeze([...chain]) }));
    }
    return Object.freeze(chain);
  } catch (error) { for (const d of chain) { try { closeSync(d.fd); } catch { /* closed */ } } throw error; }
}

function held(fd: number, path: string, chain: readonly HeldDirectory[]): HeldDirectory {
  let s: import("node:fs").BigIntStats;
  try { s = fstatSync(fd, { bigint: true }); } catch (error) { closeSync(fd); throw error; }
  if (!s.isDirectory() || !owned(s) || !isPrivateMode(Number(s.mode))) { closeSync(fd); throw unsafe(path, "is not a private directory of this user"); }
  return Object.freeze({ fd, path, dev: s.dev, ino: s.ino, role: "walk", chain: Object.freeze([...chain]) });
}
/** Open the walk's root after holding its ancestry; a link anywhere refuses. */
export function openRoot(path: string): HeldDirectory {
  const ancestry = holdAncestry(path), absolute = resolve(path);
  let fd: number;
  try { fd = openSync(absolute, DIR_FLAGS); } catch (error) { for (const d of ancestry) closeSync(d.fd); throw openRefusal(error, absolute, "is not a directory that can be opened without following a link"); }
  // MR-409 (Astra's MR-408 review, low): a root held() refuses (it closes its own fd) must not leave the ancestry open.
  let root: HeldDirectory;
  try { root = held(fd, absolute, ancestry); } catch (error) { for (const d of ancestry) { try { closeSync(d.fd); } catch { /* closed */ } } throw error; }
  try { recheck(root); assertFinalPath(absolute); } catch (error) { closeHeld(root); throw error; }
  return root;
}
/** Open the child directory `name` of `parent`, held. */
export function openChildDirectory(parent: HeldDirectory, name: string): HeldDirectory {
  if (!segmentSafe(name)) throw unsafe(join(parent.path, name), "is not a safe path segment");
  const path = join(parent.path, name);
  let fd: number;
  try { fd = openSync(childPath(parent, name), DIR_FLAGS); } catch (error) { throw openRefusal(error, path, "is not a directory that can be opened without following a link"); }
  const dir = held(fd, path, [...parent.chain, parent]);
  try {
    const s = lstatSync(childPath(parent, name), { bigint: true });
    if (s.dev !== dir.dev || s.ino !== dir.ino || !s.isDirectory() || s.isSymbolicLink()) throw changed(path);
    recheck(dir);
    assertFinalPath(path);
  } catch (error) { closeSync(fd); throw error; }
  return dir;
}
export type OpenedFile = Readonly<{ fd: number; size: number; stats: BigIntStats; parent: HeldDirectory; name: string }>;
/** The fstat of `fd` against an lstat of the same name (device, inode, type, owner, mode, size, nlink), and the chain. */
function bind(parent: HeldDirectory, name: string, s: WalkStat, child = childPath(parent, name)): void {
  let n: WalkStat;
  try { n = typeof s.ino === "bigint" ? lstatSync(child, BIGINT_STAT) : lstatSync(child); }
  catch { throw changed(join(parent.path, name)); }
  if (n.dev !== s.dev || n.ino !== s.ino || !n.isFile() || n.isSymbolicLink() || n.uid !== s.uid || n.mode !== s.mode || n.size !== s.size || n.nlink != 1) throw changed(join(parent.path, name));
  recheck(parent);
}

// Planning consumes only identity, access bits, link count and size. Copy and
// confirmation also need nanosecond timestamps and retain the exact bigint stat.
function planFileStat(fd: number): WalkStat {
  const s = fstatSync(fd);
  return Number.isSafeInteger(s.dev) && Number.isSafeInteger(s.ino) &&
    Number.isSafeInteger(s.size) && Number.isSafeInteger(s.nlink)
    ? s : fstatSync(fd, BIGINT_STAT);
}

function checkedChild(parent: HeldDirectory, name: string, cap: number, planOnly: true): void;
function checkedChild(parent: HeldDirectory, name: string, cap: number, planOnly: false, role?: "history"): OpenedFile;
function checkedChild(parent: HeldDirectory, name: string, cap: number, planOnly: boolean, role?: "history"): OpenedFile | void {
  if (!segmentSafe(name)) throw unsafe(join(parent.path, name), "is not a safe path segment");
  const child = childPath(parent, name);
  let fd: number;
  try { fd = openSync(child, FILE_FLAGS); } catch (error) { throw openRefusal(error, join(parent.path, name), "cannot be opened without following a link"); }
  try {
    const s = planOnly ? planFileStat(fd) : fstatSync(fd, BIGINT_STAT);
    if (!s.isFile()) throw unsafe(join(parent.path, name), "is not a regular file");
    if (!owned(s) || !isPrivateMode(Number(s.mode))) throw unsafe(join(parent.path, name), "is not owner-only and this user's");
    if (s.nlink != 1) throw unsafe(join(parent.path, name), `has ${s.nlink} links; it must have exactly one`);
    const overCap = s.size > cap;
    if (overCap && role !== "history") throw unsafe(join(parent.path, name), `is ${s.size} bytes; the limit is ${cap}`);
    bind(parent, name, s, child);
    if (!planOnly) {
      const file = Object.freeze({ fd, size: Number(s.size), stats: s as BigIntStats, parent, name });
      if (overCap) {
        let limit = cap;
        // Refine the mandatory walk-ceiling refusal using the first record from the bound descriptor.
        try {
          // f19 (r34 F1): a 64-byte prefix match on one block charged to the command ledger, never a parse of line 0.
          const format = readHeldHistoryFormat(fd, borrowCommandBuffers);
          if (format !== undefined) limit = Math.min(cap, HISTORY_FILE_LIMITS[format]);
        } catch { /* Keep the walk ceiling if the first record cannot identify the format. */ }
        confirmFile(file);
        throw historySizeError(s.size, limit);
      }
      return file;
    }
  } catch (error) { closeSync(fd); throw error; }
  closeSync(fd);
}

/** Check a planned file with the ordinary no-follow open and binding, then release its descriptor. */
export function checkPlannedFile(parent: HeldDirectory, name: string, cap: number): void {
  checkedChild(parent, name, cap, true);
}

/** Open and retain the descriptor and exact stat for subsequent reads and confirmation. */
export function openChildFile(parent: HeldDirectory, name: string, cap: number, role?: "history"): OpenedFile {
  return checkedChild(parent, name, cap, false, role);
}
/** After the file was hashed or copied: its descriptor and its name still agree with what was opened, and the chain holds. */
export function confirmFile(file: OpenedFile): void {
  between("confirm", join(file.parent.path, file.name));
  const now = fstatSync(file.fd, { bigint: true }), s = file.stats;
  if (now.dev !== s.dev || now.ino !== s.ino || now.size !== s.size || now.mode !== s.mode || now.nlink !== 1n || now.mtimeNs !== s.mtimeNs) throw changed(join(file.parent.path, file.name));
  bind(file.parent, file.name, now);
}
export type ChildKind = "directory" | "file" | "other";
/** The entries of a held directory, streamed, each with its kind from an lstat relative to the held directory. */
export function* children(dir: HeldDirectory): Generator<Readonly<{ name: string; kind: ChildKind }>> {
  const handle = opendirSync(proc() ? `/proc/self/fd/${dir.fd}` : dir.path, { bufferSize: 64 });
  try {
    recheck(dir);
    for (let e = handle.readSync(); e !== null; e = handle.readSync()) {
      if (!segmentSafe(e.name)) throw unsafe(join(dir.path, e.name), "is not a safe path segment");
      let s: Stats;
      try { s = lstatSync(childPath(dir, e.name)); } catch (error) { if (codeOf(error) === "ENOENT") throw changed(join(dir.path, e.name)); throw error; }
      yield Object.freeze({ name: e.name, kind: s.isSymbolicLink() ? "other" : s.isDirectory() ? "directory" : s.isFile() ? "file" : "other" });
    }
  } finally { handle.closeSync(); }
}
/** Close a held directory; for a root (its chain is all ancestors) the ancestry too. */
export const closeHeld = (dir: HeldDirectory): void => {
  try { closeSync(dir.fd); } catch { /* already closed */ }
  if (dir.chain.length > 0 && dir.chain.every((d) => d.role === "ancestor")) for (const d of dir.chain) { try { closeSync(d.fd); } catch { /* closed */ } }
};
/** The parent of a path, for ancestry checks of a file's directory (history, gateway.json, the snapshot target). */
export const parentOf = (path: string): string => dirname(resolve(path));

// ---------------------------------------------------------------- the one audited read and write path (04aa0cb+1)
// Astra-Review EVIDENCE-01 / IMPL-01 / IMPL-02, Astra-Sec 143004Z: every byte snapshot /2 reads or writes in a snapshot or a
// record directory goes through these helpers, relative to a held directory. AT-061 counts the raw primitives (openSync,
// readSync, writeSync, mkdirSync, readFileSync) in every other file, so a direct path read elsewhere fails it.
const READ_CHUNK = 1024 * 1024;
/**
 * The bytes of a held file, streamed: `onChunk` sees each chunk in order. Reads until the size fstat gave at the open; a
 * short read before that size, or any byte after it, is WALK_CHANGED; then confirmFile (descriptor and name still agree, the
 * chain holds). Returns the byte count and the SHA-256 of exactly the bytes delivered.
 */
export function streamHeldFile(file: OpenedFile, onChunk: (chunk: Buffer) => void, readChunkBytes: number = READ_CHUNK): Readonly<{ bytes: number; sha256: string }> {
  const hash = createHash("sha256");
  let done = 0;
  for (const chunk of heldChunks(file, readChunkBytes)) { hash.update(chunk); onChunk(chunk); done += chunk.length; }
  return Object.freeze({ bytes: done, sha256: hash.digest("hex") });
}
/** The chunks of a held file, in order (the same checks as streamHeldFile; confirmFile once the last chunk is taken).
 * Each chunk is buffer.subarray(0, bytesRead) and is valid only until the consumer asks for the next one or the reader
 * completes (the generator protocol; every caller consumes it synchronously: hash, copy, write, decode). A caller that needs
 * the bytes longer must copy them: once this reader completes, its buffer may be lent to the next reader and overwritten. 3B H1: with the default block inside a command scope
 * the buffer is lent by the scope (lendCommandReadBuffer) and reused by the command's later files; otherwise it is this
 * reader's own, as before. */
export function heldChunks(file: OpenedFile, readChunkBytes: number = READ_CHUNK): Generator<Buffer> {
  return observeHeldChunks(file, readHeldChunks(file, readChunkBytes));
}
function observeHeldChunks(file: OpenedFile, chunks: Generator<Buffer>): Generator<Buffer> {
  const seam = ownSeam(WALK, "chunks");
  // A test's view of the chunks a reader receives, after every check of the real read has run (D26, TESTS-06 C10: the copy
  // reads other bytes under an unchanged identity; published: inert).
  return seam === undefined ? chunks : seam(join(file.parent.path, file.name), chunks);
}
const snapshotHistoryChanged = () => new GatewayError("HISTORY_CHANGED_DURING_SNAPSHOT", false,
  "the source history changed after it was copied into the snapshot (its length or SHA-256 differs from the replay)");
/** S10 compares the held descriptor's content before confirmFile checks its metadata and name. */
export function confirmSnapshotHistory(file: OpenedFile, passDigest: string): void {
  between("before-final-check", join(file.parent.path, file.name));
  const hash = createHash("sha256");
  for (const chunk of observeHeldChunks(file, readHeldChunks(file, READ_CHUNK, "final-history"))) hash.update(chunk);
  if (hash.digest("hex") !== passDigest) throw snapshotHistoryChanged();
  confirmFile(file);
}
/** At S10, a length change is a content mismatch and the caller confirms the name after comparing the digest. */
function* readHeldChunks(file: OpenedFile, readChunkBytes: number, purpose: "read" | "final-history" = "read"): Generator<Buffer> {
  const lengthChanged = purpose === "final-history" ? snapshotHistoryChanged : changed;
  if (!Number.isSafeInteger(readChunkBytes) || readChunkBytes < 1 || readChunkBytes > READ_CHUNK) throw new RangeError("invalid held-file read block size");
  const lent = readChunkBytes === READ_CHUNK ? lendCommandReadBuffer(READ_CHUNK) : undefined;
  const buffer = lent?.buffer ?? dedicatedBuffer(readChunkBytes);
  let release: () => void;
  try { release = borrowCommandBuffers([buffer]); } catch (error) { lent?.release(); throw error; }
  try {
  let done = 0;
  while (done < file.size) {
    const n = readSync(file.fd, buffer, 0, Math.min(readChunkBytes, file.size - done), done);
    if (n <= 0) throw lengthChanged(join(file.parent.path, file.name));
    done += n;
    yield buffer.subarray(0, n);
  }
  if (readSync(file.fd, buffer, 0, 1, file.size) !== 0) throw lengthChanged(join(file.parent.path, file.name));
  if (purpose === "read") confirmFile(file);
  } finally { try { release(); } finally { lent?.release(); } }
}
/** Private companion text read: same complete held-fd/hash/EOF/identity checks, one8KiB read block.
 * Full UTF8 text and caller's unchanged JSON parse still exist transiently; no whole Buffer list/concat.
 */
export function readHeldUtf8(file: OpenedFile): string {
  return readHeldUtf8WithIdentity(file).text;
}
/** Retain the digest of raw bytes; account old text, decoded piece and joined
 * text during concatenation. UTF-16 bounds are not exact engine heap sizes.
 * The receiving caller owns the returned text's subsequent lifetime.
 */
export function readHeldUtf8WithIdentity(file:OpenedFile):Readonly<{text:string;identity:Readonly<{bytes:number;sha256:string}>}>{
 const decoder=new StringDecoder('utf8');let text='';let releaseText:()=>void=()=>{};
 const append=(piece:string):void=>{
  const releasePiece=borrowCommandText(piece);
  try{
   const joined=text+piece,releaseJoined=borrowCommandText(joined);
   releaseText();text=joined;releaseText=releaseJoined;
  }finally{releasePiece();}
 };
 try{
  const identity=streamHeldFile(file,chunk=>append(decoder.write(chunk)),8192);
  append(decoder.end());return Object.freeze({text,identity});
 }finally{releaseText();}
}
/** Between snapshot /2's manifest pass and its semantic pass (the Astra-Sec 143004Z control's point; published: inert). */
export const betweenPasses = (path: string): void => { between("semantic", path); };
/** Between snapshot creation's plan and its copy (the Astra-Sec 170951Z controls' point; published: inert). */
export const afterPlan = (path: string): void => { between("plan", path); };
/** Between snapshot creation's identity walk of packed/ and the loader's walk (Astra-Review 183146Z controls; published: inert). */
export const betweenPlanWalks = (path: string): void => { between("plan-walks", path); };
export type Expected = Readonly<{ bytes: number; sha256: string }>;
/**
 * A whole small file of a held directory (an index, a segment, gateway.json, a companion), read through openChildFile and
 * streamHeldFile. With `expected` (its manifest line), the byte count and the digest must match it, or SNAPSHOT_MISMATCH:
 * the semantic pass then parses exactly the bytes the manifest pass hashed.
 */
export function readHeldFile(parent: HeldDirectory, name: string, cap: number, expected?: Expected): Buffer {
  const file = openChildFile(parent, name, cap);
  try {
    const bytes = dedicatedBuffer(file.size); let offset = 0;
    const release=borrowCommandBuffers([bytes]);
    try {
    const got = streamHeldFile(file, (c) => { bytes.set(c, offset); offset += c.length; });
    if (expected !== undefined && (got.bytes !== expected.bytes || got.sha256 !== expected.sha256)) {
      // MR-185: the path is a named field, not part of the detail.
      throw withFields(new GatewayError("SNAPSHOT_MISMATCH", false, "a listed file does not match its manifest line"), { path: join(parent.path, name) });
    }
    return bytes;
    } finally { release(); }
  } finally { closeSync(file.fd); }
}
/** Create the private directory `name` in a held directory, relative to it, and hold it. */
export function createChildDirectory(parent: HeldDirectory, name: string): HeldDirectory {
  if (!segmentSafe(name)) throw unsafe(join(parent.path, name), "is not a safe path segment");
  recheck(parent);
  mkdirSync(childPath(parent, name), { mode: 0o700 });
  return openChildDirectory(parent, name);
}
/** A new private file `name` in a held directory (O_CREAT|O_EXCL|O_NOFOLLOW, 0600), relative to it; returns its descriptor. */
export function createChildFile(parent: HeldDirectory, name: string): number {
  if (!segmentSafe(name)) throw unsafe(join(parent.path, name), "is not a safe path segment");
  recheck(parent);
  return openNewFileAtName(childPath(parent, name), 0o600, (constants.O_NOFOLLOW as number | undefined) ?? 0); // batch 15
}
/** Write all of `bytes` to `fd` (a short write continues; zero progress is an error). */
export function writeAllHeld(fd: number, bytes: Uint8Array): void {
  for (let done = 0; done < bytes.length;) {
    const n = writeSync(fd, bytes, done, bytes.length - done);
    if (n <= 0) throw new GatewayError("STORAGE_UNAVAILABLE", false, "a write made no progress");
    done += n;
  }
}
/** fsync a held directory (its entries are durable) through its descriptor. Not on Windows (f21 section 6 change 5, G19):
 * Windows refuses to flush a folder handle (probe P5) and NTFS journals folder changes; decided by platform, the switch
 * syncDirectorySync uses, never by catching EPERM. */
export const syncHeld = (dir: HeldDirectory): void => { if (windowsFileRules()) return; fsyncSync(dir.fd); };
/** The path a held directory is reached by for a caller that lists or stats by path (the loader): its descriptor on Linux. */
export const heldPath = (dir: HeldDirectory): string => (proc() ? `/proc/self/fd/${dir.fd}` : dir.path);

// SPEC9.5-only extension: retained childPath/recheck/segment safety are not replaced.
/** Names without eager per-name lstat, so caller can arbitrate the actual named stat error. */
export function* inspectNames(dir: HeldDirectory): Generator<string> {
  recheck(dir);
  between("inspect-names", dir.path);
  let handle: ReturnType<typeof opendirSync>;
  try { handle = opendirSync(proc() ? `/proc/self/fd/${dir.fd}` : dir.path, { bufferSize: 64 }); }
  catch (error) { recheck(dir); throw error; }
  let failed = false, primary: unknown;
  try {
    recheck(dir);
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) yield entry.name;
    recheck(dir);
  } catch (error) { failed = true; primary = error; throw error; }
  finally { try { handle.closeSync(); } catch (cleanup) { if (failed) throwWithCleanup(primary, [cleanup], 'DIRECTORY_STREAM_AND_CLOSE_FAILED'); throw cleanup; } }
}
/** One no-follow metadata examination relative to the held parent; ENOENT remains original. */
export function inspectStat(parent: HeldDirectory, name: string): BigIntStats {
  if (!segmentSafe(name)) throw unsafe(join(parent.path, name), "is not a safe path segment");
  recheck(parent);
  between("inspect-stat", join(parent.path, name));
  try {
    const stat = lstatSync(childPath(parent, name), { bigint: true });
    recheck(parent);
    return stat;
  } catch (error) { recheck(parent); throw error; }
}
/** privateDirectory's directory/mode refusal, followed by the retained owned no-follow held open. */
export function inspectDirectory(parent: HeldDirectory, name: string): HeldDirectory {
  const path = join(parent.path, name);
  let stat: BigIntStats;
  try { stat = inspectStat(parent, name); }
  catch (error) {
    if (codeOf(error) === "WALK_CHANGED") throw error;
    // MR-185: the path is a named field, not part of the detail.
    throw withFields(new GatewayError("STORAGE_UNAVAILABLE", false, `a file in the record directory cannot be used: ${describeError(error)}`), { path });
  }
  checkAt(stat.isDirectory(), "STORAGE_UNAVAILABLE", { path }, "the record directory is not a directory");
  checkAt(isPrivateMode(Number(stat.mode)), "STORAGE_UNAVAILABLE", { path }, `the record directory has mode ${"0" + (Number(stat.mode) & 0o777).toString(8).padStart(3, "0")}; it must be owner-only (0700)`);
  return openChildDirectory(parent, name);
}

/** Metadata-only identity check for the caller holding this root across ordinary history/packed work. */
export const assertHeldDirectory = (dir: HeldDirectory): void => { recheck(dir); };

/** Private owner close: same owned descriptors as closeHeld, but retain the first close failure. */
export function closeHeldChecked(dir: HeldDirectory): void {
  const errors: unknown[] = [];
  const close = (fd: number): void => { try { closeSync(fd); } catch (error) { errors.push(error); } };
  close(dir.fd);
  if (dir.chain.length > 0 && dir.chain.every(d => d.role === "ancestor")) for (const ancestor of dir.chain) close(ancestor.fd);
  if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'HELD_DIRECTORY_CLOSE_FAILED');
}

/** Operator policy parents use retained ancestry rules, not the record-root0700 rule. */
export function openPolicyParent(path: string): HeldDirectory {
  const chain = holdAncestry(path), parent = chain.at(-1);
  if (parent === undefined) throw unsafe(path, 'has no held parent');
  return parent;
}
/** Policy leaf: held no-follow/single-link binding; its distinct022/256KiB policy is checked by Core before read. */
export function openPolicyFile(parent: HeldDirectory, name: string): OpenedFile {
  if (!segmentSafe(name)) throw unsafe(join(parent.path, name), 'is not a safe path segment');
  recheck(parent);
  const fd = openSync(childPath(parent, name), FILE_FLAGS);
  try {
    const stats = fstatSync(fd, { bigint: true });
    if (!stats.isFile()) throw unsafe(join(parent.path, name), 'is not a regular file');
    if (stats.nlink !== 1n) throw unsafe(join(parent.path, name), 'must have exactly one link');
    bind(parent, name, stats);
    return Object.freeze({ fd, size: Number(stats.size), stats, parent, name });
  } catch (error) { closeSync(fd); throw error; }
}
