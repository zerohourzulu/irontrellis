/**
 * NEXT-RELEASE item 13, DESIGN-COMPARE-01 with ADDENDUM-01 (a bounded prototype; ruling MR-526 keeps item 13 out of the
 * next patch release): the kept bytes of one store's history. The pool's full check (V1, V2 and every other full boundary) still reads
 * every replayed byte under the writer lock, before the protected work, as today; it compares the bytes exactly with this
 * private copy instead of hashing them. A store without usable kept bytes makes today's serial SHA-256 pass, unchanged (C10).
 * Keeping is off unless an operator gives the setting (addendum section 6).
 *
 * This module opens, reads and writes no file: store.ts opens the history on a descriptor of its own, judges the guard and
 * hands a read function in (C2, C5). The kept bytes are not a digest. No chunk, no scratch and no view of either leaves this
 * module except to the read (as its destination), the comparison, and the seeding pass's hash update (C6).
 *
 * Memory (addendum Q8-Q16): the kept bytes are a list of fixed-size chunks; growth only adds a chunk and never replaces,
 * joins or copies one (C15). Every chunk this copy of Core allocates stays allocated and charged until the process ends: in a
 * store's lease (live) or cleared in this copy's private reserve (idle), from which the next store takes it (Q14). The bound
 * is on budgeted capacity (Q10); resident memory is a separate measured gate (CS5).
 */
import { createHash } from "node:crypto";
import { isMainThread } from "node:worker_threads";
import { EngineError } from "./errors.ts";
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

/** C2: the size of a chunk and of the scratch, the size the full check reads with today. */
export const KEPT_HISTORY_CHUNK_BYTES = 1024 * 1024;
/** Q10: charged for every chunk and scratch beside its bytes (the buffer's wrapper and its place in a list). */
export const KEPT_HISTORY_CHUNK_OVERHEAD_BYTES = 1024;
/** Q10: charged for every store that holds a lease. Its cost shows on reuse: under 128 MiB, after one store returned 126
 * chunks, 14 one-chunk stores can each take a lease, and the 15th is denied although idle chunks remain: the retained
 * capacity plus the fresh leases' 64 KiB each (Astra 154907Z). */
export const KEPT_HISTORY_STORE_BYTES = 64 * 1024;
/** Section 5.2 (open point O4): a history below this size is not kept; CM8 decides the figure. */
export const KEPT_HISTORY_MIN_BYTES = 1024 * 1024;
/** Addendum section 6: the trial bound, in MiB. The measurement runs give the setting this value. */
export const KEPT_HISTORY_FIRST_TRIAL_MIB = 128;
/** The design's proposal for a later default, in MiB: an experiment only, not applied, not approved (addendum section 6). */
export const KEPT_HISTORY_PROPOSED_MIB = 576;
/** C14 (amended): the largest accepted setting, in MiB: a parser ceiling only (Astra 140603Z (4)). At budgeted capacity
 * sixteen histories at the format's 1 GiB limit, their sixteen leases and one scratch need 16,795,649 KiB (16,403 MiB):
 * fifteen fit under this ceiling, not sixteen. */
export const KEPT_HISTORY_MAX_MIB = 16384;
/** C14 (amended): the one setting, the bound in MiB, read once by each loaded copy of Core. Accepted only as one to five
 * decimal digits, no sign, no space, no leading zero (0 itself allowed), at most KEPT_HISTORY_MAX_MIB; anything else, and
 * absence, is 0: keeping off, today's behavior exactly, no account made. */
export const KEPT_HISTORY_SETTING = "IRONTRELLIS_KEPT_HISTORY_MIB";
/** Q9: where the one account of the process is found, and the account's layout version. */
export const KEPT_HISTORY_ACCOUNT_KEY = Symbol.for("irontrellis.kept-history.account");
export const KEPT_HISTORY_ACCOUNT_VERSION = 2; // 2: peakGrantedBytes added (Astra 154907Z, CM3)
const MIB = 1024 * 1024;

/**
 * Q8, Q9, and the measurement interface for lane A (CM3). The one account of the process: numbers only, never a chunk or a
 * function. version and limitBytes cannot be replaced; grantedBytes is the current balance of budgeted capacity (it falls by
 * a lease's 64 KiB at a return and by never-allocated credit after a failed allocation); peakGrantedBytes is the maximum
 * over every update of that balance, reservations included (Astra 154907Z: use it, or label sampled balances as lower
 * bounds). Made when a store on the main thread first asks for kept bytes with keeping on; found from then on as the own
 * data property process[Symbol.for("irontrellis.kept-history.account")]. A measurement harness reads the figures through
 * Object.getOwnPropertyDescriptor and writes nothing.
 */
export type KeptHistoryAccount = { readonly version: number; readonly limitBytes: number; grantedBytes: number; peakGrantedBytes: number };
/** Tests only (set through the live seams; undefined when published). */
type KeptHistoryTestOptions = {
  chunkBytes?: number; minBytes?: number; boundBytes?: number;
  /** CT13 (f), CT21: the allocation of this chunk, counted within one request, fails. */
  allocFault?: number;
  /** Finding the reason for hashing fails: an observation only, so no answer may change. */
  reasonFault?: true;
  /** CT5: each read asks the file for at most this many bytes, so the reads come back short. */
  readCap?: number | ((pass: "seed" | "compare", piece: number, filled: number) => number);
  /** CT8: an input/output error at this piece. */
  readFault?: Readonly<{ pass: "seed" | "compare"; piece: number }>;
  /** CT9 (c): called after each whole piece; "seed-guarded": after the seeding pass's guard held, before the publication. */
  barrier?: (pass: "seed" | "compare" | "seed-guarded", piece: number) => void;
  /** CT4, the negative controls: this piece is left out, or compared one byte short. */
  mutant?: Readonly<{ kind: "skipPiece" | "shortPiece"; piece: number }>;
  /** CT12, CT20, CT21: track the backing of every chunk and scratch, and the lease each live chunk is in. */
  trackBackings?: boolean;
  /** CT20: called right after each allocation, with the account, to sample what is resident then. */
  allocProbe?: (account: Readonly<KeptHistoryAccount>, bytes: number) => void;
  /** CT21: tests in one process start from an empty reserve; idle chunks of this copy are dropped with their charge. */
  freshReserve?: boolean;
};
/** The read store.ts hands in: readSync on the check's own descriptor. */
export type KeptRead = (target: Buffer, offset: number, length: number, position: number) => number;
/** C7 (amended): bytes staged beyond the covered length: the epoch and the old end they were staged at, and the new end. */
export type KeptStage = Readonly<{ epoch: number; from: number; to: number }>;

let tests: KeptHistoryTestOptions | undefined;
let setting: number | undefined;
let unavailable = false;
let found: KeptHistoryAccount | undefined;
/** Q11-Q16: this copy's private reserve: cleared idle chunks by size (one size outside tests), the scratch, the live leases. */
const idle = new Map<number, Buffer[]>();
const idleOf = (size: number): Buffer[] => { let list = idle.get(size); if (list === undefined) { list = []; idle.set(size, list); } return list; };
const idleCount = (): number => { let n = 0; for (const list of idle.values()) n += list.length; return n; };
let scratch: Buffer | undefined;
let liveLeases = 0;
/** Tests only: what the reserve did (CT20, CT21). */
const trace = { allocations: 0, allocatedBytes: 0, chunkAllocations: 0, cleared: 0, clearedBytes: 0, reused: 0, dirtyTakes: 0, leaseConflicts: 0, chunkCopies: 0, staleReturns: 0 };
let backings: Set<ArrayBufferLike> | undefined;
let leaseOf: Map<ArrayBufferLike, number> | undefined;
let leaseNumber = 0;

const chunkBytes = (): number => tests?.chunkBytes ?? KEPT_HISTORY_CHUNK_BYTES;
const minBytes = (): number => tests?.minBytes ?? KEPT_HISTORY_MIN_BYTES;
const charge = (size: number): number => size + KEPT_HISTORY_CHUNK_OVERHEAD_BYTES;
const whole = (value: unknown, max: number): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
/** C14 (amended): the test is made on the string, before any arithmetic. */
export function keptHistorySettingBytes(raw: string | undefined): number {
  if (raw === undefined || !/^(0|[1-9][0-9]{0,4})$/.test(raw)) return 0;
  const mib = Number(raw);
  return mib <= KEPT_HISTORY_MAX_MIB ? mib * MIB : 0;
}
const settingBytes = (): number => (setting ??= keptHistorySettingBytes(process.env[KEPT_HISTORY_SETTING]));
const LIMIT_MAX = KEPT_HISTORY_MAX_MIB * MIB;
const GRANTED_MAX = Number.MAX_SAFE_INTEGER;

/** Q9: one own data property, read through its descriptor (a getter is never invoked). */
function dataValue(target: object, key: PropertyKey): { ok: boolean; value?: unknown } {
  const d = Object.getOwnPropertyDescriptor(target, key);
  return d !== undefined && Object.hasOwn(d, "value") ? { ok: true, value: d.value } : { ok: false };
}
/** Q9: an account carries exactly the installed contract: not extensible; version and limitBytes fixed data properties;
 * grantedBytes and peakGrantedBytes writable, non-configurable data properties; nothing else (Astra 154907Z). */
const ACCOUNT_FIELDS = ["grantedBytes", "limitBytes", "peakGrantedBytes", "version"];
function contractHolds(value: object): boolean {
  if (Object.isExtensible(value)) return false;
  const keys = Reflect.ownKeys(value).map(String).sort();
  if (keys.length !== ACCOUNT_FIELDS.length || keys.some((key, i) => key !== ACCOUNT_FIELDS[i])) return false;
  for (const key of ACCOUNT_FIELDS) {
    const d = Object.getOwnPropertyDescriptor(value, key);
    if (d === undefined || !Object.hasOwn(d, "value") || d.configurable !== false) return false;
    if (d.writable !== (key === "grantedBytes" || key === "peakGrantedBytes")) return false;
  }
  return true;
}
/** Q9, a look only: the account in this slot, if this copy can adopt it. The slot itself is a data property that cannot be written or
 * reconfigured, so no copy can be given another account later (Astra 180607Z 1). Then safe integers, types checked before any
 * comparison, 0 <= granted <= peak <= limit (the production invariant); where the test-only bound override is set it stands in for
 * the limit, apart from the account's own. */
function adoptable(slot: PropertyDescriptor): KeptHistoryAccount | undefined {
  if (!Object.hasOwn(slot, "value") || slot.writable !== false || slot.configurable !== false || slot.value === null || typeof slot.value !== "object"
    || !contractHolds(slot.value as object)) return undefined;
  const adopted = slot.value as KeptHistoryAccount, granted = dataValue(adopted, "grantedBytes"), peak = dataValue(adopted, "peakGrantedBytes"), limit = dataValue(adopted, "limitBytes");
  if (!granted.ok || !peak.ok || !limit.ok || !whole(limit.value, LIMIT_MAX) || !whole(granted.value, GRANTED_MAX) || !whole(peak.value, GRANTED_MAX)) return undefined;
  const ceiling = tests?.boundBytes ?? limit.value;
  return granted.value > peak.value || peak.value > Math.max(ceiling, limit.value) ? undefined : adopted;
}
/** A look only, at every use: the version and the figures, each an own data property, read through its descriptor; granted <= peak. */
function figuresHold(a: KeptHistoryAccount): boolean {
  const version = dataValue(a, "version"), limit = dataValue(a, "limitBytes"), granted = dataValue(a, "grantedBytes"), peak = dataValue(a, "peakGrantedBytes");
  return version.ok && version.value === KEPT_HISTORY_ACCOUNT_VERSION && limit.ok && whole(limit.value, LIMIT_MAX) && granted.ok && whole(granted.value, GRANTED_MAX)
    && peak.ok && whole(peak.value, GRANTED_MAX) && peak.value >= granted.value;
}
/** Q9: the one account, or undefined: keeping off, a worker thread, or a process whose account this copy cannot use. An
 * account already on the process is the one process-wide choice: a copy uses it whatever its own setting reads (C14). */
function account(): KeptHistoryAccount | undefined {
  if (unavailable || !isMainThread) return undefined;
  try {
    if (found === undefined) {
      let slot = Object.getOwnPropertyDescriptor(process, KEPT_HISTORY_ACCOUNT_KEY);
      if (slot === undefined) {
        if (settingBytes() === 0 && tests?.boundBytes === undefined) return undefined; // keeping off: no account is made
        // Astra 140603Z (3): version and limit cannot be replaced; the balance and the peak are writable numbers that cannot
        // be reconfigured (never accessors); nothing can be added.
        const made = Object.preventExtensions(Object.defineProperties({}, {
          version: { value: KEPT_HISTORY_ACCOUNT_VERSION, enumerable: true, writable: false, configurable: false },
          limitBytes: { value: settingBytes(), enumerable: true, writable: false, configurable: false },
          grantedBytes: { value: 0, enumerable: true, writable: true, configurable: false },
          peakGrantedBytes: { value: 0, enumerable: true, writable: true, configurable: false },
        })) as KeptHistoryAccount;
        Object.defineProperty(process, KEPT_HISTORY_ACCOUNT_KEY, { value: made, enumerable: false, configurable: false, writable: false });
        slot = Object.getOwnPropertyDescriptor(process, KEPT_HISTORY_ACCOUNT_KEY);
        if (slot === undefined || !Object.hasOwn(slot, "value") || slot.value !== made) { unavailable = true; return undefined; }
      }
      const adopted = adoptable(slot); // checked on adoption and on the installation's readback alike
      if (adopted === undefined) { unavailable = true; return undefined; }
      found = adopted;
    }
    if (!figuresHold(found)) { unavailable = true; found = undefined; return undefined; }
    return found;
  } catch {
    unavailable = true; found = undefined; // a lookup or an install that throws: serial for this copy's life, never an exception in a check
    return undefined;
  }
}
const limitOf = (a: KeptHistoryAccount): number => tests?.boundBytes ?? (dataValue(a, "limitBytes").value as number);
const grantedOf = (a: KeptHistoryAccount): number => dataValue(a, "grantedBytes").value as number;
/** Q11 (ADDENDUM-02 3.3): the balance updated and read back; the peak raised with it. A failed update or an unequal
 * readback makes this copy unavailable (Astra 154907Z); the caller allocates nothing on a failed grant. */
function setGranted(a: KeptHistoryAccount, value: number): boolean {
  try {
    Object.defineProperty(a, "grantedBytes", { value });
    if (grantedOf(a) !== value) { unavailable = true; found = undefined; return false; }
    if (value > (dataValue(a, "peakGrantedBytes").value as number)) {
      Object.defineProperty(a, "peakGrantedBytes", { value });
      if (dataValue(a, "peakGrantedBytes").value !== value) { unavailable = true; found = undefined; return false; }
    }
    return true;
  }
  catch { unavailable = true; found = undefined; return false; }
}
/** Q11: a grant before any allocation, within the limit on budgeted capacity. */
function grant(bytes: number): boolean {
  if (bytes <= 0) return true;
  const a = account();
  if (a === undefined) return false;
  const granted = grantedOf(a);
  if (granted + bytes > limitOf(a)) return false;
  return setGranted(a, granted + bytes);
}
/** Q11: only the part of a grant that was never allocated goes back. */
function ungrant(bytes: number): void {
  const a = account();
  if (a !== undefined && bytes > 0) setGranted(a, Math.max(0, grantedOf(a) - bytes));
}
/** C6: a buffer with a backing store of its own (Buffer.alloc never takes a slice of the shared pool). */
function allocate(bytes: number, index: number): Buffer {
  if (tests?.allocFault === index) throw new EngineError("READ_UNAVAILABLE", "item 13 test: an allocation of kept bytes failed");
  const buffer = Buffer.alloc(bytes);
  trace.allocations += 1; trace.allocatedBytes += bytes; // this mechanism's own backing, apart from the process's arrayBuffers
  backings?.add(buffer.buffer);
  const a = found;
  if (a !== undefined) tests?.allocProbe?.(a, bytes);
  return buffer;
}
/** Q11: n chunks of this size for a lease: idle ones first (already cleared), then new ones under one grant. On a failed
 * allocation the chunks already allocated stay charged and go idle; only the never-allocated part of the grant goes back. */
function take(n: number, size: number): Buffer[] | undefined {
  if (n <= 0) return [];
  const list = idleOf(size);
  const reused = list.splice(Math.max(0, list.length - n), n);
  const missing = n - reused.length;
  if (!grant(missing * charge(size))) { list.push(...reused); return undefined; }
  const fresh: Buffer[] = [];
  try { for (let i = 0; i < missing; i += 1) { fresh.push(allocate(size, i)); trace.chunkAllocations += 1; } }
  catch {
    ungrant((missing - fresh.length) * charge(size));
    list.push(...reused, ...fresh);
    return undefined;
  }
  if (tests !== undefined) for (const chunk of reused) if (chunk.some((b) => b !== 0)) trace.dirtyTakes += 1;
  trace.reused += reused.length;
  return [...reused, ...fresh];
}
/** Q13: every returned chunk is cleared before it is listed idle; it stays allocated and charged (Q14). */
function putBack(chunks: Buffer[], size: number): void {
  for (const chunk of chunks) {
    chunk.fill(0);
    trace.cleared += 1; trace.clearedBytes += chunk.length;
    leaseOf?.delete(chunk.buffer);
  }
  idleOf(size).push(...chunks);
}
function readPiece(read: KeptRead, pass: "seed" | "compare", piece: number, target: Buffer, offset: number, want: number, position: number): number {
  const t = tests;
  if (t !== undefined) {
    if (t.readFault !== undefined && t.readFault.pass === pass && t.readFault.piece === piece) throw new EngineError("READ_UNAVAILABLE", "item 13 test: an injected input/output error");
    if (t.readCap !== undefined) want = Math.min(want, Math.max(1, typeof t.readCap === "function" ? t.readCap(pass, piece, offset) : t.readCap));
  }
  return read(target, offset, want, position);
}
/** C9, C10: whether a store of this size may keep bytes at all (keeping on, the main thread, a usable account, the minimum). */
export function keptHistoryWanted(length: number): boolean {
  return length > 0 && length >= minBytes() && account() !== undefined;
}

/** Why a full check is hashed and not compared: keeping is off, the history is below the smallest size kept, a session's owner is
 * present, Core runs in a worker thread, or the memory was refused or could not be had. */
export type KeptHistoryReason = "off" | "small" | "owner" | "worker" | "denied";
/** The limit that applies to this copy, for an observation: the installed account's, or what this copy's setting would install.
 * Undefined where an account is present that this copy cannot use. A look only: it installs and adopts no account, and settles
 * neither the setting nor "unavailable", so telling how a check ran decides nothing for a later one. */
function limitSeen(): number | undefined {
  if (unavailable) return undefined;
  const slot = Object.getOwnPropertyDescriptor(process, KEPT_HISTORY_ACCOUNT_KEY);
  if (slot === undefined) return tests?.boundBytes ?? settingSeen();
  const a = found ?? adoptable(slot);
  return a !== undefined && figuresHold(a) ? limitOf(a) : undefined;
}
const settingSeen = (): number => setting ?? keptHistorySettingBytes(process.env[KEPT_HISTORY_SETTING]);
/** The reason that keptHistoryWanted leaves unsaid. "denied" when nothing else holds: the refusal then came from the account. */
export function keptHistoryReason(length: number): KeptHistoryReason {
  if (tests?.reasonFault === true) throw new EngineError("READ_UNAVAILABLE", "item 13 test: the reason cannot be told");
  if ((limitSeen() ?? tests?.boundBytes ?? settingSeen()) === 0) return "off";
  if (!isMainThread) return "worker";
  return length < minBytes() ? "small" : "denied";
}
/** What a store that begins to keep a history of this length is charged with no idle chunks: the chunks, one scratch, the lease. */
export function keptHistoryNeedBytes(length: number): number {
  return (Math.ceil(length / chunkBytes()) + 1) * charge(chunkBytes()) + KEPT_HISTORY_STORE_BYTES;
}
/** The bound that applies here; 0 while keeping is off or cannot be used here. */
export function keptHistoryLimitBytes(): number { return isMainThread ? limitSeen() ?? 0 : 0; }

/** Section 2: the kept bytes of one store. States: no lease; a lease, emptied (nothing covered); seeded. */
export class KeptHistory {
  /** Q12: the chunks of this store's present lease (undefined: no lease), and the lease's number. */
  #chunks: Buffer[] | undefined;
  #lease = 0;
  #chunkSize = 0;
  /** The exact number of leading bytes that count; -1: nothing counts. */
  #covered = -1;
  #epoch = 0;

  get epoch(): number { return this.#epoch; }
  /** Whether the store holds a lease now (lane A's arm F: a give-up inside a growth or a seed request is counted by the store). */
  holdsLease(): boolean { return this.#chunks !== undefined; }
  /** C4, C8: usable only while the covered length equals the store's replayed size. */
  usableFor(size: number): boolean { return this.#chunks !== undefined && this.#covered >= 0 && this.#covered === size; }
  /** C8: the content stops counting at once; the lease and its chunks stay (Q12). True when content counted. */
  empty(): boolean {
    const had = this.#covered >= 0;
    this.#covered = -1;
    this.#epoch += 1;
    return had;
  }
  /** Q12, Q13: the lease goes back once: emptied first, every chunk cleared and idle, the store's 64 KiB returned. A second
   * or stale return does nothing. True when a lease was returned. */
  giveUp(): boolean {
    this.empty();
    const chunks = this.#chunks;
    if (chunks === undefined) { trace.staleReturns += 1; return false; }
    this.#chunks = undefined;
    putBack(chunks, this.#chunkSize);
    ungrant(KEPT_HISTORY_STORE_BYTES);
    liveLeases -= 1;
    if (liveLeases === 0) scratch?.fill(0); // Q16: the copy clears its scratch when its last lease is returned
    return true;
  }
  #bind(chunks: Buffer[]): void {
    if (leaseOf !== undefined) for (const chunk of chunks) { if (leaseOf.has(chunk.buffer) && leaseOf.get(chunk.buffer) !== this.#lease) trace.leaseConflicts += 1; leaseOf.set(chunk.buffer, this.#lease); }
  }
  /**
   * C5, Q11: the capacity for a seeding pass over length bytes, all of it, before the pass reads anything; the kept bytes
   * emptied. Chunks beyond the last one in use go back (cleared, idle). False: nothing kept; the caller makes today's serial
   * pass from byte zero (Q15).
   */
  prepare(length: number): boolean {
    this.empty();
    if (!keptHistoryWanted(length)) { this.giveUp(); return false; }
    const size = chunkBytes(), need = Math.ceil(length / size);
    if (this.#chunks !== undefined && this.#chunkSize !== size) this.giveUp();
    // ADDENDUM-02 3.2: a shorter history's surplus is split off before the seed reads and publishes; the chunks kept for the
    // new length are filled by this seed, so the seed just accepted stays usable and no live chunk is ever cleared.
    if (this.#chunks !== undefined && this.#chunks.length > need) putBack(this.#chunks.splice(need), size);
    // ADDENDUM-02 3.1: one request, all or none: this copy's scratch at its first request, a new lease's 64 KiB, and the
    // chunks that idle ones do not cover. Denied: the store is serial and no credit is taken.
    const isNew = this.#chunks === undefined, scratchNeeded = scratch === undefined || scratch.length < size;
    const list = idleOf(size), want = Math.max(0, need - (this.#chunks?.length ?? 0));
    const reused = list.splice(Math.max(0, list.length - want), want), missing = want - reused.length;
    const request = (scratchNeeded ? charge(size) : 0) + (isNew ? KEPT_HISTORY_STORE_BYTES : 0) + missing * charge(size);
    if (!grant(request)) { list.push(...reused); if (!isNew) this.giveUp(); return false; }
    if (scratchNeeded) {
      // A scratch whose allocation fails: its reservation and the rest of the request go back; nothing was allocated yet.
      try { scratch = allocate(size, -1); }
      catch { ungrant(request); list.push(...reused); if (!isNew) this.giveUp(); return false; }
    }
    const fresh: Buffer[] = [];
    try { for (let i = 0; i < missing; i += 1) { fresh.push(allocate(size, i)); trace.chunkAllocations += 1; } }
    catch {
      // Q11: the chunks already allocated stay charged and go idle; only the never-allocated credit (and a new lease's
      // 64 KiB) goes back.
      ungrant((missing - fresh.length) * charge(size) + (isNew ? KEPT_HISTORY_STORE_BYTES : 0));
      list.push(...reused, ...fresh);
      if (!isNew) this.giveUp();
      return false;
    }
    if (tests !== undefined) for (const chunk of reused) if (chunk.some((b) => b !== 0)) trace.dirtyTakes += 1;
    trace.reused += reused.length;
    if (isNew) { this.#chunks = []; this.#chunkSize = size; this.#lease = ++leaseNumber; liveLeases += 1; }
    const added = [...reused, ...fresh];
    (this.#chunks as Buffer[]).push(...added);
    this.#bind(added);
    return true;
  }
  /**
   * C5: the seeding pass's reading. Each piece is read straight into the chunk it belongs to, across short reads, and SHA-256
   * is fed from that chunk with exactly the bytes each read returned. A chunk is filled by this one reading only. Returns
   * the bytes read; the caller judges the guard and the digest and only then publishes.
   */
  fill(length: number, read: KeptRead, feed: (bytes: Buffer) => void): number {
    const chunks = this.#chunks, size = this.#chunkSize;
    if (chunks === undefined || this.#covered >= 0 || chunks.length * size < length) throw new EngineError("READ_UNAVAILABLE", "kept bytes not prepared for a seeding pass");
    let done = 0;
    for (let k = 0; done < length; k += 1) {
      const chunk = chunks[k] as Buffer, piece = Math.min(size, length - done);
      let filled = 0;
      while (filled < piece) {
        const count = readPiece(read, "seed", k, chunk, filled, piece - filled, done + filled);
        if (count === 0) throw new EngineError("READ_UNAVAILABLE", "history file shrank during the seeding pass");
        feed(chunk.subarray(filled, filled + count));
        filled += count;
      }
      done += piece;
      tests?.barrier?.("seed", k);
    }
    return done;
  }
  /** C5 (amended): the kept bytes count from here, in one step, only for exactly the bytes read and in the same epoch. */
  publish(length: number, readBytes: number, epoch: number): boolean {
    tests?.barrier?.("seed-guarded", -1);
    if (epoch !== this.#epoch || readBytes !== length || this.#chunks === undefined || this.#chunks.length * this.#chunkSize < length) return false;
    this.#covered = length;
    return true;
  }
  /**
   * C2, C3: every piece below the covered length, read whole into the scratch (across short reads, never past the piece)
   * and compared once with the same range of its chunk, the last, shorter piece at its own length. A difference does not end
   * the reading; a read that returns nothing does. The caller judges the guard and the verdict (C4).
   */
  compare(length: number, read: KeptRead): Readonly<{ equal: boolean; complete: boolean; readBytes: number; comparedBytes: number }> {
    const chunks = this.#chunks, size = this.#chunkSize, s = scratch;
    if (chunks === undefined || !this.usableFor(length) || s === undefined || s.length < size) return { equal: false, complete: false, readBytes: 0, comparedBytes: 0 };
    let equal = true, done = 0, readBytes = 0, comparedBytes = 0;
    for (let k = 0; done < length; k += 1) {
      const piece = Math.min(size, length - done);
      let filled = 0;
      while (filled < piece) {
        const count = readPiece(read, "compare", k, s, filled, piece - filled, done + filled);
        if (count === 0) return { equal: false, complete: false, readBytes, comparedBytes };
        filled += count;
        readBytes += count;
      }
      const m = tests?.mutant, span = m !== undefined && m.kind === "shortPiece" && m.piece === k ? piece - 1 : piece;
      if (!(m !== undefined && m.kind === "skipPiece" && m.piece === k)) {
        if (s.compare(chunks[k] as Buffer, 0, span, 0, span) !== 0) equal = false;
        comparedBytes += span;
      }
      done += piece;
      tests?.barrier?.("compare", k);
    }
    return { equal, complete: done === length, readBytes, comparedBytes };
  }
  /**
   * C7 (amended), C15: bytes the raw pool digest was just fed with, from the same buffer, written beyond the covered length
   * where they do not count yet, only when the kept bytes were usable just before (covered = from, the old end). Growth only
   * takes more chunks; nothing is replaced or copied. Capacity the reserve cannot serve returns the whole lease (C9); no
   * error of the kept bytes reaches the caller. Undefined: nothing staged.
   */
  stage(bytes: Uint8Array, from: number): KeptStage | undefined {
    const chunks = this.#chunks;
    if (chunks === undefined || this.#covered < 0 || this.#covered !== from) return undefined;
    try {
      const size = this.#chunkSize, to = from + bytes.length, missing = Math.ceil(to / size) - chunks.length;
      if (missing > 0) {
        const more = take(missing, size);
        if (more === undefined) { this.giveUp(); return undefined; }
        chunks.push(...more);
        this.#bind(more);
      }
      if (backings !== undefined && backings.has(bytes.buffer)) trace.chunkCopies += 1;
      for (let at = 0; at < bytes.length;) {
        const position = from + at, k = Math.floor(position / size), offset = position - k * size, n = Math.min(size - offset, bytes.length - at);
        (chunks[k] as Buffer).set(bytes.subarray(at, at + n), offset);
        at += n;
      }
      return Object.freeze({ epoch: this.#epoch, from, to });
    } catch {
      this.giveUp();
      return undefined;
    }
  }
  /** C7 (amended): the store accepted the staged bytes: they count only in the same epoch, from the recorded old end, and
   * when the old end plus the staged length is the store's replayed size now. */
  commit(stage: KeptStage, size: number): boolean {
    if (stage.epoch !== this.#epoch || this.#covered !== stage.from || stage.to !== size || this.#chunks === undefined) return false;
    this.#covered = stage.to;
    return true;
  }
  /** Tests only (through store.ts's live seam): figures, and SHA-256 over the covered bytes taken here; never a byte. */
  viewForTests(): Readonly<Record<string, unknown>> {
    const chunks = this.#chunks ?? [];
    let sha256: string | undefined;
    if (this.#covered >= 0) {
      const hasher = createHash("sha256");
      for (let at = 0, k = 0; at < this.#covered; k += 1) { const n = Math.min(this.#chunkSize, this.#covered - at); hasher.update((chunks[k] as Buffer).subarray(0, n)); at += n; }
      sha256 = hasher.digest("hex");
    }
    return Object.freeze({ covered: this.#covered, epoch: this.#epoch, chunks: chunks.length, chunkBytes: this.#chunkSize, lease: this.#chunks === undefined ? 0 : this.#lease,
      holding: this.#chunks !== undefined, ownBackings: chunks.every((c) => c.byteOffset === 0 && c.buffer.byteLength === c.length), sha256 });
  }
  static {
    ownSeam(TEST_HOOKS, "register")?.("setKeptHistoryForTests", (options: KeptHistoryTestOptions | undefined) => {
      tests = options === undefined ? undefined : { ...options };
      if (options?.freshReserve === true) {
        for (const [size, list] of idle) { ungrant(list.length * charge(size)); list.length = 0; }
      }
      if (options?.trackBackings === true) {
        backings ??= new Set<ArrayBufferLike>(); leaseOf ??= new Map<ArrayBufferLike, number>();
        if (scratch !== undefined) backings.add(scratch.buffer);
        for (const list of idle.values()) for (const chunk of list) backings.add(chunk.buffer);
      } else if (options === undefined) { backings = undefined; leaseOf = undefined; }
      return true;
    });
    ownSeam(TEST_HOOKS, "register")?.("keptHistoryAccountForTests", () => {
      const slot = isMainThread ? Object.getOwnPropertyDescriptor(process, KEPT_HISTORY_ACCOUNT_KEY) : undefined;
      const value = slot !== undefined && Object.hasOwn(slot, "value") ? slot.value as Record<string, unknown> : undefined;
      const figures = value !== null && typeof value === "object" ? { version: dataValue(value, "version").value, limitBytes: dataValue(value, "limitBytes").value, grantedBytes: dataValue(value, "grantedBytes").value, peakGrantedBytes: dataValue(value, "peakGrantedBytes").value } : {};
      return Object.freeze({ ...figures, made: slot !== undefined, unavailable, mainThread: isMainThread, scratchBytes: scratch?.length ?? 0, idleChunks: idleCount(), liveLeases, ...trace });
    });
    ownSeam(TEST_HOOKS, "register")?.("keptBackingSharedForTests", (value: unknown) => {
      const backing = ArrayBuffer.isView(value) ? value.buffer : value instanceof ArrayBuffer || (typeof SharedArrayBuffer !== "undefined" && value instanceof SharedArrayBuffer) ? value : undefined;
      return Object.freeze({ tracked: backings?.size ?? 0, shared: backing !== undefined && backings !== undefined && backings.has(backing) });
    });
  }
}
