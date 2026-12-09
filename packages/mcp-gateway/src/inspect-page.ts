/** SPEC §9.5 component only. Held descriptor/ancestry/walker policy is caller-owned. */
import { dedicatedArray } from '@ramex-labs/irontrellis/internal-memory/gateway';
export const PAGE_SLOTS = 4096;
export const NAME_CODE_UNITS = 200;
export const SLOT_BYTES = 404;
export const TABLE_BYTES = PAGE_SLOTS * SLOT_BYTES;
const WORDS_PER_SLOT = SLOT_BYTES / 2;

export class InspectPageError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.code = code; this.name = 'InspectPageError'; }
}
const fail = (code: string): never => { throw new InspectPageError(code); };

/** Exact JS UTF-16/code-unit order, including unpaired surrogates. No normalization. */
export function compareNames(a: string, b: string): -1 | 0 | 1 {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Pass 1's literal rule; no new root-entry-count or empty-name rule. */
export function checkRootName(name: string): void {
  if (typeof name !== 'string' || name.length > NAME_CODE_UNITS ||
      name.includes('/') || name.startsWith('.')) fail('RECORD_NAME_INVALID');
}

export interface NameKind { readonly name: string; readonly kind: number; }
export interface BorrowedNamePage {
  readonly length: number;
  nameAt(index: number): string;
  kindAt(index: number): number;
}
export type PageVisitor = (page: BorrowedNamePage) => undefined;

/** One reusable backing table; neither iterator values nor all names are retained. */
export class InspectNamePages {
  #words = dedicatedArray(Uint16Array, TABLE_BYTES / 2);
  #walking = false;
  #closed = false;
  #lease: object | undefined;

  get tableBytes(): number { return this.#words.byteLength; }

  /** Private owner-ledger port: actual backing, never a supplied byte count. */
  *privateMemoryBuffers(): Iterable<Uint16Array<ArrayBuffer>> {
    if (!this.#closed) yield this.#words;
  }
  close(): void {
    if (this.#walking) fail('PAGE_BUSY');
    this.#closed = true;
    this.#lease = undefined;
    this.#words = dedicatedArray(Uint16Array, 0);
  }

  consume(entries: Iterable<NameKind>, visit: PageVisitor): void {
    if (this.#closed) fail('PAGE_CLOSED');
    if (this.#walking) fail('PAGE_REENTRANT');
    if (typeof visit !== 'function') fail('PAGE_CALLBACK_INVALID');
    const tag = Object.prototype.toString.call(visit);
    if (tag === '[object AsyncFunction]' || tag === '[object AsyncGeneratorFunction]')
      fail('PAGE_CALLBACK_ASYNC');
    this.#walking = true;
    let used = 0;
    try {
      for (const entry of entries) {
        const name = entry.name, kind = entry.kind;
        if (typeof name !== 'string' || name.length > NAME_CODE_UNITS) fail('RECORD_NAME_INVALID');
        if (!Number.isInteger(kind) || kind < 0 || kind > 0xffff) fail('PAGE_KIND_INVALID');
        const base = used * WORDS_PER_SLOT;
        this.#words[base] = name.length;
        this.#words[base + 1] = kind;
        for (let i = 0; i < name.length; i++) this.#words[base + 2 + i] = name.charCodeAt(i);
        used += 1;
        if (used === PAGE_SLOTS) { this.#emit(used, visit); used = 0; }
      }
      if (used !== 0) this.#emit(used, visit);
    } finally {
      this.#lease = undefined;
      this.#walking = false;
    }
  }

  #emit(used: number, visit: PageVisitor): void {
    const lease = {};
    this.#lease = lease;
    const owner = this;
    const indexOf = (index: number): number => {
      if (owner.#lease !== lease) fail('PAGE_BORROW_EXPIRED');
      if (!Number.isInteger(index) || index < 0 || index >= used) fail('PAGE_INDEX_INVALID');
      return index * WORDS_PER_SLOT;
    };
    const page: BorrowedNamePage = Object.freeze({
      get length() {
        if (owner.#lease !== lease) fail('PAGE_BORROW_EXPIRED');
        return used;
      },
      nameAt(index: number) {
        const base = indexOf(index), length = owner.#words[base]!;
        let name = '';
        for (let i = 0; i < length; i++) name += String.fromCharCode(owner.#words[base + 2 + i]!);
        return name;
      },
      kindAt(index: number) { return owner.#words[indexOf(index) + 1]!; },
    });
    try {
      // No thenable assimilation/await. Even an accidentally returned promise is invalid.
      if (visit(page) !== undefined) fail('PAGE_CALLBACK_RETURN');
    } finally { this.#lease = undefined; }
  }
}

export type FolderCheck = 'name' | 'privacy' | 'count' | 'entry';
export type InspectDefectKey =
  | Readonly<{ pass: 1 }>
  | Readonly<{ pass: 2; folder: string; check: FolderCheck; entry?: string }>
  | Readonly<{ pass: 3; area: 'root'; name: string }>
  | Readonly<{ pass: 3; area: 'barrier'; folder: string; name: string }>;
const folderRank = { name: 0, privacy: 1, count: 2, entry: 3 } as const;
function keyCopy(key: InspectDefectKey): InspectDefectKey {
  if (key.pass === 1) return Object.freeze({ pass: 1 });
  if (key.pass === 2) {
    if (typeof key.folder !== 'string' || !Object.hasOwn(folderRank, key.check) ||
        (key.check === 'entry' && typeof key.entry !== 'string')) fail('DEFECT_KEY_INVALID');
    return key.check === 'entry' ? Object.freeze({ pass: 2, folder: key.folder, check: key.check, entry: key.entry! }) :
      Object.freeze({ pass: 2, folder: key.folder, check: key.check });
  }
  if (key.pass === 3 && typeof key.name === 'string') {
    if (key.area === 'root') return Object.freeze({ pass: 3, area: 'root', name: key.name });
    if (key.area === 'barrier' && typeof key.folder === 'string')
      return Object.freeze({ pass: 3, area: 'barrier', folder: key.folder, name: key.name });
  }
  return fail('DEFECT_KEY_INVALID');
}
function compareKeys(a: InspectDefectKey, b: InspectDefectKey): number {
  if (a.pass !== b.pass) return a.pass - b.pass;
  if (a.pass === 1 || b.pass === 1) return 0;
  if (a.pass === 2 && b.pass === 2) {
    return compareNames(a.folder, b.folder) || folderRank[a.check] - folderRank[b.check] ||
      (a.check === 'entry' && b.check === 'entry' ? compareNames(a.entry!, b.entry!) : 0);
  }
  if (a.pass === 3 && b.pass === 3) {
    if (a.area !== b.area) return a.area === 'root' ? -1 : 1;
    if (a.area === 'barrier' && b.area === 'barrier')
      return compareNames(a.folder, b.folder) || compareNames(a.name, b.name);
    return compareNames(a.name, b.name);
  }
  return 0;
}

/** One original chosen error plus one bounded structural key; ties keep the first. */
export class FirstInspectDefect<E = unknown> {
  #choice: Readonly<{ error: E; key: InspectDefectKey }> | undefined;
  consider(error: E, key: InspectDefectKey): void {
    const saved = keyCopy(key);
    // Pass 1's defects all have the same refusal: stop immediately, as prescribed.
    if (saved.pass === 1) throw error;
    if (this.#choice === undefined || compareKeys(saved, this.#choice.key) < 0)
      this.#choice = Object.freeze({ error, key: saved });
  }
  selected(): Readonly<{ error: E; key: InspectDefectKey }> | undefined { return this.#choice; }
  throwIfAny(): void { if (this.#choice !== undefined) throw this.#choice.error; }
  clear(): void { this.#choice = undefined; }
}
