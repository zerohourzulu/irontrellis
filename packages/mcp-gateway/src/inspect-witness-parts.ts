/** Narrow normal-document partition, not an alternate JSON decoder.
 * Every complete value is checked by native JSON.parse; unsupported shape/syntax uses the
 * unchanged full parser. Ranges refer only to the enclosing immutable private snapshot.
 */
import { InspectMetadataWork } from './inspect-metadata-work.ts';

type Range = Readonly<{ start: number; end: number }>;
export interface WitnessPartsBytes { readonly length: number; byte(at: number): number; text(start: number, end: number): string; withText?<T>(text: string, read: () => T): T }
export interface WitnessParts {
  readonly headerText: string;
  witnesses(): IterableIterator<readonly [string, string]>;
  pending(): IterableIterator<string>;
  extras(): IterableIterator<string>;
}
const SPACE = (b: number) => b === 32 || b === 9 || b === 10 || b === 13;
// JSON object array-index names enumerate numerically before first-inserted other names.
// The four-byte index directory below is descriptor-backed, never a population array/sort.
const INDEX = /^(0|[1-9][0-9]*)$/;
const integerKey = (key: string) => INDEX.test(key) && Number(key) < 4294967295;
const MARKER = '$continuity.bigint';

export function partitionInspectWitness(bytes: WitnessPartsBytes, work: InspectMetadataWork): WitnessParts | undefined {
  const scoped = <T>(text: string, read: () => T): T => bytes.withText ? bytes.withText(text, read) : read();
  const extras = work.table<string, Range>('root-extra-last');
  let at = 0;
  const peek = () => at < bytes.length ? bytes.byte(at) : -1;
  const ws = () => { while (SPACE(peek())) at++; };
  const expect = (b: number) => { ws(); if (peek() !== b) return false; at++; return true; };
  const string = (): Range | undefined => {
    ws(); if (peek() !== 34) return undefined;
    const start = at++; let escaped = false;
    while (at < bytes.length) {
      const b = bytes.byte(at++);
      if (escaped) { escaped = false; continue; }
      if (b === 92) { escaped = true; continue; }
      if (b === 34) return { start, end: at };
    }
    return undefined;
  };
  const value = (): Range | undefined => {
    ws(); const start = at, first = peek();
    if (first === 34) return string();
    if (first === 123 || first === 91) {
      let depth = 0, quoted = false, escaped = false;
      while (at < bytes.length) {
        const b = bytes.byte(at++);
        if (quoted) {
          if (escaped) escaped = false;
          else if (b === 92) escaped = true;
          else if (b === 34) quoted = false;
        } else if (b === 34) quoted = true;
        else if (b === 123 || b === 91) depth++;
        else if (b === 125 || b === 93) { if (--depth === 0) return { start, end: at }; }
      }
      return undefined;
    }
    while (at < bytes.length && !SPACE(peek()) && peek() !== 44 && peek() !== 125 && peek() !== 93) at++;
    return at === start ? undefined : { start, end: at };
  };
  // Read work storage outside parse catches: corruption/I/O must never become a fallback success.
  const parsed = (range: Range): Readonly<{ ok: boolean; value?: unknown }> => {
    const text = bytes.text(range.start, range.end);
    return scoped(text, () => { try { return { ok: true, value: JSON.parse(text) as unknown }; } catch { return { ok: false }; } });
  };
  const key = (): string | undefined => {
    const range = string(); if (range === undefined) return undefined;
    const result = parsed(range); return result.ok && typeof result.value === 'string' ? result.value : undefined;
  };
  let witnessRows: (() => IterableIterator<readonly [string, string]>) | undefined;
  let pendingRows: (() => IterableIterator<string>) | undefined;
  const witnessMap = (): boolean => {
    const witnesses = work.table<string, Range>('witness-last');
    const names = work.table<number, string>('witness-order');
    const numeric = work.table<string, Buffer>('witness-numeric');
    let nameCount = 0;
    const addIndex = (index: number): void => {
      const digits = Buffer.alloc(4); digits.writeUInt32BE(index); let prefix = '';
      for (const digit of digits) {
        const bits = numeric.get(prefix) ?? Buffer.alloc(32);
        bits[digit >>> 3]! |= 1 << (digit & 7); numeric.set(prefix, bits);
        prefix += digit.toString(16).padStart(2, '0');
      }
    };
    function* indices(prefix = '', depth = 0, value = 0): IterableIterator<number> {
      const bits = numeric.get(prefix); if (bits === undefined) return;
      for (let digit = 0; digit < 256; digit++) if ((bits[digit >>> 3]! & (1 << (digit & 7))) !== 0) {
        const next = value * 256 + digit;
        if (depth === 3) yield next;
        else yield* indices(prefix + digit.toString(16).padStart(2, '0'), depth + 1, next);
      }
    }
    if (!expect(123)) return false;
    const rows = function* (): IterableIterator<readonly [string, string]> {
      for (const index of indices()) { const name = String(index), row = witnesses.get(name)!; yield [name, bytes.text(row.start, row.end)] as const; }
      for (let i = 0; i < nameCount; i++) { const name = names.get(i)!, row = witnesses.get(name)!; yield [name, bytes.text(row.start, row.end)] as const; }
    };
    ws(); if (peek() === 125) { at++; witnessRows = rows; return true; }
    while (true) {
      const name = key();
      if (name === undefined || name === MARKER || Buffer.byteLength(name) > 7900 || !expect(58)) return false;
      const range = value(); if (range === undefined || !parsed(range).ok) return false;
      if (!witnesses.has(name)) {
        if (integerKey(name)) addIndex(Number(name)); else names.set(nameCount++, name);
      }
      witnesses.set(name, range);
      ws(); if (peek() === 125) { at++; witnessRows = rows; return true; }
      if (peek() !== 44) return false; at++;
    }
  };
  const pendingArray = (): boolean => {
    const pending = work.table<number, Range>('pending-ranges'); let count = 0;
    const rows = function* () { for (let i = 0; i < count; i++) { const row = pending.get(i)!; yield bytes.text(row.start, row.end); } };
    if (!expect(91)) return false; ws(); if (peek() === 93) { at++; pendingRows = rows; return true; }
    while (true) {
      const range = value(); if (range === undefined || !parsed(range).ok) return false;
      pending.set(count++, range);
      ws(); if (peek() === 93) { at++; pendingRows = rows; return true; }
      if (peek() !== 44) return false; at++;
    }
  };
  if (!expect(123)) return undefined;
  // Keep only three range descriptors; no raw policy/header text survives partitioning.
  const header = new Map<string, Range>();
  ws(); if (peek() === 125) return undefined;
  while (true) {
    const name = key();
    // A marker on the ROOT changes the entire root's interpretation; keep original decoder.
    if (name === undefined || name === MARKER || Buffer.byteLength(name) > 7900 || !expect(58)) return undefined;
    ws();
    if (name === 'witnesses' && peek() === 123) { if (!witnessMap()) return undefined; }
    else if (name === 'pending' && peek() === 91) { if (!pendingArray()) return undefined; }
    else {
      const range = value(); if (range === undefined || !parsed(range).ok) return undefined;
      if (name === 'witnesses') witnessRows = undefined;
      else if (name === 'pending') pendingRows = undefined;
      else if (name === 'version' || name === 'historyId' || name === 'policy') header.set(name, range);
      else extras.set(name, range);
    }
    ws(); if (peek() === 125) { at++; break; }
    if (peek() !== 44) return undefined; at++;
  }
  ws();
  if (at !== bytes.length || !header.has('version') || witnessRows === undefined || pendingRows === undefined) return undefined;
  return Object.freeze({
    get headerText() {
      let text = '{', first = true;
      for (const [name, range] of header) {
        text = scoped(text, () => {
          const fragment = bytes.text(range.start, range.end);
          return scoped(fragment, () => {
            const next = text + (first ? '' : ',') + JSON.stringify(name) + ':' + fragment;
            return scoped(next, () => next);
          });
        });
        first = false;
      }
      return scoped(text, () => {
        const complete = text + ',"witnesses":{},"pending":[]}';
        return scoped(complete, () => complete);
      });
    },
    witnesses: witnessRows,
    pending: pendingRows,
    *extras() { for (const range of extras.values()) yield bytes.text(range.start, range.end); },
  });
}
