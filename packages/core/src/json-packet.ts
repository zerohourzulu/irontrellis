import {createHash} from 'node:crypto';
import {dedicatedBuffer, withSlots} from './staging-buffer.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import type {WorkFile} from './s1/work-file.ts';

/** The checked work-file format is JSON.stringify, including its short control escapes
 * and its treatment of unpaired surrogates. The slow path never builds the full spelling. */
type Packet = string | number | null | readonly Packet[] | {readonly [key:string]: Packet};

/** Upper bound on the JSON text units without materializing the packet. */
function unitsOf(value: Packet): number {
  if (typeof value === 'string') return 2 + 6 * value.length;
  if (value === null || typeof value === 'number') return 24;
  if (Array.isArray(value)) return value.reduce<number>((n, f) => n + unitsOf(f) + 1, 2);
  return Object.entries(value).reduce((n, [k, v]) => n + unitsOf(k) + unitsOf(v) + 2, 2);
}

/** Emit the exact JSON UTF-8 bytes without retaining an escaped string. */
function emitJson(packet: Packet, emit: (byte: number) => void): void {
  function hex(n: number) { return n + (n < 10 ? 48 : 87); }
  function write(field: Packet): void {
    if (field === null) { emit(110); emit(117); emit(108); emit(108); return; }
    if (Array.isArray(field)) {
      emit(91);
      for (let i = 0; i < field.length; i++) { if (i) emit(44); write(field[i]!); }
      emit(93); return;
    }
    if (typeof field === 'object') {
      emit(123);
      let first = true;
      for (const [key, value] of Object.entries(field)) {
        if (!first) emit(44);
        first = false; write(key); emit(58); write(value);
      }
      emit(125); return;
    }
    if (typeof field === 'number') {
      // All numeric fields in these internal packets are nonnegative safe integers.
      if (!Number.isSafeInteger(field) || field < 0) throw Error('INVALID_PACKET_INTEGER');
      let place = 1;
      while (place <= field / 10) place *= 10;
      for (; place >= 1; place /= 10) emit(48 + Math.floor(field / place) % 10);
      return;
    }
    emit(34);
    for (let j = 0; j < field.length; j++) {
      const c = field.codePointAt(j)!;
      if (c === 34 || c === 92) { emit(92); emit(c); }
      else if (c < 32 || (c >= 0xd800 && c <= 0xdfff)) {
        emit(92);
        const short = c === 8 ? 98 : c === 9 ? 116 : c === 10 ? 110 : c === 12 ? 102 : c === 13 ? 114 : 0;
        if (short) emit(short);
        else { emit(117); for (let shift = 12; shift >= 0; shift -= 4) emit(hex((c >> shift) & 15)); }
      } else if (c < 128) emit(c);
      else if (c < 2048) { emit(192 | c >> 6); emit(128 | (c & 63)); }
      else {
        if (c < 65536) emit(224 | c >> 12);
        else { j++; emit(240 | c >> 18); emit(128 | ((c >> 12) & 63)); }
        emit(128 | ((c >> 6) & 63)); emit(128 | (c & 63));
      }
    }
    emit(34);
  }
  write(packet);
}

export function jsonByteLength(packet: Packet): number {
  let length = 0;
  emitJson(packet, () => { length++; });
  return length;
}

export function writeJsonBytes(packet: Packet, target: Buffer, at = 0): void {
  emitJson(packet, byte => { target[at++] = byte; });
}

export function writeJsonPacket(file: WorkFile, ledger: OwnerMemoryLedger, packet: Packet, lookup?: {slot:Buffer;key:string}) {
  const room = ledger.boundedStaging ? ledger.stagingRoom() : Infinity;
  const offset = file.length;
  if (room === Infinity || 5 * unitsOf(packet) <= room) {
    const text = JSON.stringify(packet);
    return withSlots(ledger, text, [text], 'staging', ([raw]) => ({
      offset: file.append(raw!), bytes: raw!.length, sha256: createHash('sha256').update(raw!).digest('hex'),
    }));
  }
  const encode = (chunk: Buffer) => {
    const hash = createHash('sha256');
    let used = 0, bytes = 0;
    function flush() {
      const part = chunk.subarray(0, used);
      file.append(part); hash.update(part); bytes += used; used = 0;
    }
    function emit(b: number) { chunk[used++] = b; if (used === chunk.length) flush(); }
    emitJson(packet, emit);
    if (used) flush();
    return {offset, bytes, sha256: hash.digest('hex')};
  };
  if (room < 1 && lookup?.slot.length) {
    // The selector has consumed this slot. Reuse its charged backing for the
    // synchronous file write and restore the lookup before publication.
    try { return encode(lookup.slot.subarray(0,4096)); }
    finally { lookup.slot.write(lookup.key,0,'utf8'); }
  }
  if (room < 1) return encode(ledger.publicationByte());
  const chunk = dedicatedBuffer(Math.min(4096,room));
  return ledger.withScratch('',[chunk],()=>encode(chunk),'staging');
}
