// B3 spec r3 §3.8 (SNAPSHOT2-CHOICES-02 N2): the format vectors of the seven small packed/ records, generated from the codecs.
//   node ../../scripts/with-test-seams.mjs test/vectors/generate-retention-formats.mjs          writes retention-formats.json
//   node ../../scripts/with-test-seams.mjs test/vectors/generate-retention-formats.mjs --check  refuses if the file differs
// For each format: two accepted inputs with their exact bytes and SHA-256; the high-water `segments` values the spec lists,
// accepted and refused; and refusals with their code: an extra key, a missing key, keys out of canonical order, a trailing
// newline, a wrong version, an upper-case hash, 4,097 bytes; for the receipts `round` 0 and 5, a name whose <n> or <p>
// differs from the field inside, and a leading zero in <p>.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { canonicalEncode } from '@ramex-labs/irontrellis';
import { RECORD_VERSIONS, SEAL_NOTICE, parseNamedRecord, parseRecord } from '../../dist/pack-records.js';
import { parsePackedName } from '../../dist/pack-format.js';

const OUT = new URL('./retention-formats.json', import.meta.url);
const H = (c) => '0x' + c.repeat(64), sha = (s) => '0x' + createHash('sha256').update(s).digest('hex');
const head = { position: 6, hash: H('6') }, segment = { storageId: H('5'), segmentSha256: H('3'), indexSha256: H('4') };
const BASE = {
  'removal-intent': [{ version: RECORD_VERSIONS['removal-intent'], seq: 1, round: 1, historyId: H('a'), slot: 'attempts', storageId: H('5'), generationId: H('7'), segment, head, operations: 2, members: 4 },
    { version: RECORD_VERSIONS['removal-intent'], seq: 12, round: 4, historyId: H('a'), slot: 'attempts', storageId: H('5'), generationId: H('7'), segment, head, operations: 1, members: 0 }],
  'removal-result': [{ version: RECORD_VERSIONS['removal-result'], seq: 1, round: 1, historyId: H('a'), generationId: H('7'), intentSha256: H('8'), head, removed: 4, alreadyAbsent: 0, completedAfterRestart: false },
    { version: RECORD_VERSIONS['removal-result'], seq: 1, round: 2, historyId: H('a'), generationId: H('7'), intentSha256: H('9'), head, removed: 1, alreadyAbsent: 3, completedAfterRestart: true }],
  'prune-intent': [{ version: RECORD_VERSIONS['prune-intent'], seq: 1, historyId: H('a'), slot: 'attempts', storageId: H('5'), generationId: H('7'), segment, authorization: { eventId: 'event:prune', position: 9 }, head },
    { version: RECORD_VERSIONS['prune-intent'], seq: 3, historyId: H('a'), slot: 'attempts', storageId: H('5'), generationId: H('7'), segment, authorization: { eventId: 'event:prune-2', position: 1234567890123456 }, head }],
  'prune-result': [{ version: RECORD_VERSIONS['prune-result'], seq: 1, historyId: H('a'), generationId: H('7'), intentSha256: H('8'), authorization: { eventId: 'event:prune', position: 9 }, head, segmentBytes: 4096, completedAfterRestart: false },
    { version: RECORD_VERSIONS['prune-result'], seq: 3, historyId: H('a'), generationId: H('7'), intentSha256: H('9'), authorization: { eventId: 'event:prune-2', position: 10 }, head, segmentBytes: 0, completedAfterRestart: true }],
  marker: [{ version: RECORD_VERSIONS.marker, historyId: H('a'), slot: 'attempts', storageId: H('5'), generationId: H('7'), policy: 'default', pending: null, head },
    { version: RECORD_VERSIONS.marker, historyId: H('a'), slot: 'attempts', storageId: H('5'), generationId: H('7'), policy: { eventId: 'event:policy', position: 4 }, pending: { eventId: 'event:next' }, head }],
  seal: [{ version: RECORD_VERSIONS.seal, historyId: H('a'), notice: SEAL_NOTICE }, { version: RECORD_VERSIONS.seal, historyId: H('b'), notice: SEAL_NOTICE }],
  'high-water': [{ version: RECORD_VERSIONS['high-water'], historyId: H('a'), slot: 'attempts', segments: 1, head, generationId: H('7') },
    { version: RECORD_VERSIONS['high-water'], historyId: H('a'), slot: 'attempts', segments: 99999999, head, generationId: H('7') }],
};
const outcome = (kind, text) => { try { parseRecord(kind, Buffer.from(text, 'utf8')); return { accepted: true }; } catch (e) { return { accepted: false, code: e.code, reason: e.reason ?? null }; } };
const named = (name, text) => { if (parsePackedName(name) === undefined) return { accepted: false, code: 'PACK_UNKNOWN_ENTRY', reason: null }; try { parseNamedRecord(name, Buffer.from(text, 'utf8')); return { accepted: true }; } catch (e) { return { accepted: false, code: e.code, reason: e.reason ?? null }; } };
const vectors = [];
for (const [kind, values] of Object.entries(BASE)) {
  for (const v of values) { const text = canonicalEncode(v); vectors.push({ format: kind, case: 'accepted', text, sha256: sha(text), expect: outcome(kind, text) }); }
  const v = values[0], text = canonicalEncode(v), keys = Object.keys(v);
  const refusals = {
    'extra key': canonicalEncode({ ...v, extra: 1 }),
    'missing key': canonicalEncode(Object.fromEntries(Object.entries(v).slice(1))),
    'keys out of canonical order': '{' + keys.slice().reverse().map((k) => `${JSON.stringify(k)}:${canonicalEncode(v[k])}`).join(',') + '}',
    'trailing newline': text + '\n',
    'wrong version': canonicalEncode({ ...v, version: v.version.replace('/1', '/2') }),
    'upper-case hash': canonicalEncode({ ...v, historyId: v.historyId.toUpperCase().replace('0X', '0x') }),
    '4,097 bytes': text.slice(0, -1) + ' '.repeat(4097 - text.length) + '}',
  };
  if (kind.startsWith('removal')) { refusals['round 0'] = canonicalEncode({ ...v, round: 0 }); refusals['round 5'] = canonicalEncode({ ...v, round: 5 }); }
  for (const [name, t] of Object.entries(refusals)) vectors.push({ format: kind, case: name, text: t, sha256: sha(t), expect: outcome(kind, t) });
}
const hwBase = BASE['high-water'][0];
for (const raw of ['0', '-1', '1.5', '100000000', '9007199254740993', '01', '1e3', '"3"']) {
  const text = canonicalEncode({ ...hwBase, segments: 1 }).replace('"segments":1', `"segments":${raw}`);
  vectors.push({ format: 'high-water', case: `segments ${raw}`, text, sha256: sha(text), expect: outcome('high-water', text) });
}
const ri = canonicalEncode(BASE['removal-intent'][0]), pi = canonicalEncode(BASE['prune-intent'][0]);
for (const [name, text, why] of [['seg-00000001.removal-2.json', ri, 'name <n> differs from round'], ['seg-00000002.removal-1.json', ri, 'name <seq> differs from seq'],
  ['seg-00000001.prune-8.json', pi, 'name <p> differs from authorization.position'], ['seg-00000001.prune-09.json', pi, 'leading zero in <p>'], ['seg-00000001.removal-1.json', ri, 'name agrees'], ['seg-00000001.prune-9.json', pi, 'name agrees']]) {
  vectors.push({ format: 'name', case: why, name, text, sha256: sha(text), expect: named(name, text) });
}
const body = JSON.stringify({ version: 'irontrellis-retention-format-vectors/1', spec: 'B3 spec r3 §3.8', vectors }, null, 2) + '\n';
if (process.argv.includes('--check')) {
  const now = readFileSync(OUT, 'utf8');
  if (now !== body) { console.error('retention-formats.json differs from what the codecs give; run the generator'); process.exit(1); }
  console.log(`retention-formats.json: ${vectors.length} vectors, unchanged`);
} else { writeFileSync(OUT, body); console.log(`wrote ${vectors.length} vectors`); }
