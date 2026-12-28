// B3 spec r3 §3.8 (SNAPSHOT2-CHOICES-02 N2): the codecs against the vector file, and the file against its generator.
// The expected outcomes are pinned here by kind, not only read back from the file, so a codec that drifts fails here even
// if someone regenerates the vectors.
import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseNamedRecord, parseRecord } from '../dist/pack-records.js';
import { parsePackedName } from '../dist/pack-format.js';

const FILE = new URL('./vectors/retention-formats.json', import.meta.url);
const { vectors } = JSON.parse(readFileSync(FILE, 'utf8'));
const run = (v) => {
  if (v.format === 'name') {
    if (parsePackedName(v.name) === undefined) return { accepted: false, code: 'PACK_UNKNOWN_ENTRY', reason: null };
    try { parseNamedRecord(v.name, Buffer.from(v.text, 'utf8')); return { accepted: true }; } catch (e) { return { accepted: false, code: e.code, reason: e.reason ?? null }; }
  }
  try { parseRecord(v.format, Buffer.from(v.text, 'utf8')); return { accepted: true }; } catch (e) { return { accepted: false, code: e.code, reason: e.reason ?? null }; }
};

test('§3.8: every vector gives its recorded outcome, and the outcomes are the spec\'s', () => {
  assert.ok(vectors.length >= 7 * 2 + 7 * 7 + 4 + 8 + 6);
  for (const v of vectors) assert.deepEqual(run(v), v.expect, `${v.format}: ${v.case}`);
  for (const v of vectors) {
    if (v.case === 'accepted' || v.case === 'name agrees') assert.equal(v.expect.accepted, true, `${v.format}: ${v.case}`);
    else if (v.format === 'name' && v.case === 'leading zero in <p>') assert.equal(v.expect.code, 'PACK_UNKNOWN_ENTRY');
    else if (v.format === 'high-water') assert.deepEqual([v.expect.accepted, v.expect.code, v.expect.reason], [false, 'PACK_TAMPERED', 'HIGH_WATER_INVALID'], v.case);
    else assert.deepEqual([v.expect.accepted, v.expect.code, v.expect.reason], [false, 'PACK_TAMPERED', 'RECORD_INVALID'], `${v.format}: ${v.case}`);
  }
  const hw = vectors.filter((v) => v.format === 'high-water' && v.case === 'accepted').map((v) => JSON.parse(v.text).segments);
  assert.deepEqual(hw.sort((a, b) => a - b), [1, 99999999]);
});

test('§3.8: the vector file is what the generator writes (--check)', () => {
  const generator = fileURLToPath(new URL('./vectors/generate-retention-formats.mjs', import.meta.url));
  const r = spawnSync(process.execPath, ['--conditions=irontrellis-test', generator, '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});
