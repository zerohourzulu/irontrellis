// MR-428 (Fable review of ea859003; Open 1 and 2 of the S05a-v2 notes): the public refusal of snapshot, verify and inspect for the
// AT-M20 line faults, from Core's own errors.
// Item 2: Core refuses a line that is not UTF-8 with the closed reason INVALID_UTF8 and its position, but the public mapping
// (snapshot-public-error.ts coreFinding) took Core's reason only when it matched the gateway token shape /^[A-Z][A-Z_]{0,39}$/,
// which has no digits, so the refusal carried no errorReason. It is in Core's closed set (INVALID_HISTORY_REASONS), and the
// closed set is now the whole test. Of that set, INVALID_UTF8 is the only code the shape dropped (pinned below).
// Item 1: a duplicate member on a format-2 line after line 0 now reaches the public form as DUPLICATE_KEY with the line-refusal
// template and its position (before: UNPARSABLE and the generic "damaged" sentence).
// The faults are the AT-M20 generator's edits (verification/testing/mem52-mac/generate-m20.py changed()), at the generator's
// positions (0, the middle line, the last line) of a repository format-2 history; core/test/mr428-line-reasons.test.mjs reads
// the M20 cases themselves.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {openHistoryStore} from '../../core/src/store.ts';
import {replayHeldWithCombinedOwner} from '../../core/src/replay-held-combined-owner.ts';
import {INVALID_HISTORY_REASONS, LINE_REFUSAL_TEMPLATES} from '../../core/src/history-reader-text.ts';
import {publicRefusalDiagnostic, snapshotFailureDiagnostic} from '../dist/snapshot-public-error.js';
import {completeRefusal} from '../dist/refusal-complete.js';
import {tracked} from './support/tmp.mjs';

const SOURCE = readFileSync(fileURLToPath(new URL('../../../conformance/v2-regenerated/histories/rich-v2.jsonl', import.meta.url)));
const OUTCOME = {snapshot: 'No snapshot was created.', verify: 'Nothing was verified.', inspect: 'Nothing was reported.'};
const UNUSABLE = 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.';
const RESTORE = 'Stop writers and keep the history as evidence. Restore it from your last verified snapshot or backup.';

/** generate-m20.py changed(kind, line) for duplicateKey and invalidUtf8, on Buffers. */
function changed(kind, line) {
  if (kind === 'invalidUtf8') {
    const m = /"event":\{.*?"id":"/.exec(line.toString('latin1'));
    assert.ok(m, 'the line has an event id');
    const start = m.index + m[0].length;
    return Buffer.concat([line.subarray(0, start), Buffer.from([0xff]), line.subarray(start + 1)]);
  }
  const at = line.indexOf('"event":');
  assert.ok(at >= 0, 'the line has an event member');
  return Buffer.concat([line.subarray(0, at), Buffer.from('"version":"irontrellis-portable-file-store/2",'), line.subarray(at)]);
}
const lines = [];
for (let from = 0; from < SOURCE.length - 1;) { const lf = SOURCE.indexOf(0x0a, from); lines.push(SOURCE.subarray(from, lf)); from = lf + 1; }
const POSITIONS = [0, Math.floor(lines.length / 2), lines.length - 1];
const faulted = (kind, position) => Buffer.concat(lines.flatMap((l, i) => [i === position ? changed(kind, l) : l, Buffer.from('\n')]));

/** Core's refusals for the file: the full replay (openHistoryStore) and the held replay the timed commands use. */
function coreErrors(t, bytes) {
  const dir = tracked(mkdtempSync(join(tmpdir(), 'mr428-')));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const history = join(dir, 'history.jsonl');
  writeFileSync(history, bytes, {mode: 0o600});
  const errors = [];
  try { openHistoryStore(history, {trust: 'FULL_REPLAY', witness: false}).state(); } catch (e) { errors.push(['full replay', e]); }
  const fd = openSync(history, 'r');
  try { const r = replayHeldWithCombinedOwner(fd); r.recordView?.close(); } catch (e) { errors.push(['held replay', e]); } finally { closeSync(fd); }
  assert.equal(errors.length, 2, 'both Core readers refuse the file');
  return errors;
}
const EXPECTED = {
  duplicateKey: (p, op) => ({reason: 'INVALID_HISTORY', errorReason: 'DUPLICATE_KEY', position: p,
    detail: `The history file is not as IronTrellis wrote it: record ${p}: ${LINE_REFUSAL_TEMPLATES.DUPLICATE_KEY.finding} ${OUTCOME[op]}`,
    nextStep: op === 'verify' ? `${LINE_REFUSAL_TEMPLATES.DUPLICATE_KEY.nextStep} ${UNUSABLE}` : LINE_REFUSAL_TEMPLATES.DUPLICATE_KEY.nextStep}),
  invalidUtf8: (p, op) => ({reason: 'INVALID_HISTORY', errorReason: 'INVALID_UTF8', position: p,
    detail: `The history file is damaged: record ${p}: not valid UTF-8. ${OUTCOME[op]}`, nextStep: op === 'verify' ? UNUSABLE : RESTORE}),
};

test('MR-428 control: the unedited repository history reads (so each refusal below is the edit\'s)', (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), 'mr428-')));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const history = join(dir, 'history.jsonl');
  writeFileSync(history, SOURCE, {mode: 0o600});
  // The held replay (no pin judgment) reads every line.
  const fd = openSync(history, 'r');
  try { const r = replayHeldWithCombinedOwner(fd); try { assert.equal(r.withRead(() => r.state.head.position), lines.length - 1); } finally { r.recordView?.close(); } } finally { closeSync(fd); }
  // The full replay reads every line too, then refuses only for the missing pin (this copy has none): not INVALID_HISTORY.
  assert.throws(() => openHistoryStore(history, {trust: 'FULL_REPLAY', witness: false}).state(),
    (e) => e.code === 'ROLLBACK_DETECTED' && e.detail?.reason === 'PIN_MISSING' && e.detail?.observedHead?.position === lines.length - 1);
});

for (const kind of ['duplicateKey', 'invalidUtf8']) {
  test(`MR-428 ${kind}: snapshot, verify and inspect name ${EXPECTED[kind](0, 'inspect').errorReason} with the line's position, at line 0, the middle line and the last line`, (t) => {
    for (const position of POSITIONS) {
      for (const [reader, error] of coreErrors(t, faulted(kind, position))) {
        const where = `${kind}-${position} (${reader})`;
        assert.equal(error.code, 'INVALID_HISTORY', where + ': ' + error.message);
        for (const op of ['snapshot', 'verify', 'inspect']) {
          const shown = op === 'snapshot' ? snapshotFailureDiagnostic(error, 'BEFORE_TARGET') : publicRefusalDiagnostic(error, op);
          assert.deepEqual({...shown}, EXPECTED[kind](position, op), `${where} ${op}`);
        }
        // The ops commands' generic branch (completeRefusal) names the same closed reason.
        assert.equal(completeRefusal(error, {operation: 'inspect'}).errorReason, EXPECTED[kind](position, 'inspect').errorReason, where + ' completeRefusal');
      }
    }
  });
}

test('MR-428: every closed INVALID_HISTORY reason leaves as errorReason, including the one with a digit (INVALID_UTF8)', async () => {
  const {EngineError} = await import('../../core/src/errors.ts');
  // The gateway token shape the public mapping used before: the closed codes it drops are exactly these.
  assert.deepEqual(INVALID_HISTORY_REASONS.filter((r) => !/^[A-Z][A-Z_]{0,39}$/.test(r)), ['INVALID_UTF8'], 'the closed codes the old shape dropped');
  for (const code of INVALID_HISTORY_REASONS) {
    const error = new EngineError('INVALID_HISTORY', 'record 3: not valid UTF-8', {position: 3, reason: code});
    for (const op of ['snapshot', 'verify', 'inspect']) {
      const shown = op === 'snapshot' ? snapshotFailureDiagnostic(error, 'BEFORE_TARGET') : publicRefusalDiagnostic(error, op);
      assert.equal(shown?.errorReason, code, `${code} ${op}`);
    }
  }
  // Not in the closed set: still no errorReason (a digit does not open the door by itself).
  for (const other of ['INVALID_UTF16', 'NOT_A_CLOSED_REASON', 'invalid_utf8']) {
    const shown = publicRefusalDiagnostic(new EngineError('INVALID_HISTORY', 'record 3: not valid UTF-8', {position: 3, reason: other}), 'inspect');
    assert.equal(shown?.errorReason, undefined, other + ' is not a closed reason, so it does not leave');
  }
});

// MR-428 (the Coordinator's check before the third commit): the AT-M20 corpus cases themselves, rebuilt from the corpus seed with
// generate-m20.py's edit (changed() above) and checked against the generator's sha256, when MR428_M20_CORPUS names the corpus
// (outside the repository: its signed seed is not checked in). S05a-v2 expects exactly these public reasons for these six cases.
test('MR-428 AT-M20 cases format2-duplicateKey-0/-307/-613 and format2-invalidUtf8-0/-307/-613: snapshot, verify and inspect name DUPLICATE_KEY or INVALID_UTF8 with the case position', (t) => {
  const CORPUS = process.env.MR428_M20_CORPUS;
  if (CORPUS === undefined || !existsSync(join(CORPUS, 'cases.jsonl'))) {
    t.skip('MR428_M20_CORPUS does not name the M20 corpus directory (cases.jsonl, seeds/format2/history.jsonl); the repository-history cases above cover the same edits');
    return;
  }
  const rows = new Map(readFileSync(join(CORPUS, 'cases.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).map((r) => [r.id, r]));
  const seed = readFileSync(join(CORPUS, 'seeds', 'format2', 'history.jsonl'));
  assert.equal(seed.at(-1), 0x0a, 'the seed ends with LF');
  const seedLines = [];
  for (let from = 0; from < seed.length - 1;) { const lf = seed.indexOf(0x0a, from); seedLines.push(seed.subarray(from, lf)); from = lf + 1; }
  let checked = 0;
  for (const kind of ['duplicateKey', 'invalidUtf8']) {
    for (const position of [0, 307, 613]) {
      const id = `format2-${kind}-${position}`, row = rows.get(id);
      assert.ok(row, id + ' is a case of the corpus');
      const bytes = Buffer.concat(seedLines.flatMap((l, i) => [i === position ? changed(kind, l) : l, Buffer.from('\n')]));
      assert.equal(createHash('sha256').update(bytes).digest('hex'), row.sha256, id + ': the rebuilt bytes are the generator\'s case');
      for (const [reader, error] of coreErrors(t, bytes)) {
        for (const op of ['snapshot', 'verify', 'inspect']) {
          const shown = op === 'snapshot' ? snapshotFailureDiagnostic(error, 'BEFORE_TARGET') : publicRefusalDiagnostic(error, op);
          assert.deepEqual({...shown}, EXPECTED[kind](position, op), `${id} (${reader}) ${op}`);
        }
      }
      checked++;
    }
  }
  assert.equal(checked, 6, 'all six cases were checked');
});
