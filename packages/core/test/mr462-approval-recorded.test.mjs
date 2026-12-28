// MR-462 (b) and (c): approve-helper and revoke-helper tell whether their echo line reached this account's operator-record file.
// Before MR-462 windowsApproveHelper ignored appendOperatorRecord's result: with no record folder (the approval step makes it only
// where %ProgramData%\IronTrellis does not exist) the approval was written under HKLM, the echo silently was not, and the command
// said nothing. Now the result carries recorded (and recordsFolderMissing, and the one line that says why); the approval itself
// stands either way. Forced win32 on every host: the approval step and the store reads are the f24 stand-in (support/f24-standin.mjs),
// the record folder a test folder (seam records). (c): the step to restore the folder names the WHOLE %ProgramData%\IronTrellis.
// Red at 198c1a28: no recorded field.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';

const sc = await import('./support/f24-scenarios.mjs');
test.after(() => sc.cleanup());
const wr = await import('../src/windows-rotation.ts');

const STEP = 'An administrator can move the whole folder %ProgramData%\\IronTrellis aside; the next approval step creates it again.';
const missing = (what, history) => 'This ' + what + ' was not recorded: the operator-records folder does not exist yet. ' + STEP;

for (const kind of ['always', 'once', 'revoke']) {
  const what = kind === 'revoke' ? 'revocation' : 'approval';
  test(`MR-462 (b) ${kind}: no record folder: the approval stands, recorded false, and the line says so; with the folder: recorded true, no line`, async () => {
    const absent = await sc.approveScenario({kind, noRecordsFolder: true});
    assert.equal(absent.result.ok, true, 'the approval itself stands: ' + JSON.stringify(absent.result));
    assert.deepEqual({recorded: absent.result.recorded, recordsFolderMissing: absent.result.recordsFolderMissing},
      {recorded: false, recordsFolderMissing: true}, 'no folder: not recorded, and why');
    assert.match(absent.result.notRecorded ?? '', new RegExp('^This ' + what + ' was not recorded: the operator-records folder does not exist yet\\. '), absent.result.notRecorded);
    assert.ok((absent.result.notRecorded ?? '').endsWith(' ' + STEP), 'the step names the whole folder: ' + absent.result.notRecorded);
    assert.ok(!/approve-helper --history/.test(absent.result.notRecorded ?? ''), 'it does not send the operator back to the approval step that just ran');
    // Contrast: the folder present: the echo is written, nothing added.
    const present = await sc.approveScenario({kind});
    assert.equal(present.result.ok, true);
    assert.equal(present.result.recorded, true, 'with the folder the echo line is written');
    assert.equal(present.result.notRecorded, undefined);
    assert.ok(present.records.some((r) => r.kind === (kind === 'revoke' ? 'revoked' : kind === 'once' ? 'approved-once' : 'approved-always')), 'the echo is in the file: ' + JSON.stringify(present.records));
  });
}

test('MR-462 (b): a blocked record file (a folder at its name): recorded false, the reason named; the folder is not called missing', async () => {
  for (const kind of ['always', 'revoke']) {
    const o = await sc.approveScenario({kind, plantRecordDir: true});
    assert.equal(o.result.ok, true);
    assert.equal(o.result.recorded, false, kind);
    assert.equal(o.result.recordsFolderMissing, undefined, kind + ': the folder exists');
    assert.match(o.result.notRecorded ?? '', new RegExp('^This ' + (kind === 'revoke' ? 'revocation' : 'approval') + ' was not recorded in the operator-record store: the file .* is a link or not a single regular file\\.$'), o.result.notRecorded);
  }
});

test('MR-462 (c): every text with the step to restore the record folder names the whole %ProgramData%\\IronTrellis folder', () => {
  assert.equal(wr.RECORDS_FOLDER_STEP, STEP);
  assert.ok(wr.folderCreatedSentence('F24HOST\\other').endsWith(STEP));
  assert.ok(wr.RECORDS_UNLISTED_SENTENCE.endsWith(STEP));
  assert.equal(missing('approval', 'h'), 'This approval was not recorded: the operator-records folder does not exist yet. ' + STEP);
});
