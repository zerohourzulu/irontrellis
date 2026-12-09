// MR-301 (2): on real Windows, a test written on Linux that rotates with signed dispositions reaches the publication helper,
// which refuses without an administrator's approval (HELPER_NOT_APPROVED, the product's correct answer). These tests are about
// something else, so on Windows they run with the helper approved through #test-seams. Only the with-test-seams build honors this:
// the shipped dist resolves #test-seams to seams-inert, whose hooks do nothing (contrast: f24 test "the test approval is honored
// only in a with-test-seams build"). Record lines go to a private temporary folder, never to %ProgramData% (MR-301 (4)).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {before, after} from 'node:test';
import {setWindowsRotationSeamsForTests} from '#test-seams';

export function windowsTestApproval() {
  if (process.platform !== 'win32') return;
  let records;
  // The seam is a test hook that the Windows rotation module registers when it loads; a file that imports Core lazily has not
  // loaded it yet when this runs (Windows re-run, two-phase-rotation: 'its module is not loaded yet'), so load it first.
  before(async () => { await import('../../src/windows-rotation.ts'); records = fs.mkdtempSync(path.join(os.tmpdir(), 'it-wta-')); setWindowsRotationSeamsForTests({approved: true, records}); });
  after(() => { setWindowsRotationSeamsForTests(undefined); if (records !== undefined) fs.rmSync(records, {recursive: true, force: true}); });
}
/** The same approval for a spawned child (read only by the with-test-seams build). */
// A child the test kills mid-rotation never runs its cleanup, so on Windows its private helper TEMP (itr-*) would stay in the
// suite's temp folder. Given a folder the test owns (and removes), the child's TEMP and TMP are put inside it.
export const windowsApprovalEnv = (ownedParent) => {
  if (process.platform !== 'win32') return {};
  if (ownedParent === undefined) return {IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: '1'};
  const temp = path.join(ownedParent, '.child-temp');
  fs.mkdirSync(temp, {recursive: true});
  return {IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED: '1', TEMP: temp, TMP: temp};
};
