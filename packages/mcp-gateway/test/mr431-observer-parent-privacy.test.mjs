// MR-431 (third gate69 fix commit): the E05 observer's storage-folder privacy check. On POSIX the uid and owner-only mode
// comparison runs (never skipped) and a group-readable folder is still refused; where the product's ownerOnlyModeEnforced()
// is false (Windows) the comparison is skipped, its premise (no process.getuid, synthesised 0o666 bits) is checked instead,
// and the skip carries a reason that AT110 turns into a counted skipped subtest.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { ownerOnlyModeEnforced } from '@ramex-labs/irontrellis/platform';
import { installLogicalNodeReadObserver, parentPrivacyVerdict, PARENT_PRIVACY_SKIP_REASON } from './support/logical-node-read-observer-v2.mjs';

const WIN_SKIP_MODES = process.platform === 'win32' && 'proves the POSIX uid and mode comparison; on Windows the access list decides access (docs/PLATFORMS.md section 3)';
const POSIX_SKIP_WIN = process.platform !== 'win32' && 'proves the Windows premise on a real Windows directory; this host enforces POSIX modes';
const SUFFIXES = ['attempt.json', 'report.json', 'stopping.json', 'recovery-permit.json', 'recovery-used.json'];

function fixture(t, storageMode) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'mr431-observer-parent-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.chmodSync(root, 0o700);
  const storage = join(root, 'g1-storage'); fs.mkdirSync(storage); fs.chmodSync(storage, storageMode);
  const historyFile = join(root, 'history.jsonl'); fs.writeFileSync(historyFile, 'mr431-target-history\n', { mode: 0o600 });
  const stem = 'cd'.repeat(32);
  return { root, storage, historyFile, absentMemberPaths: SUFFIXES.map(suffix => join(storage, `${stem}.${suffix}`)),
    stat: fs.lstatSync(storage, { bigint: true }) };
}
// Registers the five absent members through the real observer, always restoring the native fs functions.
function register(f) {
  const observer = installLogicalNodeReadObserver({ historyFile: f.historyFile, absentMemberPaths: f.absentMemberPaths,
    ownerOnlyModeEnforced: ownerOnlyModeEnforced() });
  try {
    observer.bindCanonicalHistory(f.historyFile);
    return observer.snapshot().absentMemberRegistration;
  } finally {
    const restoration = observer.restoreNative();
    assert.equal(restoration.descriptorsRestored, true); assert.deepEqual(restoration.errors, []);
  }
}

test('MR-431 POSIX: the observer storage-folder uid and mode comparison runs, not skipped', { skip: WIN_SKIP_MODES }, t => {
  assert.equal(ownerOnlyModeEnforced(), true, 'premise: the product enforces owner-only modes on this host');
  const f = fixture(t, 0o700);
  assert.deepEqual(parentPrivacyVerdict(f.stat, { ownerOnlyModeEnforced: ownerOnlyModeEnforced(), getuid: process.getuid }),
    { check: 'uid-and-mode', skipReason: null }, 'the uid and mode comparison ran and passed for a private 0o700 folder');
  // The comparison is load-bearing: the same private folder is refused for another uid.
  assert.equal(parentPrivacyVerdict(f.stat, { ownerOnlyModeEnforced: true, getuid: () => process.getuid() + 1 }), null,
    'refused: the folder is not owned by the (injected) current uid');
  const registration = register(f);
  assert.equal(registration.length, 5);
  for (const item of registration)
    assert.deepEqual(item.parent.privacy, { check: 'uid-and-mode', skipReason: null }, 'the real observer ran the POSIX comparison');
});

test('MR-431 POSIX contrast: a group-readable storage folder (0o750, 0o770) is still refused', { skip: WIN_SKIP_MODES }, t => {
  for (const mode of [0o750, 0o770]) {
    const f = fixture(t, mode);
    assert.equal(Number(f.stat.mode & 0o777n), mode);
    assert.equal(parentPrivacyVerdict(f.stat, { ownerOnlyModeEnforced: ownerOnlyModeEnforced(), getuid: process.getuid }), null,
      `refused: mode 0${mode.toString(8)} is readable by the group`);
    assert.throws(() => register(f), { message: 'TEST03 noncanonical or changed absent member parent' },
      `the observer refuses to register absent members under a 0${mode.toString(8)} folder`);
  }
});

test('MR-431 Windows premise (pure, any host): skip only with no getuid and synthesised 0o666 bits', () => {
  const windows = ownerOnlyModeEnforced({ platform: 'win32' });
  assert.equal(windows, false, 'premise: the product does not enforce owner-only modes on win32');
  const directory = (mode, uid = 0n) => ({ mode, uid });
  assert.deepEqual(parentPrivacyVerdict(directory(0o40666n), { ownerOnlyModeEnforced: windows, getuid: undefined }),
    { check: 'acl-premise', skipReason: PARENT_PRIVACY_SKIP_REASON });
  assert.match(PARENT_PRIVACY_SKIP_REASON, /not compared: ownerOnlyModeEnforced\(\) is false/);
  assert.equal(parentPrivacyVerdict(directory(0o40777n), { ownerOnlyModeEnforced: windows, getuid: undefined }), null,
    'refused: 0o777 bits are not the synthesised Windows directory mode');
  assert.equal(parentPrivacyVerdict(directory(0o40444n), { ownerOnlyModeEnforced: windows, getuid: undefined }), null,
    'refused: a read-only (0o444) folder is not the premise');
  assert.equal(parentPrivacyVerdict(directory(0o40666n), { ownerOnlyModeEnforced: windows, getuid: () => 0 }), null,
    'refused: a host with process.getuid is not the Windows premise');
  assert.equal(parentPrivacyVerdict(directory(0o40700n), { ownerOnlyModeEnforced: undefined, getuid: () => 0 }), null,
    'refused: no product platform answer');
  assert.throws(() => installLogicalNodeReadObserver({ historyFile: join(tmpdir(), 'never-read'), ownerOnlyModeEnforced: 'false' }),
    { message: 'TEST03 ownerOnlyModeEnforced must be the product boolean' }, 'a non-boolean platform answer is refused before wrapping fs');
});

test('MR-431 Windows: a real private folder takes the counted acl-premise skip', { skip: POSIX_SKIP_WIN }, t => {
  assert.equal(ownerOnlyModeEnforced(), false); assert.equal(process.getuid, undefined);
  const f = fixture(t, 0o700);
  assert.deepEqual(parentPrivacyVerdict(f.stat, { ownerOnlyModeEnforced: ownerOnlyModeEnforced(), getuid: process.getuid }),
    { check: 'acl-premise', skipReason: PARENT_PRIVACY_SKIP_REASON }, `synthesised mode 0${f.stat.mode.toString(8)}`);
  for (const item of register(f)) assert.equal(item.parent.privacy.check, 'acl-premise');
});
