// FIX-PUBLIC-REFUSALS-01 (MEM52 rulings 10b, MR-34 item 6): every public refusal of SPEC §10's table (MEM-060 to MEM-063),
// and the MEM52 findings P fixes (M23's wrong id, M25's history change, M26's work-file faults and their close group, HISTORY_EMPTY,
// r17's anchor-log refusals), rendered for snapshot, verify and inspect: the code, Core's subreason, an outcome sentence for that
// command, and a non-empty next step; no path and no Core message text in the detail. At 9c212f46 (and Q) verify and inspect had
// only anchorReadDiagnostic, and snapshot fell back to a bare code: this test fails there on behaviour.
import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {test} from 'node:test';
import {EngineError} from '../../core/src/errors.ts';
import {IronTrellisError} from '../../core/src/input.ts';
import {packedRecovery, unusableSnapshot} from './support/packed-refusal-steps.mjs';
import {GatewayError} from '../dist/data.js';
import * as publicError from '../dist/snapshot-public-error.js';
import {completeRefusal} from '../dist/refusal-complete.js';

const OUTCOME = {snapshot: 'No snapshot was created.', verify: 'Nothing was verified.', inspect: 'Nothing was reported.'};
const render = (error, command) => command === 'snapshot'
  ? publicError.snapshotFailureDiagnostic(error, 'BEFORE_TARGET')
  : (publicError.publicRefusalDiagnostic ?? publicError.anchorReadDiagnostic)(error, command);
const id = (c) => '0x' + c.repeat(64);
const MESSAGE = 'core-internal-message-that-must-not-leave';
const workError = (reason, token) => new EngineError('READ_UNAVAILABLE', reason, token === undefined ? {reason} : {reason, token});
// Exceptions to "an outcome and a next step", each with its reason. None today; f22 step 6 (INVENTORY §5 #1) asserts the count.
const ALLOWLIST = new Map();
test('the allow-list of exceptions is empty (f22 step 6: asserted, so a row can only enter it with this count changed)', () => {
  assert.equal(ALLOWLIST.size, 0);
});
// f22 step 6 (INVENTORY §5 #3): every row's next step is a specific one, never the generic default.
const {DEFAULT_STEP} = await import('../dist/refusal-rows.js');

const rows = [
  {name: 'HISTORY_CONFLICT {CHANGED_DURING_RUN}', error: () => new EngineError('HISTORY_CONFLICT', MESSAGE, {reason: 'CHANGED_DURING_RUN', position: 4}),
    reason: 'HISTORY_CONFLICT', errorReason: 'CHANGED_DURING_RUN', extra: {position: 4}},
  {name: 'HISTORY_CONFLICT {CHANGED_DURING_RUN} from record reads', error: () => new IronTrellisError('HISTORY_CONFLICT', false, 'HISTORY_CONFLICT', Object.freeze({reason: 'CHANGED_DURING_RUN'})),
    reason: 'HISTORY_CONFLICT', errorReason: 'CHANGED_DURING_RUN'},
  {name: 'HISTORY_CONFLICT, the history itself (M25)', error: () => new EngineError('HISTORY_CONFLICT', MESSAGE, {reason: 'COMPANION_CHANGED_DURING_RUN', source: 'history'}),
    reason: 'HISTORY_CONFLICT', errorReason: 'CHANGED_DURING_RUN'},
  {name: 'HISTORY_CONFLICT {COMPANION_CHANGED_DURING_RUN}, the anchor log', error: () => new EngineError('HISTORY_CONFLICT', MESSAGE, {reason: 'COMPANION_CHANGED_DURING_RUN', source: 'anchors'}),
    reason: 'HISTORY_CONFLICT', errorReason: 'COMPANION_CHANGED_DURING_RUN', mention: 'the anchor log'},
  {name: 'HISTORY_CONFLICT {COMPANION_CHANGED_DURING_RUN}, another companion', error: () => new EngineError('HISTORY_CONFLICT', MESSAGE, {reason: 'COMPANION_CHANGED_DURING_RUN'}),
    reason: 'HISTORY_CONFLICT', errorReason: 'COMPANION_CHANGED_DURING_RUN', mention: 'IRONTRELLIS_WITNESS_POLICY'},
  // r19 A1: the minimum witness policy file (history-facts-minimum-policy.ts:8), exactly as Core raises it.
  {name: 'HISTORY_CONFLICT {COMPANION_CHANGED_DURING_RUN}, the minimum witness policy file', error: () => new EngineError('HISTORY_CONFLICT', 'minimum witness policy changed during facts lifetime', {reason: 'COMPANION_CHANGED_DURING_RUN'}),
    reason: 'HISTORY_CONFLICT', errorReason: 'COMPANION_CHANGED_DURING_RUN', mention: 'the witness policy file named by IRONTRELLIS_WITNESS_POLICY'},
  {name: 'READ_UNAVAILABLE {WORK_SPACE_UNAVAILABLE}', error: () => workError('WORK_SPACE_UNAVAILABLE', 'ENOSPC'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_SPACE_UNAVAILABLE', extra: {token: 'ENOSPC'}, mention: '(ENOSPC)'},
  {name: 'READ_UNAVAILABLE {WORK_FILE_MISMATCH}', error: () => workError('WORK_FILE_MISMATCH'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_MISMATCH'},
  {name: 'READ_UNAVAILABLE {WORK_FILE_IO}', error: () => workError('WORK_FILE_IO', 'EIO'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_IO', extra: {token: 'EIO'}, mention: '(EIO)'},
  {name: 'READ_UNAVAILABLE {WORK_FILE_IO}, a token outside the closed list', error: () => workError('WORK_FILE_IO', 'ENOTSUP'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_IO', extra: {token: 'OTHER'}, mention: '(OTHER)'},
  {name: 'ENTITY_CLOSE_FAILED whose second member is a work-file close fault (SPEC §3.6)',
    error: () => new AggregateError([new EngineError('READ_UNAVAILABLE', MESSAGE, {reason: 'FACTS_CLOSED'}), workError('WORK_FILE_IO', 'EIO')], 'ENTITY_CLOSE_FAILED'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_IO', extra: {token: 'EIO'}},
  {name: 'ENTITY_CLOSE_FAILED nested one level', error: () => new AggregateError([new AggregateError([workError('WORK_FILE_IO', 'EIO')], 'ENTITY_CLOSE_FAILED')], 'ENTITY_CLOSE_FAILED'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_IO', extra: {token: 'EIO'}},
  // r19 A4: Core's replay+close aggregates (replay.ts:324, :337) show their first error through the same mapping.
  {name: 'REPLAY_AND_ENTITY_CLOSE_FAILED: a work-file fault in the replay, then a close fault', error: () => new AggregateError([workError('WORK_FILE_IO', 'EIO'), workError('WORK_FILE_IO', 'EIO')], 'REPLAY_AND_ENTITY_CLOSE_FAILED'),
    reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_IO', extra: {token: 'EIO'}},
  {name: 'REPLAY_RESULT_AND_ENTITY_CLOSE_FAILED: the history changed, then a close fault', error: () => new AggregateError([new EngineError('HISTORY_CONFLICT', MESSAGE, {reason: 'CHANGED_DURING_RUN'}), workError('WORK_FILE_IO', 'EIO')], 'REPLAY_RESULT_AND_ENTITY_CLOSE_FAILED'),
    reason: 'HISTORY_CONFLICT', errorReason: 'CHANGED_DURING_RUN'},
  {name: 'READ_UNAVAILABLE {PROJECTION_UNSUPPORTED} stateRoots', error: () => new EngineError('READ_UNAVAILABLE', MESSAGE, {reason: 'PROJECTION_UNSUPPORTED', field: 'stateRoots'}),
    reason: 'READ_UNAVAILABLE', errorReason: 'PROJECTION_UNSUPPORTED', extra: {field: 'stateRoots'}, mention: '(stateRoots)'},
  {name: 'READ_UNAVAILABLE {PROJECTION_UNSUPPORTED} memory', error: () => new EngineError('READ_UNAVAILABLE', 'PROJECTION_UNSUPPORTED', {reason: 'PROJECTION_UNSUPPORTED', field: 'memory'}),
    reason: 'READ_UNAVAILABLE', errorReason: 'PROJECTION_UNSUPPORTED', extra: {field: 'memory'}, mention: '(memory)'},
  {name: 'READ_UNAVAILABLE {FACTS_UNAVAILABLE}', error: () => new EngineError('READ_UNAVAILABLE', MESSAGE, {reason: 'FACTS_UNAVAILABLE'}),
    reason: 'READ_UNAVAILABLE', errorReason: 'FACTS_UNAVAILABLE'},
  {name: 'READ_UNAVAILABLE {FACTS_CLOSED}', error: () => new EngineError('READ_UNAVAILABLE', MESSAGE, {reason: 'FACTS_CLOSED'}),
    reason: 'READ_UNAVAILABLE', errorReason: 'FACTS_CLOSED'},
  {name: 'INVALID_HISTORY {LINE_TOO_LONG}', error: () => new EngineError('INVALID_HISTORY', 'LINE_TOO_LONG', {position: 3, reason: 'LINE_TOO_LONG'}),
    reason: 'INVALID_HISTORY', errorReason: 'LINE_TOO_LONG', extra: {position: 3}, mention: 'Line 3 '},
  {name: 'ANCHOR_LOG_UNREADABLE, a line over 65,536 bytes', error: () => new EngineError('ANCHOR_LOG_UNREADABLE', MESSAGE, {reason: 'ANCHOR_LOG_UNREADABLE', cause: 'LINE_TOO_LONG', line: 2}),
    reason: 'ANCHOR_LOG_UNREADABLE', errorReason: 'ANCHOR_LOG_UNREADABLE', extra: {cause: 'LINE_TOO_LONG', line: 2}, mention: 'line 2 '},
  {name: 'ANCHOR_LOG_UNREADABLE, another cause (r17: not JSON, no head, an unfinished last line)', error: () => new EngineError('ANCHOR_LOG_UNREADABLE', MESSAGE, {reason: 'ANCHOR_LOG_UNREADABLE', anchorLogPath: '/cases/x/history.jsonl.anchors'}),
    reason: 'ANCHOR_LOG_UNREADABLE', errorReason: 'ANCHOR_LOG_UNREADABLE', mention: 'a rollback cannot be ruled out'},
  {name: 'ATTESTED_STATE_ROOT_MISMATCH {ANCHOR_LOG} (r17)', error: () => new EngineError('ATTESTED_STATE_ROOT_MISMATCH', MESSAGE, {reason: 'ANCHOR_LOG', anchorLogPath: '/cases/x/history.jsonl.anchors', anchoredHead: {hash: id('a'), position: 708, canonicalTime: 1}, observedHead: {hash: id('b'), position: 1416, canonicalTime: 2}}),
    reason: 'ATTESTED_STATE_ROOT_MISMATCH', errorReason: 'ANCHOR_LOG', extra: {position: 708}, mention: 'position 708'},
  {name: 'ROLLBACK_DETECTED {ANCHOR_LOG_ROLLBACK}, a head past the end (r17)', error: () => new EngineError('ROLLBACK_DETECTED', MESSAGE, {reason: 'ANCHOR_LOG_ROLLBACK', anchorLogPath: '/cases/x/history.jsonl.anchors', anchoredHead: {hash: id('a'), position: 1417, canonicalTime: 1}, observedHead: {hash: id('b'), position: 1416, canonicalTime: 2}}),
    reason: 'ROLLBACK_DETECTED', errorReason: 'ANCHOR_LOG_ROLLBACK', extra: {anchoredPosition: 1417, headPosition: 1416}, mention: 'ends at position 1416'},
  {name: 'ROLLBACK_DETECTED {ANCHOR_LOG_ROLLBACK}, not a prefix', error: () => new EngineError('ROLLBACK_DETECTED', MESSAGE, {reason: 'ANCHOR_LOG_ROLLBACK', anchoredHead: {hash: id('a'), position: 7, canonicalTime: 1}, observedHead: {hash: id('b'), position: 9, canonicalTime: 2}}),
    reason: 'ROLLBACK_DETECTED', errorReason: 'ANCHOR_LOG_ROLLBACK', extra: {anchoredPosition: 7, headPosition: 9}, mention: 'a different event at position 7'},
  {name: 'HISTORY_IDENTITY_MISMATCH (M23)', error: () => new EngineError('HISTORY_IDENTITY_MISMATCH', 'the configured history id does not match', {expected: id('c'), observed: id('d')}),
    reason: 'HISTORY_IDENTITY_MISMATCH', extra: {expected: id('c'), observed: id('d')}},
  {name: 'ROLLBACK_DETECTED {BEHIND_PIN}, empty history', error: () => new EngineError('ROLLBACK_DETECTED', MESSAGE, {reason: 'BEHIND_PIN', pinnedHead: {position: 613}}),
    reason: 'ROLLBACK_DETECTED', errorReason: 'BEHIND_PIN', extra: {pinnedPosition: 613}, mention: 'history is empty'},
  {name: 'ROLLBACK_DETECTED {PIN_MALFORMED}', error: () => new EngineError('ROLLBACK_DETECTED', MESSAGE, {reason: 'PIN_MALFORMED', pinPath: '/cases/x.head'}),
    reason: 'ROLLBACK_DETECTED', errorReason: 'PIN_MALFORMED', mention: 'rollback cannot be ruled out'},
  {name: 'STORAGE_UNAVAILABLE {PACK_TAMPERED}', error: () => new GatewayError('STORAGE_UNAVAILABLE', false, 'a receipt of sequence number 1 has no final index', 'PACK_TAMPERED', 'seg-00000001.removal-1.json'),
    reason: 'STORAGE_UNAVAILABLE', errorReason: 'PACK_TAMPERED', mention: 'packed/seg-00000001.removal-1.json'},
  ...[['legacy', 67108864], ['format 1', 1073741824], ['format 2', 1073741824]].map(([format, limit]) => ({
    name: `MR-88 over-cap ${format} history`,
    error: () => Object.assign(new GatewayError('PRIVATE_FILE_TOO_LARGE', false, MESSAGE), {historyBytes: BigInt(limit + 1), historyLimit: limit}),
    reason: 'PRIVATE_FILE_TOO_LARGE',
    detail: `This history is larger than its format allows (${limit + 1} bytes; the limit is ${limit}).`,
    nextStep: 'Check where the file came from, and restore it from a verified copy.',
  })),
  {name: 'HISTORY_EMPTY', error: () => new EngineError('HISTORY_EMPTY', 'history held history has no events'),
    reason: 'HISTORY_EMPTY'},
];

for (const row of rows) {
  for (const command of ['snapshot', 'verify', 'inspect']) {
    test(`${command}: ${row.name} has an outcome sentence and a next step`, () => {
      const error = row.error(), view = render(error, command);
      if (ALLOWLIST.has(row.name)) return;
      assert.ok(view !== undefined && view !== null, 'a public refusal');
      assert.equal(view.reason, row.reason);
      // f22 step 6 (INVENTORY §5 #2): asserted on every row; a row that names none has no subreason, and none is shown.
      assert.equal(view.errorReason, row.errorReason, 'errorReason');
      for (const [key, value] of Object.entries(row.extra ?? {})) assert.equal(view[key], value, key);
      assert.equal(typeof view.detail, 'string');
      assert.ok(view.detail.includes(OUTCOME[command]), `the outcome sentence "${OUTCOME[command]}" in: ${view.detail}`);
      assert.equal(typeof view.nextStep, 'string');
      assert.ok(view.nextStep.trim().length > 0, 'a next step');
      // f22 step 6 (INVENTORY §5 #3): the exact step where the row names one; otherwise a specific sentence, not the default.
      assert.notEqual(view.nextStep, DEFAULT_STEP, 'a specific next step');
      assert.match(view.nextStep, /[.)]$/, 'a whole sentence');
      if (row.detail !== undefined) assert.equal(view.detail, `${row.detail} ${OUTCOME[command]}`);
      if (row.nextStep !== undefined) assert.equal(view.nextStep, row.nextStep);
      if (row.mention !== undefined) assert.ok(view.detail.includes(row.mention), `"${row.mention}" in: ${view.detail}`);
      // r19 A3: verify reads a snapshot directory; none of its next steps may name an option or command it does not have.
      if (command === 'verify') assert.doesNotMatch(view.nextStep, /--history|--accept-rollback|--config/, 'a step verify can carry out');
      assert.ok(!view.detail.includes(MESSAGE) && !view.detail.includes('/cases/'), 'no Core message text and no path in the detail');
      assert.ok(Object.isFrozen(view));
    });
  }
}

for (const [reason, recovery] of Object.entries(packedRecovery)) {
  const file = 'seg-00000001.removal-1.json';
  for (const command of ['snapshot', 'verify', 'inspect']) {
    test(`MR-90 ${command} gives the recovery for ${reason}`, () => {
      const finding = 'packed/' + file + ' names ' + (reason === 'RECORDS_AHEAD_OF_HISTORY' ? 'a later head' : 'a different head');
      const view = render(new GatewayError('STORAGE_UNAVAILABLE', false, finding, reason, file), command);
      assert.deepEqual(view, {reason: 'STORAGE_UNAVAILABLE', errorReason: reason,
        detail: `${finding}. ${OUTCOME[command]}`, nextStep: command === 'verify' ? unusableSnapshot : recovery});
    });
  }
}

test('MR-64: on verify, an unreadable anchor log (every cause) has the unusable-snapshot step; snapshot and inspect keep repair, restore or archive', () => {
  const unusable = 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.';
  for (const detail of [{reason: 'ANCHOR_LOG_UNREADABLE', cause: 'LINE_TOO_LONG', line: 2}, {reason: 'ANCHOR_LOG_UNREADABLE'}]) {
    const error = new EngineError('ANCHOR_LOG_UNREADABLE', MESSAGE, detail);
    assert.equal(render(error, 'verify').nextStep, unusable);
    for (const command of ['snapshot', 'inspect']) assert.match(render(error, command).nextStep, /^Repair or restore the log \(or archive it deliberately\)/);
  }
});

// MR-173 (f22 step 3, G1 and G4; FLIPS-02 §3 item 1): the degraded forms this test pinned as generic now have a row each: the
// code, errorReason where a subreason exists, the outcome and a next step, no Core message; verify's step names no option it lacks.
// SNAPSHOT_INVALID {HEADER_INVALID} is the GatewayError operations.ts:643 throws. Shapes no site throws (an EngineError
// SNAPSHOT_INVALID) and another aggregate keep undefined from the mapping: the command's generic form (completeRefusal) answers them.
test('the degraded refusals have a row; a shape no site throws and another aggregate keep the generic form (undefined from the mapping)', () => {
  const mapping = publicError.publicRefusalDiagnostic ?? publicError.anchorReadDiagnostic;
  const rowsNow = [
    [new GatewayError('PRIVATE_FILE_TOO_LARGE', false, 'history companion exceeds its size limit'), 'PRIVATE_FILE_TOO_LARGE', undefined],
    [new GatewayError('SNAPSHOT_INVALID', false, 'the snapshot header line is not valid', 'HEADER_INVALID'), 'SNAPSHOT_INVALID', 'HEADER_INVALID'],
    [new EngineError('ROLLBACK_DETECTED', MESSAGE, {reason: 'BEHIND_PIN'}), 'ROLLBACK_DETECTED', 'BEHIND_PIN'],
    [new EngineError('HISTORY_IDENTITY_MISMATCH', MESSAGE), 'HISTORY_IDENTITY_MISMATCH', undefined],
  ];
  for (const [error, reason, errorReason] of rowsNow) {
    const view = mapping(error, 'verify');
    assert.ok(view !== undefined, reason);
    assert.equal(view.reason, reason);
    assert.equal(view.errorReason, errorReason);
    assert.ok(view.detail.endsWith(OUTCOME.verify), view.detail);
    assert.ok(typeof view.nextStep === 'string' && view.nextStep.length > 0);
    assert.doesNotMatch(view.nextStep, /--history|--accept-rollback|--config/);
    assert.ok(!view.detail.includes(MESSAGE) && !view.detail.includes('/cases/'));
  }
  // f22 step 6 (INVENTORY §5 #4): the generic form these keep is asserted too: a closed reason, the subreason, the outcome and a
  // specific next step (completeRefusal, the ops output step's generic branch).
  for (const [error, reason, errorReason] of [[new EngineError('SNAPSHOT_INVALID', 'x', {reason: 'HEADER_INVALID'}), 'SNAPSHOT_INVALID', 'HEADER_INVALID'], [new AggregateError([workError('WORK_FILE_IO', 'EIO')], 'SOME_OTHER_AGGREGATE'), 'SOME_OTHER_AGGREGATE', undefined]]) {
    assert.equal(mapping(error, 'verify'), undefined, error.code ?? error.message);
    const generic = completeRefusal(error, {operation: 'verify'});
    assert.equal(generic.reason, reason);
    assert.equal(generic.errorReason, errorReason);
    assert.ok(generic.detail.endsWith(OUTCOME.verify), generic.detail);
    assert.ok(!generic.detail.includes(MESSAGE) && !generic.detail.includes('/cases/'));
    assert.ok(generic.nextStep.length > 0);
    assert.doesNotMatch(generic.nextStep, /--history|--accept-rollback|--config/);
  }
});

test('verify renders the semantic history manifest mismatch (M25)', () => {
  const error = new GatewayError('SNAPSHOT_MISMATCH', false, 'history.jsonl does not match its manifest line', 'HISTORY_MANIFEST_MISMATCH');
  const view = render(error, 'verify');
  assert.equal(view.reason, 'SNAPSHOT_MISMATCH');
  assert.equal(view.errorReason, 'HISTORY_MANIFEST_MISMATCH'); // f22 step 6
  assert.match(view.detail, /history changed between verification passes\. Nothing was verified\./);
  assert.equal(view.nextStep, 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.');
});

// ---------------------------------------------------------------- f21 test 27 (SPEC-F21-02 sections 7.1 to 7.3), any platform
// The platform stands in through process.platform (platform.ts reads it when the text is made, as platform.test.mjs does).
function asPlatform(platform, fn) {
  const real = process.platform;
  Object.defineProperty(process, 'platform', {value: platform});
  try { return fn(); } finally { Object.defineProperty(process, 'platform', {value: real}); }
}
const F21_TOKENS = ['ENOSPC', 'EDQUOT', 'EFBIG', 'EMFILE', 'ENFILE', 'EACCES', 'EROFS', 'EIO', 'OTHER'];
const WIN_TEMP = 'set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on';
const F21_CAUSES = {
  ENOTSUP: ["This command keeps part of its working data in a private temporary file, and removes that file's name before it writes any data. The disk that holds the temporary directory could not remove the name, so no data was written to the file.",
    'The temporary directory must be on an NTFS disk on this computer, not on a FAT or exFAT disk or a network share. Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, and run the command again.'],
  ENOSYS: ["This command keeps part of its working data in a private temporary file, and removes that file's name before it writes any data. This version of Windows cannot remove the name of a file that is open, so no data was written to the file.",
    'Run the command on Windows 10 version 1709 or later, or on Windows Server 2019 or later.'],
  EBUSY: ['This command keeps part of its working data in a private temporary file. Windows reported that file or its folder busy. The command stopped after retrying, before it wrote any data.',
    'Run the command again. If it stops the same way, an antivirus or indexing program is probably scanning the temporary directory: exclude the directory that TEMP names from that program, or set TEMP (or TMP, if TEMP is not set) to a directory it does not scan.'],
  EPERM: ['This command keeps part of its working data in a private temporary file, in a folder that only you, the system and administrators can open. Windows refused a step on that folder or that file (restricting it, confirming that it is restricted, or removing it), so the command stopped.',
    'Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, one your account fully controls, and run the command again. The command runs icacls.exe and whoami.exe from the Windows System32 folder to restrict its work folder: if Node is started with its permission model, allow child processes.'],
  // MR-220 N1: an identity a work folder cannot be restricted to has its own cause and step.
  EACCOUNT: ['This command keeps part of its working data in a private temporary file, in a folder it restricts to the account it runs as. It runs as an identity it cannot restrict a folder to (not a user account, a virtual service account, an application pool identity, LOCAL SERVICE or NETWORK SERVICE), so it stopped before it made the file.',
    'Run the command as a user account, or as a virtual service account (NT SERVICE\\<name>), an application pool identity, LOCAL SERVICE or NETWORK SERVICE.'],
  // MR-453: a temporary directory or work folder behind a junction or link (Windows did not follow it, or the parent is one).
  // MR-455: worded as likely (a link this account may not be able to follow), not proven.
  ENOFOLLOW: ['This command keeps part of its working data in a private temporary file. This folder (the temporary directory, or the folder given for that file) is reached through a junction or link that this account may not be able to follow: Windows does not let a standard user follow some junctions, such as one the same account made, and the command does not make that file through a link. So the command stopped before it made the file.',
    'Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile that is reached without a junction or a symbolic link, and run the command again. If a work folder was given, give one reached that way too.'],
};
const PHASES = ['BEFORE_TARGET', 'CREATING_TARGET', 'INCOMPLETE', 'TRAILER', 'COMPLETE'];
const phaseOutcome = {BEFORE_TARGET: 'No snapshot was created.', CREATING_TARGET: 'Creation of the snapshot directory was not confirmed.', INCOMPLETE: 'The snapshot directory was started and is not complete.', TRAILER: 'The snapshot directory may or may not be complete.', COMPLETE: 'The snapshot directory may or may not be complete.'};
const phaseRemedy = {BEFORE_TARGET: undefined, CREATING_TARGET: 'The command could not confirm that it created the snapshot directory. Retain any existing directory. Check the failing call and whether the directory was already present before deciding how to recover.', INCOMPLETE: 'The snapshot directory was started and is not complete. `verify` will refuse it. Delete it, then take the snapshot again.', TRAILER: 'The snapshot directory may or may not be complete. Run `verify` on it. If `verify` refuses it, delete it, then take the snapshot again.', COMPLETE: 'The snapshot directory may or may not be complete. Run `verify` on it. If `verify` refuses it, delete it, then take the snapshot again.'};
/** The expected view: [detail before the outcome, next step] by platform, reason and token (sections 7.1 to 7.3). */
function expected(platform, reason, token) {
  const win = platform === 'win32';
  if (reason === 'WORK_FILE_MISMATCH') return ["This command's own temporary file was changed or cut while it ran. The command stopped.", 'Make sure nothing else writes to the temporary directory, then run the command again.'];
  if (reason === 'WORK_FILE_IO') return [`This command could not read, write or close its own temporary file (${token}). The command stopped.`,
    win ? `The disk that holds the temporary directory may be failing: ${WIN_TEMP} another NTFS disk and run the command again.` : 'The disk that holds the temporary directory may be failing: set TMPDIR to a private directory on another disk and run the command again.'];
  if (win && F21_CAUSES[token]) return [`${F21_CAUSES[token][0]} Nothing was written to the case.`, F21_CAUSES[token][1]];
  return [`This command keeps part of its working data in a private temporary file. It could not make or grow that file (${token}). Nothing was written to the case.`,
    sharedStep(win, token)];
}
// MR-453 (Coordinator): the next step of each token without a cause text of its own, pinned. Free space only for ENOSPC, EDQUOT and
// EFBIG; EACCES, EIO, EROFS, EMFILE and ENFILE each have their own; anything else (OTHER, and a Windows token off Windows) the
// neutral step. Before MR-453 every one of them was the free-space step.
const NOT_INCLUDED = "If it stops the same way, report it with the command you ran: this refusal does not include the operating system's error.";
const SHARED_STEPS = {
  win: {
    SPACE: `Free space in the temporary directory, or ${WIN_TEMP} an NTFS disk with room, and run the command again.`,
    EACCES: 'This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile, and run the command again. A junction or symbolic link on the way to that folder, which this account may not be able to follow, is another possible cause.',
    EIO: `The disk that holds the temporary directory may be failing: ${WIN_TEMP} another NTFS disk and run the command again.`,
    EROFS: `The disk that holds the temporary directory is read-only: ${WIN_TEMP} a writable NTFS disk and run the command again.`,
    EMFILE: 'This process had too many files open. Run the command again. ' + NOT_INCLUDED,
    ENFILE: 'This computer had too many files open. Close programs that hold many files open, and run the command again.',
    OTHER: 'Check that the temporary directory (TEMP, or TMP if TEMP is not set) exists and that this account can create files in it, and run the command again. A junction or symbolic link on the way to it, which this account may not be able to follow, is one possible cause. ' + NOT_INCLUDED,
  },
  posix: {
    SPACE: 'Free space in the temporary directory, or set TMPDIR to a private directory on a disk with room, and run the command again.',
    EACCES: 'This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TMPDIR to a private directory of your own, and run the command again.',
    EIO: 'The disk that holds the temporary directory may be failing: set TMPDIR to a private directory on another disk and run the command again.',
    EROFS: 'The disk that holds the temporary directory is read-only: set TMPDIR to a private directory on a writable disk and run the command again.',
    EMFILE: 'This process reached its limit of open files: raise the open-file limit (ulimit -n) for the account that runs the command, and run the command again.',
    ENFILE: 'This system had too many files open: close programs that hold many files open, or raise the system-wide limit, and run the command again.',
    OTHER: "Check that the temporary directory (TMPDIR, or the system's temporary directory if it is not set) exists and that this account can create files in it, and run the command again. " + NOT_INCLUDED,
  },
};
function sharedStep(win, token) {
  const steps = win ? SHARED_STEPS.win : SHARED_STEPS.posix;
  return steps[['ENOSPC', 'EDQUOT', 'EFBIG'].includes(token) ? 'SPACE' : token] ?? steps.OTHER;
}
for (const platform of ['win32', 'linux', 'darwin']) {
  test(`f21 test 27: the next step follows the platform and the cause (${platform})`, () => asPlatform(platform, () => {
    const cases = [...F21_TOKENS.map((t) => ['WORK_SPACE_UNAVAILABLE', t]), ...Object.keys(F21_CAUSES).map((t) => ['WORK_SPACE_UNAVAILABLE', t]),
      ...F21_TOKENS.map((t) => ['WORK_FILE_IO', t]), ['WORK_FILE_MISMATCH', undefined]];
    for (const [reason, token] of cases) {
      for (const command of ['verify', 'inspect']) {
        const view = render(workError(reason, token), command);
        const [detail, nextStep] = expected(platform, reason, token);
        assert.equal(view.detail, `${detail} ${OUTCOME[command]}`, platform + ' ' + command + ' ' + reason + ' ' + token);
        assert.equal(view.nextStep, nextStep, platform + ' ' + command + ' ' + reason + ' ' + token);
        if (token !== undefined) assert.equal(view.token, token, 'the four Windows tokens pass the filter as WORK_SPACE_UNAVAILABLE');
      }
      for (const phase of PHASES) {
        const view = publicError.snapshotFailureDiagnostic(workError(reason, token), phase);
        const [detail, nextStep] = expected(platform, reason, token);
        const outcome = reason === 'WORK_FILE_IO' && phase === 'INCOMPLETE' ? 'No snapshot was created.' : phaseOutcome[phase];
        assert.equal(view.detail, `${detail} ${outcome}`, platform + ' snapshot ' + phase + ' ' + reason + ' ' + token);
        const want = phase === 'INCOMPLETE' && reason === 'WORK_FILE_IO' ? `The snapshot directory was started and is not complete. \`verify\` will refuse it. Delete the incomplete directory. ${nextStep}`
          : phaseRemedy[phase] === undefined ? nextStep : `${nextStep} ${phaseRemedy[phase]}`;
        assert.equal(view.nextStep, want, platform + ' snapshot ' + phase + ' ' + reason + ' ' + token);
      }
    }
    // An unknown token still becomes OTHER; a Windows token under another reason is OTHER too (Core never sets it there).
    assert.equal(render(workError('WORK_SPACE_UNAVAILABLE', 'EXDEV'), 'verify').token, 'OTHER');
    assert.equal(render(workError('WORK_FILE_IO', 'EPERM'), 'verify').token, 'OTHER');
    if (platform !== 'win32') for (const token of Object.keys(F21_CAUSES)) {
      const view = render(workError('WORK_SPACE_UNAVAILABLE', token), 'inspect');
      assert.ok(!/TEMP|NTFS|Windows|icacls/.test(view.detail + view.nextStep), 'off Windows a Windows token gets the general text: ' + view.nextStep);
    }
  }));
}

// MR-453 (forcing, any host): ENOFOLLOW has its own text and step on Windows, and no "free space" advice; a full disk keeps it.
test('MR-453: each work-space token has its own next step; only ENOSPC, EDQUOT and EFBIG say free space (Windows and elsewhere)', () => {
  for (const platform of ['win32', 'linux', 'darwin']) asPlatform(platform, () => {
    for (const command of ['verify', 'inspect']) {
      const step = (token) => render(workError('WORK_SPACE_UNAVAILABLE', token), command).nextStep;
      const steps = {EACCES: step('EACCES'), OTHER: step('OTHER'), ENOSPC: step('ENOSPC'), ...(platform === 'win32' ? {ENOFOLLOW: step('ENOFOLLOW')} : {})};
      assert.equal(new Set(Object.values(steps)).size, Object.keys(steps).length, platform + ' ' + command + ': each token its own step ' + JSON.stringify(steps));
      for (const token of ['EACCES', 'OTHER', 'ENOFOLLOW', 'EIO', 'EROFS', 'EMFILE', 'ENFILE']) {
        if (token === 'ENOFOLLOW' && platform !== 'win32') continue;
        assert.doesNotMatch(step(token), /[Ff]ree space|with room/, platform + ' ' + command + ' ' + token + ': no free-space step');
      }
      for (const token of ['ENOSPC', 'EDQUOT', 'EFBIG']) assert.match(step(token), /^Free space in the temporary directory/, platform + ' ' + command + ' ' + token + ': a space token keeps it');
      assert.match(step('EACCES'), /permissions of the temporary directory/, platform + ' ' + command + ': EACCES checks permissions');
      assert.match(step('OTHER'), /exists and that this account can create files in it/, platform + ' ' + command + ': OTHER is neutral');
    }
  });
});

// MR-455 (Astra's HIGH at 45709ee4): an UNKNOWN or a denial with no link seen stays OTHER or EACCES; on Windows their next step
// names a link the account may not be able to follow as one possible cause. Off Windows the steps are unchanged (no link named).
test('MR-455: on Windows the EACCES and OTHER steps name a link as one possible cause; off Windows they do not', () => {
  for (const platform of ['win32', 'linux', 'darwin']) asPlatform(platform, () => {
    for (const command of ['verify', 'inspect']) {
      for (const token of ['EACCES', 'OTHER']) {
        const step = render(workError('WORK_SPACE_UNAVAILABLE', token), command).nextStep;
        if (platform === 'win32') assert.match(step, /A junction or symbolic link on the way to (that folder|it), which this account may not be able to follow, is (another|one) possible cause\./, platform + ' ' + command + ' ' + token);
        else assert.doesNotMatch(step, /junction|symbolic link/, platform + ' ' + command + ' ' + token + ': POSIX unchanged');
      }
      assert.doesNotMatch(render(workError('WORK_SPACE_UNAVAILABLE', 'ENOSPC'), command).nextStep, /junction/, platform + ' ' + command + ': ENOSPC names no link');
    }
  });
});

test('MR-453: ENOFOLLOW names the junction or link and gives no free-space step; ENOSPC keeps the free-space step', () => asPlatform('win32', () => {
  for (const command of ['verify', 'inspect']) {
    const link = render(workError('WORK_SPACE_UNAVAILABLE', 'ENOFOLLOW'), command);
    assert.equal(link.token, 'ENOFOLLOW', command + ': the token passes the filter');
    assert.match(link.detail, /reached through a junction or link that this account may not be able to follow/, command + ': MR-455: worded as likely');
    assert.match(link.detail, /Windows does not let a standard user follow some junctions/, command);
    assert.match(link.nextStep, /reached without a junction or a symbolic link/, command);
    assert.doesNotMatch(link.nextStep, /[Ff]ree space|with room/, command + ': no free-space step for a link');
    const full = render(workError('WORK_SPACE_UNAVAILABLE', 'ENOSPC'), command);
    assert.match(full.nextStep, /^Free space in the temporary directory/, command + ': contrast: a full disk keeps the free-space step');
    assert.doesNotMatch(full.detail + full.nextStep, /junction/, command);
  }
}));

// MR-220 L4: a removal on the work-file path that Windows denies for the whole retry (the body's name, the run folder, after
// the create) is the EPERM refusal; its text must be true for that case too: no "before it made the file", and a step that fits.
test('f21 MR-220 L4: a removal denied after the create gets an EPERM text that is true for it', async () => {
  const {removeWithRetrySync} = await import('@ramex-labs/irontrellis/platform');
  let denied;
  try { removeWithRetrySync(() => { throw Object.assign(new Error('denied'), {code: 'EPERM'}); }, {platform: 'win32', sleep: () => {}}); } catch (error) { denied = error; }
  assert.equal(denied?.detail?.token, 'EPERM', 'guard: a lasting denial is the EPERM refusal');
  asPlatform('win32', () => {
    for (const command of ['verify', 'inspect']) {
      const view = render(denied, command);
      assert.equal(view.detail, 'This command keeps part of its working data in a private temporary file, in a folder that only you, the system and administrators can open. Windows refused a step on that folder or that file (restricting it, confirming that it is restricted, or removing it), so the command stopped. Nothing was written to the case. ' + OUTCOME[command], command + ': ' + view.detail);
      assert.doesNotMatch(view.detail, /before it made the file/, 'not true after the create');
      assert.match(view.detail, /removing it/, 'the removal is named');
      assert.equal(view.nextStep, 'Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, one your account fully controls, and run the command again. The command runs icacls.exe and whoami.exe from the Windows System32 folder to restrict its work folder: if Node is started with its permission model, allow child processes.');
    }
  });
});

// MR-220 N1: an identity a work folder cannot be restricted to (a group such as S-1-5-113, SYSTEM) is its own refusal on Windows:
// token EACCOUNT, a detail that says why, the effect sentence, and a step that can help (not "move TEMP").
test('f21 MR-220 N1: EACCOUNT has its own text and next step on Windows', () => asPlatform('win32', () => {
  for (const command of ['verify', 'inspect']) {
    const view = render(workError('WORK_SPACE_UNAVAILABLE', 'EACCOUNT'), command);
    assert.equal(view.token, 'EACCOUNT', command + ': the token passes');
    assert.equal(view.detail, 'This command keeps part of its working data in a private temporary file, in a folder it restricts to the account it runs as. It runs as an identity it cannot restrict a folder to (not a user account, a virtual service account, an application pool identity, LOCAL SERVICE or NETWORK SERVICE), so it stopped before it made the file. Nothing was written to the case. ' + OUTCOME[command], command);
    assert.equal(view.nextStep, 'Run the command as a user account, or as a virtual service account (NT SERVICE\\<name>), an application pool identity, LOCAL SERVICE or NETWORK SERVICE.');
    assert.doesNotMatch(view.nextStep, /TEMP/, 'moving TEMP would not help');
  }
}));

test('a padded line: snapshot and inspect say to keep the history and compare, not to put a snapshot in its place', () => {
  for (const command of ['snapshot', 'inspect']) for (const detail of [{position: 3, reason: 'LINE_TOO_LONG'}, {reason: 'LINE_TOO_LONG'}]) {
    const {nextStep} = render(new EngineError('INVALID_HISTORY', 'LINE_TOO_LONG', detail), command);
    assert.match(nextStep, /keep the history unchanged: it can hold events that no snapshot has\. Compare it/);
    assert.doesNotMatch(nextStep, /^Restore|Restore the history/);
  }
});

test('a disk error: the step stops the writers first and lets only one copy of the case go on', () => {
  const {nextStep} = completeRefusal(Object.assign(new Error('EIO: i/o error, read'), {code: 'EIO', errno: -5, syscall: 'read'}), {operation: 'status'});
  assert.match(nextStep, /^Stop programs using this case\. Preserve the original .* outcome of the last command before deciding whether to retry\. Resume in one place only\.$/);
});
