// FIX-PUBLIC-REFUSALS-01 (MEM52 rulings 10b, MR-34 item 6): the built snapshot, verify and inspect commands, driven through the
// product's own work-file fault seam (held facts' storeOptions.fault; MEM52 w5 m26-command-hooks.mjs), print SPEC §10's public
// refusal (MEM-060 to MEM-063) with an outcome and a next step. Cases: the AT-M26 fault table x the three commands (a late close
// fault included: Core's ENTITY_CLOSE_FAILED group is READ_UNAVAILABLE {WORK_FILE_IO}), the wrong history id (M23), an empty
// history, the history rewritten after the record copy (M25; Linux, as w5 ran it), and r17's anchor-log refusals (a signed wrong
// root, a signed head past the end, a line that is not JSON, a line with no head, an unfinished last line, an overlong line).
// The exact stderr JSON is pinned. At 9c212f46 (and Q) these printed a bare code or Core's internal text: this test fails there.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {chmodSync, closeSync, cpSync, createReadStream, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, lstatSync, realpathSync, unlinkSync, writeFileSync, writeSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import {join} from 'node:path';
import {before, test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {updateManifest} from './support/snapshot-manifest.mjs';
import {tracked} from './support/tmp.mjs';

const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const hook = new URL('./support/public-refusal-hooks.mjs', import.meta.url).href;
const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'public-refusals-'))));
chmodSync(root, 0o700);
const work = join(root, 'tmp');
const OUTCOME = {snapshot: 'No snapshot was created.', verify: 'Nothing was verified.', inspect: 'Nothing was reported.'};
const INCOMPLETE = 'The snapshot directory was started and is not complete. `verify` will refuse it. Delete it, then take the snapshot again.';

function run(args, env = {}, preload) {
  // f21: on Windows the work file lives under TEMP (then TMP); TMPDIR is not read there.
  const childEnv = {...process.env, TMPDIR: work, ...(process.platform === 'win32' ? {TEMP: work, TMP: work} : {}), ...env};
  delete childEnv.NODE_TEST_CONTEXT;
  const result = spawnSync(process.execPath, [...(preload ? ['--import', preload] : []), cli, ...args], {encoding: 'utf8', env: childEnv, timeout: 120000});
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}
function refused(result) {
  assert.equal(result.status, 2, result.stderr);
  assert.equal(result.stdout, '');
  return JSON.parse(result.stderr);
}
// f21 (SPEC-F21-02 section 7.2): the Windows next steps name TEMP; Linux and macOS keep TMPDIR, byte for byte.
const WIN = process.platform === 'win32';
const space = (token, outcome) => ({status: 'REFUSED', reason: 'READ_UNAVAILABLE', errorReason: 'WORK_SPACE_UNAVAILABLE', token,
  detail: `This command keeps part of its working data in a private temporary file. It could not make or grow that file (${token}). Nothing was written to the case. ${outcome}`,
  nextStep: spaceStep(token)});
// MR-453 (Coordinator): each token's own next step (pinned also in public-refusals-table.test.mjs). Free space only for ENOSPC,
// EDQUOT and EFBIG; before MR-453 every token here had the free-space step.
function spaceStep(token) {
  const NOT_INCLUDED = "If it stops the same way, report it with the command you ran: this refusal does not include the operating system's error.";
  const WIN_TEMP = 'set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on';
  const steps = WIN ? {
    SPACE: `Free space in the temporary directory, or ${WIN_TEMP} an NTFS disk with room, and run the command again.`,
    EACCES: 'This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile, and run the command again. A junction or symbolic link on the way to that folder, which this account may not be able to follow, is another possible cause.',
    EIO: `The disk that holds the temporary directory may be failing: ${WIN_TEMP} another NTFS disk and run the command again.`,
    EROFS: `The disk that holds the temporary directory is read-only: ${WIN_TEMP} a writable NTFS disk and run the command again.`,
    EMFILE: 'This process had too many files open. Run the command again. ' + NOT_INCLUDED,
    ENFILE: 'This computer had too many files open. Close programs that hold many files open, and run the command again.',
    OTHER: 'Check that the temporary directory (TEMP, or TMP if TEMP is not set) exists and that this account can create files in it, and run the command again. A junction or symbolic link on the way to it, which this account may not be able to follow, is one possible cause. ' + NOT_INCLUDED,
  } : {
    SPACE: 'Free space in the temporary directory, or set TMPDIR to a private directory on a disk with room, and run the command again.',
    EACCES: 'This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TMPDIR to a private directory of your own, and run the command again.',
    EIO: 'The disk that holds the temporary directory may be failing: set TMPDIR to a private directory on another disk and run the command again.',
    EROFS: 'The disk that holds the temporary directory is read-only: set TMPDIR to a private directory on a writable disk and run the command again.',
    EMFILE: 'This process reached its limit of open files: raise the open-file limit (ulimit -n) for the account that runs the command, and run the command again.',
    ENFILE: 'This system had too many files open: close programs that hold many files open, or raise the system-wide limit, and run the command again.',
    OTHER: "Check that the temporary directory (TMPDIR, or the system's temporary directory if it is not set) exists and that this account can create files in it, and run the command again. " + NOT_INCLUDED,
  };
  return steps[['ENOSPC', 'EDQUOT', 'EFBIG'].includes(token) ? 'SPACE' : token] ?? steps.OTHER;
}
const io = (token, outcome, incomplete = false) => ({status: 'REFUSED', reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_IO', token,
  detail: `This command could not read, write or close its own temporary file (${token}). The command stopped. ${outcome}`,
  nextStep: (incomplete ? 'The snapshot directory was started and is not complete. `verify` will refuse it. Delete the incomplete directory. ' : '') +
    (WIN ? 'The disk that holds the temporary directory may be failing: set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on another NTFS disk and run the command again.'
      : 'The disk that holds the temporary directory may be failing: set TMPDIR to a private directory on another disk and run the command again.')});
const mismatch = (outcome) => ({status: 'REFUSED', reason: 'READ_UNAVAILABLE', errorReason: 'WORK_FILE_MISMATCH',
  detail: `This command's own temporary file was changed or cut while it ran. The command stopped. ${outcome}`,
  nextStep: 'Make sure nothing else writes to the temporary directory, then run the command again.'});

let demo, source, baseline;
before(async () => {
  mkdirSync(work, {mode: 0o700});
  const {createDemoCase} = await import('../dist/demo.js');
  demo = await createDemoCase(join(root, 'demo'));
  demo.owner.close?.();
  const config = JSON.parse(readFileSync(demo.configFile, 'utf8'));
  source = ['--history', config.historyFile, '--storage', config.storage];
  baseline = join(root, 'baseline');
  const made = run(['snapshot', ...source, '--directory', baseline]);
  assert.equal(made.status, 0, made.stderr);
});

// The AT-M26 fault table (SPEC §3.6). "proc" (a write through /proc/self/fd) is Linux-only and adds nothing the flip case does not.
const FAULTS = [
  ['create-EACCES', (o) => space('EACCES', o)], ['create-EROFS', (o) => space('EROFS', o)], ['create-EMFILE', (o) => space('EMFILE', o)],
  ['unlink-EACCES', (o) => space('EACCES', o)], ['write-ENOSPC', (o) => space('ENOSPC', o)], ['write-EDQUOT', (o) => space('EDQUOT', o)],
  ['write-EFBIG', (o) => space('EFBIG', o)], ['write-EIO', (o) => io('EIO', o)], ['read-EIO', (o) => io('EIO', o)],
  ['close-EIO', (o, command) => io('EIO', o, command === 'snapshot')],
  ['read-short', (o) => mismatch(o)], ['read-cut', (o) => mismatch(o)], ['read-flip', (o) => mismatch(o)],
];
for (const [fault, expected] of FAULTS) {
  for (const command of ['snapshot', 'verify', 'inspect']) {
    test(`${command} under the work-file fault ${fault} prints SPEC §10's refusal with an outcome and a next step`, () => {
      const target = join(root, `${command}-${fault}`), mark = target + '.armed';
      const args = command === 'verify' ? ['--directory', baseline] : command === 'snapshot' ? [...source, '--directory', target] : source;
      const result = run([command, ...args], {PUBLIC_REFUSAL_FAULT: fault, PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_TARGET: command === 'snapshot' ? target : ''}, hook);
      assert.ok(existsSync(mark), 'the fault fired');
      assert.deepEqual(refused(result), expected(OUTCOME[command], command));
      if (command === 'snapshot' && fault === 'close-EIO') {
        assert.doesNotMatch(readFileSync(join(target, 'snapshot.jsonl'), 'utf8'), /"sha256OfLines"/);
        assert.equal(refused(run(['verify', '--directory', target])).reason, 'SNAPSHOT_INVALID');
      }
    });
  }
}

test('the wrong history id (M23): snapshot and inspect name both ids, the outcome and the next step', () => {
  const config = JSON.parse(readFileSync(demo.configFile, 'utf8')), wrong = '0x' + 'ab'.repeat(32), file = join(root, 'wrong-id.json');
  writeFileSync(file, JSON.stringify({...config, historyId: wrong}), {mode: 0o600});
  for (const command of ['snapshot', 'inspect']) {
    const view = refused(run([command, ...source, '--config', file, ...(command === 'snapshot' ? ['--directory', join(root, 'wrong-' + command)] : [])]));
    assert.deepEqual(view, {status: 'REFUSED', reason: 'HISTORY_IDENTITY_MISMATCH', expected: wrong, observed: config.historyId,
      detail: `The history file is not the history this command was told to expect: its first line hashes to ${config.historyId}, not ${wrong}. ${OUTCOME[command]}`,
      nextStep: 'Check that --history names the history this gateway serves, and that historyId in the configuration is its id (irontrellis init printed it). Then run the command again.'});
  }
});

test('verify takes no configured history id (MR-39): a snapshot whose gateway.json names another id still verifies, so the wrong-id refusal is snapshot and inspect only', () => {
  const directory = join(root, 'wrong-id-snapshot'), wrong = '0x' + 'ab'.repeat(32);
  const made = run(['snapshot', '--config', demo.configFile, '--directory', directory]);
  assert.equal(made.status, 0, made.stderr);
  const config = JSON.parse(readFileSync(join(directory, 'gateway.json'), 'utf8'));
  assert.notEqual(config.historyId, wrong);
  writeFileSync(join(directory, 'gateway.json'), JSON.stringify({...config, historyId: wrong}));
  updateManifest(directory, undefined, ['gateway.json']);
  const result = run(['verify', '--directory', directory]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  const view = JSON.parse(result.stdout);
  assert.equal(view.status, 'PRIVATE_SNAPSHOT_VERIFIED');
  assert.equal(view.configuration, true);
});

test('an empty history: snapshot and inspect say so, with the outcome and the next step', () => {
  const dir = join(root, 'empty'), records = join(dir, 'records');
  mkdirSync(records, {recursive: true, mode: 0o700});
  writeFileSync(join(dir, 'history.jsonl'), '', {mode: 0o600});
  for (const command of ['snapshot', 'inspect']) {
    const view = refused(run([command, '--history', join(dir, 'history.jsonl'), '--storage', records, ...(command === 'snapshot' ? ['--directory', join(root, 'empty-' + command)] : [])]));
    assert.deepEqual(view, {status: 'REFUSED', reason: 'HISTORY_EMPTY', detail: `The history file has no events. ${OUTCOME[command]}`,
      nextStep: 'Check that --history names the history this gateway serves. If it was emptied, restore it from your last snapshot or backup.'});
  }
});

// MR-121: cpSync makes the copied directories with the process umask, and the commands refuse a directory that is not owner-only,
// so every copied case directory is made 0700 again (a pre-run runs with umask 022).
function privateCopy(from, to) {
  cpSync(from, to, {recursive: true});
  const walk = (d) => { chmodSync(d, 0o700); for (const e of readdirSync(d, {withFileTypes: true})) if (e.isDirectory()) walk(join(d, e.name)); };
  walk(to);
}
const unusable = 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.';
const verifyPinned = 'Keep the snapshot and its pin as evidence. Check that the live case contains the pinned head and agrees with independent anchor or witness evidence. Take a new snapshot of that verified case and verify it.';
const restoreHistory = 'Stop writers and preserve the history and pin. Restore a verified copy that contains the pinned head. Compare it with independent anchor or witness evidence before restarting.';
const restorePin = 'Stop writers and preserve the history and pin. Restore the matching history and pin from a verified backup. Compare the restored head with independent anchor or witness evidence before restarting.';
const corpusPin = new URL('./fixtures/public-refusals/pin-613.json', import.meta.url);

for (const command of ['snapshot', 'inspect', 'verify']) {
  for (const defect of ['empty pinned history', 'malformed pin']) {
    test(`${command} reports the ${defect} (M20/M23/M31)`, () => {
      const dir = join(root, command + '-' + defect), target = dir + '-target';
      privateCopy(baseline, dir);
      const history = join(dir, 'history.jsonl'), pin = history + '.head';
      if (defect === 'empty pinned history') {
        writeFileSync(history, '');
        writeFileSync(pin, readFileSync(corpusPin));
      } else {
        writeFileSync(pin, '{');
      }
      updateManifest(dir, undefined, ['history.jsonl', 'history.jsonl.head']);
      const args = command === 'verify' ? ['--directory', dir] : ['--history', history, '--storage', join(dir, 'records')];
      if (command === 'snapshot') args.push('--directory', target);
      const view = refused(run([command, ...args]));
      const expected = defect === 'empty pinned history'
        ? {errorReason: 'BEHIND_PIN', pinnedPosition: 613,
           detail: `The history is empty and does not contain its pinned head at position 613. Events were removed or an older copy was restored. ${OUTCOME[command]}`,
           nextStep: command === 'verify' ? verifyPinned : restoreHistory}
        : {errorReason: 'PIN_MALFORMED', detail: `The pinned head file is malformed. A rollback cannot be ruled out. ${OUTCOME[command]}`,
           nextStep: command === 'verify' ? unusable : restorePin};
      assert.deepEqual(view, {status: 'REFUSED', reason: 'ROLLBACK_DETECTED', ...expected});
      assert.equal(existsSync(target), false);
    });
  }
}

const rewriteHook = new URL('./support/rewrite-fault-hook.mjs', import.meta.url).href;
// MR-129: route A (private ancestry) refuses PRIVATE_FILE_INVALID for any ancestor that is group- or other-writable or sticky,
// such as /tmp when the suite guard puts TMPDIR under it. So route A's case runs under a private base: the suite's root when
// all its ancestors are private, else a fresh owner-only folder in the home directory (removed after). With neither, the
// case asserts that exact refusal, naming the first such ancestor.
function firstNonPrivateAncestor(path) {
  const parts = path.split('/').filter(Boolean), me = process.getuid?.();
  for (let i = 0; i <= parts.length; i++) {
    const p = '/' + parts.slice(0, i).join('/'), s = lstatSync(p);
    if (!s.isDirectory() || s.isSymbolicLink() || !(s.uid === 0 || me === undefined || s.uid === me) || (s.mode & 0o022) !== 0 || (s.mode & 0o1000) !== 0) return p;
  }
  return undefined;
}
function privateBase(t, route) {
  // f21 (SPEC-F21-02 section 6 change 2): on Windows the walk checks no modes or owners ("windows-ancestry"), so the suite's
  // root serves; before f21 this branch expected the refusal that the lone-separator ancestor produced (probe P1).
  if (route !== 'A' || process.platform === 'win32' || firstNonPrivateAncestor(root) === undefined) return root;
  const home = realpathSync(homedir());
  if (firstNonPrivateAncestor(home) !== undefined) return undefined;
  const base = mkdtempSync(join(home, '.irontrellis-m25-'));
  chmodSync(base, 0o700);
  t.after(() => rmSync(base, {recursive: true, force: true}));
  return base;
}
for (const route of process.platform === 'linux' ? ['native', 'A'] : ['A']) {
  test(`verify reports the between-pass history rewrite (M25, ${route})`, (t) => {
    const base = privateBase(t, route);
    if (base === undefined) {
      const dir = join(root, 'verify-rewrite-' + route), bad = firstNonPrivateAncestor(root);
      privateCopy(baseline, dir);
      const view = refused(run(['verify', '--directory', dir], {MEM52_FAULT: 'verify-rewrite', MEM52_ROUTE: route, MEM52_TARGET: dir,
        MEM52_HISTORY: join(dir, 'history.jsonl'), MEM52_MARK: dir + '.armed'}, rewriteHook));
      t.diagnostic(`M25_REWRITE_VIEW ${route} no private base; ${JSON.stringify(view)}`);
      assert.deepEqual(view, {status: 'REFUSED', reason: 'PRIVATE_FILE_INVALID', detail: `${bad} is not a private ancestor (a link, or writable by group or others, or sticky, or owned by another user). Make it owner-only and not group- or other-writable, or use a location under a private directory`});
      return;
    }
    const dir = join(base, 'verify-rewrite-' + route), mark = dir + '.armed';
    privateCopy(baseline, dir);
    const view = refused(run(['verify', '--directory', dir], {
      MEM52_FAULT: 'verify-rewrite', MEM52_ROUTE: route, MEM52_TARGET: dir,
      MEM52_HISTORY: join(dir, 'history.jsonl'), MEM52_MARK: mark,
    }, rewriteHook));
    // MR-129: the refusal first, so a run where the hook never fired names the refusal verify gave instead; then the mark.
    t.diagnostic(`M25_REWRITE_VIEW ${route} ${JSON.stringify(view)} mark=${existsSync(mark) ? readFileSync(mark, 'utf8') : 'absent'}`);
    // f22 step 6 (b, the render's ops verify row for operations.ts:627): the subreason is named, as on every other verify row.
    assert.deepEqual(view, {status: 'REFUSED', reason: 'SNAPSHOT_MISMATCH', errorReason: 'HISTORY_MANIFEST_MISMATCH',
      detail: 'history.jsonl does not match its manifest line. The history changed between verification passes. Nothing was verified.',
      nextStep: unusable});
    assert.equal(readFileSync(mark, 'utf8'), 'semantic');
  });
}

// The fixture rewrites the history synchronously after S9 and before S10. The final pass compares the
// digest before confirmFile or the facts owner checks metadata. MR-100, SPEC §7 S10 and MEM-032.
test('S10 reports the post-copy history rewrite and the incomplete target through the CLI (M25)', (t) => {
  const config = JSON.parse(readFileSync(demo.configFile, 'utf8')), mark = join(root, 'post-copy.armed');
  const result = run(['snapshot', '--config', demo.configFile, '--directory', join(root, 'post-copy')], {PUBLIC_REFUSAL_FAULT: 'post-copy', PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_HISTORY: config.historyFile}, hook);
  assert.ok(existsSync(mark), 'the rewrite ran');
  const view = refused(result);
  t.diagnostic(`M25_OUTCOME ${view.reason} ${process.platform}`);
  assert.deepEqual(view, {
    status: 'REFUSED',
    reason: 'HISTORY_CHANGED_DURING_SNAPSHOT',
    // P10b (MR-110): the public text, with the outcome, and the incomplete-snapshot step after the operator's next step.
    detail: 'The history, or a file beside it, changed while it was being copied into the snapshot, so no snapshot was kept. The command stopped. The snapshot directory was started and is not complete.',
    nextStep: 'Make sure no gateway, restore, copy, backup or sync tool is writing to the history or the files beside it, then run snapshot again. ' + INCOMPLETE,
  });
});

// P13 (MR-117): verify of a snapshot with packed records reads each item's record through the held facts (snapshot2.ts readPackedItemView).
// The hook returns a copy of the issued batch, which the facts owner did not issue, so verify refuses SNAPSHOT_INVALID {EVIDENCE_INVALID}
// "record-read batch does not match the verified history". Without the mapping the CLI printed that internal text with no next step.
test('verify of a packed snapshot whose record-read batch is not the verified history says what happened and what to do (P13, MR-117)', async () => {
  const {createGateway} = await import('../dist/gateway.js');
  const {packCase} = await import('../dist/operations.js');
  const {createDemoCase} = await import('../dist/demo.js');
  const packed = await createDemoCase(join(root, 'packed-case'));
  const gateway = await createGateway({...packed.config, local: packed.local});
  assert.equal((await gateway.run('create_incident_ticket', {title: 'Investigate incident 42'})).status, 'RESPONSE_RETAINED');
  await gateway.close();
  assert.equal((await packCase(packed.configFile)).committed.length, 1);
  packed.owner.close?.();
  const directory = join(root, 'packed-snapshot'), mark = directory + '.armed';
  const made = run(['snapshot', '--config', packed.configFile, '--directory', directory]);
  assert.equal(made.status, 0, made.stderr);
  assert.equal(JSON.parse(made.stdout).packedFiles, 2);
  assert.equal(run(['verify', '--directory', directory]).status, 0, 'the untouched snapshot verifies');
  const view = refused(run(['verify', '--directory', directory], {PUBLIC_REFUSAL_FAULT: 'record-batch', PUBLIC_REFUSAL_MARK: mark}, hook));
  assert.ok(existsSync(mark), 'the batch was replaced');
  assert.deepEqual(view, {
    status: 'REFUSED',
    reason: 'SNAPSHOT_INVALID',
    errorReason: 'EVIDENCE_INVALID',
    detail: 'The records read from this snapshot do not match its verified history, so the snapshot cannot be used. Nothing was verified.',
    nextStep: 'Keep this snapshot as evidence, make a new snapshot from the original history, and verify that.',
  });
});

test("r17's anchor-log refusals: the code, Core's subreason and positions, the outcome and a next step that never hides a rollback", async () => {
  const histories = await import('../../core/test/helpers/format2-histories.mjs');
  const core = await import('../../core/src/index.ts');
  const signer = await import('../../core/src/signer.ts');
  const dir = join(root, 'rich');
  mkdirSync(dir, {mode: 0o700});
  const {config, events} = await histories.richHistory(dir);
  const history = config.historyFile, log = history + '.anchors', kept = readFileSync(log, 'utf8');
  const records = join(dir, 'records-empty');
  mkdirSync(records, {mode: 0o700});
  assert.equal(run(['inspect', '--history', history, '--storage', records]).status, 0, 'the untouched case is readable');
  const state = core.replay(events).state;
  const owner = signer.loadOwnerKeyFile(signer.ownerKeyPathFor(history));
  const retired = signer.loadOwnerKeyFile(signer.ownerKeyPathFor(history).replace('.owner-key.json', '.owner-key.owner_1.retired.json'));
  const at = 10, earlier = {hash: state.eventHistoryHashes[at], position: at, canonicalTime: events[at].timestamp};
  const wrongRoot = {attestation: signer.attestHeadSync(retired, state.genesis.domain, earlier, 'sha256', {stateRoot: '0x' + '88'.repeat(32), projectionHead: core.projectionHeadAt(state, at)}), receivedAt: 1};
  const end = state.head.position, past = {hash: '0x' + '99'.repeat(32), position: end + 1, canonicalTime: state.head.canonicalTime + 1};
  const pastEnd = {attestation: signer.attestHeadSync(owner, state.genesis.domain, past, 'sha256'), receivedAt: 2};
  const unreadable = (outcome) => ({status: 'REFUSED', reason: 'ANCHOR_LOG_UNREADABLE', errorReason: 'ANCHOR_LOG_UNREADABLE',
    detail: `The anchor log beside the history exists but cannot be read (a line that is not valid JSON or not an anchor entry, or an unfinished last line), so a rollback cannot be ruled out. ${outcome}`,
    nextStep: 'Repair or restore the log (or archive it deliberately), then run the command again. Every command refuses this history until the log reads.'});
  const cases = [
    ['a signed wrong root', kept + JSON.stringify(wrongRoot) + '\n', (outcome) => ({status: 'REFUSED', reason: 'ATTESTED_STATE_ROOT_MISMATCH', errorReason: 'ANCHOR_LOG', position: at,
      detail: `The anchor log beside the history holds a valid owner signature over a state or projection head that this history does not have at position ${at}: the owner key signed a state this history does not have. ${outcome}`,
      nextStep: 'Keep the anchor log and this history as evidence and do not edit either. Stop writers, compare the history with a verified copy and with your anchor and witness evidence, and handle it as a compromised owner key (the incident playbook in docs/OPERATOR.md).'})],
    ['a signed head past the end', kept + JSON.stringify(pastEnd) + '\n', (outcome) => ({status: 'REFUSED', reason: 'ROLLBACK_DETECTED', errorReason: 'ANCHOR_LOG_ROLLBACK', anchoredPosition: end + 1, headPosition: end,
      detail: `The anchor log beside the history holds an owner-signed head at position ${end + 1}, and this history ends at position ${end}: events the owner vouched for were removed or replaced, or an older copy was restored. ${outcome}`,
      nextStep: 'Stop writers and restore the latest copy of the history, the one that contains this head. Never delete or edit the anchor log to make this refusal go away: that would hide the rollback. To accept this copy as it is instead, the owner runs irontrellis verify --accept-rollback, then archives the anchor log deliberately.'})],
    ['a line that is not JSON', kept + '{not json\n', unreadable],
    ['a line with no head', kept + '{"receivedAt":1}\n', unreadable],
    ['an unfinished last line', kept + kept.split('\n')[0], unreadable],
    ['a line over 65,536 bytes', kept + JSON.stringify({pad: 'x'.repeat(65540)}) + '\n', (outcome) => ({status: 'REFUSED', reason: 'ANCHOR_LOG_UNREADABLE', errorReason: 'ANCHOR_LOG_UNREADABLE', cause: 'LINE_TOO_LONG', line: kept.split('\n').filter(Boolean).length + 1,
      detail: `Anchor log line ${kept.split('\n').filter(Boolean).length + 1} is longer than 65,536 bytes. A rollback cannot be ruled out. ${outcome}`,
      nextStep: 'Repair or restore the log (or archive it deliberately), then run the command again.'})],
  ];
  try {
    for (const [name, text, expected] of cases) {
      writeFileSync(log, text);
      for (const command of ['snapshot', 'inspect']) {
        const view = refused(run([command, '--history', history, '--storage', records, ...(command === 'snapshot' ? ['--directory', join(root, `anchors-${command}-${cases.findIndex((c) => c[0] === name)}`)] : [])]));
        assert.deepEqual(view, expected(OUTCOME[command]), `${command}: ${name}`);
      }
    }
  } finally { writeFileSync(log, kept); }
});


const capSeeds = new URL('../../../conformance/history-corpus/corpus/irontrellis-1.0.0-rc.2/', import.meta.url);
test('MR-90 empty unpinned history is judged against its anchor log', async t => {
  const dir = join(root, 'empty-anchor'), records = join(dir, 'records'), base = join(dir, 'base');
  mkdirSync(records, {recursive: true, mode: 0o700});
  const seed = readFileSync(new URL('mig-v1/source.jsonl', capSeeds));
  const source = join(dir, 'history.jsonl');
  writeFileSync(source, seed.subarray(0, seed.indexOf(10) + 1), {mode: 0o600});
  const made = run(['snapshot', '--history', source, '--storage', records, '--directory', base]);
  assert.equal(made.status, 0, made.stderr);
  const signed = readFileSync(new URL('../../core/test/fixtures/mem52/writers/owner-runtime/history.jsonl.anchors', import.meta.url));
  const position = JSON.parse(signed).attestation.head.position;
  for (const [kind, log] of [['signed', signed], ['unreadable', '{\n'], ['absent', undefined]]) {
    const snapshot = join(dir, kind), history = join(snapshot, 'history.jsonl');
    cpSync(base, snapshot, {recursive: true});
    chmodSync(join(snapshot, 'records'), 0o700);
    chmodSync(snapshot, 0o700);
    writeFileSync(history, '');
    assert.equal(existsSync(history + '.head'), false);
    const changed = ['history.jsonl'];
    if (log !== undefined) {
      writeFileSync(history + '.anchors', log, {mode: 0o600});
      changed.push('history.jsonl.anchors');
    }
    updateManifest(snapshot, undefined, changed);
    for (const command of ['snapshot', 'inspect', 'verify']) {
      await t.test(`${command} with ${kind} log`, () => {
        const target = join(dir, kind + '-target');
        const args = command === 'verify' ? ['--directory', snapshot] : ['--history', history, '--storage', join(snapshot, 'records')];
        if (command === 'snapshot') args.push('--directory', target);
        const view = refused(run([command, ...args]));
        if (kind === 'signed') {
          assert.equal(view.reason, 'ROLLBACK_DETECTED');
          assert.equal(view.errorReason, 'ANCHOR_LOG_ROLLBACK');
          assert.equal(view.anchoredPosition, position);
          assert.equal(Object.hasOwn(view, 'headPosition'), false);
          assert.match(view.detail, /this history is empty/);
          if (command !== 'verify') assert.match(view.nextStep, /restore the latest copy of the history/);
        } else if (kind === 'unreadable') {
          assert.equal(view.reason, 'ANCHOR_LOG_UNREADABLE');
          assert.equal(view.errorReason, 'ANCHOR_LOG_UNREADABLE');
          assert.match(view.detail, /rollback cannot be ruled out/);
          if (command !== 'verify') assert.match(view.nextStep, /Repair or restore the log/);
        } else {
          assert.equal(view.reason, 'HISTORY_EMPTY');
          assert.equal(view.detail, `The history file has no events. ${OUTCOME[command]}`);
        }
        assert.ok(view.detail.endsWith(OUTCOME[command]), view.detail);
        if (command === 'verify') assert.equal(view.nextStep, unusable);
        assert.equal(existsSync(target), false);
      });
    }
  }
});

for (const [format, seed, limit] of [
  ['legacy', 'mig-legacy/source.jsonl', 67108864],
  ['format 1', 'mig-v1/source.jsonl', 1073741824],
  ['format 2', 'native/h.jsonl', 1073741824],
]) {
  test(`MR-88 over-cap ${format} history`, async (t) => {
    const dir = join(root, format), records = join(dir, 'records'), snapshot = join(dir, 'snapshot');
    mkdirSync(records, {recursive: true, mode: 0o700});
    const source = join(dir, 'history.jsonl');
    const seedBytes = readFileSync(new URL(seed, capSeeds));
    writeFileSync(source, seedBytes.subarray(0, seedBytes.indexOf(10) + 1), {mode: 0o600});
    const made = run(['snapshot', '--history', source, '--storage', records, '--directory', snapshot]);
    assert.equal(made.status, 0, made.stderr);

    const history = join(snapshot, 'history.jsonl'), size = limit + 1;
    const fd = openSync(history, 'r+');
    try { writeSync(fd, Buffer.from('\n'), 0, 1, size - 1); } finally { closeSync(fd); }
    // Legacy reaches replay with a matching manifest. Above the manifest ceiling the
    // stale file line deliberately claims a legal size: the refusal must use fstat.
    if (format === 'legacy') updateManifest(snapshot, undefined, ['history.jsonl']);
    const target = join(dir, 'target');
    const checkSize = (command, args) => {
      const result = refused(run([command, ...args]));
      assert.deepEqual(result, {status: 'REFUSED', reason: 'PRIVATE_FILE_TOO_LARGE',
        detail: `This history is larger than its format allows (${size} bytes; the limit is ${limit}). ${OUTCOME[command]}`,
        nextStep: 'Check where the file came from, and restore it from a verified copy.'});
      assert.equal(existsSync(target), false);
    };
    const live = ['--history', history, '--storage', join(snapshot, 'records')];
    await t.test('snapshot', () => checkSize('snapshot', [...live, '--directory', target]));
    await t.test('inspect', () => checkSize('inspect', live));
    await t.test('verify snapshot /2', () => checkSize('verify', ['--directory', snapshot]));
    const manifest1 = join(snapshot, 'snapshot.json'), manifest2 = join(snapshot, 'snapshot.jsonl');
    const [headerLine, ...rowLines] = readFileSync(manifest2, 'utf8').trimEnd().split('\n');
    const header = JSON.parse(headerLine), rows = rowLines.slice(0, -1).map(JSON.parse);
    const manifest = {version: 'irontrellis-private-snapshot/1', head: header.head,
      files: rows.filter(row => row.sha256 !== undefined), restoreAuthorized: false};
    await t.test('verify snapshot /1', () => {
      writeFileSync(manifest1, JSON.stringify(manifest), {mode: 0o600});
      unlinkSync(manifest2);
      checkSize('verify', ['--directory', snapshot]);
    });
    if (format !== 'legacy') {
      // f19 (r34 F1): the size refusal names its limit from line 0's writer prefix alone; a pathological 8 MiB first line
      // (nested empty arrays, which the parent parsed outside the ledger) keeps the walk ceiling and the same text.
      await t.test('verify: a pathological first line keeps the same refusal (f19)', () => {
        const n = Math.floor((8388608 - 2) / 3), line = Buffer.from('[' + '[],'.repeat(n - 1) + '[]' + ']\n');
        const fd = openSync(history, 'r+');
        try { writeSync(fd, line, 0, line.length, 0); } finally { closeSync(fd); }
        checkSize('verify', ['--directory', snapshot]);
      });
    }
    if (format === 'legacy') {
      await t.test('inspect uses the legacy limit even above 1 GiB', () => {
        const fd = openSync(history, 'r+');
        try { writeSync(fd, Buffer.from('\n'), 0, 1, 1073741824); } finally { closeSync(fd); }
        const view = refused(run(['inspect', ...live]));
        assert.equal(view.reason, 'PRIVATE_FILE_TOO_LARGE');
        assert.equal(view.detail, 'This history is larger than its format allows (1073741825 bytes; the limit is 67108864). Nothing was reported.');
      });
      // Keep both manifests consistent with the sparse file, hashing it without a whole-file allocation.
      const oversized = 1073741825;
      const digest = createHash('sha256');
      for await (const chunk of createReadStream(history, {highWaterMark: 1024 * 1024})) digest.update(chunk);
      const historyRow = {bytes: oversized, path: 'history.jsonl', sha256: digest.digest('hex')};
      const checkLegacySize = () => {
        assert.deepEqual(refused(run(['verify', '--directory', snapshot])), {
          status: 'REFUSED', reason: 'PRIVATE_FILE_TOO_LARGE',
          detail: `This history is larger than its format allows (${oversized} bytes; the limit is ${limit}). ${OUTCOME.verify}`,
          nextStep: 'Check where the file came from, and restore it from a verified copy.',
        });
      };
      writeFileSync(manifest1, JSON.stringify({...manifest, files: manifest.files.map(row => row.path === historyRow.path ? historyRow : row)}));
      await t.test('verify snapshot /1 uses the legacy limit even above 1 GiB', checkLegacySize);
      unlinkSync(manifest1);
      const entries = rows.map((row, i) => row.path === historyRow.path ? JSON.stringify(historyRow) : rowLines[i]);
      const body = [headerLine, ...entries].join('\n') + '\n';
      writeFileSync(manifest2, body + JSON.stringify({files: entries.length, sha256OfLines: createHash('sha256').update(body).digest('hex')}) + '\n', {mode: 0o600});
      await t.test('verify snapshot /2 uses the legacy limit even above 1 GiB', checkLegacySize);
    }
  });
}

// ---------------------------------------------------------------- f21 (SPEC-F21-02): tests 24, 26 and test 5's CLI half (Windows)
const winOnly = {skip: WIN ? false : 'needs Windows and an NTFS disk: runs in the Windows gateway suite at the final head (skips-01 PLAN.md, run W-GW, receipt win-gw/pkg-mcp-gateway.tap)'};
const CAUSES = {
  ENOTSUP: {detail: "This command keeps part of its working data in a private temporary file, and removes that file's name before it writes any data. The disk that holds the temporary directory could not remove the name, so no data was written to the file.",
    nextStep: 'The temporary directory must be on an NTFS disk on this computer, not on a FAT or exFAT disk or a network share. Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, and run the command again.'},
  ENOSYS: {detail: "This command keeps part of its working data in a private temporary file, and removes that file's name before it writes any data. This version of Windows cannot remove the name of a file that is open, so no data was written to the file.",
    nextStep: 'Run the command on Windows 10 version 1709 or later, or on Windows Server 2019 or later.'},
  EBUSY: {detail: 'This command keeps part of its working data in a private temporary file. Another program kept that file or its folder open for more than 3 seconds, so the command stopped before it wrote any data.',
    nextStep: 'Run the command again. If it stops the same way, an antivirus or indexing program is probably scanning the temporary directory: exclude the directory that TEMP names from that program, or set TEMP (or TMP, if TEMP is not set) to a directory it does not scan.'},
  EPERM: {detail: 'This command keeps part of its working data in a private temporary file, in a folder that only you, the system and administrators can open. Windows refused a step on that folder or that file (restricting it, confirming that it is restricted, or removing it), so the command stopped.',
    nextStep: 'Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, one your account fully controls, and run the command again. The command runs icacls.exe and whoami.exe from the Windows System32 folder to restrict its work folder: if Node is started with its permission model, allow child processes.'},
};
const cause = (token, outcome) => ({status: 'REFUSED', reason: 'READ_UNAVAILABLE', errorReason: 'WORK_SPACE_UNAVAILABLE', token, detail: `${CAUSES[token].detail} Nothing was written to the case. ${outcome}`, nextStep: CAUSES[token].nextStep});
const CLOSED = new Set(['EIO', 'ENOSPC', 'EDQUOT', 'EFBIG', 'EMFILE', 'ENFILE', 'EACCES', 'EROFS', 'ENOTSUP', 'ENOSYS', 'EBUSY', 'EPERM', 'OTHER']);
function noLeak(result, extra = []) {
  for (const s of ['C:\\', '\\\\?\\', 'AppData', 'Temp\\', root.split('\\').at(-1), 'S-1-5-', 'Access is denied', 'operation not permitted', 'Successfully processed', 'synthetic storage error', ...extra])
    assert.ok(!result.stderr.includes(s), 'stderr holds no ' + JSON.stringify(s) + ': ' + result.stderr);
}
const emptySystem = join(root, 'empty-system32-root');
const f21Hooks = new URL('./support/f21-cli-public-refusal.mjs', import.meta.url).href;
test('f21 test 26: every work-file refusal of the three commands on Windows is the fixed text, each Windows cause driven by its real cause', winOnly, async (t) => {
  mkdirSync(emptySystem, {recursive: true});
  const drivers = {
    ENOTSUP: (mark) => ({hook: true, env: {PUBLIC_REFUSAL_FAULT: 'unlink-link', PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_LINK: mark + '.link'}}),
    ENOSYS: (mark) => ({hook: true, env: {PUBLIC_REFUSAL_FAULT: 'unlink-link', PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_LINK: mark + '.link', PUBLIC_REFUSAL_RELEASE: '10.0.14393'}}),
    // SystemRoot is changed inside the process once Node has started (Node itself needs it at startup).
    EPERM: (mark) => ({hook: true, noMark: true, env: {PUBLIC_REFUSAL_FAULT: 'none-none', PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_SYSTEMROOT: emptySystem}}),
    // Last: a holder keeps the run folder after the refusal, until it exits (the pass after it removes the empty folders).
    EBUSY: (mark) => ({hook: true, env: {PUBLIC_REFUSAL_FAULT: 'unlink-hold', PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_HOLD_MS: '6000'}}),
  };
  for (const [token, driver] of Object.entries(drivers)) {
    for (const command of ['snapshot', 'verify', 'inspect']) {
      const target = join(root, `f21-${command}-${token}`), mark = target + '.armed', d = driver(mark);
      const args = command === 'verify' ? ['--directory', baseline] : command === 'snapshot' ? [...source, '--directory', target] : source;
      const result = run([command, ...args], {...d.env, ...(d.hook ? {PUBLIC_REFUSAL_TARGET: command === 'snapshot' ? target : ''} : {})}, d.hook ? hook : undefined);
      if (d.hook && !d.noMark) assert.ok(existsSync(mark), 'the cause was driven');
      const view = refused(result);
      assert.ok(CLOSED.has(view.token));
      assert.deepEqual(view, cause(token, OUTCOME[command]), command + ' ' + token);
      noLeak(result);
      if (command === 'snapshot') assert.equal(existsSync(target), false, 'a refusal before the target: it does not exist');
      if (token !== 'EBUSY') assert.deepEqual(readdirSync(work, {recursive: true}), [], command + ' ' + token + ': TEMP holds nothing afterwards');
      else assert.ok(!readdirSync(work, {recursive: true}).some((n) => String(n).endsWith('body')), 'no body under TEMP');
    }
  }
  // After the holders let go, the next work file's pass leaves TEMP empty.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 6500);
  const {WorkFile} = await import('@ramex-labs/irontrellis/internal-memory/work-file');
  const before = process.env.TEMP;
  process.env.TEMP = work;
  try { const w = new WorkFile(); w.append(Buffer.from('x')); w.close(); } finally { process.env.TEMP = before; }
  assert.deepEqual(readdirSync(work), [], 'TEMP is empty after the next pass');
  // The fault table on Windows already ran above with the Windows texts; its stderr carries no path either.
  const r = run(['inspect', ...source], {PUBLIC_REFUSAL_FAULT: 'create-EACCES', PUBLIC_REFUSAL_MARK: join(root, 'f21-leak.armed')}, hook);
  noLeak(r, [work]);
  // Contrast: the work-refusal mapping removed from publicRefusalDiagnostic: the hook's error text, which holds the TEMP path, reaches stderr.
  const m = run(['inspect', ...source], {PUBLIC_REFUSAL_FAULT: 'create-EACCES', PUBLIC_REFUSAL_MARK: join(root, 'f21-leak-m.armed'), IT_F21_MUTANT: 'no-work-mapping'}, f21Hooks);
  assert.equal(m.status, 2);
  // The hook's error (its text holds the TEMP path) is the refusal's cause; with the mapping removed the CLI's generic form
  // prints neither the cause nor the fixed text, so this contrast fails on the fixed text, not on a path (BUILD-NOTES).
  const mv = JSON.parse(m.stderr);
  t.diagnostic('mutant stderr: ' + m.stderr.trim());
  assert.notDeepEqual(mv, space('EACCES', OUTCOME.inspect), 'mutant: the fixed text is gone');
  // MR-198 (integration with f22): f22's completeRefusal gives every refusal its code's row, so the generic form now has the
  // READ_UNAVAILABLE row's next step (it had none before f22); the contrast still fails on the fixed text: neither the work
  // file's detail nor its next step is printed.
  assert.notEqual(mv.nextStep, space('EACCES', OUTCOME.inspect).nextStep, 'mutant: not the fixed next step');
  assert.ok(!String(mv.detail).includes('temporary file'), 'mutant: not the fixed detail');
});

test('f21 test 24: snapshot, verify and inspect succeed on Windows (the demo case; F-cold is in runner H)', winOnly, (t) => {
  const target = join(root, 'f21-t24');
  const snap = run(['snapshot', ...source, '--directory', target]);
  assert.equal(snap.status, 0, snap.stderr);
  const verify = run(['verify', '--directory', target]);
  assert.equal(verify.status, 0, verify.stderr);
  const inspect = run(['inspect', ...source]);
  assert.equal(inspect.status, 0, inspect.stderr);
  const [s, v] = [JSON.parse(snap.stdout), JSON.parse(verify.stdout)];
  assert.equal(s.walk, 'windows-ancestry'); assert.equal(v.walk, 'windows-ancestry');
  assert.deepEqual(readdirSync(work).filter((n) => !n.startsWith('.')), [], 'TEMP is empty afterwards');
  t.diagnostic(JSON.stringify({events: v.eventCount}));
});

const nonNtfs = process.env.IRONTRELLIS_TEST_NON_NTFS_DIR ?? (WIN ? 'F:\\it-f21' : undefined);
test('f21 test 5 (the CLI half): TEMP on a FAT32 disk refuses with a Windows cause and leaves nothing', WIN && !(nonNtfs && existsSync(nonNtfs)) ? {skip: 'needs a FAT32 or exFAT folder: set IRONTRELLIS_TEST_NON_NTFS_DIR, or run elevated so the test can attach a virtual disk'} : winOnly, (t) => {
  const fatTemp = mkdtempSync(join(nonNtfs, 'f21-cli-'));
  try {
    const result = run(['inspect', ...source], {TEMP: fatTemp, TMP: fatTemp});
    const view = refused(result);
    t.diagnostic('refusal with TEMP on ' + nonNtfs + ': ' + view.token);
    assert.ok(view.token === 'ENOTSUP' || view.token === 'EPERM', JSON.stringify(view));
    assert.deepEqual(view, cause(view.token, OUTCOME.inspect));
    assert.deepEqual(readdirSync(fatTemp), [], 'the folder is empty afterwards');
  } finally { rmSync(fatTemp, {recursive: true, force: true}); }
});
