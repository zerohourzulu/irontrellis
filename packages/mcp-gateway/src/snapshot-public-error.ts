/** Snapshot display only. It never changes the thrown primary or grants authority. */
import {types} from 'node:util';
import {primaryCleanupFailure} from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
import {RecordStoreError as CoreWorkError} from '@ramex-labs/irontrellis/internal-memory/work-file';
import {RecordStoreError as GatewayWorkError} from '@ramex-labs/irontrellis/internal-memory/work-file';
import {STORAGE_REMEDIES} from './storage-generation.ts';
import {parsePackedName} from './pack-format.ts';
import {refusalShape} from '@ramex-labs/irontrellis/internal-memory/gateway';
import {GatewayError, innerOf} from './data.ts';
import {completeRefusal, LOADER_CODES} from './refusal-complete.ts';
import {GATEWAY_REFUSAL_ROWS} from './refusal-rows.ts';
import {windowsFileRules} from '@ramex-labs/irontrellis/platform';
import type {ReplayCode} from '@ramex-labs/irontrellis';

export type SnapshotFailurePhase = 'BEFORE_TARGET' | 'CREATING_TARGET' | 'INCOMPLETE' | 'TRAILER' | 'COMPLETE';
export type SnapshotPublicDiagnostic = Readonly<{reason: string; detail?: string; errorReason?: string; field?: string; nextStep?: string; rejectionCode?: string}>;
const TOKENS = new Set(['EIO','ENOSPC','EDQUOT','EFBIG','EMFILE','ENFILE','EACCES','EROFS']);
// f21 section 7.3: ENOTSUP, ENOSYS, EBUSY, EPERM (and EACCOUNT, MR-220 N1; ENOFOLLOW, MR-453) are set directly by Core on Windows, each for one cause, and only as
// WORK_SPACE_UNAVAILABLE; with another reason they are still OTHER (Core maps a system EBUSY or EPERM to OTHER everywhere).
const WINDOWS_TOKENS = new Set(['ENOTSUP','ENOSYS','EBUSY','EPERM','EACCOUNT','ENOFOLLOW']);
/** f21 section 7.2: where the temporary directory comes from on Windows (TEMP, then TMP; never TMPDIR). */
const WINDOWS_TEMP = 'set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on';
/** f21 section 7.3: the Windows refusals, one per cause (detail before its two closing sentences, and the next step). */
const WINDOWS_CAUSES: Readonly<Record<string, Readonly<{detail: string; nextStep: string}>>> = Object.freeze({
  ENOTSUP: Object.freeze({detail: 'This command keeps part of its working data in a private temporary file, and removes that file\'s name before it writes any data. The disk that holds the temporary directory could not remove the name, so no data was written to the file.',
    nextStep: 'The temporary directory must be on an NTFS disk on this computer, not on a FAT or exFAT disk or a network share. Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, and run the command again.'}),
  ENOSYS: Object.freeze({detail: 'This command keeps part of its working data in a private temporary file, and removes that file\'s name before it writes any data. This version of Windows cannot remove the name of a file that is open, so no data was written to the file.',
    nextStep: 'Run the command on Windows 10 version 1709 or later, or on Windows Server 2019 or later.'}),
  EBUSY: Object.freeze({detail: 'This command keeps part of its working data in a private temporary file. Windows reported that file or its folder busy. The command stopped after retrying, before it wrote any data.',
    nextStep: 'Run the command again. If it stops the same way, an antivirus or indexing program is probably scanning the temporary directory: exclude the directory that TEMP names from that program, or set TEMP (or TMP, if TEMP is not set) to a directory it does not scan.'}),
  // MR-220 L4: true both for section 3A (restrict, confirm) and for a removal denied after the create (the body's name, the
  // run folder); the command may have used the file, so no "before" claim.
  EPERM: Object.freeze({detail: 'This command keeps part of its working data in a private temporary file, in a folder that only you, the system and administrators can open. Windows refused a step on that folder or that file (restricting it, confirming that it is restricted, or removing it), so the command stopped.',
    nextStep: 'Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, one your account fully controls, and run the command again. The command runs icacls.exe and whoami.exe from the Windows System32 folder to restrict its work folder: if Node is started with its permission model, allow child processes.'}),
  // MR-220 N1: the process runs as an identity a folder cannot be restricted to (not a user account and not an accepted service identity).
  EACCOUNT: Object.freeze({detail: 'This command keeps part of its working data in a private temporary file, in a folder it restricts to the account it runs as. It runs as an identity it cannot restrict a folder to (not a user account, a virtual service account, an application pool identity, LOCAL SERVICE or NETWORK SERVICE), so it stopped before it made the file.',
    nextStep: 'Run the command as a user account, or as a virtual service account (NT SERVICE\\<name>), an application pool identity, LOCAL SERVICE or NETWORK SERVICE.'}),
  // MR-453, MR-455: the temporary directory or the work folder is reached through a junction or link (seen by lstat) that this
  // account likely cannot follow: worded as likely, not proven. Not a lack of space: no "free space" step.
  ENOFOLLOW: Object.freeze({detail: 'This command keeps part of its working data in a private temporary file. This folder (the temporary directory, or the folder given for that file) is reached through a junction or link that this account may not be able to follow: Windows does not let a standard user follow some junctions, such as one the same account made, and the command does not make that file through a link. So the command stopped before it made the file.',
    nextStep: 'Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile that is reached without a junction or a symbolic link, and run the command again. If a work folder was given, give one reached that way too.'}),
});
/** A WORK_SPACE_UNAVAILABLE token without a cause of its own (a full disk, a denial, OTHER): the shared detail and, on Windows, step. */
const sharedSpaceDetail = (token: string): string => `This command keeps part of its working data in a private temporary file. It could not make or grow that file (${token}).`;
// MR-453 (Coordinator): each such token's next step fits its cause. Free space only for the space tokens (ENOSPC, EDQUOT, EFBIG);
// a denial (EACCES) checks permissions or moves TEMP; a failing disk (EIO) and a read-only one (EROFS) move to another disk;
// open-file limits (EMFILE: this process, ENFILE: the system) are named; anything else (OTHER) gets a neutral step. The refusal
// never carries the operating system's error text, so the neutral step does not ask for one.
const SPACE_TOKENS = new Set(['ENOSPC', 'EDQUOT', 'EFBIG']);
const NOT_INCLUDED = "If it stops the same way, report it with the command you ran: this refusal does not include the operating system's error.";
const SHARED_SPACE_STEPS: Readonly<Record<'windows' | 'posix', Readonly<Record<string, string>>>> = Object.freeze({
  windows: Object.freeze({
    SPACE: `Free space in the temporary directory, or ${WINDOWS_TEMP} an NTFS disk with room, and run the command again.`,
    // MR-455: on Windows a link the account cannot follow can also give EACCES; it is named as one possible cause.
    EACCES: 'This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile, and run the command again. A junction or symbolic link on the way to that folder, which this account may not be able to follow, is another possible cause.',
    EIO: `The disk that holds the temporary directory may be failing: ${WINDOWS_TEMP} another NTFS disk and run the command again.`,
    EROFS: `The disk that holds the temporary directory is read-only: ${WINDOWS_TEMP} a writable NTFS disk and run the command again.`,
    EMFILE: 'This process had too many files open. Run the command again. ' + NOT_INCLUDED,
    ENFILE: 'This computer had too many files open. Close programs that hold many files open, and run the command again.',
    // MR-455: an UNKNOWN with no link seen stays OTHER; a link the account cannot follow is named as one possible cause.
    OTHER: 'Check that the temporary directory (TEMP, or TMP if TEMP is not set) exists and that this account can create files in it, and run the command again. A junction or symbolic link on the way to it, which this account may not be able to follow, is one possible cause. ' + NOT_INCLUDED,
  }),
  posix: Object.freeze({
    SPACE: 'Free space in the temporary directory, or set TMPDIR to a private directory on a disk with room, and run the command again.',
    EACCES: 'This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TMPDIR to a private directory of your own, and run the command again.',
    EIO: 'The disk that holds the temporary directory may be failing: set TMPDIR to a private directory on another disk and run the command again.',
    EROFS: 'The disk that holds the temporary directory is read-only: set TMPDIR to a private directory on a writable disk and run the command again.',
    EMFILE: 'This process reached its limit of open files: raise the open-file limit (ulimit -n) for the account that runs the command, and run the command again.',
    ENFILE: 'This system had too many files open: close programs that hold many files open, or raise the system-wide limit, and run the command again.',
    OTHER: "Check that the temporary directory (TMPDIR, or the system's temporary directory if it is not set) exists and that this account can create files in it, and run the command again. " + NOT_INCLUDED,
  }),
});
/** MR-453: the next step of a WORK_SPACE_UNAVAILABLE token without a cause text of its own, by token and platform. */
const sharedSpaceStep = (token: string, windows: boolean): string => {
  const steps = SHARED_SPACE_STEPS[windows ? 'windows' : 'posix'];
  return steps[SPACE_TOKENS.has(token) ? 'SPACE' : token] ?? steps.OTHER!;
};
/**
 * MR-453: every WORK_SPACE_UNAVAILABLE token and its Windows text, for docs/reference/REFUSALS.md (scripts/generate-refusals.mjs
 * lists them under their own heading): each Windows cause as WINDOWS_CAUSES words it, and each token without a cause of its own
 * with the shared text. The detail is given without its closing sentences (what was written, the command's outcome).
 */
export const WORK_SPACE_ROWS: Readonly<Record<string, Readonly<{detail: string; nextStep: string}>>> = Object.freeze(Object.fromEntries([
  ...Object.entries(WINDOWS_CAUSES),
  ...[...TOKENS, 'OTHER'].map((token) => [token, Object.freeze({detail: sharedSpaceDetail(token), nextStep: sharedSpaceStep(token, true)})] as const),
].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))));
const UNKNOWN = 'OPERATION_UNAVAILABLE';
/** A gateway reason token that may leave as errorReason: upper-case letters and underscores only. */
const REASON = /^[A-Z][A-Z_]{0,39}$/;
/** Core's closed set of replay rejection codes (ReplayCode, types.ts): the only values a HISTORY_REJECTED refusal's detail.code
 * may show as rejectionCode. The list is checked against Core's type both ways when this package builds: a value that is not a
 * ReplayCode fails `satisfies`, and a ReplayCode missing here fails the completeness type, so the set cannot drift from Core's. */
const REPLAY_CODE_LIST = ['INVALID_INPUT', 'UNSUPPORTED_VERSION', 'UNSUPPORTED_EVENT_SCHEMA', 'UNSUPPORTED_EVENT_TYPE', 'GENESIS_REQUIRED',
  'GENESIS_DUPLICATE', 'EVENT_ID_DUPLICATE', 'EVENT_TIME_REGRESSION', 'EVENT_DATA_INVALID', 'TRANSITION_INVALID', 'CONTROL_AUTHORIZATION_INVALID',
  'CAPACITY_CONTROL_ONLY', 'CAPACITY_EXCEEDED', 'CAPACITY_RESERVED', 'DECLARATION_AUTHORIZATION_INVALID', 'REFUSAL_AUTHORIZATION_INVALID',
  'REFUSAL_NOT_REPRODUCED', 'EFFECT_AUTHORIZATION_INVALID', 'EFFECT_LIMIT', 'COUNTERPARTY_SIGNATURE_INVALID', 'RELAY_AUTHORIZATION_INVALID',
  'RECORD_AUTHORIZATION_INVALID', 'STATE_ROOT_MISMATCH', 'PROJECTION_HEAD_MISMATCH', 'SESSION_FENCED', 'OBSERVATION_AUTHORIZATION_INVALID',
  'OBSERVATION_DUPLICATE'] as const satisfies readonly ReplayCode[];
type MissingReplayCode = Exclude<ReplayCode, (typeof REPLAY_CODE_LIST)[number]>;
// A compile-time check only: `true` is assignable exactly when no ReplayCode is missing from the list.
const replayCodesComplete: [MissingReplayCode] extends [never] ? true : MissingReplayCode = true;
void replayCodesComplete;
const REPLAY_CODES: ReadonlySet<string> = new Set(REPLAY_CODE_LIST);
/** L3 (FABLE-REVIEW-01): the absolute-path guard (moved to history-reader-text.ts, MR-317; the same pattern). */
export {ABSOLUTE_PATH} from './history-reader-text.ts';
import {ABSOLUTE_PATH, historyReaderText, INTERNAL_INVARIANT_STEP, INVALID_HISTORY_REASONS, LINE_REFUSAL_TEMPLATES} from './history-reader-text.ts';
import {HISTORY_REJECTED_STEP} from '@ramex-labs/irontrellis/internal-operator';
/** f22 step 2: the shared own-data reader (refusalShape.ownData: own data properties only, never a Proxy). */
const own = refusalShape.ownData;
export type PublicOperation = 'snapshot' | 'verify' | 'inspect';
const WORK_REASONS = new Set(['WORK_SPACE_UNAVAILABLE','WORK_FILE_MISMATCH','WORK_FILE_IO']);
/** A Core work-file refusal, recognized by its shape: code READ_UNAVAILABLE, a work reason, an optional token. Core has two
 * RecordStoreError classes (the store's and the exported one) and its held facts also throw a plain EngineError of the same
 * shape, so an instanceof test missed the store's refusals (MEM52 M26). Only the reason and a token from the closed list leave.
 */
function workRefusal(value: unknown): Readonly<{reason: string; token: string}> | undefined {
  if (value === null || typeof value !== 'object' || types.isProxy(value) || !(value instanceof Error)) return undefined;
  if (!(value instanceof CoreWorkError || value instanceof GatewayWorkError) && own(value, 'code') !== 'READ_UNAVAILABLE') return undefined;
  const detail = own(value, 'detail'), reason = own(detail, 'reason'), token = own(detail, 'token');
  if (typeof reason !== 'string' || !WORK_REASONS.has(reason)) return undefined;
  return Object.freeze({reason, token: typeof token === 'string' && (TOKENS.has(token) || (reason === 'WORK_SPACE_UNAVAILABLE' && WINDOWS_TOKENS.has(token))) ? token : 'OTHER'});
}
/** The work-file refusal behind this failure: the failure itself after our cleanup brand, or, when it is Core's
 * ENTITY_CLOSE_FAILED group (only close failures, no other primary), any member of the group to a bounded depth and
 * breadth (SPEC §3.6: a failed close is READ_UNAVAILABLE {WORK_FILE_IO}). Another kind of aggregate keeps its own primary:
 * a later work-file error never replaces an earlier, different one.
 */
function findWorkRefusal(value: unknown): Readonly<{reason: string; token: string}> | undefined {
  let visits = 0;
  const visit = (current: unknown, depth: number): Readonly<{reason: string; token: string}> | undefined => {
    if (++visits > 64) return undefined;
    current = primaryCleanupFailure(current);
    const found = workRefusal(current);
    if (found !== undefined || depth >= 6) return found;
    if (current === null || typeof current !== 'object' || types.isProxy(current) || !(current instanceof AggregateError)) return undefined;
    if (own(current, 'message') !== 'ENTITY_CLOSE_FAILED') return undefined;
    const errors = own(current, 'errors');
    if (!Array.isArray(errors) || types.isProxy(errors)) return undefined;
    for (let index = 0; index < errors.length && index < 16; index++) {
      const member = Object.getOwnPropertyDescriptor(errors, String(index));
      if (member === undefined || !Object.hasOwn(member, 'value')) continue;
      const inner = visit(member.value, depth + 1);
      if (inner !== undefined) return inner;
    }
    return undefined;
  };
  return visit(value, 0);
}
/** Core's replay aggregates that carry a replay fault and a close fault (replay.ts:324, :337): their primary is errors[0]
 * (r19 A4). Unwrapped to a bounded depth, so the operator sees the first error through the same mapping, not the
 * aggregate's name. Other aggregates are left as they are.
 */
const REPLAY_CLOSE = new Set(['REPLAY_AND_ENTITY_CLOSE_FAILED', 'REPLAY_RESULT_AND_ENTITY_CLOSE_FAILED']);
export function replayClosePrimary(value: unknown): unknown {
  for (let depth = 0; depth < 6; depth++) {
    value = primaryCleanupFailure(value);
    if (value === null || typeof value !== 'object' || types.isProxy(value) || !(value instanceof AggregateError) || !REPLAY_CLOSE.has(own(value, 'message') as string)) return value;
    const errors = own(value, 'errors');
    if (!Array.isArray(errors) || types.isProxy(errors)) return value;
    const first = Object.getOwnPropertyDescriptor(errors, '0');
    if (first === undefined || !Object.hasOwn(first, 'value')) return value;
    value = first.value;
  }
  return value;
}
const safeCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const FIELD = /^[A-Za-z][A-Za-z0-9]{0,39}$/;
const HISTORY_ID = /^0x[0-9a-f]{64}$/;
function operationOutcome(operation: PublicOperation, phase: SnapshotFailurePhase): string {
  return operation === 'snapshot' ? targetOutcome(phase) : operation === 'verify' ? 'Nothing was verified.' : 'Nothing was reported.';
}
/** Describe this invocation's target state without implying that an incomplete
 * or possibly complete retained directory is absent. Phase is internal only.
 */
function targetOutcome(phase: SnapshotFailurePhase): string {
  if (phase === 'BEFORE_TARGET') return 'No snapshot was created.';
  if (phase === 'CREATING_TARGET') return 'Creation of the snapshot directory was not confirmed.';
  if (phase === 'INCOMPLETE') return 'The snapshot directory was started and is not complete.';
  return 'The snapshot directory may or may not be complete.';
}
function remedy(phase: SnapshotFailurePhase): string | undefined {
  if (phase === 'BEFORE_TARGET') return undefined;
  if (phase === 'CREATING_TARGET') return 'The command could not confirm that it created the snapshot directory. Retain any existing directory. Check the failing call and whether the directory was already present before deciding how to recover.';
  if (phase === 'INCOMPLETE') return 'The snapshot directory was started and is not complete. `verify` will refuse it. Delete it, then take the snapshot again.';
  return 'The snapshot directory may or may not be complete. Run `verify` on it. If `verify` refuses it, delete it, then take the snapshot again.';
}
const INSPECT_AGAIN = 'A running gateway that takes a call during the look causes this: run inspect again. If it happens every time, pause the calls or stop the gateway first, and make sure no restore, copy, backup or sync tool is working on the case.';
/** One public form for the refusals of SPEC §10 (MEM-060 to MEM-063) and the MEM52 findings (FIX-PUBLIC-REFUSALS-01): the
 * code, Core's subreason (errorReason) and its positions, an outcome sentence for this operation, and a next step. It matches
 * Core's structured refusal by shape; only fixed text, closed-list tokens, field names, history ids and safe integers leave
 * this boundary, never a path or a system error text. undefined: not one of these refusals (the caller's generic form).
 */
export function publicRefusalDiagnostic(error: unknown, operation: PublicOperation, phase: SnapshotFailurePhase = 'BEFORE_TARGET'): SnapshotPublicDiagnostic | undefined {
  const primary = replayClosePrimary(error);
  const outcome = operationOutcome(operation, phase);
  // r19 A3: verify reads a snapshot directory (no --history, no owner key); an altered or hand-made snapshot is discarded.
  const paddedLine = 'Stop writers and keep the history unchanged: it can hold events that no snapshot has. Compare it with your last snapshot before you put anything in its place. docs/OPERATOR.md, "Incident playbook", has the steps.';
  const unusableSnapshot = 'This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.';
  const work = findWorkRefusal(primary);
  if (work !== undefined) {
    const {reason, token} = work;
    // At the pre-trailer close there is no finished snapshot. build() orders the cleanup and retry steps.
    const windows = windowsFileRules();
    if (reason === 'WORK_FILE_IO') return Object.freeze({reason: 'READ_UNAVAILABLE', errorReason: reason, token,
      detail: `This command could not read, write or close its own temporary file (${token}). The command stopped. ${operation === 'snapshot' && phase === 'INCOMPLETE' ? 'No snapshot was created.' : outcome}`,
      nextStep: windows ? `The disk that holds the temporary directory may be failing: ${WINDOWS_TEMP} another NTFS disk and run the command again.`
        : 'The disk that holds the temporary directory may be failing: set TMPDIR to a private directory on another disk and run the command again.'});
    if (reason === 'WORK_FILE_MISMATCH') return Object.freeze({reason: 'READ_UNAVAILABLE', errorReason: reason,
      detail: `This command's own temporary file was changed or cut while it ran. The command stopped. ${outcome}`,
      nextStep: 'Make sure nothing else writes to the temporary directory, then run the command again.'});
    const cause = windows && reason === 'WORK_SPACE_UNAVAILABLE' ? WINDOWS_CAUSES[token] : undefined;
    if (cause !== undefined) return Object.freeze({reason: 'READ_UNAVAILABLE', errorReason: reason, token,
      detail: `${cause.detail} Nothing was written to the case. ${outcome}`, nextStep: cause.nextStep});
    return Object.freeze({reason: 'READ_UNAVAILABLE', errorReason: reason, token,
      detail: `${sharedSpaceDetail(token)} Nothing was written to the case. ${outcome}`,
      nextStep: sharedSpaceStep(token, windows)});
  }
  if (primary === null || typeof primary !== 'object' || types.isProxy(primary) || !(primary instanceof Error)) return undefined;
  const code = own(primary, 'code'), detail = own(primary, 'detail'), reason = own(detail, 'reason');
  if (primary instanceof GatewayError) {
    // INS-1: inspect may run beside a gateway, so its words are its own, not the snapshot's.
    if (operation === 'inspect' && code === 'WALK_CHANGED') return Object.freeze({reason: code,
      detail: `A file of the case changed while inspect read it. ${outcome}`, nextStep: INSPECT_AGAIN});
    if (code === 'PRIVATE_FILE_TOO_LARGE') {
      const bytes = own(primary, 'historyBytes'), limit = own(primary, 'historyLimit');
      if (typeof bytes === 'bigint' && safeCount(limit) && bytes > limit && bytes <= 0x7fff_ffff_ffff_ffffn) {
        return Object.freeze({reason: code, detail: `This history is larger than its format allows (${bytes} bytes; the limit is ${limit}). ${outcome}`,
          nextStep: 'Check where the file came from, and restore it from a verified copy.'});
      }
      // f22 G1 (MR-173): the degraded form, without its counts (a companion file, or a history whose counts were not kept).
      return Object.freeze({reason: code, detail: `The history, or a file read with it, is larger than its limit. ${outcome}`,
        nextStep: 'Check where the file came from, and restore it from a verified copy.'});
    }
    const gatewayReason = own(primary, 'reason');
    const inner = innerOf(primary);
    if (operation === 'verify' && code === 'SNAPSHOT_MISMATCH' && gatewayReason === 'HISTORY_MANIFEST_MISMATCH') {
      // f22 step 6: the subreason is named (errorReason), as on every other verify row.
      return Object.freeze({reason: code, errorReason: 'HISTORY_MANIFEST_MISMATCH', detail: `history.jsonl does not match its manifest line. The history changed between verification passes. ${outcome}`,
        nextStep: unusableSnapshot});
    }
    // P13 (MR-117): the record-read batch that is not the one issued for the verified history keeps its own text and step.
    if (operation === 'verify' && code === 'SNAPSHOT_INVALID' && gatewayReason === 'EVIDENCE_INVALID' && own(primary, 'detail') === 'record-read batch does not match the verified history') return Object.freeze({reason: code, errorReason: 'EVIDENCE_INVALID',
      detail: `The records read from this snapshot do not match its verified history, so the snapshot cannot be used. ${outcome}`,
      nextStep: 'Keep this snapshot as evidence, make a new snapshot from the original history, and verify that.'});
    // f22 G4 and §6 (MR-170): verify keeps SNAPSHOT_INVALID (or SNAPSHOT_MISMATCH) for every finding of the snapshot it reads,
    // with the innermost closed subreason as errorReason: the loader's own subreason (or its code, when it has none) through
    // snapshot2's wrapping wrapper, the same token snapshot and inspect name for the same file; or verify's own reason.
    if (operation === 'verify' && (code === 'SNAPSHOT_INVALID' || code === 'SNAPSHOT_MISMATCH')) {
      const sub = inner?.lift === 'wrapping' ? (inner.reason ?? inner.code) : gatewayReason;
      if (typeof sub === 'string' && REASON.test(sub)) {
        const site = own(primary, 'detail');
        const packedLoad = inner?.lift === 'wrapping' || sub === 'RECORDS_AHEAD_OF_HISTORY' || sub === 'RECORD_HEAD_MISMATCH';
        // The site's text names snapshot members by their relative names; one that names an absolute path is not printed.
        const finding = packedLoad ? `records/packed does not load against this snapshot's history (${sub}).`
          : typeof site === 'string' && site.length <= 240 && !ABSOLUTE_PATH.test(site) ? `The snapshot does not verify: ${site.replace(/[.]$/, '')}.`
          : `The snapshot does not verify (${sub}).`;
        return Object.freeze({reason: code, errorReason: sub, detail: `${finding} ${outcome}`, nextStep: unusableSnapshot});
      }
    }
    // f22 G2/G3 and §6 (MR-167, MR-170): a packed loader finding. A transparent wrapper (inspect's packedUnavailable) shows the
    // loader's own pair; a loader code with no subreason gives its code as errorReason; the file is named when the finding
    // carries one (G2), and the finding is reported without one too.
    const lifted = inner?.lift === 'transparent' ? inner : undefined;
    const publicCode = lifted?.code ?? code;
    const publicReason = lifted !== undefined ? (lifted.reason ?? (LOADER_CODES.has(lifted.code) ? lifted.code : undefined))
      : typeof gatewayReason === 'string' ? gatewayReason : typeof code === 'string' && LOADER_CODES.has(code) ? code : undefined;
    const file = own(primary, 'packedFile');
    const packed = (typeof publicCode === 'string' && LOADER_CODES.has(publicCode)) || (publicCode === 'STORAGE_UNAVAILABLE' &&
      (publicReason === 'PACK_TAMPERED' || publicReason === 'RECORDS_AHEAD_OF_HISTORY' || publicReason === 'RECORD_HEAD_MISMATCH'));
    if (packed && typeof publicCode === 'string' && typeof publicReason === 'string' && REASON.test(publicReason)) {
      const named = typeof file === 'string' && file.length <= 80 && parsePackedName(file) !== undefined ? 'packed/' + file : undefined;
      const text = typeof detail === 'string' && detail.length <= 300 && detail.trim() !== '' && detail !== code ? detail : undefined;
      const finding = text === undefined ? `${named ?? 'A file in packed/'} does not load (${publicReason})`
        : named === undefined || text.includes(named) ? text : named + ': ' + text;
      let nextStep = 'Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying.';
      if (operation === 'verify') nextStep = unusableSnapshot;
      else if (publicReason === 'RECORDS_AHEAD_OF_HISTORY') nextStep = STORAGE_REMEDIES.RECORDS_AHEAD_OF_HISTORY;
      else if (publicReason === 'RECORD_HEAD_MISMATCH') {
        nextStep = 'The history file may have been replaced. Stop writers and preserve the history, its pin and packed/ as evidence. Restore a verified history that contains the recorded heads and the pinned head. Never edit or remove packed records to match this history. If the owner deliberately keeps this history after investigating the mismatch, the owner runs `irontrellis verify --accept-rollback`, then `irontrellis-mcp-ops recover-storage --config <gateway.json> --new`. Calls admitted before then stay reconcile-only.';
      } else if (publicCode === 'PACK_NAMESPACE_TOO_LARGE' || publicCode === 'PACK_UNKNOWN_ENTRY' || publicReason === 'PACK_INDEX_MISSING' || publicReason === 'SEGMENT_MISSING') {
        nextStep = GATEWAY_REFUSAL_ROWS[publicCode]!.reasons?.[publicReason]?.nextStep ?? GATEWAY_REFUSAL_ROWS[publicCode]!.nextStep;
      }
      return Object.freeze({reason: publicCode, errorReason: publicReason,
        detail: `${finding}${finding.endsWith('.') ? '' : '.'} ${outcome}`, nextStep});
    }
  }
  if (code === 'ROLLBACK_DETECTED' && reason === 'PIN_MALFORMED') {
    return Object.freeze({reason: code, errorReason: reason,
      detail: `The pinned head file is malformed. A rollback cannot be ruled out. ${outcome}`,
      nextStep: operation === 'verify' ? unusableSnapshot : 'Stop writers and preserve the history and pin. Restore the matching history and pin from a verified backup. Compare the restored head with independent anchor or witness evidence before restarting.'});
  }
  if (code === 'ROLLBACK_DETECTED' && reason === 'BEHIND_PIN') {
    const pinned = own(own(detail, 'pinnedHead'), 'position'), observed = own(detail, 'observedHead');
    const head = own(observed, 'position');
    // f22 G1 (MR-173): the degraded form, without safe positions, names no position.
    if (!safeCount(pinned) || (observed !== undefined && !safeCount(head))) return Object.freeze({reason: code, errorReason: reason,
      detail: `The history does not contain its pinned head. Events were removed or replaced, or an older copy was restored. ${outcome}`,
      nextStep: operation === 'verify' ? VERIFY_PINNED : RESTORE_PINNED});
    const finding = observed === undefined
      ? `The history is empty and does not contain its pinned head at position ${pinned}. Events were removed or an older copy was restored.`
      : `The history does not contain its pinned head at position ${pinned}. Events were removed or replaced, or an older copy was restored.`;
    return Object.freeze({reason: code, errorReason: reason, pinnedPosition: pinned, ...(safeCount(head) ? {headPosition: head} : {}),
      detail: `${finding} ${outcome}`,
      nextStep: operation === 'verify' ? VERIFY_PINNED : RESTORE_PINNED});
  }
  if (code === 'HISTORY_CONFLICT') {
    const source = own(detail, 'source');
    if (reason === 'CHANGED_DURING_RUN' || (reason === 'COMPANION_CHANGED_DURING_RUN' && source === 'history')) {
      const position = own(detail, 'position');
      return Object.freeze({reason: code, errorReason: 'CHANGED_DURING_RUN', ...(safeCount(position) ? {position} : {}),
        detail: `The history file was replaced or written by something else while this command was running. The command stopped. ${outcome}`,
        nextStep: operation === 'inspect' ? INSPECT_AGAIN : 'Make sure no gateway, restore, copy, backup or sync tool is working on the history, then run the command again: it checks everything from the start.'});
    }
    if (reason === 'COMPANION_CHANGED_DURING_RUN') {
      if (source === 'anchors') return Object.freeze({reason: code, errorReason: reason,
        detail: `A file beside the history (the anchor log) was changed while this command was running. The command stopped. ${outcome}`,
        nextStep: 'Make sure no gateway, anchoring job, copy, backup or sync tool is working on the case, then run the command again.'});
      // r19 A1: with no source the file can also be the minimum witness policy file IRONTRELLIS_WITNESS_POLICY names, which can be
      // anywhere: the text claims no location.
      return Object.freeze({reason: code, errorReason: reason,
        detail: `A file this command reads with the history (its pin, witness side file or anchor log, or the witness policy file named by IRONTRELLIS_WITNESS_POLICY) was changed while this command was running. The command stopped. ${outcome}`,
        nextStep: 'Make sure no gateway, anchoring job, copy, backup or sync tool is working on the case, and that no one is editing the witness policy file, then run the command again.'});
    }
    return undefined;
  }
  if (code === 'READ_UNAVAILABLE') {
    if (reason === 'PROJECTION_UNSUPPORTED') {
      const field = own(detail, 'field'), named = typeof field === 'string' && FIELD.test(field) ? field : undefined;
      return Object.freeze({reason: code, errorReason: reason, ...(named === undefined ? {} : {field: named}),
        detail: `This release cannot read part of this history in bounded memory${named === undefined ? '' : ` (${named})`}. ${outcome}`,
        nextStep: named === undefined ? 'This is a defect: report it to the maintainers with the command you ran.' : `This is a defect: report it to the maintainers with the field name ${named}.`});
    }
    if (reason === 'FACTS_UNAVAILABLE') return Object.freeze({reason: code, errorReason: reason,
      detail: `A call recorded in this history has a result this release cannot read into its compact facts. ${outcome}`,
      nextStep: 'This is a defect, or the history was written by a newer release: report it to the maintainers with the command you ran.'});
    if (reason === 'FACTS_CLOSED') return Object.freeze({reason: code, errorReason: reason,
      detail: `The history facts were used after they were closed. ${outcome}`,
      nextStep: 'This is a defect: report it to the maintainers with the command you ran.'});
    return undefined;
  }
  if (code === 'INVALID_HISTORY' && reason === 'LINE_TOO_LONG') {
    const position = own(detail, 'position');
    // f22 G1: the degraded form, without a position.
    if (!safeCount(position)) return Object.freeze({reason: code, errorReason: reason,
      detail: `A line of the history is longer than 8,388,608 bytes. No line IronTrellis writes is that long: the file was edited or padded. ${outcome}`,
      nextStep: operation === 'verify' ? unusableSnapshot : paddedLine});
    return Object.freeze({reason: code, errorReason: reason, position,
      detail: `Line ${position} of the history is longer than 8,388,608 bytes. No line IronTrellis writes is that long: the file was edited or padded. ${outcome}`,
      nextStep: paddedLine});
  }
  if (code === 'ANCHOR_LOG_UNREADABLE' && reason === code) {
    const line = own(detail, 'line');
    if (own(detail, 'cause') === 'LINE_TOO_LONG' && typeof line === 'number' && Number.isSafeInteger(line) && line > 0) {
      return Object.freeze({reason: code, errorReason: reason, cause: 'LINE_TOO_LONG', line,
        detail: `Anchor log line ${line} is longer than 65,536 bytes. A rollback cannot be ruled out. ${outcome}`,
        // MR-64: verify reads a snapshot directory; its anchor log is not repaired in place.
        nextStep: operation === 'verify' ? unusableSnapshot : 'Repair or restore the log (or archive it deliberately), then run the command again.'});
    }
    return Object.freeze({reason: code, errorReason: reason, ...(typeof line === 'number' && Number.isSafeInteger(line) && line > 0 ? {line} : {}),
      detail: `The anchor log beside the history exists but cannot be read (a line that is not valid JSON or not an anchor entry, or an unfinished last line), so a rollback cannot be ruled out. ${outcome}`,
      nextStep: operation === 'verify' ? unusableSnapshot : 'Repair or restore the log (or archive it deliberately), then run the command again. Every command refuses this history until the log reads.'});
  }
  if (code === 'ATTESTED_STATE_ROOT_MISMATCH' && reason === 'ANCHOR_LOG') {
    const position = own(own(detail, 'anchoredHead'), 'position');
    // f22 G1: the degraded form, without a position.
    if (!safeCount(position)) return Object.freeze({reason: code, errorReason: reason,
      detail: `The anchor log beside the history holds a valid owner signature over a state or projection head that this history does not have: the owner key signed a state this history does not have. ${outcome}`,
      nextStep: COMPROMISED_KEY});
    return Object.freeze({reason: code, errorReason: reason, position,
      detail: `The anchor log beside the history holds a valid owner signature over a state or projection head that this history does not have at position ${position}: the owner key signed a state this history does not have. ${outcome}`,
      nextStep: COMPROMISED_KEY});
  }
  if (code === 'ROLLBACK_DETECTED' && reason === 'ANCHOR_LOG_ROLLBACK') {
    const anchored = own(own(detail, 'anchoredHead'), 'position'), observedHead = own(detail, 'observedHead');
    const head = own(observedHead, 'position');
    // f22 G1: the degraded form, without safe positions.
    if (!safeCount(anchored) || (observedHead !== undefined && !safeCount(head))) return Object.freeze({reason: code, errorReason: reason,
      detail: `The anchor log beside the history holds an owner-signed head that this history does not contain: events the owner vouched for were removed or replaced, or an older copy was restored. ${outcome}`,
      nextStep: operation === 'verify' ? unusableSnapshot : ANCHOR_ROLLBACK_STEP});
    const where = !safeCount(head) ? 'this history is empty' : anchored > head ? `this history ends at position ${head}` : `this history holds a different event at position ${anchored}`;
    return Object.freeze({reason: code, errorReason: reason, anchoredPosition: anchored, ...(safeCount(head) ? {headPosition: head} : {}),
      detail: `The anchor log beside the history holds an owner-signed head at position ${anchored}, and ${where}: events the owner vouched for were removed or replaced, or an older copy was restored. ${outcome}`,
      nextStep: operation === 'verify' ? unusableSnapshot : ANCHOR_ROLLBACK_STEP});
  }
  if (code === 'HISTORY_IDENTITY_MISMATCH') {
    const expected = own(detail, 'expected'), observed = own(detail, 'observed');
    const step = operation === 'verify' ? unusableSnapshot : 'Check that --history names the history this gateway serves, and that historyId in the configuration is its id (irontrellis init printed it). Then run the command again.';
    // f22 G1 (MR-173): the degraded form (owner.ts:6721, :6790: no ids, or the path changed while it was opened) names no id.
    if (typeof expected !== 'string' || typeof observed !== 'string' || !HISTORY_ID.test(expected) || !HISTORY_ID.test(observed)) return Object.freeze({reason: code,
      detail: `The history file is not the history this command was told to expect, or it was replaced while it was being opened. ${outcome}`, nextStep: step});
    return Object.freeze({reason: code, expected, observed,
      detail: `The history file is not the history this command was told to expect: its first line hashes to ${observed}, not ${expected}. ${outcome}`,
      nextStep: step});
  }
  // P10b (MR-110): S10's final re-hash (MR-100) found the history, or a file copied beside it, changed after its copy. Only snapshot
  // raises it (operations.ts and anchored-walk.ts), always once the target directory exists.
  if (code === 'HISTORY_CHANGED_DURING_SNAPSHOT') return Object.freeze({reason: code,
    detail: `The history, or a file beside it, changed while it was being copied into the snapshot, so no snapshot was kept. The command stopped. ${outcome}`,
    nextStep: 'Make sure no gateway, restore, copy, backup or sync tool is writing to the history or the files beside it, then run snapshot again.'});
  const g1 = coreFinding(code, reason, detail, operation, outcome, unusableSnapshot, own(primary, 'message'));
  if (g1 !== undefined) return g1;
  if (code === 'HISTORY_EMPTY') return Object.freeze({reason: code,
    detail: `The history file has no events. ${outcome}`,
    nextStep: operation === 'verify' ? unusableSnapshot : 'Check that --history names the history this gateway serves. If it was emptied, restore it from your last snapshot or backup.'});
  return undefined;
}
const VERIFY_PINNED = 'Keep the snapshot and its pin as evidence. Check that the live case contains the pinned head and agrees with independent anchor or witness evidence. Take a new snapshot of that verified case and verify it.';
const RESTORE_PINNED = 'Stop writers and preserve the history and pin. Restore a verified copy that contains the pinned head. Compare it with independent anchor or witness evidence before restarting.';
const COMPROMISED_KEY = 'Keep the anchor log and this history as evidence and do not edit either. Stop writers, compare the history with a verified copy and with your anchor and witness evidence, and handle it as a compromised owner key (the incident playbook in docs/OPERATOR.md).';
const ANCHOR_ROLLBACK_STEP = 'Stop writers and restore the latest copy of the history, the one that contains this head. Never delete or edit the anchor log to make this refusal go away: that would hide the rollback. To accept this copy as it is instead, the owner runs irontrellis verify --accept-rollback, then archives the anchor log deliberately.';
/** f22 G1 (INVENTORY §4; MR-173): the rollback, attestation, witness and history findings outside the table above, by Core's
 * shape (code and detail.reason): a fixed finding, the outcome, and a step for this command. verify reads a snapshot directory,
 * so its steps never name --accept-rollback, --history or --config (r19 A3). Never Core's message, a path or a position that
 * is not a safe integer. */
function coreFinding(code: unknown, reason: unknown, detail: unknown, operation: PublicOperation, outcome: string, unusable: string, message: unknown): SnapshotPublicDiagnostic | undefined {
  const sub = typeof reason === 'string' && REASON.test(reason) ? reason : undefined;
  const at = (value: unknown): string => { const p = own(value, 'position'); return safeCount(p) ? ` at position ${p}` : ''; };
  const make = (finding: string, live: string, verify = unusable): SnapshotPublicDiagnostic =>
    Object.freeze({reason: code as string, ...(sub === undefined ? {} : {errorReason: sub}), detail: `${finding} ${outcome}`, nextStep: operation === 'verify' ? verify : live});
  const repin = ' If the file is right, the owner re-pins it as it is with irontrellis verify --accept-rollback (with the owner key beside the history).';
  if (code === 'ROLLBACK_DETECTED') {
    if (sub === 'PIN_MISSING') return make('The history has events after its first line but its pinned head file is missing. A deleted pin hides a truncation, so a rollback cannot be ruled out.', RESTORE_PINNED + repin, VERIFY_PINNED);
    if (sub === 'PIN_UNATTESTED') return make('The pinned head file carries no owner attestation, so it cannot rule out a truncation.', 'Compare the history with your latest copy and restore it if events are missing.' + repin, VERIFY_PINNED);
    if (sub === 'PIN_ATTESTATION_INVALID') return make("The pinned head file carries an attestation that is not a valid signature by this history's owner key, so it cannot vouch for the file.", RESTORE_PINNED + repin, VERIFY_PINNED);
    if (sub === 'PIN_ATTESTED_NOT_PREFIX') return make(`The owner attested a head${at(own(detail, 'attestedHead'))} that this history does not contain: events the owner vouched for were removed or replaced.`, RESTORE_PINNED, VERIFY_PINNED);
    if (sub === 'SIGNED_PREFIX_CHANGED') return make('Events of this history that the owner already signed were changed or removed afterwards.', RESTORE_PINNED, VERIFY_PINNED);
    if (sub === 'WITNESS_AHEAD') return make(`A remote witness holds an owner-signed head${at(own(detail, 'witnessedHead'))}, past the end of this history: events were removed, or an older copy was restored.`, 'Stop writers and restore the latest copy of the history, the one the witness holds.', VERIFY_PINNED);
    if (sub === 'WITNESS_FORK') return make(`A remote witness holds an owner-signed head${at(own(detail, 'witnessedHead'))} that differs from this history there: the file was rewritten or replaced by another copy.`, 'Stop writers and restore the copy the witness holds. If no copy was restored or rolled back on purpose, treat the owner key as compromised and rotate it (irontrellis owner rotate-key).', VERIFY_PINNED);
    return make('The pinned head, an anchor log or a remote witness shows that events were removed or replaced after they were recorded.', RESTORE_PINNED, VERIFY_PINNED);
  }
  if (code === 'ATTESTED_STATE_ROOT_MISMATCH') {
    const where = sub === 'READER_PIN' ? 'A reader pin' : sub === 'PIN' ? 'The pinned head file' : 'An owner-signed attestation';
    return make(`${where} holds a valid owner signature over a state root this history does not have${at(own(detail, 'attestedHead') ?? own(detail, 'pinnedHead'))}: the owner key signed a state this history never reached.`, COMPROMISED_KEY, COMPROMISED_KEY);
  }
  if (code === 'ATTESTED_HEAD_COMMITMENT_MISMATCH') return make(`An owner-signed reader pin names a head this history never had${at(own(detail, 'attestedHead') ?? own(detail, 'pinnedHead'))}: the owner key signed a head this history does not have.`, COMPROMISED_KEY, COMPROMISED_KEY);
  // Astra 20261213T041451Z section C: a side-file conflict may have replaced the witness state file, whatever its reason; the
  // effect is said as possible (never "nothing"), and the recorded outcomes of the operation stay as they are. Astra
  // 20261214T064310Z: the generic sentence covers an unconfirmed release of its lock too.
  if (code === 'WITNESS_STATE_CONFLICT') return make('The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again. Some files may have been written; check what was done with irontrellis witness status --no-remote --json.', 'Stop the other writers of this history, check the witness state file, then run the command again.');
  if (code === 'WITNESS_UNREADABLE') {
    if (sub === 'WITNESS_POLICY_UNREADABLE') return make('The witness policy file named by IRONTRELLIS_WITNESS_POLICY cannot be used, so a rollback cannot be ruled out.', 'Fix the file or the IRONTRELLIS_WITNESS_POLICY variable, then run the command again.', 'Fix the file or the IRONTRELLIS_WITNESS_POLICY variable, then run verify again.');
    return make("The witness state file beside the history cannot be read, so it cannot be used to rule out a rollback.", 'Stop writers, keep it untouched and make a private copy of it. Check its path, access and failure code. Ask for help before you replace or move it: it can hold alarms, queued statements and credentials that nothing else has (docs/OPERATOR.md, "Ask for help after a refusal").');
  }
  if (code === 'WITNESS_UNAVAILABLE') {
    if (sub === 'NOT_CHECKED') return make("This history's witness policy requires a remote witness check before it is read, and the check could not be completed.", 'Bring the remote witness back, or check the network path to it, then run the command again.', 'Bring the remote witness back, or check the network path to it, then run verify again.');
    return make('A remote witness could not be reached, or does not hold the latest head yet.', 'Bring the remote witness back, then run the command again.', 'Bring the remote witness back, then run verify again.');
  }
  // MR-317: Core's reader text leaves only when it is one of Core's fixed reader templates (history-reader-text.ts); with
  // Core's position, its closed reason as errorReason and, for a rejected replay, the rejection's code as rejectionCode.
  if (code === 'INVALID_HISTORY') {
    const text = historyReaderText(message), position = own(detail, 'position'), rejection = own(detail, 'code');
    // MR-341 (P2), MR-346: errorReason for INVALID_HISTORY is one of Core's closed set (INVALID_HISTORY_REASONS), never another
    // token; a replay rejection's own code is its own field (rejectionCode), beside HISTORY_REJECTED. Membership in the closed
    // set is the whole test (not the REASON shape above), so a closed code with a digit (INVALID_UTF8) leaves too.
    const shown = typeof reason === 'string' && INVALID_HISTORY_REASONS.includes(reason) ? reason : undefined;
    const at = safeCount(position) ? {position} : {};
    // MR-341 (P1): a line Core refuses as rewritten (not canonical, a duplicate key, a mixed line ending) is not damaged content:
    // Core's fixed template says so, and the next step is the command that lists every affected line, not "restore from backup".
    // MR-346: verify reads a snapshot directory, so its step also says the snapshot is not usable.
    const template = shown === undefined ? undefined : (LINE_REFUSAL_TEMPLATES as Readonly<Record<string, Readonly<{finding: string; nextStep: string}> | undefined>>)[shown];
    if (template !== undefined && shown !== undefined) {
      const where = safeCount(position) ? `record ${position}: ` : '';
      return Object.freeze({reason: code as string, errorReason: shown, detail: `The history file is not as IronTrellis wrote it: ${where}${template.finding} ${outcome}`,
        nextStep: operation === 'verify' ? `${template.nextStep} ${unusable}` : template.nextStep, ...at});
    }
    // MR-352: INTERNAL_INVARIANT is a bug in IronTrellis, not damage: report it with the code and keep the history unchanged.
    if (shown === 'INTERNAL_INVARIANT') return Object.freeze({...make('An internal check that callers guarantee failed: this is a bug in IronTrellis, not damage to the history.', INTERNAL_INVARIANT_STEP, INTERNAL_INVARIANT_STEP), errorReason: shown, ...at});
    // HISTORY_REJECTED does not prove damage: a library that can't check signatures gives it for a true history.
    const found = shown === 'HISTORY_REJECTED' ? make(text !== undefined ? `The history did not pass its replay check: ${text}.` : 'The history did not pass its replay check.', HISTORY_REJECTED_STEP)
      : make(text !== undefined ? `The history file is damaged: ${text}.` : 'The history file is damaged, out of order or fails a signature or hash check.', 'Stop writers and keep the history as evidence. Restore it from your last verified snapshot or backup.');
    // Membership in Core's closed set of replay codes is the whole test (not a shape), as for errorReason above.
    const rejectionCode = shown === 'HISTORY_REJECTED' && typeof rejection === 'string' && REPLAY_CODES.has(rejection) ? {rejectionCode: rejection} : {};
    // MR-352: every field make() gives is kept, except errorReason, which follows the closed-set rule.
    const {errorReason: _unclosed, ...kept} = found;
    return Object.freeze({...kept, ...(shown === undefined ? {} : {errorReason: shown}), ...rejectionCode, ...at});
  }
  return undefined;
}
/** The name verify and inspect used before FIX-PUBLIC-REFUSALS-01 (MEM52 drivers import it): the same mapping. */
export const anchorReadDiagnostic = publicRefusalDiagnostic;
/** Before the target, for an error whose own effect is not "none": the snapshot made nothing, but the error's step may have
 * written (its own words, before this sentence, say what). Carries the "possible" sentence (refusalShape.statesEffect). */
export const BEFORE_TARGET_POSSIBLE = 'No snapshot directory was created, but some files may have been written; check them as the next step says before running the command again.';
/** Whether the error states by itself that something may have been written: mayHaveCommitted, or its code's row says
 * "possible" (own data only; a Proxy or a failed look is not). */
function possibleOfItsOwn(error: unknown): boolean {
  try {
    if (error === null || typeof error !== 'object' || types.isProxy(error)) return false;
    if (own(error, 'mayHaveCommitted') === true) return true;
    const code = own(error, 'code');
    return typeof code === 'string' && Object.hasOwn(GATEWAY_REFUSAL_ROWS, code) && GATEWAY_REFUSAL_ROWS[code]!.effect === 'possible';
  } catch { return false; }
}
function build(error: unknown, phase: SnapshotFailurePhase): SnapshotPublicDiagnostic {
  const primary=replayClosePrimary(error), nextStep=remedy(phase);
  const known = publicRefusalDiagnostic(primary, 'snapshot', phase);
  if (phase === 'INCOMPLETE' && known?.errorReason === 'WORK_FILE_IO') {
    return Object.freeze({...known, nextStep: `The snapshot directory was started and is not complete. \`verify\` will refuse it. Delete the incomplete directory. ${known.nextStep}`});
  }
  if (known) return nextStep === undefined ? known : Object.freeze({...known, nextStep: `${known.nextStep} ${nextStep}`});
  // f22 step 3 (LAYER-DESIGN-02 §1, G14; MR-173, MR-175): the generic branch is completeRefusal. It reads only safe own data, never
  // an arbitrary object's phase, getters, cause or marker fields; the phase sentence is the outcome, and the phase remedy (after
  // the target exists) the next step, as before. Before the target, the code's row gives the next step (G14).
  // MR-175 (batch 15, the Builder's ruling on addendum 07): before the target the snapshot's effect is "none" only when the
  // error's own is. The host lease the snapshot takes first can stop after a link-back removed its temporary name
  // (HOST_ROLLBACK_INCOMPLETE, mayHaveCommitted; its row says "possible"): that refusal states "possible", never "No snapshot
  // was created." with effect none; the error's own words say what may have changed, and its row gives the next step.
  const ownPossible = phase === 'BEFORE_TARGET' && possibleOfItsOwn(primary);
  const done = completeRefusal(primary, {operation: 'snapshot', outcome: ownPossible ? BEFORE_TARGET_POSSIBLE : targetOutcome(phase), effect: phase === 'BEFORE_TARGET' && !ownPossible ? 'none' : 'possible',
    ...(nextStep === undefined ? {} : {nextStep})});
  return Object.freeze({...done});
}
/** phase is supplied only by the operation's internal control flow, never read
 * from an error or caller-created marker. Diagnostic failure cannot replace it.
 */
export function snapshotFailureDiagnostic(error: unknown, phase: SnapshotFailurePhase): SnapshotPublicDiagnostic {
  try { return build(error,phase); }
  catch { return Object.freeze({reason:UNKNOWN,detail:'unknown error',...(remedy(phase)===undefined?{}:{nextStep:remedy(phase)!})}); }
}
/** The CLI calls this only after an actual snapshot result, if reporting fails. */
export const completedSnapshotDiagnostic=(error: unknown): SnapshotPublicDiagnostic => snapshotFailureDiagnostic(error,'COMPLETE');
