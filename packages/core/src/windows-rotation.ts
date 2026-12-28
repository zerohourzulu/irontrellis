/**
 * f24 (SPEC-F24-06): publishing a witnessed key rotation on Windows while the history is open (defect X1), and the operator
 * approval of the helper that does it (section 3A) with the machine-local operator-record store (section 3B).
 *
 * Windows will not replace a file another handle has open, and the history is open whenever IronTrellis runs. The rename
 * that publishes a rotation with signed dispositions is therefore made by a short-lived Windows PowerShell child with
 * NtSetInformationFile(FileRenameInformationEx, replace | POSIX semantics) (platform.ts WINDOWS_ROTATION_HELPER_TEXT). This
 * module decides when the child runs, gives it its values, reads its exit status and the two names, retries a file in
 * use under a 10 s deadline and turns every other end into one refusal: code READ_UNAVAILABLE, reason
 * ROTATION_PUBLICATION_BLOCKED, a closed token and a stage.
 *
 * Every function here is reached only where windowsRotationRules() is true (process.platform win32, or the test seam);
 * on Linux and macOS nothing in this file runs.
 *
 * The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper
 * runs with the user's own rights and does only what that user could do. The prompt path ships off.
 */
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs";
import { constants, type BigIntStats } from "node:fs";
import * as os from "node:os";
import { basename, dirname, join, toNamespacedPath } from "node:path";
import { TEST_ENV, TEST_HOOKS } from "#test-seams";
import { EngineError } from "./errors.ts";
// MR-244 N4: one shared printable for f24's and f25's record texts.
import { printable } from "./printable.ts";
export { printable };
import { ownSeam } from "./seam-read.ts";
import { IRONTRELLIS_RELEASE } from "./format-releases.ts";
import {
  WINDOWS_APPROVAL_STEP_TEXT, WINDOWS_REQUEST_TIMEOUT_MS, WINDOWS_PROMPT_REQUEST_LIMIT_MS, WINDOWS_ROTATION_HELPER_TEXT, makeWindowsFolderPrivate, readRegularFileSync, windowsFinalPathIs, retryTransientSync,
  runWindowsApprovalStep, runWindowsHelper, windowsBuildTooOld, windowsExplicitAcl, windowsFileRules, type WindowsHelperRun,
  noteWindowsIdVerdict, windowsIdVerdict, windowsInoExact,
} from "./platform.ts";

/** A17: whether IronTrellis's own prompt and the request may run. Off until founder test 57 has passed; only a
 * commit that cites the Coordinator's ruling on the test-57 receipt turns it on, with its CHANGELOG line. */
export const WINDOWS_HELPER_PROMPT_PATH = false;
/** R10: how long a retried step (the check child, the publish child) keeps trying a file in use, in milliseconds. */
export const WINDOWS_ROTATION_DEADLINE_MS = 10_000;
/** A8: how long IronTrellis's own prompt waits for an answer. */
export const WINDOWS_PROMPT_LIMIT_MS = 120_000;
/** The helper text's sha256 (R6, A5: an approval is tied to it). */
export const WINDOWS_ROTATION_HELPER_SHA256 = createHash("sha256").update(WINDOWS_ROTATION_HELPER_TEXT).digest("hex");
/** The approval step's sha256. */
export const WINDOWS_APPROVAL_STEP_SHA256 = createHash("sha256").update(WINDOWS_APPROVAL_STEP_TEXT).digest("hex");
/** 3B item 4. */
export const OPERATOR_RECORD_VERSION = "irontrellis-operator-record/1";
/** R17: the reserved names of the trial's scratch files (R6 step 4), refused as a history path. */
export const ROTATION_TRIAL_NAME = /\.rotation\.pending\.json\.trial-\d+-[0-9a-f]{8}-[ab]$/;

/** R11's closed tokens. */
export type RotationBlockedToken = "EBUSY" | "EPERM" | "EACCES" | "ENOTSUP" | "ENOSYS" | "ACL_DIFFERS" | "OTHER" | "HELPER_NOT_APPROVED" | "HELPER_REFUSED" | "HELPER_PROMPT_DECLINED" | "HELPER_APPROVAL_UNAVAILABLE" | "ID_NOT_EXACT";
export type RotationStage = "preparation" | "publication";
/** The closed detail of a ROTATION_PUBLICATION_BLOCKED refusal. */
export type RotationBlockedDetail = Readonly<{
  reason: "ROTATION_PUBLICATION_BLOCKED"; token: RotationBlockedToken; stage: RotationStage; path: string; mayHaveCommitted: false;
  systemError?: number; architecture?: string; refusedBy?: Readonly<{ operator: string; account: string; at: string; writtenBy?: string }>;
  /** MR-272: Windows' own prompt ended with ERROR_CANCELLED (1223): declined, or closed unanswered by Windows. Names whose prompt it was, never who decided. */
  promptDeclined?: Readonly<{ account: string; at: string; writtenBy?: string }>;
  /** MR-280: why a file id was not exact: 1 FILE_ID_INFO unreadable, 2 a tag outside 3 to 7, 3 the 64-bit id is not the 128-bit id's packing. */
  idCheck?: number;
  /** MR-282 (2): the refusal could not be recorded because no approval step has made the record folder yet. */
  recordsFolderMissing?: boolean;
  folderCreatedBy?: string; recordsUnlisted?: true; storeKey?: string; recordNotWritten?: true; promptPath: boolean;
  /** The account that was refused for want of an approval: the approve step names it, since an administrator is often another account. */
  approveFor?: Readonly<{ sid: string; name: string }>;
  /** MR-260 A: the helper found PowerShell outside full language mode (class 20, error 1 to 3). */
  languageMode?: PowerShellLanguageMode;
}>;

const PREP_EFFECT = "Nothing was changed, and no key rotation was sent to any witness.";
const PUB_EFFECT = "Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write.";
/** MR-225 (5): the approve step, named plainly: the exact command, run by an administrator in an elevated terminal. */
export const WINDOWS_APPROVE_STEP = "An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history <path>.";
const APPROVE = WINDOWS_APPROVE_STEP;
/** The approve step for the refused account, by its SID (one word in cmd and in PowerShell, and never "*"). Without --account the
 * command approves the account that runs it, which is the administrator's. An account that was not read leaves the step as it is. */
const approveStepFor = (step: string, account: RotationBlockedDetail["approveFor"]): string =>
  account === undefined || !/^S-1-[0-9-]+$/.test(account.sid) ? step
    : step.replace("--history <path>.", () => "--history <path> --account " + account.sid + "." + (account.name === "" ? "" : " That is the account " + printable(account.name, 256) + "."));
const approveFor = (read: Pick<ApprovalRead, "sid" | "name">): Pick<RotationBlockedDetail, "approveFor"> => ({ approveFor: Object.freeze({ sid: read.sid, name: read.name }) });
type TextRow = Readonly<{ preparation?: string; publication?: string; nextPreparation: string; nextPublication?: string }>;
/** R11: the sentence at each stage and the next step, per token. <path> is the history; <arch> the architecture. */
/** MR-272: the 1223 sentence. <account> is whose prompt it was; the sentence never says that anyone decided. */
const PROMPT_DECLINED = "the Windows approval prompt for <account> was declined or closed unanswered at <time>. Windows closes an unanswered prompt as a refusal, so IronTrellis cannot tell which.";
export const ROTATION_BLOCKED_TEXT: Readonly<Record<RotationBlockedToken, TextRow>> = Object.freeze({
  EBUSY: {
    preparation: "The history file <path> cannot be replaced right now: Windows still reported files in its folder in use when the retries ended.",
    publication: "The history file <path> could not be replaced: Windows still reported that file or the prepared copy beside it in use when the retries ended. Another program, such as an antivirus, backup or indexing program or a reader of the history, can keep them open.",
    nextPreparation: "Run the command again. If it stops the same way, exclude the history's folder from the program that holds the file, or close that program or reader, and run the command again.",
  },
  EPERM: {
    preparation: "This key rotation was not started: Windows PowerShell could not be started, or was not allowed to make the system call that replaces a file that is open.",
    publication: "The history file <path> could not be replaced: Windows PowerShell could no longer be started, or was no longer allowed to make the system call that replaces a file that is open.",
    nextPreparation: "Allow %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe to run in full language mode for this account (AppLocker, application control, constrained language mode or security software can prevent it), and run the command again. If Node is started with its permission model, allow child processes.",
  },
  EACCES: {
    preparation: "This key rotation was not started: Windows refused this account the right to replace the history file <path> (the file may be marked read-only, or this account lacks Delete in its folder).",
    publication: "Windows refused this account the right to replace the history file <path>.",
    nextPreparation: "Clear the read-only attribute, or give this account Modify on the history's folder, and run the command again.",
  },
  ENOTSUP: {
    preparation: "This key rotation was not started: the disk that holds the history file <path> cannot replace a file that is open.",
    publication: "The rotation is accepted by the witnesses, but this disk refused to replace the history file <path>.",
    nextPreparation: "Keep the history on an NTFS disk on this computer, not on a FAT or exFAT disk or a network share, then run the command again.",
    nextPublication: "Do not move, copy or rename the history, its .rotation.pending.json record or the prepared copy beside it: the rotation is sealed to these files where they are. If a security, backup or synchronization program is installed, exclude the history's folder from it and run the command again. If it stops the same way, run irontrellis status on the history and keep its output and the folder for support.",
  },
  ENOSYS: {
    preparation: "This key rotation was not started: this version of Windows cannot replace a file that is open.",
    nextPreparation: "Run the command on Windows 10 version 1709 or later, or Windows Server 2019 or later.",
  },
  ACL_DIFFERS: {
    preparation: "The history file <path> has its own access list, which a key rotation would not keep.",
    nextPreparation: "Set the protection on the history's folder (PLATFORMS section 3) and remove the file's own entries, then run the command again.",
  },
  OTHER: {
    publication: "The history file <path> could not be replaced: the step that replaces it stopped before it finished.",
    nextPreparation: "Run the command again. If it stops the same way, run irontrellis status on the history and keep its output for support.",
  },
  HELPER_NOT_APPROVED: {
    preparation: "This key rotation was not started: publishing it on Windows uses a small Windows PowerShell helper, and no administrator has approved that helper for the history file <path> on this computer. This command has no window in which to ask.",
    publication: "The history file <path> could not be replaced: no administrator has approved the Windows publication helper for it on this computer.",
    nextPreparation: APPROVE + " Then run this command again. irontrellis doctor shows the state of the approval.",
  },
  HELPER_REFUSED: {
    preparation: "This key rotation was not started: the Windows publication helper was refused by <operator> (<account>) at <time>.",
    publication: "The history file <path> could not be replaced: the Windows publication helper was refused by <operator> (<account>) at <time>.",
    nextPreparation: APPROVE + " Then run this command again.",
  },
  // MR-272: Windows returns the same ERROR_CANCELLED (1223) for a No and for a prompt it closed after nobody answered.
  HELPER_PROMPT_DECLINED: {
    preparation: "This key rotation was not started: " + PROMPT_DECLINED,
    publication: "The history file <path> could not be replaced: " + PROMPT_DECLINED,
    nextPreparation: APPROVE + " Then run this command again.",
  },
  // MR-280: the helper compares, on every handle it holds, the 64-bit id with the 128-bit FILE_ID_INFO.
  ID_NOT_EXACT: {
    preparation: "This key rotation was not started: Windows did not give an exact file id for the history file <path>. On this volume the 64-bit id does not match the 128-bit id, or uses a form IronTrellis does not accept, so IronTrellis cannot be sure it acts on the same file.",
    publication: "The history file <path> could not be replaced: Windows did not give an exact file id for it. On this volume the 64-bit id does not match the 128-bit id, or uses a form IronTrellis does not accept.",
    nextPreparation: "Keep the history on an NTFS volume and run the command again. ReFS and Dev Drive are not supported (known issue 128).",
  },
  HELPER_APPROVAL_UNAVAILABLE: {
    preparation: "This key rotation was not started: the approval that the Windows publication helper needs could not be asked for or was not answered, or the stored approval could not be read as written by an administrator.",
    publication: "The history file <path> could not be replaced: the approval that the Windows publication helper needs could not be asked for or was not answered, or the stored approval could not be read as written by an administrator.",
    nextPreparation: APPROVE + " If that reports a problem with the stored approval, it prints the registry key to inspect.",
  },
});
/** MR-260 A: the PowerShell language modes the helper names before it does anything (class 20, error 1, 2 and 3). */
export type PowerShellLanguageMode = "ConstrainedLanguage" | "RestrictedLanguage" | "NoLanguage";
const LANGUAGE_MODES: Readonly<Record<number, PowerShellLanguageMode>> = Object.freeze({ 1: "ConstrainedLanguage", 2: "RestrictedLanguage", 3: "NoLanguage" });
/** The language mode a class-20 end names, or nothing (a class 20 without one is a failed start of the helper's calls). */
export const languageModeOf = (klass: number | undefined, error: number | undefined): PowerShellLanguageMode | undefined =>
  klass === 20 && error !== undefined ? LANGUAGE_MODES[error] : undefined;
const LANGUAGE_NEXT = "An administrator must let %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe run in full language mode for this account (in AppLocker, a script rule that allows this account's PowerShell; or an exception in the application-control policy), then run the command again.";
/** MR-260 A: the EPERM sentences when the helper names a language mode (<mode> is the mode), and their next step. */
export const ROTATION_LANGUAGE_TEXT: Readonly<Record<RotationStage, string> & { next: string }> = Object.freeze({
  preparation: "This key rotation was not started: Windows PowerShell runs in <mode> mode for this account, not in full language mode, so the publication helper cannot run. AppLocker or application-control script rules put PowerShell in that mode.",
  publication: "The history file <path> could not be replaced: Windows PowerShell now runs in <mode> mode for this account, not in full language mode, so the publication helper cannot run. AppLocker or application-control script rules put PowerShell in that mode.",
  next: LANGUAGE_NEXT,
});
const LANGUAGE_SENTENCE = ROTATION_LANGUAGE_TEXT;
/** R11's architecture sentence (R9 step 2, MR-204). */
const ARCH_SENTENCE = "This key rotation was not started: on Windows this release supports the 64-bit x64 build of Node only, and this Node is <arch>.";
const ARCH_NEXT = "Run the command with the 64-bit x64 build of Node.";
/** The effect sentence of each stage. */
export const ROTATION_BLOCKED_EFFECT: Readonly<Record<RotationStage, string>> = Object.freeze({ preparation: PREP_EFFECT, publication: PUB_EFFECT });
/** Known issue 128: an id refusal at preparation can come after the prompt, when an approval may already be recorded and the
 * witnesses may already have been read; what holds is that the history is unchanged and no rotation was sent (Astra, C2 review). */
export const ID_NOT_EXACT_PREP_EFFECT = "The history was not changed, and no key rotation was sent to any witness. An approval given at the prompt may already be recorded.";

const fill = (text: string, detail: RotationBlockedDetail): string => text.replaceAll("<path>", detail.path).replaceAll("<arch>", detail.architecture ?? "")
  .replaceAll("<operator>", detail.refusedBy?.operator ?? "").replaceAll("<account>", detail.refusedBy?.account ?? detail.promptDeclined?.account ?? "").replaceAll("<time>", detail.refusedBy?.at ?? detail.promptDeclined?.at ?? "");
/** A10's sentence (and its second sentence when the line was written by another account than it names). */
/** MR-230 N1: a record folder not owned by Administrators or SYSTEM is untrusted, said so, with what an administrator does. */
export function folderCreatedSentence(by: string): string {
  return "The record folder was created by " + printable(by) + ", who can change or delete these records, so they are not trusted. " + RECORDS_FOLDER_STEP;
}
/** MR-462 (c): the approval step makes the record folder only where %ProgramData%\IronTrellis does not exist (platform.ts, the folder
 * block of WINDOWS_APPROVAL_STEP_TEXT), so the whole folder is the one to move aside. */
export const RECORDS_FOLDER_STEP = "An administrator can move the whole folder %ProgramData%\\IronTrellis aside; the next approval step creates it again.";
/** MR-282 (2): the exact command that makes the record folder on a computer where no approval step has run yet. */
export const RECORDS_FOLDER_MAKE = "To make it, an administrator runs, in a terminal opened as administrator: irontrellis windows approve-helper --history <path> --once (this also approves one key rotation of that history; irontrellis windows revoke-helper --history <path> withdraws it).";
/** MR-282 (2): no record folder yet (no approval step has run on this computer). */
/** MR-294: the one line for a refusal or briefing not recorded because the record folder does not exist yet. */
export function recordsFolderNotRecorded(what: "refusal" | "briefing" | "approval" | "revocation", historyPath: string, withCommand = true): string {
  return "This " + what + " was not recorded: the operator-records folder does not exist yet" + (withCommand ? "; an administrator creates it with: irontrellis windows approve-helper --history " + historyPath : "") + ".";
}
/** MR-230 N6: the record folder could not be listed by this account. */
export const RECORDS_UNLISTED_SENTENCE = "This account could not list the record folder, so refusals on record there cannot be shown. " + RECORDS_FOLDER_STEP;
/** A10's record on file: a refusal at IronTrellis's own menu (a person chose), or MR-272's declined-or-unanswered Windows prompt. */
export type OnRecord = Readonly<{ declined?: false; operator: string; account: string; at: string; writtenBy?: string }> | Readonly<{ declined: true; account: string; at: string; writtenBy?: string }>;
export function refusalOnRecordSentence(by: OnRecord): string {
  const written = by.writtenBy === undefined ? "" : " " + printable(by.writtenBy, 240);
  if (by.declined === true) return "The Windows approval prompt for " + printable(by.account) + " was declined or closed unanswered at " + printable(by.at, 60) + " (Windows closes an unanswered prompt as a refusal)." + written;
  return "The Windows publication helper was refused by " + printable(by.operator) + " (" + printable(by.account) + ") at " + printable(by.at, 60) + "." + written;
}
/** MR-272: where an on-record finding goes in a refusal's detail (refusedBy only for a person's own choice). */
export const onRecordDetail = (by: OnRecord | undefined): Partial<Pick<RotationBlockedDetail, "refusedBy" | "promptDeclined">> =>
  by === undefined ? {} : by.declined === true ? { promptDeclined: { account: by.account, at: by.at, ...(by.writtenBy === undefined ? {} : { writtenBy: by.writtenBy }) } }
    : { refusedBy: { operator: by.operator, account: by.account, at: by.at, ...(by.writtenBy === undefined ? {} : { writtenBy: by.writtenBy }) } };
const onRecordOf = (detail: Partial<RotationBlockedDetail>): OnRecord | undefined =>
  detail.refusedBy !== undefined ? detail.refusedBy : detail.promptDeclined !== undefined ? { declined: true, ...detail.promptDeclined } : undefined;
/** The text a surface prints for a ROTATION_PUBLICATION_BLOCKED refusal, from its closed detail only. */
export function rotationBlockedText(detail: RotationBlockedDetail): Readonly<{ sentence: string; nextStep: string; effect: string }> {
  const row = ROTATION_BLOCKED_TEXT[detail.token];
  const stage = detail.stage;
  let sentence: string;
  if (detail.token === "ENOSYS" && detail.architecture !== undefined) sentence = fill(ARCH_SENTENCE, detail);
  else if (detail.token === "EPERM" && detail.languageMode !== undefined) sentence = fill(LANGUAGE_SENTENCE[stage], detail).replaceAll("<mode>", detail.languageMode);
  else {
    sentence = fill((stage === "publication" ? row.publication : row.preparation) ?? row.preparation ?? row.publication ?? "", detail);
    if (detail.token === "HELPER_NOT_APPROVED" && stage === "preparation" && !detail.promptPath) sentence = sentence.replace(" This command has no window in which to ask.", "");
  }
  const before: string[] = [];
  const onRecord = onRecordOf(detail);
  if (onRecord !== undefined && !(detail.token === "HELPER_REFUSED" && detail.refusedBy !== undefined) && !(detail.token === "HELPER_PROMPT_DECLINED" && detail.promptDeclined !== undefined)) before.push(refusalOnRecordSentence(onRecord));
  if (detail.folderCreatedBy !== undefined) before.push(folderCreatedSentence(detail.folderCreatedBy));
  if (detail.recordsUnlisted === true) before.push(RECORDS_UNLISTED_SENTENCE);
  if (detail.token === "HELPER_REFUSED" && detail.refusedBy?.writtenBy !== undefined) sentence += " " + printable(detail.refusedBy.writtenBy, 240);
  if (detail.token === "HELPER_PROMPT_DECLINED" && detail.promptDeclined?.writtenBy !== undefined) sentence += " " + printable(detail.promptDeclined.writtenBy, 240);
  if (detail.storeKey !== undefined) sentence += " The key is HKLM\\" + detail.storeKey + ".";
  // MR-294: a refusal not recorded because the folder is missing says so in one line; the command is named once (the
  // HELPER_NOT_APPROVED next step already names it).
  if (detail.recordNotWritten === true) sentence += detail.recordsFolderMissing === true ? " " + recordsFolderNotRecorded("refusal", detail.path, detail.token !== "HELPER_NOT_APPROVED") : " This refusal could not be recorded in the operator-record store.";
  const next = detail.token === "ENOSYS" && detail.architecture !== undefined ? ARCH_NEXT
    : detail.token === "EPERM" && detail.languageMode !== undefined ? LANGUAGE_NEXT
    : fill(approveStepFor(stage === "publication" && row.nextPublication !== undefined ? row.nextPublication : row.nextPreparation, detail.approveFor), detail);
  return Object.freeze({ sentence: [...before, sentence].join(" "), nextStep: next, effect: detail.token === "ID_NOT_EXACT" && stage === "preparation" ? ID_NOT_EXACT_PREP_EFFECT : ROTATION_BLOCKED_EFFECT[stage] });
}

/** The refusal. */
export function rotationBlocked(token: RotationBlockedToken, stage: RotationStage, path: string, extra: Partial<Omit<RotationBlockedDetail, "reason" | "token" | "stage" | "path" | "mayHaveCommitted" | "promptPath">> = {}): EngineError {
  const detail: RotationBlockedDetail = Object.freeze({ ...extra, reason: "ROTATION_PUBLICATION_BLOCKED", token, stage, path, mayHaveCommitted: false, promptPath: promptPathOn() });
  const text = rotationBlockedText(detail);
  return new EngineError("READ_UNAVAILABLE", text.sentence + " " + text.effect, { ...detail, reason: "ROTATION_PUBLICATION_BLOCKED" });
}

// ---------------------------------------------------------------- test seams (inert in a published build)
/** What a test may put in place of the Windows parts (#test-seams, never a public option). */
export type WindowsRotationSeams = Readonly<{
  /** Take the Windows branch on any host (the stand-in child must then be given). */
  windows?: boolean;
  arch?: string; release?: string;
  /** The stand-in child: called instead of the real one, with the mode, the IRX_* values and the note descriptor (approval mode). */
  runner?: (mode: string, values: Readonly<Record<string, string>>, noteFd?: number, timeoutMs?: number) => WindowsHelperRun;
  /** MR-388 (tests): scales the request's two limits together (0 < scale <= 1), so a test drives the product's own limits. */
  requestLimitScale?: number;
  /** Called before every child, real or stand-in (counts, recorded argument checks). */
  onChild?: (mode: string, values: Readonly<Record<string, string>>) => void;
  /** MR-339 (tests): why an operator-record line was not written (a closed reason), with its kind. */
  onRecordRefused?: (kind: string, reason: string) => void;
  sleep?: (ms: number) => void; clock?: () => number;
  /** A folder to use as the private TEMP (instead of one made private by f21 section 3A). */
  privateTemp?: () => string;
  /** The access-list comparison of R9 step 5: return true when they differ. */
  aclDiffers?: (history: string, copy: string) => boolean;
  /** The operator-record folder (instead of %ProgramData%\IronTrellis\operator-records). */
  records?: string;
  /** Turn the prompt path on for a test of IronTrellis's own handling (A17 keeps it off in every build). */
  promptPath?: boolean;
  /** Whether standard input and standard error are terminals. */
  tty?: boolean;
  /** IronTrellis's own prompt: write the text, then wait for one line (undefined: end of input or no answer in time). */
  terminal?: Readonly<{ write: (text: string) => void; read: (limitMs: number) => Promise<string | undefined> }>;
  /** The local zone of a time: offset and name. */
  zone?: (date: Date) => Readonly<{ offset: string; name: string }>;
  /** Skip the helper text's own gate (class 28) and give the parent an approval: for the publication tests that run before
   * an elevated job has seeded HKLM. */
  approved?: boolean;
}>;
// Null-prototype, so a polluted Object.prototype can never supply a seam (TEST-SEAMS-01).
let seams: WindowsRotationSeams = Object.freeze(Object.create(null) as WindowsRotationSeams);
ownSeam(TEST_HOOKS, "register")?.("setWindowsRotationSeamsForTests", (values?: WindowsRotationSeams & Readonly<{ forgetCovering?: boolean }>) => {
  seams = Object.freeze(Object.assign(Object.create(null) as WindowsRotationSeams, values ?? {}));
  if (values?.forgetCovering === true) coveringByEvent.clear();
});
const testApproved = (): boolean => seams.approved === true || ownSeam(TEST_ENV, "envValue")?.("IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED") === "1";
const promptPathOn = (): boolean => WINDOWS_HELPER_PROMPT_PATH || seams.promptPath === true;
const now = (): number => seams.clock?.() ?? Date.now();

/** Whether the f24 branch runs: Windows (windowsFileRules), or a test that asked for it through the seam. */
export function windowsRotationRules(): boolean {
  return windowsFileRules() || seams.windows === true;
}
const helperText = (): string => testApproved() ? WINDOWS_ROTATION_HELPER_TEXT.replace("if($g -eq 0){ Q 28 0 }", () => "if($g -eq 0){ $g=1 }") : WINDOWS_ROTATION_HELPER_TEXT;

// ---------------------------------------------------------------- the child and its exit status (R4 to R7)
/** R7's classes. */
export const HELPER_CLASSES: ReadonlySet<number> = new Set([0, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 36]);
export type HelperEnd = Readonly<{ klass: number; error: number }> | Readonly<{ klass: undefined; error: undefined }>;
/** The class and Windows error number of one run; klass undefined for "any other end" (a kill, a start failure, status 1). */
export function helperEnd(run: WindowsHelperRun): HelperEnd {
  if (run.error !== undefined || run.signal !== null || run.status === null || !Number.isSafeInteger(run.status) || run.status < 0) return { klass: undefined, error: undefined };
  const klass = Math.floor(run.status / 100000), error = run.status % 100000;
  if (!HELPER_CLASSES.has(klass) || (klass === 0 && error !== 0)) return { klass: undefined, error: undefined };
  return { klass, error };
}
/** A start that failed with ENOENT, EPERM, EACCES or UNKNOWN (probe PB4b): the program could not be started. */
const startFailed = (run: WindowsHelperRun): boolean => run.error !== undefined && run.error !== "ETIMEDOUT";

function child(mode: string, values: Readonly<Record<string, string>>, temp: string, noteFd?: number, timeoutMs?: number): WindowsHelperRun {
  const all = Object.freeze({ IRX_MODE: mode, ...values });
  seams.onChild?.(mode, all);
  if (seams.runner !== undefined) return seams.runner(mode, all, noteFd, timeoutMs);
  return runWindowsHelper(helperText(), all, temp, { ...(noteFd === undefined ? {} : { stdoutFd: noteFd }), ...(timeoutMs === undefined ? {} : { timeoutMs }) });
}

/** R5: one private TEMP per step (f21 section 3A), removed by identity when the step ends. */
/** A private TEMP that cannot be made (icacls.exe or whoami.exe missing or refused) is the EPERM refusal of its stage. */
function makePrivate(folder: string, stage: RotationStage, path: string): void {
  try { makeWindowsFolderPrivate(folder); } catch { throw rotationBlocked("EPERM", stage, path); }
}
function withPrivateTemp<T>(use: (folder: string) => T, stage: RotationStage = "preparation", path = ""): T {
  if (seams.privateTemp !== undefined) return use(seams.privateTemp());
  const folder = fs.mkdtempSync(join(os.tmpdir(), "itr-"));
  const identity = fs.lstatSync(folder, { bigint: true });
  try {
    makePrivate(folder, stage, path);
    return use(folder);
  } finally {
    const nowStat = fs.lstatSync(folder, { bigint: true, throwIfNoEntry: false });
    if (nowStat !== undefined && nowStat.isDirectory() && nowStat.dev === identity.dev && nowStat.ino === identity.ino) {
      try { fs.rmSync(folder, { recursive: true, force: true, maxRetries: 3 }); } catch { /* left for the next pass */ }
    }
  }
}
async function withPrivateTempAsync<T>(use: (folder: string) => Promise<T>, path = ""): Promise<T> {
  if (seams.privateTemp !== undefined) return use(seams.privateTemp());
  const folder = fs.mkdtempSync(join(os.tmpdir(), "itr-"));
  const identity = fs.lstatSync(folder, { bigint: true });
  try {
    makePrivate(folder, "preparation", path);
    return await use(folder);
  } finally {
    const nowStat = fs.lstatSync(folder, { bigint: true, throwIfNoEntry: false });
    if (nowStat !== undefined && nowStat.isDirectory() && nowStat.dev === identity.dev && nowStat.ino === identity.ino) {
      try { fs.rmSync(folder, { recursive: true, force: true, maxRetries: 3 }); } catch { /* left for the next pass */ }
    }
  }
}

// ---------------------------------------------------------------- the approval (section 3A) as the helper reads it
/** One approval record under HKLM: its registry values as written by the approval step. */
export type ApprovalRecord = Readonly<Record<string, string>>;
/** What the helper's approval mode reports: the account and session facts, the approval store and the
 * operator-record folder (3B items 2 and 3, owners read by the helper). */
export type ApprovalRead = Readonly<{
  sid: string; name: string; session: number; interactive: boolean; connect: number; machine: string; computer: string; at: number; programData: string;
  /** MR-227 M1: the SID of the account an approve or revoke named (--account), when the read was asked for it. */
  also: string;
  /** MR-230 N6: the helper could not list the record folder. */
  unlisted: boolean;
  store: "absent" | "trusted" | "untrusted"; storeKey: string; records: readonly ApprovalRecord[];
  folders: readonly Readonly<{ path: string; ownerSid: string; ownerName: string; reparse: boolean }>[]; files: readonly Readonly<RecordFileFacts>[];
  /** MR-280: the helper's id check on its own held handle of the history (absent when it could not open it). */
  idCheck?: Readonly<{ check: number; vol64: string; tagged: boolean; vol: string; ino: string }>;
}>;
/** MR-308 (audit M3): a record file's owner and reparse flag, with the identity of the handle they were read on (vol, ino as
 * Node reports them; check 0 when the helper found the 64-bit id exact). Its contents are trusted only through a handle with this
 * identity. */
export type RecordFileFacts = { name: string; ownerSid: string; ownerName: string; reparse: boolean; vol: string; ino: string; check: string };
const NOTE_LIMIT = 256 * 1024;
const unhex = (text: string | undefined): string => Buffer.from(text ?? "", "hex").toString("utf8");
/** Parses an approval-mode note: lines "tag hex(key) hex(value)". */
export function parseApprovalNote(note: string): ApprovalRead {
  const me = new Map<string, string>(), store = new Map<string, string>(), records = new Map<string, Record<string, string>>();
  const folders: { path: string; ownerSid: string; ownerName: string; reparse: boolean }[] = [], files: RecordFileFacts[] = [];
  let unlisted = false;
  const ids = new Map<string, string>();
  for (const line of note.split(/\r?\n/)) {
    const [tag, k, v] = line.trim().split(" ");
    if (tag === undefined || tag === "" || k === undefined) continue;
    const key = unhex(k), value = unhex(v);
    if (tag === "me") me.set(key, value);
    else if (tag === "id") ids.set(key, value);
    else if (tag === "list") { if (key === "unlisted") unlisted = value === "1"; }
    else if (tag === "store") store.set(key, value);
    else if (/^r\d+$/.test(tag)) { const r = records.get(tag) ?? {}; r[key] = value; records.set(tag, r); }
    else if (tag === "folder" || tag === "file") {
      // "sid|name|reparse": an owner that could not be read is empty (never an error, MR-227 H2); reparse is "1" for a link.
      const [ownerSid = "", ownerName = "", reparse = "0", vol = "", ino = "", check = "1"] = value.split("|");
      const owner = { ownerSid, ownerName, reparse: reparse === "1" };
      if (tag === "folder") folders.push({ path: key, ...owner }); else files.push({ name: key, ...owner, vol, ino, check });
    }
  }
  const state = store.get("state");
  return Object.freeze({
    sid: me.get("sid") ?? "", name: me.get("name") ?? "", session: Number(me.get("session") ?? "0"), interactive: me.get("interactive") === "True",
    connect: Number(me.get("connect") ?? "-1"), machine: me.get("machine") ?? "", computer: me.get("computer") ?? "", at: Number(me.get("now") ?? "0"),
    programData: me.get("programdata") ?? "", also: me.get("also") ?? "", unlisted: unlisted, store: state === "trusted" || state === "untrusted" ? state : "absent", storeKey: store.get("key") ?? "",
    records: Object.freeze([...records.values()].map((r) => Object.freeze(r))), folders: Object.freeze(folders), files: Object.freeze(files),
    ...(ids.has("check") ? { idCheck: Object.freeze({ check: Number(ids.get("check")), vol64: ids.get("vol64") ?? "", tagged: ids.get("tagged") === "1", vol: ids.get("vol") ?? "", ino: ids.get("ino") ?? "" }) } : {}),
  });
}
/** The helper in approval mode: one short read, no prompt. A failed start or class 20 is EPERM; any other failed end is
 * HELPER_APPROVAL_UNAVAILABLE. */
function readApproval(scope: string, temp: string, stage: RotationStage, path: string, also?: string, timeoutMs?: number): ApprovalRead {
  if (testApproved() && seams.runner === undefined && !windowsFileRules()) return testApproval(scope);
  const note = join(temp, "approval");
  const fd = fs.openSync(note, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR, 0o600);
  let run: WindowsHelperRun;
  try { run = child("approval", { IRX_SCOPE: scope, IRX_SCOPE_OPEN: toNamespacedPath(scope), IRX_HELPER_SHA: WINDOWS_ROTATION_HELPER_SHA256, ...(also === undefined ? {} : { IRX_ALSO: also }) }, temp, fd, timeoutMs); } finally { fs.closeSync(fd); }
  let text = "";
  try {
    const bytes = readRegularFileSync(note);
    // MR-395: an oversized note is a failed read of the approval, not a PowerShell that could not start (MR-227 H2 rule below).
    if (bytes.length > NOTE_LIMIT) throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", stage, path);
    text = bytes.toString("latin1");
  } finally { try { fs.unlinkSync(note); } catch { /* removed with the folder */ } }
  const end = helperEnd(run);
  // MR-227 H2: PowerShell missing or held to constrained language is EPERM; any other failed read of the approval is
  // HELPER_APPROVAL_UNAVAILABLE (never the AppLocker step for, say, a folder whose owner this account cannot read).
  if (startFailed(run) || end.klass === 20) throw rotationBlocked("EPERM", stage, path, { ...(end.klass === undefined ? {} : { systemError: end.error }), ...(languageModeOf(end.klass, end.error) === undefined ? {} : { languageMode: languageModeOf(end.klass, end.error)! }) });
  if (end.klass !== 0) throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", stage, path, end.klass === undefined ? {} : { systemError: end.error });
  const read = parseApprovalNote(text);
  if (read.idCheck !== undefined && read.idCheck.vol !== "") noteWindowsIdVerdict(read.idCheck.vol, read.idCheck.ino, { vol64: read.idCheck.vol64, tagged: read.idCheck.tagged, check: read.idCheck.check });
  return testApproved() ? withTestApproval(read, scope) : read;
}
/** The approval a test is given (seam "approved"): always, for this account and this history, in the read's own store. */
function testRecord(read: Pick<ApprovalRead, "sid" | "machine" | "computer" | "idCheck">, scope: string): ApprovalRecord {
  // MR-308 (audit M4, M6): bound like a real approval, to the full volume serial the read reports and the history's folder.
  let dir = ""; try { dir = fs.statSync(dirname(scope), { bigint: true }).ino.toString(); } catch { /* no folder: unbound, refused */ }
  return Object.freeze({ version: "1", id: "7e57".padEnd(32, "0"), kind: "always", account: read.sid, accountName: "test", path: scope, machine: read.machine, computer: read.computer,
    helper: WINDOWS_ROTATION_HELPER_SHA256, approver: "test", approverSid: read.sid, method: "already elevated", at: "0", itVersion: "test", audit: "unknown", auditAt: "0",
    vol64: read.idCheck?.check === 0 ? read.idCheck.vol64 : "", dir });
}
function withTestApproval(read: ApprovalRead, scope: string): ApprovalRead {
  return Object.freeze({ ...read, store: "trusted" as const, records: Object.freeze([...read.records.filter((r) => r.id !== testRecord(read, scope).id), testRecord(read, scope)]) });
}
function testApproval(scope: string): ApprovalRead {
  const base = { sid: "S-1-5-21-0-0-0-1001", name: "TEST\\operator", session: 1, interactive: true, connect: 0, machine: "test-machine", computer: "TEST", at: now(), programData: seams.records ?? os.tmpdir(), also: "", unlisted: false,
    store: "trusted" as const, storeKey: "", folders: [], files: [], idCheck: Object.freeze({ check: 0, vol64: "1", tagged: false, vol: "0", ino: "0" }) };
  return Object.freeze({ ...base, records: Object.freeze([testRecord(base, scope)]) });
}
const samePath = (a: string | undefined, b: string): boolean => a !== undefined && a.toLowerCase() === b.toLowerCase();
const forMe = (read: ApprovalRead, r: ApprovalRecord, scope: string): boolean => forAccount(read, r, scope, read.sid) || forAccount(read, r, scope, "*");
/** A record on this machine for this history and exactly the account 'account' (a SID or "*"). */
const forAccount = (read: ApprovalRead, r: ApprovalRecord, scope: string, account: string): boolean => r.version === "1" && read.machine !== "" && r.machine === read.machine &&
  r.computer === read.computer && r.path === scope && account !== "" && r.account === account; // MR-308 (audit M4): case-preserving
/** A5: whether a record is a valid approval at a preparation of the history whose identity is 'identity'. */
export function validApproval(read: ApprovalRead, r: ApprovalRecord, scope: string, identity: Readonly<{ dev: bigint; ino: bigint }>, ownRequest?: string): boolean {
  if (!forMe(read, r, scope) || r.tomb !== undefined || r.helper !== WINDOWS_ROTATION_HELPER_SHA256) return false;
  // MR-396 (positive binding): an approval written for a prompt's request counts only once the rotation that asked for it accepted
  // it (its approved-* line); the asking rotation itself (ownRequest) is the one place that accepts it. approve-helper's carry none.
  if (typeof r.request === "string" && r.request !== "" && r.request !== ownRequest && !requestAccepted(read, scope, r)) return false;
  // MR-308 (audit M4, M6): bound to the history's folder (full 64-bit volume serial as the helper read it, and the folder's id);
  // an approval written before this binding does not match: approve-helper again (no silent migration).
  if (!approvalBound(read, r, scope)) return false;
  if (r.kind === "always") return true;
  return r.kind === "once" && r.vol === identity.dev.toString() && r.fid === identity.ino.toString() && Number(r.expires) > read.at;
}
function approvalBound(read: ApprovalRead, r: ApprovalRecord, scope: string): boolean {
  const vol64 = read.idCheck?.check === 0 ? read.idCheck.vol64 : "";
  let dir = "";
  try { dir = fs.statSync(dirname(scope), { bigint: true }).ino.toString(); } catch { return false; }
  return typeof r.vol64 === "string" && r.vol64 !== "" && r.vol64 === vol64 && typeof r.dir === "string" && r.dir === dir;
}
const validOf = (read: ApprovalRead, scope: string, identity: Readonly<{ dev: bigint; ino: bigint }>): ApprovalRecord | undefined =>
  read.store === "trusted" ? read.records.find((r) => validApproval(read, r, scope, identity)) : undefined;
/** The real path the approval is scoped to (A5: compared as Windows compares names). */
const scopeOf = (path: string): string => { try { return fs.realpathSync.native(path); } catch { return path; } };

// ---------------------------------------------------------------- the operator-record store (section 3B)
export type OperatorRecordLine = Readonly<{ version: string; id: string; kind: string; at: string; zone: Readonly<{ offset: string; name: string }>;
  machine: Readonly<{ id: string; name: string }>; account: Readonly<{ id?: string; sid?: string; name?: string }>; identity?: string; scope: Readonly<{ path: string; historyId?: string }>;
  body: Readonly<Record<string, unknown>> }>;
const pad = (n: number): string => String(n).padStart(2, "0");
/** The local offset and Windows zone name of 'date'. */
function zoneOf(date: Date): Readonly<{ offset: string; name: string }> {
  if (seams.zone !== undefined) return seams.zone(date);
  const minutes = -date.getTimezoneOffset(), sign = minutes < 0 ? "-" : "+", abs = Math.abs(minutes);
  const name = /\d{1,2}:\d{2}:\d{2}\s(?:AM|PM)\s(.+)$/.exec(date.toLocaleTimeString("en-US", { timeZoneName: "long" }))?.[1] ?? "local time";
  return { offset: sign + pad(Math.floor(abs / 60)) + ":" + pad(abs % 60), name };
}
/** "2026-11-29 18:50:11 -08:00 (Pacific Standard Time)": the computer's local time with its offset and zone name. */
/** MR-227 M2: a field read from a record line, printed: control and format characters (escapes, bidi marks) removed, capped. */
export function localTimeWithZone(iso: string): string {
  const date = new Date(iso);
  // MR-227 M2: a time that does not parse is never an error (3B item 4); readers skip such lines before this.
  if (!Number.isFinite(date.getTime())) return printable(iso, 40);
  const zone = zoneOf(date);
  const [h, m] = zone.offset.slice(1).split(":").map(Number);
  const shifted = new Date(date.getTime() + (zone.offset.startsWith("-") ? -1 : 1) * ((h ?? 0) * 60 + (m ?? 0)) * 60000);
  const text = shifted.toISOString().replace("T", " ").slice(0, 19);
  return text + " " + zone.offset + " (" + zone.name + ")";
}
const recordsFolder = (read: ApprovalRead): string => seams.records ?? join(read.programData, "IronTrellis", "operator-records");
/** 3B item 5: append one line to this account's own file. A line that cannot be written does not change the outcome: false. */
/** The files this process created in the record store, by path, with their identity (MR-227 M3: only these, or a file the
 * helper reported as this account's own, are appended to). MR-339: the identity is the one read on the creating handle (the
 * helper's "made" facts: volume serial, file id and its exactness check), so a later append whose approval read predates the
 * file (the publication's "used" line) still binds its open to that very file; a file swapped in since is refused. */
type RecordFileIdentity = Readonly<{ vol: string; ino: string; check: string }>;
const createdRecordFiles = new Map<string, RecordFileIdentity>();
const isCreatedRecordFile = (file: string, s: Readonly<{ dev: bigint; ino: bigint }>): boolean => {
  const c = createdRecordFiles.get(file);
  return c !== undefined && c.ino === s.ino.toString() && c.vol === s.dev.toString();
};
/** MR-227 M3: why this account's record file cannot be used (a link, not this account's own file, a folder that is a link),
 * or undefined. Read before every append; also named by doctor. */
export function recordFileBlocked(read: ApprovalRead): string | undefined {
  const folder = recordsFolder(read), file = join(folder, read.sid + ".jsonl");
  const realIs = (p: string): boolean => { try { return windowsFileRules() ? windowsFinalPathIs(p) : fs.realpathSync(p) === p; } catch { return false; } };
  for (const f of [dirname(folder), folder]) {
    const d = fs.lstatSync(f, { throwIfNoEntry: false });
    if (d === undefined) continue;
    if (d.isSymbolicLink() || !d.isDirectory() || read.folders.some((x) => samePath(x.path, f) && x.reparse) || !realIs(f)) return "the folder " + f + " is a link or not a folder";
  }
  const s = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
  if (s === undefined) return undefined;
  if (s.isSymbolicLink() || !s.isFile() || s.nlink !== 1n) return "the file " + file + " is a link or not a single regular file";
  if (isCreatedRecordFile(file, s)) return undefined;
  const owner = read.files.find((x) => x.name.toLowerCase() === (read.sid + ".jsonl").toLowerCase());
  // MR-230 N3: this account's own file is owned by its SID, or by Administrators or SYSTEM (a file made from an elevated
  // terminal is owned by Administrators).
  // UNFINISHED(U-0015): an exact file whose owner query failed (empty SID) still passes; the reader skips the writer's link and parent checks.
  if (owner === undefined || owner.reparse || (owner.ownerSid !== read.sid && owner.ownerSid !== "S-1-5-32-544" && owner.ownerSid !== "S-1-5-18")) return "the file " + file + " is not this account's own (its owner: " + (owner?.ownerName || owner?.ownerSid || "unknown") + ")";
  return undefined;
}
/** Whether the file ends inside a line: its writer was killed. The next line then starts with a newline, so only the torn one is lost. */
export function endsInsideLine(fd: number, size: number): boolean {
  const last = Buffer.alloc(1);
  return size > 0 && fs.readSync(fd, last, 0, 1, size - 1) === 1 && last[0] !== 0x0a;
}
/** The same for a file that is open only for appending (Windows). When its last byte cannot be read the answer is yes: a reader skips an empty line, but not a line that was appended to a torn one. */
export function endsInsideLineAt(file: string, size: number): boolean {
  if (size === 0) return false;
  let fd: number | undefined;
  try { fd = fs.openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); return endsInsideLine(fd, size); }
  catch { return true; }
  finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* read only: nothing is lost */ } }
}
/** Closes `fd` after the whole `line` was written behind byte `from`. An error at closing does not say whether the line is there, so the file is asked. False: not confirmed; that does not prove that the line is absent. */
export function closedWithLine(fd: number, file: string, from: number, line: string): boolean {
  try { fs.closeSync(fd); return true; } catch { /* look */ }
  let again: number | undefined;
  try {
    again = fs.openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const bytes = Buffer.alloc(65536);
    return bytes.subarray(0, fs.readSync(again, bytes, 0, bytes.length, from)).includes(line);
  } catch { return false; }
  finally { if (again !== undefined) try { fs.closeSync(again); } catch { /* read only: nothing is lost */ } }
}
/** 3B item 5: append one line to this account's own file. A line that cannot be written does not change the outcome: false.
 * MR-227 M3: never through a link, never into a file this account did not create or own (no adoption), and an existing file
 * is checked to be the same file after the open. "unconfirmed": the line was written, but closing the file failed and the line was not
 * found afterwards; no text then says that it is recorded or that it is not. */
/** MR-282 (2): no approval step has made this computer's record folder yet. */
export function recordsFolderAbsent(read: ApprovalRead): boolean { try { return fs.lstatSync(recordsFolder(read), { throwIfNoEntry: false }) === undefined; } catch { return false; } }
export function appendOperatorRecord(read: ApprovalRead, kind: string, scope: Readonly<{ path: string; historyId?: string }>, body: Readonly<Record<string, unknown>>, identity?: string): boolean | "unconfirmed" {
  // A test run given its approval through the test environment writes no machine-local record (it has no folder of its own).
  if (testApproved() && seams.records === undefined) return true;
  // MR-339: every refusal names its closed reason to the test seam (the outcome stays a plain false).
  const no = (reason: string): false => { try { seams.onRecordRefused?.(kind, reason); } catch { /* a test hook */ } return false; };
  try {
    const folder = recordsFolder(read);
    if (read.sid === "" || !/^S-1-[0-9-]+$/.test(read.sid)) return no("NO_ACCOUNT");
    // MR-230 N5: a standard writer never creates a folder (only the elevated approval step does).
    if (fs.lstatSync(folder, { throwIfNoEntry: false }) === undefined) return no("NO_FOLDER");
    if (recordFileBlocked(read) !== undefined) return no("NOT_OWN_FILE");
    const file = join(folder, read.sid + ".jsonl");
    let before = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
    let created = false;
    // MR-308 (audit M3): the identity the write handle must have: the one the helper read the owner on, or the one it created.
    const ownFacts = read.files.find((x) => x.name.toLowerCase() === (read.sid + ".jsonl").toLowerCase());
    // MR-339: a read taken before this process created the file has no facts for it: the identity remembered from the creating
    // handle stands in (it is compared with the opened handle below, so it never passes a file by its name).
    let expected: RecordFileIdentity | undefined = ownFacts ?? createdRecordFiles.get(file);
    if (before === undefined) {
      // MR-230 N5: Node has no no-follow open on Windows, so the helper creates the file: CREATE_NEW with the reparse flag
      // (a link planted at the name makes it fail; nothing is created through one).
      const made = withPrivateTemp((temp) => recordCreate(file, temp));
      if (!made.ok) return no("CREATE_FAILED");
      expected = made;
      before = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
      if (before === undefined || before.isSymbolicLink() || !before.isFile() || before.size !== 0n) return no("CREATED_FILE_CHANGED");
      created = true;
    }
    const at = new Date(now());
    const line: OperatorRecordLine = { version: OPERATOR_RECORD_VERSION, id: randomBytes(16).toString("hex"), kind, at: at.toISOString(), zone: zoneOf(at),
      // MR-211 item 9 (f25 section 5): the account keys are {id, name} for f24 and f25 alike; readers also accept the older "sid".
      machine: { id: read.machine, name: read.computer }, account: { id: read.sid, ...(read.name === "" ? {} : { name: read.name }) }, ...(identity === undefined ? {} : { identity }), scope, body };
    const fd = fs.openSync(file, constants.O_WRONLY | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)), text = JSON.stringify(line) + "\n";
    let from: number | undefined;
    try {
      const s = fs.fstatSync(fd, { bigint: true });
      if (!s.isFile() || s.nlink !== 1n || s.ino !== before.ino || s.dev !== before.dev) return no("CHANGED_AT_OPEN");
      if (windowsFileRules() && (expected === undefined || expected.check !== "0" || expected.vol !== s.dev.toString() || expected.ino !== s.ino.toString())) return no("IDENTITY_UNPROVEN");
      if (created) createdRecordFiles.set(file, Object.freeze({ vol: s.dev.toString(), ino: s.ino.toString(), check: windowsFileRules() ? expected!.check : "0" }));
      // MR-308 (audit L3): the whole line or "not recorded": a write the OS completes in part is continued, and a failure after a
      // part was written closes that part with a newline (best effort), so the next record is still read whole.
      // A line a killed writer left without its newline costs only itself: this one then starts with a newline.
      const bytes = Buffer.from((endsInsideLineAt(file, Number(s.size)) ? "\n" : "") + text, "utf8");
      let off = 0, whole = false;
      try {
        while (off < bytes.length) { const n = fs.writeSync(fd, bytes, off, bytes.length - off); if (!(n > 0)) break; off += n; }
        whole = off === bytes.length;
      } catch { whole = false; }
      if (!whole) {
        if (off > 0) try { fs.writeSync(fd, "\n"); } catch { /* the folder refuses writes: the reader counts the partial line as malformed */ }
        return no("PARTIAL_WRITE");
      }
      // 3B item 5: on an append-only handle Windows may refuse the flush; the line is then closed without it.
      try { fs.fsyncSync(fd); } catch { /* the flush was refused on the append-only handle */ }
      from = Number(s.size);
    } finally { if (from === undefined) fs.closeSync(fd); }
    return closedWithLine(fd, file, from, text) || "unconfirmed";
  } catch { return no("ERROR"); }
}
/** MR-308 (audit M3): the helper creates the record file and reports the identity of the handle that created it. */
function recordCreate(file: string, temp: string, timeoutMs?: number): Readonly<{ ok: boolean; vol: string; ino: string; check: string }> {
  const note = join(temp, "made");
  const fd = fs.openSync(note, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR, 0o600);
  let run: WindowsHelperRun;
  try { run = child("record-create", { IRX_RECORD: toNamespacedPath(file) }, temp, fd, timeoutMs); } finally { fs.closeSync(fd); }
  const made = new Map<string, string>();
  try {
    const bytes = readRegularFileSync(note);
    if (bytes.length <= 4096) for (const line of bytes.toString("latin1").split(/\r?\n/)) { const [tag, k, v] = line.trim().split(" "); if (tag === "made" && k !== undefined) made.set(unhex(k), unhex(v)); }
  } finally { try { fs.unlinkSync(note); } catch { /* removed with the folder */ } }
  return Object.freeze({ ok: run.status === 0, vol: made.get("vol") ?? "", ino: made.get("ino") ?? "", check: made.get("check") ?? "1" });
}
/** A line of the store with the account that owns its file (A10: never the account the line names). */
export type AttributedLine = Readonly<{ line: OperatorRecordLine; file: string; ownerSid: string; ownerName: string }>;
/** 3B item 5 and 4: every file's lines for 'scopePath'; unknown kinds and fields are kept as they are, malformed lines counted. */
export function readOperatorRecords(read: ApprovalRead, scopePath: string): Readonly<{ lines: readonly AttributedLine[]; malformed: number }> {
  const folder = recordsFolder(read), lines: AttributedLine[] = [];
  let malformed = 0;
  let names: string[] = [];
  try { names = fs.readdirSync(folder).filter((name) => name.endsWith(".jsonl")); } catch { return { lines, malformed }; }
  // L3: at most 256 files are read (the helper lists at most 256 owners).
  for (const name of names.sort().slice(0, 256)) {
    let text: string;
    try {
      const fd = fs.openSync(join(folder, name), constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
      // MR-308 (audit M3): the contents are read through a handle with the identity the owner was read on; a link (reparse), an
      // inexact id, or another file now at the name is skipped, never attributed to the earlier owner.
      const owner = read.files.find((f) => f.name.toLowerCase() === name.toLowerCase());
      try {
        const s = fs.fstatSync(fd, { bigint: true });
        if (!s.isFile() || s.size > 16n * 1024n * 1024n) continue;
        if (windowsFileRules() && (owner === undefined || owner.reparse || owner.check !== "0" || owner.vol !== s.dev.toString() || owner.ino !== s.ino.toString())) continue;
        text = fs.readFileSync(fd, "utf8");
      } finally { fs.closeSync(fd); }
    } catch { continue; }
    const owner = read.files.find((f) => f.name.toLowerCase() === name.toLowerCase());
    for (const raw of text.split("\n")) {
      if (raw.trim() === "") continue;
      let parsed: unknown;
      try { parsed = JSON.parse(raw); } catch { malformed += 1; continue; }
      const l = parsed as Partial<OperatorRecordLine> | null;
      if (l === null || typeof l !== "object" || l.version !== OPERATOR_RECORD_VERSION || typeof l.kind !== "string" || typeof l.at !== "string" || !Number.isFinite(Date.parse(l.at)) ||
        l.scope === null || typeof l.scope !== "object" ||
        // MR-227 M2: fields a reader prints have their types, or the line is skipped (readers never fail on a line).
        (l.account !== undefined && (l.account === null || typeof l.account !== "object" || (l.account.id !== undefined && typeof l.account.id !== "string") || (l.account.sid !== undefined && typeof l.account.sid !== "string") || (l.account.name !== undefined && typeof l.account.name !== "string"))) ||
        (l.identity !== undefined && typeof l.identity !== "string")) { malformed += 1; continue; }
      // f25 (SPEC-F25-02 section 5): a line without scope.path (an f25 kind, scoped by history or service) is not for this scope.
      if (typeof l.scope.path !== "string" || !samePath(l.scope.path, scopePath)) continue;
      lines.push(Object.freeze({ line: l as OperatorRecordLine, file: name, ownerSid: owner?.ownerSid ?? "", ownerName: owner?.ownerName ?? "" }));
    }
  }
  return { lines, malformed };
}
/** 3B item 2: a record folder whose owner is not Administrators or SYSTEM, named by its owner. */
function folderCreatedBy(read: ApprovalRead): string | undefined {
  // MR-230 N1: only Administrators or SYSTEM pass; an owner that could not be read is untrusted too.
  const odd = read.folders.find((f) => f.ownerSid !== "S-1-5-32-544" && f.ownerSid !== "S-1-5-18");
  return odd === undefined ? undefined : odd.ownerName || odd.ownerSid || "an account whose name could not be read";
}
/** MR-272: the record kind of a Windows prompt that ended with ERROR_CANCELLED (1223). */
export const PROMPT_DECLINED_KIND = "declined-or-unanswered-at-windows-prompt";
const REFUSAL_KINDS = new Set(["refused", PROMPT_DECLINED_KIND]);
/** A10: the newest refusal on record for the scope, if it is newer than every approval and revocation read from HKLM. */
export function refusalOnRecord(read: ApprovalRead, scopePath: string): OnRecord | undefined {
  const { lines } = readOperatorRecords(read, scopePath);
  const refusals = lines.filter((l) => REFUSAL_KINDS.has(l.line.kind)).sort((a, b) => Date.parse(b.line.at) - Date.parse(a.line.at));
  const newest = refusals[0];
  if (newest === undefined) return undefined;
  const when = Date.parse(newest.line.at);
  const decided = read.records.filter((r) => samePath(r.path, scopePath)).flatMap((r) => [Number(r.at), r.tomb === undefined ? 0 : Number(r.tomb)]);
  if (decided.some((t) => Number.isFinite(t) && t >= when)) return undefined;
  const ownerName = printable(newest.ownerName || newest.ownerSid) || "an unknown account";
  const lineSid = newest.line.account?.id ?? newest.line.account?.sid;
  const sameAccount = lineSid !== undefined && lineSid === newest.ownerSid;
  const operator = sameAccount && printable(newest.line.identity) !== "" ? printable(newest.line.identity) : (ownerName.split("\\").pop() ?? ownerName);
  const namedSid = newest.file.replace(/\.jsonl$/i, "");
  const writtenBy = !sameAccount || namedSid !== newest.ownerSid
    ? "This line is in a file written by " + (ownerName.split("\\").pop() ?? ownerName) + ", not by " + (printable(newest.line.account?.name ?? lineSid ?? namedSid).split("\\").pop() ?? printable(namedSid)) + "."
    : undefined;
  if (newest.line.kind === PROMPT_DECLINED_KIND) return Object.freeze({ declined: true as const, account: ownerName, at: localTimeWithZone(newest.line.at), ...(writtenBy === undefined ? {} : { writtenBy }) });
  return Object.freeze({ operator, account: ownerName, at: localTimeWithZone(newest.line.at), ...(writtenBy === undefined ? {} : { writtenBy }) });
}

// ---------------------------------------------------------------- R9 steps 1 and 2: no child before these
function floorAndArch(stage: RotationStage, path: string): void {
  if (windowsBuildTooOld(seams.release ?? os.release())) throw rotationBlocked("ENOSYS", stage, path);
  const arch = seams.arch ?? process.arch;
  if (arch !== "x64") throw rotationBlocked("ENOSYS", stage, path, { architecture: arch });
}

// ---------------------------------------------------------------- A12: is there someone to ask?
/** A12: terminals on input and error, a user-interactive process outside session 0, a connected and active session, no --no-prompt. */
export function interactiveSession(read: ApprovalRead, noPrompt: boolean): boolean {
  const tty = seams.tty ?? (process.stdin.isTTY === true && process.stderr.isTTY === true);
  return !noPrompt && tty && read.interactive && read.session !== 0 && read.connect === 0;
}

// ---------------------------------------------------------------- the covering approval of a rotation
type Covering = Readonly<{ id: string; preparedAt: number; eventId: string }>;
/** This process's covering approvals by event id, with the read that found each. */
const coveringByEvent = new Map<string, Readonly<{ covering: Covering; read: ApprovalRead }>>();

export type GateOptions = Readonly<{ noPrompt?: boolean; identity?: string }>;
/**
 * A1: the gate, once, before the attempt loop of twoPhaseRotation and so before the writer lock and any witness. Reads the
 * approval (one helper child in approval mode). With none: IronTrellis's own prompt when the prompt path is on and the
 * session is interactive; otherwise the refusal HELPER_NOT_APPROVED, with A10's sentence when a refusal is on record,
 * and a refused-no-session line.
 */
/**
 * Known issue 128, a PARTIAL narrowing (Astra 20261210T124333Z finding 3; 20261210T131620Z): every approval read of a NEW rotation's
 * preparation (the first read, the read after a prompt, the fresh read after the grant is recorded, and the read that begins the
 * preparation) refuses a history whose id the helper did not read as exact, or read in the ReFS form (tagged: the high half of its
 * 128-bit id is not 0), before the read is trusted, recorded or acted on, and so before any key rotation is sent to a witness or any
 * file is replaced (the witnesses may already have been read, and an approval given at the prompt may already be recorded).
 * This reads the id's form, not the file system: a ReFS file whose id has the plain form is not caught. Publication and recovery
 * reads are not refused here (a rotation already pending is left to finish or stay fenced, known issue 128).
 */
function refuseUnsupportedHistoryId(read: ApprovalRead, path: string): void {
  if (read.idCheck === undefined) return;
  if (read.idCheck.check !== 0 || read.idCheck.tagged) throw rotationBlocked("ID_NOT_EXACT", "preparation", path, { idCheck: read.idCheck.check });
}
export async function windowsRotationGate(historyPath: string, options: GateOptions = {}): Promise<void> {
  floorAndArch("preparation", historyPath);
  const scope = scopeOf(historyPath);
  const identity = fs.statSync(historyPath, { bigint: true });
  await withPrivateTempAsync(async (temp) => {
    let read = readApproval(scope, temp, "preparation", historyPath);
    if (read.store === "untrusted") throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", "preparation", historyPath, { storeKey: read.storeKey, ...approveFor(read) });
    refuseUnsupportedHistoryId(read, historyPath);
    if (validOf(read, scope, identity) !== undefined) return;
    const refusedBy = refusalOnRecord(read, scope);
    const folder = folderCreatedBy(read);
    const extra = { ...approveFor(read), ...onRecordDetail(refusedBy), ...(folder === undefined ? {} : { folderCreatedBy: folder }), ...(read.unlisted ? { recordsUnlisted: true as const } : {}) };
    if (promptPathOn() && interactiveSession(read, options.noPrompt === true)) {
      read = await promptAndRequest(read, scope, historyPath, temp, identity, "preparation", options, extra);
      if (validOf(read, scope, identity) !== undefined) return;
      throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", "preparation", historyPath, extra);
    }
    const recorded = appendOperatorRecord(read, "refused-no-session", { path: scope }, { stage: "preparation", session: sessionBody(read) }, options.identity);
    throw rotationBlocked("HELPER_NOT_APPROVED", "preparation", historyPath, { ...extra, ...(recorded ? {} : { recordNotWritten: true as const, ...(recordsFolderAbsent(read) ? { recordsFolderMissing: true as const } : {}) }) });
  }, historyPath);
}
const sessionBody = (read: ApprovalRead): Readonly<Record<string, unknown>> => ({ id: read.session, kind: read.session === 0 ? "service" : read.connect === 0 ? "console or remote, active" : "not active" });

// ---------------------------------------------------------------- A8 and A2: IronTrellis's own prompt and the request (prompt path only)
/** A8's audit line, from what the last approval step on this computer recorded. */
export function auditLine(read: ApprovalRead): string {
  const last = [...read.records].filter((r) => r.audit !== undefined && r.auditAt !== undefined).sort((a, b) => Number(b.auditAt) - Number(a.auditAt))[0];
  const date = last === undefined ? undefined : new Date(Number(last.auditAt)).toISOString().slice(0, 10);
  if (last !== undefined && last.audit?.startsWith("on")) return "On this computer process-creation auditing was on when it was last checked (" + date + "), so Windows' Security log records the approval too.";
  if (last !== undefined && last.audit === "off") return "On this computer process-creation auditing was off when it was last checked (" + date + "), so Windows' own Security log may not record it; irontrellis doctor names the setting.";
  return "Whether Windows' own Security log also records it is not yet known on this computer; irontrellis doctor names the setting.";
}
/** A8's text 1 (and text 2 for a pending rotation prepared without an approval). */
export function promptText(path: string, account: string, computer: string, audit: string, pendingRotation = false): string {
  const first = pendingRotation ? "IronTrellis needs an administrator's approval before it can finish a key rotation." : "IronTrellis needs an administrator's approval before it goes on.";
  const refuse = pendingRotation
    ? "If you do not approve: this key rotation is not published. The history keeps its present key. Nothing is lost. The witnesses have already accepted this rotation, and their acceptance stays pending until the helper is approved; until then, writes to this history are refused. The refusal is recorded with your account (" + account + ") and the time, and is shown to whoever runs a command on this history next."
    : "If you do not approve: this key rotation is not published. The history keeps its present key. Nothing is lost. No witness has been asked yet. The refusal is recorded with your account (" + account + ") and the time, and is shown to whoever runs a key rotation here next.";
  const wrap = (text: string): string => {
    const out: string[] = []; let line = "";
    for (const word of text.split(" ")) { if (line !== "" && line.length + 1 + word.length > 76) { out.push(line); line = word; } else line = line === "" ? word : line + " " + word; }
    if (line !== "") out.push(line);
    return out.join("\n");
  };
  return [first, "",
    "Why: this key rotation replaces the history file", "  " + path,
    "with a new complete copy. Windows does not let a program replace a file\nthat another program has open, and the history is open whenever IronTrellis\nis running. Windows has its own safe way to swap such a file in a single\nstep. IronTrellis reaches it through a small helper: Windows PowerShell,\nfrom the Windows System32 folder, run with your normal rights.", "",
    "What the helper touches: only this history file and the prepared copy\nbeside it, in the same folder. It replaces the one with the other in one\nstep. It reads and changes nothing else, and it is not installed anywhere.", "",
    wrap("What the approval is: a record that an administrator knew about the helper and allowed it. Windows will now ask an administrator to confirm (or to sign in, if you are not an administrator). The window names \"Windows PowerShell\". Only the approval is written with administrator rights; the helper itself never runs with them. IronTrellis's record will show who approved and when. " + audit), "",
    "After an approval IronTrellis checks that the helper can work on this\ncomputer and this disk. If it cannot, the rotation is not started and the\nreason is given.", "",
    wrap(refuse), "",
    "  1  Approve this once, for this key rotation only",
    "  2  Approve always, for this history on this computer (" + computer + ")",
    "     (an administrator can withdraw it: irontrellis windows revoke-helper)",
    "  3  Do not approve", "",
    "Choose 1, 2 or 3 (no answer in 2 minutes leaves the rotation not started): "].join("\n");
}
/**
 * One line from 'input' within 'limitMs' (undefined: end of input or no answer in time). MR-268 E: settled once, and resolved
 * BEFORE the interface is closed: rl.close() emits "close" synchronously, and a close handler that ran first used to turn
 * every typed answer into "no answer".
 */
export async function readLineFrom(input: NodeJS.ReadableStream, limitMs: number): Promise<string | undefined> {
  const { createInterface } = await import("node:readline");
  return new Promise((resolve) => {
    const rl = createInterface({ input, terminal: false });
    let settled = false;
    const done = (value: string | undefined): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
      rl.close();
    };
    const timer = setTimeout(() => done(undefined), limitMs);
    rl.once("line", (line) => done(line));
    rl.once("close", () => done(undefined));
  });
}
const defaultRead = (limitMs: number): Promise<string | undefined> => readLineFrom(process.stdin, limitMs);
/** MR-384: the prompt a record line names (body.method). */
export const MENU_PROMPT = "IronTrellis prompt";
export const WINDOWS_PROMPT = "Windows prompt";
/** A8 then A2: the prompt (120 s, end of input or no answer is "unanswered"), then the request (130 s), then the store re-read. */
async function promptAndRequest(read: ApprovalRead, scope: string, path: string, temp: string, identity: BigIntStats, stage: RotationStage, options: GateOptions,
  extra: Partial<RotationBlockedDetail>): Promise<ApprovalRead> {
  const terminal = seams.terminal ?? { write: (text: string) => { process.stderr.write(text); }, read: defaultRead };
  const onRecord = onRecordOf(extra);
  if (onRecord !== undefined) terminal.write(refusalOnRecordSentence(onRecord) + "\n\n");
  terminal.write(promptText(path, read.name, read.computer, auditLine(read), stage === "publication"));
  const started = now();
  let answer: string | undefined;
  for (;;) {
    const left = WINDOWS_PROMPT_LIMIT_MS - (now() - started);
    if (left <= 0) { answer = undefined; break; }
    answer = (await terminal.read(left))?.trim();
    if (answer === undefined || answer === "1" || answer === "2" || answer === "3") break;
    terminal.write("Choose 1, 2 or 3: ");
  }
  // MR-384: a record names the prompt it ends at. IronTrellis's own menu (no answer, or 3) is "IronTrellis prompt"; every line after
  // the menu was answered is about Windows' request and says "Windows prompt" (never "IronTrellis prompt").
  const body = { stage, session: sessionBody(read), method: MENU_PROMPT };
  const windowsBody = { stage, session: sessionBody(read), method: WINDOWS_PROMPT };
  // Rehearsal 4: a line that could not be written (no record folder yet, before any approval step made it) is said in the refusal.
  const notWritten = (written: boolean | "unconfirmed") => written ? {} : { recordNotWritten: true as const, ...(recordsFolderAbsent(read) ? { recordsFolderMissing: true as const } : {}) };
  if (answer === undefined) {
    const w = appendOperatorRecord(read, "unanswered", { path: scope }, body, options.identity);
    throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", stage, path, { ...extra, ...notWritten(w) });
  }
  if (answer === "3") {
    const w = appendOperatorRecord(read, "refused", { path: scope }, body, options.identity);
    const at = localTimeWithZone(new Date(now()).toISOString());
    throw rotationBlocked("HELPER_REFUSED", stage, path, { refusedBy: { operator: options.identity ?? (read.name.split("\\").pop() ?? read.name), account: read.name, at }, ...notWritten(w) });
  }
  const kind = answer === "1" ? "once" : "always";
  const requestStart = read.at;
  // MR-308 (audit M4, M6): the same folder binding as approve-helper (the prompt path is off in this release).
  const binding = read.idCheck?.check === 0 && read.idCheck.vol64 !== "" ? { vol64: read.idCheck.vol64, dir: fs.statSync(dirname(scope), { bigint: true }).ino.toString() } : undefined;
  // MR-388: the request id binds the approval this prompt may produce to this one request (the step writes it into the record); a
  // request that ends without an approval is abandoned: its argument file is removed (so a late Yes cannot act on it) and its
  // line says so (so an approval written for it anyway is refused by validApproval).
  const requestId = randomBytes(16).toString("hex");
  const arg = approvalArgument({ kind, account: read.sid, accountName: read.name, path: scope, requester: read.sid, method: "request", identity, request: requestId, ...(binding === undefined ? {} : { binding }) });
  const limits = requestLimits();
  let argFile: string;
  try { argFile = writeArgumentFile(arg, temp); } catch {
    const w = appendOperatorRecord(read, "unavailable", { path: scope }, { ...windowsBody, requestId, notStarted: "argument-file" }, options.identity);
    throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", stage, path, { ...extra, ...notWritten(w) });
  }
  // MR-388: the helper keeps its own limit on Windows' answer (limits.limit) and ends with class 29, 1460 when Windows has not
  // answered by then, having removed the argument file itself; our spawn limit (limits.backstop, 10 s later) is only a backstop.
  const run = child("request", { IRX_STEP: WINDOWS_APPROVAL_STEP_TEXT, IRX_STEP_ARG: seams.runner === undefined ? "p" + Buffer.from(argFile, "utf8").toString("hex") : arg.slice(1), IRX_ARG_FILE: argFile, IRX_REQ_LIMIT_MS: String(limits.limit) }, temp, undefined, limits.backstop);
  const end = helperEnd(run);
  // Classified by the helper's own exit code only, never by a signal: 1460 is the helper's own "Windows has not answered"; an
  // end with no code of its own (our backstop's kill, a timeout error) is "unavailable", and the request is abandoned too.
  const abandonedByHelper = end.klass === 29 && end.error === 1460;
  const backstop = end.klass === undefined && (run.signal !== null || run.error === "ETIMEDOUT");
  // The argument file goes after every end (a finished request's step has read it; any other end abandons the request).
  removeArgumentFile(argFile);
  const abandoned = abandonedByHelper || backstop;
  const reqBody = { ...windowsBody, requestId, ...(abandoned ? { abandoned: true } : {}) };
  if (end.klass === 20) throw rotationBlocked("EPERM", stage, path, { ...(languageModeOf(end.klass, end.error) === undefined ? {} : { languageMode: languageModeOf(end.klass, end.error)! }) });
  // MR-388 (Astra H1): an abandoned request never authorizes anything, not even a grant its step wrote at the boundary: its line is
  // written first (before any re-read), and the store is not consulted for it; validApproval then refuses that grant for good.
  // UNFINISHED(U-0012): the decline names a time and a closed prompt although only our own limit was observed.
  if (abandonedByHelper) {
    const w = appendOperatorRecord(read, PROMPT_DECLINED_KIND, { path: scope }, reqBody, options.identity);
    const at = localTimeWithZone(new Date(now()).toISOString());
    throw rotationBlocked("HELPER_PROMPT_DECLINED", stage, path, { promptDeclined: { account: read.name, at }, ...notWritten(w) });
  }
  if (backstop) {
    const w = appendOperatorRecord(read, "unavailable", { path: scope }, reqBody, options.identity);
    throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", stage, path, { ...extra, ...notWritten(w) });
  }
  const after = readApproval(scope, temp, stage, path);
  if (stage === "preparation") refuseUnsupportedHistoryId(after, path);
  // MR-388 (Astra H3): only the approval THIS request's step wrote (its request id) is this prompt's success; a concurrent approval
  // from another request or approve-helper is not attributed to it (a later preparation finds it on its own).
  // MR-396: only from a trusted store (the success line never comes before the trust decision), and only this request's own grant.
  const approved = after.store === "trusted" ? after.records.find((r) => validApproval(after, r, scope, identity, requestId) && Number(r.at) >= requestStart && r.request === requestId) : undefined;
  if (approved !== undefined) {
    // This line is what makes the grant count (positive binding); if it cannot be written the grant never counts (fail closed).
    // UNFINISHED(U-0016): a success line whose newline failed is reported false here yet can still be read back as accepted.
    appendOperatorRecord(after, kind === "once" ? "approved-once" : "approved-always", { path: scope }, { approvalId: approved.id, method: approved.method, approver: approved.approver, approverSid: approved.approverSid, audit: approved.audit, prompt: WINDOWS_PROMPT, requestId }, options.identity);
    // A fresh read: the record file (and its identity facts) may have been made by the line just written (Astra, 7ac4c6b7 regression).
    const fresh = readApproval(scope, temp, stage, path);
    if (stage === "preparation") refuseUnsupportedHistoryId(fresh, path);
    return fresh;
  }
  if (end.klass === 29 && end.error === 1459) {
    const w = appendOperatorRecord(read, "refused-no-session", { path: scope }, reqBody, options.identity);
    throw rotationBlocked("HELPER_NOT_APPROVED", stage, path, { ...extra, ...notWritten(w) });
  }
  if (end.klass === 29 && end.error === 1223) {
    // MR-272: Windows answers a No and a prompt it closed unanswered with the same code; the record and the text say both.
    const w = appendOperatorRecord(read, PROMPT_DECLINED_KIND, { path: scope }, reqBody, options.identity);
    const at = localTimeWithZone(new Date(now()).toISOString());
    throw rotationBlocked("HELPER_PROMPT_DECLINED", stage, path, { promptDeclined: { account: read.name, at }, ...notWritten(w) });
  }
  // Any other end is "unavailable" (never a decline: nothing says what Windows did).
  const w = appendOperatorRecord(read, "unavailable", { path: scope }, reqBody, options.identity);
  throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", stage, path, { ...extra, ...notWritten(w) });
}
/** MR-388: the request's two limits: the helper's own on Windows' answer and our backstop (a test seam scales both together). */
export function requestLimits(): Readonly<{ limit: number; backstop: number }> {
  const s = seams.requestLimitScale;
  const k = typeof s === "number" && s > 0 && s <= 1 ? s : 1;
  // The margin between them is not scaled: it is the helper's start-up and abandon time, not a share of the wait.
  const limit = Math.max(1, Math.round(WINDOWS_PROMPT_REQUEST_LIMIT_MS * k));
  return { limit, backstop: limit + (WINDOWS_REQUEST_TIMEOUT_MS - WINDOWS_PROMPT_REQUEST_LIMIT_MS) };
}
/** MR-388: removes a request's argument file (bounded retry: a scanner may hold it for a moment). */
function removeArgumentFile(file: string): void {
  for (let i = 0; i < 5; i++) {
    try { fs.unlinkSync(file); return; } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; }
    (seams.sleep ?? ((ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)))(50);
  }
}
/** MR-396 (positive binding): whether the rotation that asked for a request-bound approval accepted it: the account's OWN
 * record file (by its name, read directly, never through the 256-file listing) holds an approved-once or approved-always line
 * carrying that request id. Only that line makes such an approval count, so every other end of a request (declined, abandoned,
 * killed, a numeric exit, a line that could not be written, a concurrent reader before the line exists) leaves it unusable for
 * good (fail closed): a file that is missing, cannot be read whole, is not a regular file, is over the record size limit, has an
 * unproven identity or another owner (other than the account, Administrators or SYSTEM) gives false. approve-helper's approvals
 * carry no request and never come here. */
// Positive binding ties a grant to the request that asked for it; it does NOT make the grant same-account-proof: the receipt is in the
// account's own file, so any process of that account can write it (the trust boundary is the account; MR-404).
// UNFINISHED(U-0014): before the prompt path can turn on, acceptance must live where the account cannot write.
// UNFINISHED(U-0013): a step past its last check can still replace the current grant; the replaced grant is not restored.
function requestAccepted(read: ApprovalRead, scope: string, r: ApprovalRecord): boolean {
  const sid = typeof r.account === "string" && r.account.startsWith("S-1-") ? r.account : read.sid;
  const name = sid + ".jsonl";
  let fd: number;
  try { fd = fs.openSync(join(recordsFolder(read), name), constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)); } catch { return false; }
  let text: string;
  try {
    const s = fs.fstatSync(fd, { bigint: true });
    if (!s.isFile() || s.size > 16n * 1024n * 1024n) return false;
    const owner = read.files.find((f) => f.name.toLowerCase() === name.toLowerCase());
    if (windowsFileRules() && (owner === undefined || owner.reparse || owner.check !== "0" || owner.vol !== s.dev.toString() || owner.ino !== s.ino.toString())) return false;
    if (owner !== undefined && owner.ownerSid !== "" && owner.ownerSid !== sid && owner.ownerSid !== "S-1-5-32-544" && owner.ownerSid !== "S-1-5-18") return false;
    text = fs.readFileSync(fd, "utf8");
  } catch { return false; } finally { fs.closeSync(fd); }
  for (const raw of text.split("\n")) {
    if (raw.trim() === "") continue;
    let parsed: unknown;
    try { parsed = JSON.parse(raw); } catch { continue; }
    if (parsed === null || typeof parsed !== "object") continue;
    const line = parsed as { kind?: unknown; scope?: unknown; body?: unknown };
    const lineScope = line.scope as { path?: unknown } | null | undefined, body = line.body as { requestId?: unknown } | null | undefined;
    if (line.kind !== "approved-once" && line.kind !== "approved-always") continue;
    if (lineScope === null || typeof lineScope !== "object" || typeof lineScope.path !== "string" || !samePath(lineScope.path, scope)) continue;
    if (body !== null && typeof body === "object" && body.requestId === r.request) return true;
  }
  return false;
}

/** MR-308 (audit L2): the step's argument as a file in the private TEMP (the step reads "p" + hex of its path), so a history path
 * up to the step's 32,000-character limit fits; a stand-in (tests) is given the hex form. */
export function approvalArgumentFile(arg: string, temp: string): string {
  return "p" + Buffer.from(writeArgumentFile(arg, temp), "utf8").toString("hex");
}
/** MR-388: writes the step's argument file and gives its path (the request removes it again when it is abandoned). */
function writeArgumentFile(arg: string, temp: string): string {
  // One name per request (a test's shared TEMP, a retry in one preparation): never "wx" against an earlier request's file.
  const file = join(temp, "approval-argument-" + randomBytes(8).toString("hex"));
  fs.writeFileSync(file, Buffer.from(arg.slice(1), "hex"), { flag: "wx", mode: 0o600 });
  return file;
}
/** A3's argument: "h" and the hex of key=value lines (validated by form in the step). */
export function approvalArgument(fields: Readonly<{ kind: "once" | "always" | "revoke"; account: string; accountName: string; path: string; requester: string; method: "already elevated" | "request"; identity?: Readonly<{ dev: bigint; ino: bigint }>; version?: string; binding?: Readonly<{ vol64: string; dir: string }>; request?: string }>): string {
  const lines = ["kind=" + fields.kind, "account=" + fields.account, "accountName=" + fields.accountName, "path=" + fields.path, "requester=" + fields.requester,
    "helper=" + WINDOWS_ROTATION_HELPER_SHA256, "version=" + (fields.version ?? IRONTRELLIS_RELEASE), "method=" + fields.method,
    ...(fields.binding === undefined ? [] : ["vol64=" + fields.binding.vol64, "dir=" + fields.binding.dir]),
    ...(fields.kind === "once" && fields.identity !== undefined ? ["vol=" + fields.identity.dev.toString(), "fid=" + fields.identity.ino.toString()] : []),
    // MR-388: the prompt's request id (approve-helper gives none).
    ...(fields.request === undefined ? [] : ["request=" + fields.request])];
  return "h" + Buffer.from(lines.join("\n") + "\n", "utf8").toString("hex");
}

// ---------------------------------------------------------------- R9: preparation, inside the writer lock
/** The values every check and publish child is given. */
function baseValues(path: string, original: BigIntStats, covering: Covering | undefined): Record<string, string> {
  const real = scopeOf(path);
  const dir = dirname(real);
  const dirStat = fs.statSync(dir, { bigint: true });
  return {
    IRX_HIST: toNamespacedPath(real), IRX_DIR: toNamespacedPath(dir), IRX_BASE: basename(real), IRX_SCOPE: real, IRX_PID: String(process.pid),
    IRX_HIST_VOL: original.dev.toString(), IRX_HIST_ID: original.ino.toString(), IRX_DIR_VOL: dirStat.dev.toString(), IRX_DIR_ID: dirStat.ino.toString(),
    IRX_HELPER_SHA: WINDOWS_ROTATION_HELPER_SHA256, IRX_VOL64: windowsIdVerdict(original.dev, original.ino)?.vol64 ?? "",
    ...(covering === undefined ? {} : { IRX_COVER_ID: covering.id, IRX_PREP_AT: String(covering.preparedAt), IRX_EVENT: covering.eventId }),
  };
}
const transient = (run: WindowsHelperRun, end: HelperEnd): Readonly<{ code: "EBUSY"; run: WindowsHelperRun; end: HelperEnd }> => Object.freeze({ code: "EBUSY" as const, run, end });
const deadline = (run: WindowsHelperRun, end: HelperEnd): Readonly<{ code: "F24_DEADLINE"; run: WindowsHelperRun; end: HelperEnd }> => Object.freeze({ code: "F24_DEADLINE" as const, run, end });
type Attempted = Readonly<{ run: WindowsHelperRun; end: HelperEnd }>;
/** R10: one child per attempt inside retryTransientSync (its schedule unchanged); class 22 is EBUSY and is retried until the
 * pause budget or the 10 s deadline, whichever comes first. Returns the last attempt and whether it ended in use. */
function retried(attempt: () => Attempted): Readonly<{ last: Attempted; busy: boolean }> {
  const started = now();
  try {
    const { value } = retryTransientSync(() => {
      const result = attempt();
      if (result.end.klass !== 22) return result;
      if (now() - started >= WINDOWS_ROTATION_DEADLINE_MS) throw deadline(result.run, result.end);
      throw transient(result.run, result.end);
    }, { platform: "win32", ...(seams.sleep === undefined ? {} : { sleep: seams.sleep }) });
    return { last: value, busy: false };
  } catch (thrown) {
    const t = thrown as { code?: unknown; run?: WindowsHelperRun; end?: HelperEnd } | null;
    if (t !== null && typeof t === "object" && (t.code === "EBUSY" || t.code === "F24_DEADLINE") && t.run !== undefined && t.end !== undefined) return { last: { run: t.run, end: t.end }, busy: true };
    throw thrown;
  }
}
/** The check child (R6 steps 1 and 4) with R10's retry; a refusal at 'stage' for anything but class 0. */
function checkChild(path: string, original: BigIntStats, covering: Covering | undefined, temp: string, stage: RotationStage, changed: () => EngineError): void {
  const values = baseValues(path, original, covering);
  const { last, busy } = retried(() => { const run = child("check", values, temp); return { run, end: helperEnd(run) }; });
  const { end, run } = last;
  if (end.klass === 0) return;
  const systemError = end.klass === undefined ? {} : { systemError: end.error };
  if (busy || end.klass === 22) throw rotationBlocked("EBUSY", stage, path, systemError);
  if (end.klass === 23) throw rotationBlocked("ENOTSUP", stage, path, systemError);
  if (end.klass === 36) throw rotationBlocked("ID_NOT_EXACT", stage, path, { idCheck: end.error ?? 0 });
  if (end.klass === 26) throw rotationBlocked("EACCES", stage, path, systemError);
  if (end.klass === 28) throw rotationBlocked("HELPER_NOT_APPROVED", stage, path);
  if (end.klass === 25) throw changed();
  void run;
  throw rotationBlocked("EPERM", stage, path, { ...systemError, ...(languageModeOf(end.klass, end.error) === undefined ? {} : { languageMode: languageModeOf(end.klass, end.error)! }) });
}

/** What preparation keeps between its checks and the copy (R9 steps 3 to 5). */
export type WindowsPreparation = Readonly<{ covering: Covering; checkCopy: (copy: string) => void; end: () => void }>;
/**
 * R9 steps 1 to 3a, before the copy, the seal and any witness: the build floor, the architecture, the approval re-read (no
 * prompt; the covering approval is kept and a covered line names the rotation's event id), the check child (retried under
 * R10). The returned checkCopy is step 5 (the access lists); end removes the private TEMP.
 */
export function beginWindowsPreparation(path: string, original: BigIntStats, eventId: string, changed: () => EngineError): WindowsPreparation {
  floorAndArch("preparation", path);
  const scope = scopeOf(path);
  let temp = "", made: string | undefined;
  let release: () => void = () => undefined;
  if (seams.privateTemp !== undefined) temp = seams.privateTemp();
  else {
    made = fs.mkdtempSync(join(os.tmpdir(), "itr-"));
    const identity = fs.lstatSync(made, { bigint: true });
    try { makePrivate(made, "preparation", path); } catch (error) { try { fs.rmSync(made, { recursive: true, force: true }); } catch { /* left */ } throw error; }
    temp = made;
    release = () => {
      const s = fs.lstatSync(made!, { bigint: true, throwIfNoEntry: false });
      if (s !== undefined && s.isDirectory() && s.dev === identity.dev && s.ino === identity.ino) { try { fs.rmSync(made!, { recursive: true, force: true, maxRetries: 3 }); } catch { /* left */ } }
    };
  }
  try {
    const read = readApproval(scope, temp, "preparation", path);
    if (read.store === "untrusted") throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", "preparation", path, { storeKey: read.storeKey, ...approveFor(read) });
    refuseUnsupportedHistoryId(read, path);
    const valid = validOf(read, scope, original);
    if (valid === undefined) throw rotationBlocked("HELPER_NOT_APPROVED", "preparation", path);
    const covering: Covering = Object.freeze({ id: valid.id!, preparedAt: now(), eventId });
    checkChild(path, original, covering, temp, "preparation", changed);
    coveringByEvent.set(eventId, Object.freeze({ covering, read }));
    appendOperatorRecord(read, "covered", { path: scope }, { approvalId: covering.id, eventId, preparedAt: covering.preparedAt, stage: "preparation" });
    return Object.freeze({
      covering,
      checkCopy: (copy: string) => {
        const differs = seams.aclDiffers !== undefined ? seams.aclDiffers(path, copy) : (() => {
          let a: ReturnType<typeof windowsExplicitAcl>, b: ReturnType<typeof windowsExplicitAcl>;
          try { a = windowsExplicitAcl(toNamespacedPath(scopeOf(path)), temp); b = windowsExplicitAcl(toNamespacedPath(scopeOf(copy)), temp); }
          catch { throw rotationBlocked("EPERM", "preparation", path); }
          return a.protectedList !== b.protectedList || a.explicit.join("|") !== b.explicit.join("|");
        })();
        if (differs) throw rotationBlocked("ACL_DIFFERS", "preparation", path);
      },
      end: release,
    });
  } catch (error) { release(); throw error; }
}

// ---------------------------------------------------------------- R9 last paragraph, R8, R10, R15: publication
/**
 * The covering approval of a sealed rotation: this process's own, else decided from authenticated state only (MR-308, audit M2):
 * the administrator-written HKLM records and the sealed preparation time (the sealed creation time of the armed copy, which the
 * helper itself enforces as IRX_SEALED_CRE). An approval covers it when it was in force at that time: approved at or before it,
 * not revoked by then (a revoke after preparation never strands the rotation), and for a once approval, unexpired then and bound
 * to this history. With none in force then, an approval valid now covers it (MR-227 H1 A1). The account-written "covered" lines
 * are a display aid only: they never supply or shadow an approval id or a preparation time.
 */
// UNFINISHED(U-0010): recovery reads only the current registry rows; a covering grant a late step archived is not found.
function coveringFor(path: string, eventId: string, temp: string, original: BigIntStats, sealedAt: number, refused: { read?: ApprovalRead } = {}): Readonly<{ covering: Covering; read: ApprovalRead }> | undefined {
  const mine = coveringByEvent.get(eventId);
  if (mine !== undefined) return mine;
  const scope = scopeOf(path);
  const read = readApproval(scope, temp, "publication", path);
  if (testApproved() && seams.records === undefined) return Object.freeze({ covering: Object.freeze({ id: testRecord(read, scope).id!, preparedAt: now(), eventId }), read: withTestApproval(read, scope) });
  if (read.store === "untrusted") throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE", "publication", path, { storeKey: read.storeKey, ...approveFor(read) });
  const inForceAt = (r: ApprovalRecord, t: number): boolean => {
    const at = Number(r.at), tomb = r.tomb === undefined ? Infinity : Number(r.tomb);
    if (!Number.isFinite(at) || at > t || !(tomb > t) || typeof r.id !== "string" || r.id === "") return false;
    if (r.kind === "always") return true;
    return r.kind === "once" && r.vol === original.dev.toString() && r.fid === original.ino.toString() && Number(r.expires) > t;
  };
  // UNFINISHED(U-0017): the seal-time choice asks whether a success line exists today, not whether it existed at the seal.
  const atSeal = read.store === "trusted" && Number.isFinite(sealedAt)
    // MR-396: a request-bound approval covers a rotation only once its asking rotation accepted it, at recovery too.
    ? read.records.filter((r) => forMe(read, r, scope) && inForceAt(r, sealedAt) && !(typeof r.request === "string" && r.request !== "" && !requestAccepted(read, scope, r))).sort((a, b) => Number(b.at) - Number(a.at))[0] : undefined;
  refused.read = read;
  const chosen = atSeal ?? validOf(read, scope, original);
  if (chosen === undefined) return undefined;
  const covering: Covering = Object.freeze({ id: String(chosen.id), preparedAt: atSeal !== undefined ? sealedAt : now(), eventId });
  appendOperatorRecord(read, "covered", { path: scope }, { approvalId: covering.id, eventId, preparedAt: covering.preparedAt, stage: "publication" });
  return Object.freeze({ covering, read });
}
export type WindowsPublication = Readonly<{
  /** R20: the check child before the copy is armed, or before the publish child when it is already armed. */
  check: () => void;
  /** R8/R10: the publish child, retried for a file in use; "replaced" or "other" (the caller fences); refuses "not replaced". */
  publish: (armedName: string, armedFd: number, recheck: () => void) => "replaced" | "other";
  /** R15 and the used line, after check 4 passed. */
  published: () => void;
  end: () => void;
}>;
export function beginWindowsPublication(path: string, original: BigIntStats, publication: Readonly<{ birthtimeNs: string; inode: string }>, eventId: string, changed: () => EngineError): WindowsPublication {
  let temp: string, release: () => void = () => undefined;
  if (seams.privateTemp !== undefined) temp = seams.privateTemp();
  else {
    const made = fs.mkdtempSync(join(os.tmpdir(), "itr-"));
    const identity = fs.lstatSync(made, { bigint: true });
    try { makePrivate(made, "publication", path); } catch (error) { try { fs.rmSync(made, { recursive: true, force: true }); } catch { /* left */ } throw error; }
    temp = made;
    release = () => {
      const s = fs.lstatSync(made, { bigint: true, throwIfNoEntry: false });
      if (s !== undefined && s.isDirectory() && s.dev === identity.dev && s.ino === identity.ino) { try { fs.rmSync(made, { recursive: true, force: true, maxRetries: 3 }); } catch { /* left */ } }
    };
  }
  try {
    floorAndArch("publication", path);
    // The sealed preparation time: the armed copy's sealed creation time (100 ns units since 1601 on Windows; ns since 1970 here).
    const sealedAt = Number(BigInt(publication.birthtimeNs) / 1000000n);
    const refused: { read?: ApprovalRead } = {}, found = coveringFor(path, eventId, temp, original, sealedAt, refused);
    if (found === undefined) throw rotationBlocked("HELPER_NOT_APPROVED", "publication", path, refused.read === undefined ? {} : approveFor(refused.read));
    const covering = found.covering;
    const values = baseValues(path, original, covering);
    return Object.freeze({
      check: () => checkChild(path, original, covering, temp, "publication", changed),
      publish: (armedName: string, armedFd: number, recheck: () => void) => {
        const armed = fs.fstatSync(armedFd, { bigint: true });
        const publishValues = Object.freeze({ ...values, IRX_ARMED: toNamespacedPath(armedName), IRX_ARMED_VOL: armed.dev.toString(), IRX_ARMED_ID: armed.ino.toString(),
          IRX_SEALED_CRE: (BigInt(publication.birthtimeNs) / 100n + 116444736000000000n).toString(), IRX_COVER_FILE: publication.inode });
        const outcome = (): "replaced" | "not-replaced" | "other" => {
          const h = fs.lstatSync(path, { bigint: true, throwIfNoEntry: false }), a = fs.lstatSync(armedName, { bigint: true, throwIfNoEntry: false });
          if (h !== undefined && h.dev === armed.dev && h.ino === armed.ino && a === undefined) return "replaced";
          if (h !== undefined && h.dev === original.dev && h.ino === original.ino && a !== undefined && a.dev === armed.dev && a.ino === armed.ino) return "not-replaced";
          return "other";
        };
        let decided = "not-replaced" as "replaced" | "not-replaced" | "other";
        const { last, busy } = retried(() => {
          recheck();
          const run = child("publish", publishValues, temp);
          const end = helperEnd(run);
          decided = outcome();
          // Only a file in use with nothing replaced is retried; every other end is decided from the two names.
          return { run, end: decided === "not-replaced" ? end : Object.freeze({ klass: end.klass === 22 ? 24 : end.klass, error: end.error }) as HelperEnd };
        });
        // MR-281 5: "replaced" needs the child's own status 0 (it renamed its held, verified armed handle), the names observed as
        // replaced, and an exact armed id; names that look replaced with any other status keep the fence (mayHaveCommitted).
        // UNFINISHED(U-0009): publish by two renames with no replace (design D) so an outside replacement is never discarded; the
        // guard (design A) leaves a two-call window. Known issue 130.
        // MR-308 (audit H1; REVIEW-01 finding 4): a failure the child reports AFTER its rename (27, the creation-time restore) is the
        // fence whatever the names show.
        if (last.end.klass === 27) return "other";
        if (decided === "replaced" && last.end.klass === 0 && windowsInoExact(armed.dev, armed.ino, "win32")) return "replaced";
        if (decided === "replaced") return "other";
        // The child found another file at the history's name and changed nothing: refused, no fence (class 25).
        const armedNow = fs.lstatSync(armedName, { bigint: true, throwIfNoEntry: false });
        if (decided === "other" && last.end.klass === 25 && armedNow !== undefined && armedNow.dev === armed.dev && armedNow.ino === armed.ino) throw changed();
        if (decided === "other") return "other";
        const end = last.end;
        const systemError = end.klass === undefined ? {} : { systemError: end.error };
        if (busy || end.klass === 22) throw rotationBlocked("EBUSY", "publication", path, systemError);
        if (end.klass === 25) throw changed();
        if (end.klass === 20 || startFailed(last.run)) throw rotationBlocked("EPERM", "publication", path, { ...systemError, ...(languageModeOf(end.klass, end.error) === undefined ? {} : { languageMode: languageModeOf(end.klass, end.error)! }) });
        if (end.klass === 23) throw rotationBlocked("ENOTSUP", "publication", path, systemError);
        if (end.klass === 36) throw rotationBlocked("ID_NOT_EXACT", "publication", path, { idCheck: end.error ?? 0 });
        if (end.klass === 26) throw rotationBlocked("EACCES", "publication", path, systemError);
        if (end.klass === 28) throw rotationBlocked("HELPER_NOT_APPROVED", "publication", path);
        throw rotationBlocked("OTHER", "publication", path, systemError);
      },
      published: () => {
        coveringByEvent.delete(eventId);
        appendOperatorRecord(found.read, "used", { path: scopeOf(path) }, { approvalId: covering.id, eventId, stage: "publication" });
      },
      end: release,
    });
  } catch (error) { release(); throw error; }
}

// ---------------------------------------------------------------- the irontrellis windows commands and doctor
/** The approval step's own refusals, as the windows commands report them. */
export type ApprovalStepFailure = "NOT_ELEVATED" | "INVALID_ARGUMENT" | "STORE_NOT_ADMINISTRATORS" | "NOTHING_TO_REVOKE" | "REGISTRY_WRITE_FAILED" | "ACCOUNT_UNKNOWN" | "CALLS_UNAVAILABLE" | "OTHER";
const STEP_EXITS: Readonly<Record<number, ApprovalStepFailure>> = Object.freeze({ 20: "CALLS_UNAVAILABLE", 30: "NOT_ELEVATED", 31: "INVALID_ARGUMENT", 32: "STORE_NOT_ADMINISTRATORS", 33: "NOTHING_TO_REVOKE", 34: "REGISTRY_WRITE_FAILED", 35: "ACCOUNT_UNKNOWN" });
export type HelperStatus = Readonly<{
  history: string; account: Readonly<{ id: string; name: string }>; store: ApprovalRead["store"]; storeKey: string; promptPath: boolean;
  approvals: readonly Readonly<{ id: string; kind: string; account: string; valid: boolean; revoked: boolean; method: string; approver: string; at: string; audit: string }>[];
  refusal: string | undefined; folderCreatedBy: string | undefined; recordsUnlisted: boolean; audit: string; auditSetting: string;
  records: readonly Readonly<{ kind: string; at: string; writtenBy: string }>[]; malformed: number;
}>;
/** A11: the audit setting doctor names in every case. */
export const AUDIT_SETTING = "Advanced Audit Policy > Detailed Tracking > Audit Process Creation (Success)";
/** A7 helper-status (no elevation): what covers this account, read from HKLM, and the latest records of 3B. */
export function windowsHelperStatus(historyPath: string): HelperStatus {
  // Low 4: helper-status only reads; it makes no record file.
  return windowsBriefingRead(historyPath, false).status;
}
function statusOf(read: ApprovalRead, scope: string, identity: Readonly<{ dev: bigint; ino: bigint }>): HelperStatus {
  const by = refusalOnRecord(read, scope);
  const { lines, malformed } = readOperatorRecords(read, scope);
  return Object.freeze({
    // Low 7 (MR-211 item 9): {id, name}, as in the record lines.
    history: scope, account: { id: read.sid, name: read.name }, store: read.store, storeKey: read.storeKey, promptPath: promptPathOn(),
    approvals: read.records.filter((r) => forMe(read, r, scope)).map((r) => Object.freeze({ id: r.id ?? "", kind: r.kind ?? "", account: r.account ?? "", valid: read.store === "trusted" && validApproval(read, r, scope, identity),
      revoked: r.tomb !== undefined, method: r.method ?? "", approver: r.approver ?? "", at: r.at === undefined ? "" : new Date(Number(r.at)).toISOString(), audit: r.audit ?? "unknown" })),
    refusal: by === undefined ? undefined : refusalOnRecordSentence(by), folderCreatedBy: folderCreatedBy(read), recordsUnlisted: read.unlisted, audit: auditLine(read), auditSetting: AUDIT_SETTING,
    records: lines.slice(-20).map((l) => Object.freeze({ kind: l.line.kind, at: l.line.at, writtenBy: l.ownerName || l.ownerSid })), malformed,
  });
}
/**
 * f25 B14 (SPEC-F25-02; MR-209): the full irontrellis brief's one read on Windows, the same read-only approval-mode child
 * helper-status starts (f24's pinned text and rules): the helper status of the history, the read itself (the account's SID,
 * the record folder and its files' owners), and this account's record file, made by the helper if missing (3B item 5,
 * MR-230 N5), with its file id, when the folder exists and the file is this account's own.
 */
export function windowsBriefingRead(historyPath: string, makeRecordFile = true, deadline?: number): Readonly<{ status: HelperStatus; read: ApprovalRead; recordFile?: Readonly<{ path: string; ino: string; dev: string }>; blocked?: string }> {
  // MR-275: a caller with its own bound (the digest's first-time set-up) gives a deadline; each child gets the time left.
  const left = (): number | undefined => deadline === undefined ? undefined : Math.max(1, deadline - Date.now());
  const scope = scopeOf(historyPath);
  const identity = fs.statSync(historyPath, { bigint: true });
  return withPrivateTemp((temp) => {
    const read = readApproval(scope, temp, "preparation", historyPath, undefined, left());
    const status = statusOf(read, scope, identity);
    let recordFile: Readonly<{ path: string; ino: string; dev: string }> | undefined;
    try {
      const folder = recordsFolder(read), file = join(folder, read.sid + ".jsonl");
      // MR-308 (audit M3): the identity the owner was read on (an existing file) or the helper created (below).
      let facts: Readonly<{ vol: string; ino: string; check: string }> | undefined = read.files.find((x) => x.name.toLowerCase() === (read.sid + ".jsonl").toLowerCase());
      if (/^S-1-[0-9-]+$/.test(read.sid) && fs.lstatSync(folder, { throwIfNoEntry: false }) !== undefined && recordFileBlocked(read) === undefined) {
        if (makeRecordFile && fs.lstatSync(file, { throwIfNoEntry: false }) === undefined && (deadline === undefined || Date.now() < deadline)) {
          // MR-308 (audit M3): the created file's identity comes from the helper's own handle; the name must still hold it.
          const made = recordCreate(file, temp, left());
          const winRules = windowsFileRules();
          if (made.ok && (!winRules || made.check === "0")) { const s = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false }); if (s !== undefined && s.isFile() && !s.isSymbolicLink() && (!winRules || (s.ino.toString() === made.ino && s.dev.toString() === made.vol))) { createdRecordFiles.set(file, winRules ? Object.freeze({ vol: made.vol, ino: made.ino, check: made.check }) : Object.freeze({ vol: s.dev.toString(), ino: s.ino.toString(), check: "0" })); facts = made; } }
        }
        const s = fs.lstatSync(file, { bigint: true, throwIfNoEntry: false });
        if (s !== undefined && s.isFile() && !s.isSymbolicLink() && s.nlink === 1n && recordFileBlocked(read) === undefined &&
          (!windowsFileRules() || (facts !== undefined && facts.check === "0" && facts.ino === s.ino.toString() && facts.vol === s.dev.toString()))) recordFile = Object.freeze({ path: file, ino: s.ino.toString(), dev: s.dev.toString() });
      }
    } catch { recordFile = undefined; }
    // MR-285: a file at this account's name that is not its own is never adopted; the reason names its owner.
    let blocked: string | undefined; try { blocked = recordFile === undefined ? recordFileBlocked(read) : undefined; } catch { blocked = undefined; }
    return Object.freeze({ status, read, ...(recordFile === undefined ? {} : { recordFile }), ...(blocked === undefined ? {} : { blocked }) });
  }, "preparation", historyPath);
}
/** The record folder of a read (f25: the Windows store's folder). */
export const windowsRecordsFolder = (read: ApprovalRead): string => recordsFolder(read);
/** A7 approve-helper and revoke-helper from a terminal opened as administrator (method "already elevated"): the approval step,
 * then the store read back, then the echo line in this account's own record file. */
/**
 * MR-308 (audit M7): an account name given to approve-helper, checked the same way by the SDK and the CLI before anything runs:
 * the elevated step reads its argument as key=value lines, so a newline (any control character) could split one name into fields.
 * Non-empty, at most 256 characters (the step's own limit), no C0 control character or DEL, well-formed Unicode.
 */
export function checkWindowsAccountName(value: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256 || /[\x00-\x1f\x7f]/.test(value) || !(value as string & { isWellFormed(): boolean }).isWellFormed())
    throw new EngineError("INVALID_INPUT", "The Windows account name must be 1 to 256 characters of well-formed text with no control characters.");
  return value;
}
/** MR-462 (b): whether approve-helper's or revoke-helper's echo line reached this account's record file; when it did not, the one
 * line that says so (the folder missing, a blocked file, or any other reason). `recorded: false` can also mean "not confirmed": the line was written and closing
 * its file failed; `notRecorded` says which. The approval itself (HKLM) stands either way. */
export type ApprovalEcho = Readonly<{ recorded: true } | { recorded: false; recordsFolderMissing?: true; notRecorded: string }>;
function approvalEcho(read: ApprovalRead, written: boolean | "unconfirmed", kind: "once" | "always" | "revoke", historyPath: string): ApprovalEcho {
  const what = kind === "revoke" ? "revocation" : "approval";
  if (written === "unconfirmed") return { recorded: false, notRecorded: "The record of this " + what + " was written to the operator-record store, but closing its file failed, so it is not certain that it was kept." };
  if (written) return { recorded: true };
  if (recordsFolderAbsent(read)) return { recorded: false, recordsFolderMissing: true, notRecorded: recordsFolderNotRecorded(what, historyPath, false) + " " + RECORDS_FOLDER_STEP };
  const blocked = recordFileBlocked(read);
  return { recorded: false, notRecorded: "This " + what + " was not recorded in the operator-record store" + (blocked === undefined ? "." : ": " + blocked + ".") };
}
export function windowsApproveHelper(historyPath: string, options: Readonly<{ kind: "once" | "always" | "revoke"; account?: string; anyAccount?: boolean }>):
  Readonly<({ ok: true; record: ApprovalRecord } & ApprovalEcho) | { ok: false; failure: ApprovalStepFailure; storeKey?: string }> {
  if (options.account !== undefined) checkWindowsAccountName(options.account);
  const scope = scopeOf(historyPath);
  const identity = fs.statSync(historyPath, { bigint: true });
  return withPrivateTemp((temp) => {
    const before = readApproval(scope, temp, "preparation", historyPath);
    const account = options.anyAccount === true ? "*" : options.account === undefined ? before.sid : /^S-1-[0-9-]+$/.test(options.account) ? options.account : "@";
    const accountName = options.anyAccount === true ? "any account" : options.account ?? before.name;
    // MR-308 (audit M4, M6): the folder binding, from the helper's own read of the history (full volume serial) and the folder.
    const binding = before.idCheck?.check === 0 && before.idCheck.vol64 !== "" ? { vol64: before.idCheck.vol64, dir: fs.statSync(dirname(scope), { bigint: true }).ino.toString() } : undefined;
    if (binding === undefined && options.kind !== "revoke") return { ok: false as const, failure: "OTHER" as const };
    const arg = approvalArgument({ kind: options.kind, account, accountName, path: scope, requester: before.sid, method: "already elevated", identity, ...(binding === undefined ? {} : { binding }) });
    const started = before.at;
    seams.onChild?.("approval-step", { IRX_STEP_ARG: arg });
    const run = seams.runner !== undefined ? seams.runner("approval-step", { IRX_STEP_ARG: arg }) : runWindowsApprovalStep(approvalArgumentFile(arg, temp), temp);
    if (run.status !== 0) return { ok: false as const, failure: run.status !== null && STEP_EXITS[run.status] !== undefined ? STEP_EXITS[run.status]! : "OTHER" };
    // MR-227 M1: the read-back reads the key of the account the step wrote for (--account: a SID, or a name the helper
    // translates), not only this account's own and the any-account key.
    const after = readApproval(scope, temp, "preparation", historyPath, options.anyAccount === true || options.account === undefined ? undefined : options.account);
    if (after.store !== "trusted") return { ok: false as const, failure: "STORE_NOT_ADMINISTRATORS" as const, storeKey: after.storeKey };
    const target = account === "@" ? after.also : account;
    const mine = after.records.filter((r) => forAccount(after, r, scope, target));
    const record = options.kind === "revoke" ? mine.find((r) => r.tomb !== undefined && Number(r.tomb) >= started) : mine.find((r) => r.tomb === undefined && Number(r.at) >= started);
    if (record === undefined) return { ok: false as const, failure: "OTHER" as const };
    const kind = options.kind === "revoke" ? "revoked" : options.kind === "once" ? "approved-once" : "approved-always";
    // MR-462 (b): the echo line's result is kept and told (before: ignored, and the command said nothing when it was not written).
    const written = appendOperatorRecord(after, kind, { path: scope }, { approvalId: record.id, method: options.kind === "revoke" ? record.tombMethod : record.method, approver: options.kind === "revoke" ? record.tombBy : record.approver,
      approverSid: options.kind === "revoke" ? record.tombBySid : record.approverSid, kind: options.kind, ...(options.kind === "revoke" ? {} : { audit: record.audit }) });
    return { ok: true as const, record, ...approvalEcho(after, written, options.kind, historyPath) };
  }, "preparation", historyPath);
}
/** A13 and R16: doctor's Windows findings for one history. Without an approval it names the command and starts no check child. */
export type WindowsDoctorFinding = Readonly<{ level: "OK" | "WARN" | "FAIL"; code: string; message: string; fix: string | null }>;
export function windowsDoctorFindings(historyPath: string): readonly WindowsDoctorFinding[] {
  const out: WindowsDoctorFinding[] = [];
  const finding = (level: WindowsDoctorFinding["level"], code: string, message: string, fix: string | null = null) => out.push(Object.freeze({ level, code, message, fix }));
  try { floorAndArch("preparation", historyPath); } catch (error) {
    const text = rotationBlockedText((error as EngineError).detail as RotationBlockedDetail);
    finding("FAIL", "WINDOWS_ROTATION_UNSUPPORTED", text.sentence, text.nextStep);
    return out;
  }
  const scope = scopeOf(historyPath);
  let original: BigIntStats;
  try { original = fs.statSync(historyPath, { bigint: true }); } catch { return out; }
  try {
    withPrivateTemp((temp) => {
      const read = readApproval(scope, temp, "preparation", historyPath);
      const approve = approveStepFor(WINDOWS_APPROVE_STEP, approveFor(read).approveFor).replace("<path>", () => historyPath);
      finding("OK", "WINDOWS_HELPER_PROMPT_PATH", promptPathOn() ? "IronTrellis's own approval prompt is on" : "IronTrellis's own approval prompt is off in this release: an administrator approves the helper from a terminal opened as administrator");
      const by = refusalOnRecord(read, scope);
      if (by !== undefined) finding("WARN", by.declined === true ? "WINDOWS_HELPER_PROMPT_DECLINED" : "WINDOWS_HELPER_REFUSED", refusalOnRecordSentence(by), approve);
      const blockedFile = recordFileBlocked(read);
      if (blockedFile !== undefined) finding("WARN", "OPERATOR_RECORD_FILE_BLOCKED", "This account's operator records cannot be written: " + blockedFile + ".", "an administrator removes it (IronTrellis never adopts, follows or repairs it)");
      const folder = folderCreatedBy(read);
      if (folder !== undefined) finding("WARN", "OPERATOR_RECORDS_FOLDER", "The record folder was created by " + printable(folder) + ", who can change or delete these records, so they are not trusted.", RECORDS_FOLDER_STEP + " Then: " + approve);
      if (recordsFolderAbsent(read)) finding("WARN", "OPERATOR_RECORDS_FOLDER_MISSING", "The record folder %ProgramData%\\IronTrellis\\operator-records does not exist yet, so refusals and briefings on this computer are not recorded.", RECORDS_FOLDER_MAKE.replace("To make it, an", "An").replaceAll("<path>", historyPath));
      if (read.unlisted) finding("WARN", "OPERATOR_RECORDS_UNLISTED", "This account could not list the record folder, so refusals on record there cannot be shown.", RECORDS_FOLDER_STEP);
      finding("OK", "WINDOWS_AUDIT", auditLine(read) + " The setting: " + AUDIT_SETTING + ".");
      if (read.store === "untrusted") { finding("FAIL", "WINDOWS_HELPER_APPROVAL_UNREADABLE", "The stored approval could not be read as written by an administrator (HKLM\\" + read.storeKey + ").", approve); return; }
      const valid = validOf(read, scope, original);
      if (valid === undefined) { finding("WARN", "WINDOWS_HELPER_NOT_APPROVED", "No administrator has approved the Windows publication helper for this history and account: a key rotation with signed dispositions is refused before any witness is asked", approve); return; }
      finding("OK", "WINDOWS_HELPER_APPROVED", "The Windows publication helper is approved (" + (valid.kind ?? "") + ", by " + (valid.approver ?? "") + ")");
      try {
        checkChild(historyPath, original, Object.freeze({ id: valid.id!, preparedAt: now(), eventId: "doctor" }), temp, "preparation", () => rotationBlocked("OTHER", "preparation", historyPath));
        finding("OK", "WINDOWS_ROTATION_CHECK", "The Windows publication helper can replace this history file in place");
      } catch (error) {
        const detail = (error as EngineError).detail as RotationBlockedDetail | undefined;
        if (detail?.reason === "ROTATION_PUBLICATION_BLOCKED") { const text = rotationBlockedText(detail); finding("FAIL", "WINDOWS_ROTATION_CHECK", text.sentence, text.nextStep); }
        else finding("FAIL", "WINDOWS_ROTATION_CHECK", "The history name does not hold the file it held when the check started.", "run irontrellis doctor again");
      }
    }, "preparation", historyPath);
  } catch (error) {
    const detail = (error as EngineError).detail as RotationBlockedDetail | undefined;
    if (detail?.reason === "ROTATION_PUBLICATION_BLOCKED") { const text = rotationBlockedText(detail); finding("FAIL", "WINDOWS_ROTATION_CHECK", text.sentence, text.nextStep); }
    else throw error;
  }
  return out;
}
