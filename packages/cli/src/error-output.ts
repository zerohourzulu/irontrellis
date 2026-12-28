/**
 * The irontrellis command's output step for a failure: the catch of cli.ts runMain (moved here in f22 step 1, LAYER-DESIGN-02
 * §8.2, so a test runs the same code). f22 step 4 (§3, §4, §5; INVENTORY G8, G13; MR-173, MR-175): every refusal prints
 *   error: <CODE> [<SUBREASON>] — <sentence> <effect sentence>
 *     Next: <next step>
 * and, with --json, the same error object with error.nextStep and error.outcome added (keys added only). The effect is the
 * row's internal field; the operator reads its sentence. Core's own messages never leave (§5): the sentence of an engine
 * error comes from the tables; the text a CliError, UsageError or InputError was thrown with (authored here) stays.
 * f22 step 6: the platform's INPUT_TOO_LARGE (a pipe past its cap) is explained by its row; the path it names is a field.
 * A plain error is INTERNAL_ERROR (formerly FAILED) with a "report this" step; a system file error is FILE_UNAVAILABLE
 * with its closed errno as the subreason (§7).
 */
import { basename } from "node:path";
import { CliError, codeOf } from "./history.ts";
import { InputError, UsageError } from "./args.ts";
import { RECOVERY_RECORDED_STEP, HEAD_REFUSAL_STEP, answeredButNotCounted, creationStep, describe, isDiskFull, lineTemplate, messageRow, keyChangeStep, nextKeyInPlace, isOtherFile, OTHER_FILE_SENTENCE, keyFileCause, cosignMovedStep, gaveUpStep, acceptLossStep, retiredKeyStep, recoveryWitnessStep } from "./messages.ts";
import { HISTORY_REJECTED_STEP, INTERNAL_INVARIANT_STEP, INVALID_HISTORY_REASONS } from "@ramex-labs/irontrellis/internal-operator";
import { ROTATION_BLOCKED_TEXT, rotationBlockedText, type RotationBlockedDetail } from "@ramex-labs/irontrellis";
import { dim, toJson, type Style } from "./output.ts";
import { loadedBriefingCommands } from "./history.ts";
import { effectSentence, fieldsOf, fileErrnoOf, keptKeyOf, ownToken, statesEffect, withoutNoneClaims, type Effect } from "./refusal-text.ts";

export type CliErrorContext = Readonly<{
  /** The invocation's arguments (the doctor exit code and the effect sentence read the command they name). */
  argv: readonly string[];
  style: Style;
  json: boolean;
  io: Readonly<{ stdout: (text: string) => void; stderr: (text: string) => void }>;
  /** The name of the command `argv` names (cli.ts: locate(argv).command?.name). */
  commandName: (argv: readonly string[]) => string | undefined;
}>;

/** MR-436 U2: the step for operator-store on Windows (the code's row names the Linux and macOS set-up). */
const STORE_PRESENT_STEP = "Run irontrellis operator-store status. Use the shared store only if it is listed and passes its checks. Otherwise ask its administrator. Keep the folder.";
const WINDOWS_STORE_STEP = "Run irontrellis doctor <history> --offline with an existing history to check the record folder %ProgramData%\\IronTrellis\\operator-records in Windows. If the folder is missing, an administrator runs irontrellis windows approve-helper --history <path> --once in an elevated terminal.";
/** The co-signer's step when the request it was asked to approve has expired (MR-194): the requester's row step is not theirs. */
const COSIGN_REQUEST_EXPIRED_STEP = "Ask the owner who prepared the request to prepare it again with a new deadline: this request can no longer be approved.";
/** An error whose message is only a closed code token ("INVALID_INPUT"), or undefined. */
const tokenMessage = (error: unknown): string | undefined => error instanceof Error && /^[A-Z][A-Z0-9_]{2,63}$/.test(error.message) ? error.message : undefined;
/** Commands that only read: an internal error there changed nothing. Exported for docs/reference/REFUSALS.md (FABLE-REVIEW-01 M3). */
export const READ_ONLY: ReadonlySet<string> = new Set(["status", "verify", "doctor", "show", "export", "explain", "authorize", "survives", "owner status", "witness status", "dispositions status", "help"]);
/** Multi-step key changes (design §3: never "none"): the staged key files and the rotation's own append are separate steps. */
const ROTATION = new Set(["owner rotate-key", "owner commit-next-key", "owner recover"]);

/**
 * MR-183 (the Coordinator's ruling 2026-11-29T16:35:36Z): a multi-step command's refusal says "nothing" only for a code proven
 * to be raised before any write by a no-write test.
 *   owner rotate-key OWNER_WRITE_HEAP_TOO_SMALL: test/f5-q-early-refusal.test.mjs:21 (every side file's name, size, mtime and
 *   hash unchanged, for rotate-key and rotate-key --reset-policy);
 *   owner recover OWNER_WRITE_HEAP_TOO_SMALL: test/f5-q-heap-edges.test.mjs:35 (one MiB below the need: refused with nothing written).
 */
// MR-190 item 5 (test/f22-rotation-prewrite.test.mjs, each with a contrast that writes): rotate-key NEXT_KEY_NOT_FOUND,
// KEY_UNAVAILABLE {NEXT_KEY_REQUIRED}; commit-next-key TRANSITION_REJECTED
// {COMMITMENT_EXISTS}. Keys are "CODE" (any reason) or "CODE{REASON}".
const PROVEN_PRE_WRITE: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  "owner rotate-key": new Set(["OWNER_WRITE_HEAP_TOO_SMALL", "NEXT_KEY_NOT_FOUND", "KEY_UNAVAILABLE{NEXT_KEY_REQUIRED}"]),
  // WITNESS_UNAVAILABLE {ROTATION_NEEDS_WITNESSES} is not here: the refusal changes the witness state file (the same test shows it).
  "owner commit-next-key": new Set(["TRANSITION_REJECTED{COMMITMENT_EXISTS}"]),
  "owner recover": new Set(["OWNER_WRITE_HEAP_TOO_SMALL"]),
});
const provenPreWrite = (command: string, code: string, reason: string | undefined): boolean =>
  PROVEN_PRE_WRITE[command]?.has(code) === true || (reason !== undefined && PROVEN_PRE_WRITE[command]?.has(`${code}{${reason}}`) === true);

/** M3 (FABLE-REVIEW-01, MR-212): errnos a failed write gives; on any command they may have stopped a write part-way. */
export const WRITE_ERRNO: ReadonlySet<string> = new Set(["ENOSPC", "EIO", "EROFS", "EDQUOT", "EFBIG"]);
/** The effect of this refusal (design §3), from the code's row, the error's own mayHaveCommitted and the command. */
function effectOf(code: string, error: unknown, command: string | undefined, reason?: string): Effect {
  const row = messageRow(code).effect;
  if (row === "recorded") return "recorded";
  if (code === "USAGE" || code === "UNKNOWN_COMMAND") return "none";
  if ((error as { mayHaveCommitted?: unknown } | null)?.mayHaveCommitted === true) return "possible";
  if (command !== undefined && provenPreWrite(command, code, reason)) return "none";
  if (row === "possible") return "possible";
  if (command !== undefined && ROTATION.has(command) && !provenPreWrite(command, code, reason)) return "possible";
  if (code === "INTERNAL_ERROR" && (command === undefined || !READ_ONLY.has(command))) return "possible";
  // M3 (the MR-183 rule): a raw file error proves nothing about the step it stopped. On a writing command (outside READ_ONLY) it
  // may have come after a write, so it is "possible" unless PROVEN_PRE_WRITE lists it (above); a write-class errno is
  // "possible" on every command.
  if (code === "FILE_UNAVAILABLE") {
    const own = error !== null && typeof error === "object" ? Object.getOwnPropertyDescriptor(error, "code") : undefined;
    const raw = own !== undefined && Object.hasOwn(own, "value") ? own.value : undefined;
    if ((typeof raw === "string" && WRITE_ERRNO.has(raw)) || command === undefined || !READ_ONLY.has(command)) return "possible";
  }
  return "none";
}

/** Write the refusal for `error` as the command does, and return the exit code (1, 2 for doctor's usage errors, 4). */
/** The next step when Vault refused the signer's token (vault-transit: SIGNER_FAILED, reason PERMISSION_DENIED, HTTP 403). The
 * refused call is the closed context.operation: "read-key" (reading the key's metadata needs "read" on <mount>/keys/<key>) or "sign"
 * (signing needs "update" on <mount>/sign/<key>); without one of those the step names both, never only one of them. */
function vaultPermissionStep(errorContext: unknown): string | undefined {
  // MR-491: the context carries no value from the key reference (no address, mount or key), so the step names their places in it.
  const c = errorContext !== null && typeof errorContext === "object" ? errorContext as { signer?: unknown; status?: unknown; operation?: unknown } : undefined;
  if (c === undefined || c.signer !== "vault-transit" || c.status !== 403) return undefined;
  const keys = "<mount>/keys/<key>", sign = "<mount>/sign/<key>";
  const allow = c.operation === "read-key" ? `"read" on ${keys} (reading the key's metadata was refused)`
    : c.operation === "sign" ? `"update" on ${sign} (signing was refused)`
      : `"read" on ${keys} and "update" on ${sign}`;
  return `Vault (the server the key reference names) refused the signer's token. Check the token this signer uses (the signer reference's tokenFile, else the VAULT_TOKEN environment variable, else ~/.vault-token): it must be valid and not expired, and its policy must allow ${allow}, for this signer's mount and key. Then run the command again.`;
}

/** MR-488: the next step of a refusal at a name that is a symbolic link (the stray file named in the strayTarget field). */
export const STRAY_LINK_STEP = "The name is a symbolic link: check the file named above, remove or replace the link, then run the command again.";

/** The next step of a refused grant, delegation, prohibition or revocation whose cause the history shows (commands.ts authorityCause), and of a recovery that was never set up. */
const LIST_PERMISSIONS = "irontrellis handover <agent> lists the permissions an agent holds now";
const AUTHORITY_STEP: Readonly<Record<string, string>> = Object.freeze({
  RECOVERY_NOT_ENABLED: "Look for a second copy of the owner key file (<history>.owner-key.json), or the signer that holds the key, and put it back. Without the owner key and without recovery set up beforehand nothing in this history can be changed any more, also no right withdrawn, unless the other owner keys in force can still give every signature that the owner policy asks for. If they cannot, stop the agents outside IronTrellis.",
  NAME_ALREADY_USED: "Run the command again with a name that was never used in this history.",
  ALREADY_WITHDRAWN: `Nothing more is needed to withdraw it. ${LIST_PERMISSIONS}.`,
  PERMISSION_UNKNOWN: `Check the spelling: ${LIST_PERMISSIONS}. Then run the command again.`,
  ALREADY_RECORDED: "If you ran this command before, it was recorded then, and nothing more is to do. Otherwise look at what is there: irontrellis handover <agent> shows an agent's roles, sessions and permissions, irontrellis budget show the budgets.",
  DAMAGE_NOT_CONFIRMED: "Keep the original and consult the maintainers.",
  NO_KEY_CHANGE_SUSPECTED: "Check the history with irontrellis verify and irontrellis owner status; go on using it if both are well.",
  AGENT_UNKNOWN: "Check the spelling, or create the agent with irontrellis agent create, then run the command again.",
});

/** Next steps by reason, where the code's own step would contradict the sentence above it or cannot be done in that state. */
const PIN_STEP = "Compare the history with your latest copy and with independent anchor or witness evidence. If events are missing here, keep this file and go on with the copy that has them. Only a file that is shown to be the right one is pinned again as it is: docs/OPERATOR.md, \"When a local copy may have been rolled back\", names the command.";
const REASON_STEP: Readonly<Record<string, string>> = Object.freeze({
  "KEY_UNAVAILABLE{NEXT_KEY_REQUIRED}": "Bring the next-key file back from offline storage, then run irontrellis owner rotate-key --next-key <file>.",
  "SIGNER_FAILED{OUTSIDE_PROFILE}": "On Windows the token file and the CA file are read only from inside your own profile folder, with no link or junction on the path. Put them there, then run the command again with the new path.",
  "ROLLBACK_DETECTED{PIN_MALFORMED}": PIN_STEP, "ROLLBACK_DETECTED{PIN_MISSING}": PIN_STEP, "ROLLBACK_DETECTED{PIN_UNATTESTED}": PIN_STEP,
  "WITNESS_UNAVAILABLE{REGISTRATION_DENIED}": "Ask the operator of that witness to bring back the data that holds this history, then run the command again. Do not run irontrellis witness sync before that: it is refused. If that data is lost for good, follow section 6.4 of docs/reference/witness-operations.md.",
});

/** The step for a key file in the way (KEY_EXISTS): named, and left in place until it is known whose it is; moved aside only then, never deleted, because it may be the only copy of a key. */
const keyInTheWayStep = (path: string, command: string | undefined): string =>
  `Leave ${JSON.stringify(basename(path))} (its full path: keyPath) in place. Before anything is changed, check which key it is and who holds it: compare its credential with irontrellis owner status of each history that may use it, and look for a pending key change. Only if no history and no pending key change uses it, move it aside under another name and keep it (it may be the only copy of a key), then run the command again. If one uses it, leave it where it is.${command?.startsWith("owner ") === true ? "" : " For a separate new history, use a fresh private directory."}`;


export function writeCliError(error: unknown, context: CliErrorContext): number {
  const { argv, json, io } = context, s = context.style;
  const found = codeOf(error);
  const file = fileErrnoOf(error);
  // Text the command authored (a CliError, UsageError or InputError, or the platform's INPUT_TOO_LARGE); an engine error's message is Core's own.
  // A co-signing failure inside a multi-step write (codeOf: SIGNER_FAILED carrying the authorizer's own COSIGN_* code) carries the
  // co-signing step's own text, which this command authored (cosign.ts).
  // f22 step 6: the platform's INPUT_TOO_LARGE message is Core's own text and names the path; its row's sentence stands, the path is a field.
  const authored = error instanceof CliError || error instanceof UsageError || error instanceof InputError || /^COSIGN_[A-Z_]+$/.test(found.code);
  const code = file !== undefined && !authored ? "FILE_UNAVAILABLE" : found.code === "FAILED" ? "INTERNAL_ERROR" : found.code;
  const errorContext = found.context;
  // A CliError built without text of its own (its message is its code) is explained like an engine refusal: by its reason row first.
  const detail = authored && found.detail !== found.code ? found.detail : undefined;
  // An unexpected error's own closed code (an own code property, or a message that is only a code token) is its subreason:
  // a code, never its text.
  const internalCode = code === "INTERNAL_ERROR" && !authored ? ownToken(error, "code") ?? tokenMessage(error) : undefined;
  // f22 step 6 (MR-194): COSIGN_TIMEOUT names whose step it is (context.timeoutReason, cosign.ts deadlineFirst).
  const timeoutReason = code === "COSIGN_TIMEOUT" ? ownToken(errorContext, "timeoutReason") : undefined;
  // MR-346: one rule on every surface: INVALID_HISTORY's subreason (here and as context.reason under --json) is shown only
  // when it is one of Core's closed set (INVALID_HISTORY_REASONS).
  const reasonOwn = errorContext !== null && typeof errorContext === "object" ? Object.getOwnPropertyDescriptor(errorContext, "reason") : undefined;
  const openHistoryReason = code === "INVALID_HISTORY" && reasonOwn !== undefined &&
    !(Object.hasOwn(reasonOwn, "value") && typeof reasonOwn.value === "string" && INVALID_HISTORY_REASONS.includes(reasonOwn.value));
  const shownContext = openHistoryReason ? Object.fromEntries(Object.entries(errorContext as object).filter(([key]) => key !== "reason")) : errorContext;
  const contextReason = openHistoryReason ? undefined : ownToken(errorContext, "reason");
  const subreason = file !== undefined && code === "FILE_UNAVAILABLE" ? file : internalCode ?? timeoutReason ?? contextReason;
  const command = context.commandName(argv);
  const row = messageRow(code);
  // f24 (SPEC-F24-06 R11, R12): a Windows rotation publication refusal is explained from its closed detail by Core's table:
  // the sentence of its token and stage, that stage's next step and that stage's effect sentence.
  const blockedDetail = code === "READ_UNAVAILABLE" && subreason === "ROTATION_PUBLICATION_BLOCKED" ? errorContext as RotationBlockedDetail : undefined;
  const blocked = blockedDetail !== undefined && Object.hasOwn(ROTATION_BLOCKED_TEXT, String(blockedDetail.token)) && (blockedDetail.stage === "preparation" || blockedDetail.stage === "publication") && typeof blockedDetail.path === "string"
    ? rotationBlockedText(blockedDetail) : undefined;
  const tooLargePath = found.code === "INPUT_TOO_LARGE" && error !== null && typeof error === "object" && Object.hasOwn(error, "path") ? (error as { path?: unknown }).path : undefined;
  const keptKey = keptKeyOf(error), keyCause = code === "KEY_UNAVAILABLE" ? keyFileCause(errorContext) : undefined;
  const fields = { ...fieldsOf(error, errorContext), ...(keptKey === undefined ? {} : { keyFile: keptKey.keyFile }), ...(typeof tooLargePath === "string" ? { path: tooLargePath } : keyCause !== undefined ? { path: keyCause.path } : {}) };
  const limit = code === "INPUT_TOO_LARGE" ? (errorContext as { limit?: unknown } | undefined)?.limit : undefined;
  const sentence = blocked !== undefined ? blocked.sentence : isOtherFile(contextReason, found.detail) ? OTHER_FILE_SENTENCE : code === "USAGE" || code === "UNKNOWN_COMMAND" ? found.detail
    : typeof limit === "number" && Number.isSafeInteger(limit) ? `An input named on the command line gave more than ${limit} bytes; a pipe or device is read up to ${limit} bytes, so pass a regular file instead.`
      : describe(code, detail, errorContext, command);
  // The command's own text is shown too when the sentence is the code's generic one (a specific sentence already says what was found).
  const extra = detail !== undefined && detail.length > 0 && detail !== code && detail !== sentence && sentence === describe(code);
  const effect = effectOf(code, error, command, ownToken(errorContext, "reason"));
  const outcome = blocked !== undefined ? blocked.effect : effectSentence(effect, { none: keptKey !== undefined ? "Nothing was changed in the history; the new session key file stays." : command === "verify" ? "Nothing was verified." : command === "brief" ? "Nothing was recorded." : "Nothing was changed.",
    where: command !== undefined && ROTATION.has(command) ? "irontrellis owner status" : "the history with irontrellis status" });
  // Where something may have happened or did, no sentence may say that nothing did (MR-182).
  const said = effect === "none" || blocked !== undefined ? sentence : withoutNoneClaims(sentence);
  const extraText = extra ? (effect === "none" ? detail : withoutNoneClaims(detail)) : undefined;
  const stated = blocked === undefined && (statesEffect(said, effect) || (extraText !== undefined && statesEffect(extraText, effect)));
  const message = stated ? said : `${said} ${outcome}`;
  // MR-346: a line rewritten by another tool has the template's next step (the command that lists every affected line).
  // MR-352: INTERNAL_INVARIANT is a bug in IronTrellis: report it with the code and keep the history file unchanged.
  // MR-436 U2: operator-store on Windows has its own step (the code's row names the Linux and macOS set-up).
  const lineStep = code === "OPERATOR_STORE_NOT_INITIALIZED" && contextReason === "NOT_ON_WINDOWS" ? WINDOWS_STORE_STEP
    : code === "OPERATOR_STORE_NOT_INITIALIZED" && contextReason === "ALREADY_PRESENT" ? STORE_PRESENT_STEP
    : code !== "INVALID_HISTORY" ? undefined : contextReason === "INTERNAL_INVARIANT" ? INTERNAL_INVARIANT_STEP : contextReason === "HISTORY_REJECTED" ? HISTORY_REJECTED_STEP : lineTemplate(contextReason)?.nextStep;
  // MR-402 (operator-first): Vault refusing the token is not a key file, ssh-agent or signing command: say which token is used and
  // what its policy must allow.
  const vaultStep = code === "SIGNER_FAILED" && contextReason === "PERMISSION_DENIED" ? vaultPermissionStep(errorContext) : undefined;
  // MR-493: a signer that wrote error output (signerOutputBytes): the refusal shows none of it; the owner sees it with signer test.
  const outputBytes = (code === "SIGNER_FAILED" || code === "KEY_UNAVAILABLE") && errorContext !== null && typeof errorContext === "object" ? (errorContext as { signerOutputBytes?: unknown; referencePath?: unknown }) : undefined;
  const signerOutputStep = outputBytes !== undefined && typeof outputBytes.signerOutputBytes === "number"
    ? `Run irontrellis signer test --ref ${typeof outputBytes.referencePath === "string" ? JSON.stringify(outputBytes.referencePath) : "<the key reference>"} as the owner to see the signer's own output (it wrote ${outputBytes.signerOutputBytes} bytes; a refusal never shows them).` : undefined;
  // MR-488 (the Coordinator; operator usability): a refusal that names the empty file Windows may have made at a link's target
  // (strayTarget, MR-483) is the link case: its next step says so, not the code's generic one.
  const strayStep = typeof (fields as { strayTarget?: unknown }).strayTarget === "string" ? STRAY_LINK_STEP : undefined;
  const authorityStep = code === "TRANSITION_REJECTED" && contextReason !== undefined && Object.hasOwn(AUTHORITY_STEP, contextReason) ? AUTHORITY_STEP[contextReason] : undefined;
  const recordedStep = code === "INVALID_INPUT" && contextReason === "ALREADY_IN_FORCE" && typeof (errorContext as { eventId?: unknown }).eventId === "string" ? RECOVERY_RECORDED_STEP : undefined;
  const movedStep = code === "HISTORY_CONFLICT" ? cosignMovedStep(errorContext) : undefined;
  const rotationStep = code === "WITNESS_UNAVAILABLE" || code === "ROLLBACK_DETECTED" || contextReason === "ROTATION_RECORD_UNKNOWN" || contextReason === "ROTATION_BATCH_INCOMPLETE" ? keyChangeStep(errorContext, found.detail) : undefined;
  // The witnesses answered and one is left out for a remembered head refusal: "bring the witness back" is not the step.
  const refusalStep = code === "WITNESS_UNAVAILABLE" && answeredButNotCounted(errorContext) ? HEAD_REFUSAL_STEP : undefined;
  const diskStep = code === "READ_UNAVAILABLE" && isDiskFull(errorContext) ? "Make room on that disk, but remove nothing from the history's folder. Then run irontrellis verify." : undefined;
  const inTheWay = (fields as { keyPath?: string }).keyPath;
  const keyStep = code === "KEY_EXISTS" && inTheWay !== undefined ? keyInTheWayStep(inTheWay, command) : code === "KEY_UNAVAILABLE" ? nextKeyInPlace(errorContext)?.step ?? keyCause?.nextStep : undefined;
  const nextStep = blocked !== undefined ? blocked.nextStep : timeoutReason === "REQUEST_EXPIRED" ? COSIGN_REQUEST_EXPIRED_STEP : creationStep(errorContext) ?? vaultStep ?? signerOutputStep ?? lineStep ?? strayStep ?? authorityStep ?? acceptLossStep(errorContext, fieldsOf(error, errorContext).named) ?? retiredKeyStep(errorContext) ?? (code === "TRANSITION_REJECTED" ? recoveryWitnessStep(errorContext) : undefined) ?? rotationStep ?? refusalStep ?? recordedStep ?? movedStep ?? gaveUpStep(errorContext, command, row.nextStep) ?? diskStep ?? keyStep ?? REASON_STEP[`${code}{${contextReason}}`] ?? row.nextStep;
  const shownStep = keptKey === undefined ? nextStep : `${keptKey.step} ${nextStep}`;
  if (json) {
    // --json: a "none" refusal keeps its message as it was; the effect sentence is error.outcome (keys added only). A possible or
    // recorded one never keeps a "nothing" claim in its message (MR-182), and its message ends with the effect sentence.
    io.stdout(toJson({ error: { code, message: effect === "none" || blocked !== undefined ? sentence : message, ...(extraText !== undefined ? { detail: extraText } : {}), ...(internalCode !== undefined || code === "FILE_UNAVAILABLE" ? { errorReason: subreason } : {}), ...(shownContext === undefined ? {} : { context: shownContext }),
      ...(Object.keys(fields).length === 0 ? {} : { fields }), nextStep: shownStep, outcome } }));
  } else {
    io.stderr(`error: ${s.strong(code)}${subreason === undefined ? "" : ` [${subreason}]`} — ${message}\n`);
    if (extraText !== undefined) io.stderr(`  ${dim(s, extraText)}\n`);
    // MR-185/MR-190: each path the refusal names, on its own line as a quoted value.
    for (const [name, value] of Object.entries(fields)) io.stderr(`  ${name}: ${JSON.stringify(value)}\n`);
    if (code === "USAGE" || code === "UNKNOWN_COMMAND") io.stderr(`  ${dim(s, "run irontrellis --help for the command list")}\n`);
    else io.stderr(`  Next: ${shownStep}\n`);
  }
  // f25 P2, P9: the refusal is recorded for the next operator's briefing after it was written; an interactive text run says so
  // when it could not be (every other output is unchanged, M3).
  const notRecorded = loadedBriefingCommands()?.persistCliRefusal({ command, code, ...(subreason === undefined ? {} : { errorReason: subreason }), effect, json });
  if (notRecorded !== undefined) io.stderr(notRecorded + "\n");
  // Doctor usage errors exit 2. runDoctor handles completed reports, including a local check with no history.
  if ((code === "USAGE" || code === "HISTORY_REQUIRED") && command === "doctor") return 2;
  // The event is recorded, and only a step after it failed (the pin attestation, or a finding after the commit): exit 4,
  // never the "nothing written" exit 1.
  if (code === "WRITTEN_UNATTESTED" || code === "COMMITTED_WITH_FINDING") return 4;
  return 1;
}
