/**
 * f22 step 3 (LAYER-DESIGN-02 §1 route A, §3, §6, §7; MR-170, MR-173, MR-175): completeRefusal, the one generic branch of the
 * ops commands, snapshot and gateway start. The hardened formatters stay as they are (publicRefusalDiagnostic and the
 * snapshot phases, publicError, the relay table); this function replaces only what each surface printed when they had no row:
 * the bare code, Core's own message or an errno as the reason.
 *
 * For any thrown value it gives {reason, errorReason?, detail, nextStep}:
 * - reason: a closed code. A transparent wrapper (§6) shows its inner code; a system file error is FILE_UNAVAILABLE (§7);
 *   anything without a closed code is OPERATION_UNAVAILABLE.
 * - errorReason: the innermost closed subreason (a loader code with none gives its code), or the errno (closed list, else OTHER).
 * - detail: the site's own authored text (GatewayError.detail, bounded) or a fixed sentence for the code; never a Core message,
 *   a system text or a path the error carries; then the effect sentence (MR-175: the effect token never leaves).
 * - nextStep: the row's step for this code (reason overrides first); verify never names --history, --config or
 *   --accept-rollback (r19 A3).
 * Only own data properties are read (refusalShape.ownData: no accessor, Proxy trap or inherited value runs).
 */
import * as nodePath from "node:path";
import { historyReaderText, INTERNAL_INVARIANT_STEP, INVALID_HISTORY_REASONS, LINE_REFUSAL_TEMPLATES } from "./history-reader-text.ts";
import { HISTORY_REJECTED_STEP } from "@ramex-labs/irontrellis/internal-operator";
import { types } from "node:util";
import { refusalShape, type RefusalEffect } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { ROTATION_BLOCKED_TEXT, rotationBlockedText, type RotationBlockedDetail } from "@ramex-labs/irontrellis";
import { GatewayError, describeError, innerOf, operatorStepOf } from "./data.ts";
import { STORAGE_REMEDIES } from "./storage-generation.ts";
import { CORE_REFUSALS } from "./gateway.ts";
import { CORE_REFUSAL_ROWS, DEFAULT_STEP, GATEWAY_REFUSAL_ROWS, OPS_EFFECT_WORDS, UNUSABLE_SNAPSHOT } from "./refusal-rows.ts";

export type RefusalInputs = Readonly<{ historyFile?: string; storage?: string; config?: string; directory?: string }>;
export type CompleteContext = Readonly<{
  /** The command word (inspect, verify, snapshot, pack, ..., start, setup). */
  operation: string;
  /** The command's named inputs, to name a failing file's role, never its path (§7). */
  inputs?: RefusalInputs;
  /** The outcome sentence the caller already knows (snapshot's phase sentence); replaces the effect sentence. */
  outcome?: string;
  /** The effect the caller already knows (snapshot's phase); otherwise from the row, mayHaveCommitted and the operation. */
  effect?: RefusalEffect;
  /** A next step the caller already knows (snapshot's phase remedy); it replaces the row's. */
  nextStep?: string;
}>;
export type CompletedRefusal = Readonly<{ reason: string; errorReason?: string; detail: string; nextStep: string }>;

const { ownData, ownToken, isToken, fileErrno, ERRNO_TEXT, effectSentence, withoutNoneClaims, statesEffect } = refusalShape;
const CODE = /^[A-Z][A-Z0-9_]{2,59}$/;
const RECORDED = new Set(["WRITTEN_UNATTESTED", "WRITTEN_PENDING", "COMMITTED_WITH_FINDING", "DISPOSITION_NOT_RECORDED"]);
/** Refusals raised before a command does anything (its command line): "nothing" is true even for a multi-step command. */
const BEFORE_START = new Set(["USAGE"]);
/** WITNESS_UNAVAILABLE for an owner key change that is not finished (docs/reference/witness-operations.md §7.1): the witness may be well. */
const KEY_CHANGE_PENDING = "An owner key change of this history is not finished, and every other write waits for it.";
/** `closed`: the history asks its witnesses before every read (requireOnOpen); then no owner command works without them, --emergency included.
 * `several`: a key change needs more than one signature; then --emergency can't record the prepared one. */
const keyChangeStep = (closed: boolean, several: boolean): string => `Run irontrellis witness sync while the witnesses can be reached, then run this command again. ${closed
  ? "This history takes no owner command without its witnesses, revocations included. If a revocation can't wait for them, stop the programs that act for the agent."
  : several ? "The owner policy asks for more than one signature for a key change, so the prepared change can't be recorded here without a witness: wait for one. If a revocation can't wait, stop the agent outside IronTrellis. If no witness will ever decide, follow \"A key change that can't be finished\" in docs/reference/operator-keys.md."
  : "If it can't wait for them (a revocation), run irontrellis owner rotate-key --emergency first: it records the prepared key change here without their answer. Then run this command again. Until a revocation has gone through, stop the programs that act for the agent."}`;
/**
 * MR-183 (the Coordinator's ruling 2026-11-29T16:35:36Z): a multi-step command's refusal says "nothing" only for a code (and
 * reason) proven to be raised before any write, each by a no-write test that fails if that path writes. Every other refusal
 * of a multi-step command stays "possible" (§3).
 *   recover-storage FORMAT_READ_ONLY {STORAGE_GENERATION_REQUIRED}: refuseVersionSetEarly (operations.ts recoverAttemptStorage),
 *   before the heap check, the lease and the open; test/rso-1-recover-storage-order.test.mjs "MR-183 no-write" (the case
 *   tree's names, sizes, inodes and modification times unchanged).
 */
export const PROVEN_PRE_WRITE: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  "recover-storage": new Set(["FORMAT_READ_ONLY{STORAGE_GENERATION_REQUIRED}"]),
});
/**
 * M3 (FABLE-REVIEW-01, MR-212; the MR-183 rule applied to two buckets): a raw file error (FILE_UNAVAILABLE) or an error with
 * no closed code (OPERATION_UNAVAILABLE) proves nothing about the step it stopped: on a command outside READ_ONLY_OPS it may
 * have come after a write (recover-dead-host: the lease file removed, then the folder sync failed EIO), so it is "possible"
 * unless PROVEN_PRE_WRITE lists it. A write-class errno is "possible" on every command (a read-only command may still have
 * been writing its own temporary file).
 */
export const READ_ONLY_OPS: ReadonlySet<string> = new Set(["inspect", "verify", "relay-queue"]);
export const WRITE_ERRNO: ReadonlySet<string> = new Set(["ENOSPC", "EIO", "EROFS", "EDQUOT", "EFBIG"]);
const UNPROVEN_BUCKETS: ReadonlySet<string> = new Set(["FILE_UNAVAILABLE", "OPERATION_UNAVAILABLE"]);
/** Core's plain INVALID_HISTORY reason text, as publicError's historyRefusal passes it (H2 G5): lower-case words with an
 * optional "record N: " prefix, never a path, a quote or record content. */
// MR-317: the INVALID_HISTORY reader text leaves only through history-reader-text.ts's allow-list of Core's templates.
/** Loader codes with no subreason: their errorReason is the code itself (§6, MR-170). */
export const LOADER_CODES: ReadonlySet<string> = new Set(["PACK_TAMPERED", "PACK_INVALID", "PACK_UNKNOWN_ENTRY", "PACK_NAMESPACE_TOO_LARGE"]);

const clip = (text: string): string => text.length > 300 ? text.slice(0, 297) + "..." : text;
const sentenceCase = (text: string): string => { const t = text.trim(); return t === "" ? t : (t[0]!.toUpperCase() + t.slice(1)).replace(/[.]?$/, "."); };

/** The path functions fileRole uses: the platform's own (node:path), or path.win32 / path.posix in a test. */
export type RolePath = Pick<typeof nodePath, "resolve" | "relative" | "isAbsolute" | "sep">;
/** The role of the file a system error names, from the command's named inputs (§7, Q2). Never the path.
 * L9 (FABLE-REVIEW-01): "under a directory" is decided with the path functions (relative), not by joining with "/", so a
 * Windows path under the record or snapshot directory is recognised. */
export function fileRole(raw: string | undefined, inputs: RefusalInputs | undefined, p: RolePath = nodePath): string {
  if (raw === undefined || inputs === undefined) return "A file this command reads";
  const norm = (q: string | undefined): string | undefined => q === undefined ? undefined : p.resolve(q);
  const path = p.resolve(raw);
  const under = (base: string | undefined): boolean => {
    if (base === undefined) return false;
    const rel = p.relative(base, path);
    return rel === "" || (rel !== ".." && !rel.startsWith(".." + p.sep) && !p.isAbsolute(rel));
  };
  const history = norm(inputs.historyFile), config = norm(inputs.config), storage = norm(inputs.storage), directory = norm(inputs.directory);
  if (history !== undefined && path === history + ".head") return "The history's pinned head file";
  if (history !== undefined && path.startsWith(history + ".")) return "A file beside the history (its pin, anchor log or witness state)";
  if (history !== undefined && path === history) return "The history file";
  if (config !== undefined && path === config) return "The gateway configuration (gateway.json)";
  if (under(storage)) return "A file of the record directory";
  if (under(directory)) return "A file of the snapshot directory";
  return "A file this command reads";
}
const ERRNO_STEP: Readonly<Record<string, string>> = Object.freeze({
  ENOENT: "Check that the file exists at the path given (or in gateway.json), then run the command again.",
  EACCES: "Give this user read access to the file (owner-only: 0600 for a file, 0700 for its directories), then run the command again.",
  EPERM: "Give this user read access to the file (owner-only: 0600 for a file, 0700 for its directories), then run the command again.",
  EISDIR: "Name the file itself, not a directory, then run the command again.",
  ENOTDIR: "Check the path: a part of it is not a directory.",
  ELOOP: "Name the file itself, not a symbolic link to it, then run the command again.",
  EMFILE: "Close other programs or raise this process's open-file limit, then run the command again.",
  ENFILE: "Close other programs or raise the system's open-file limit, then run the command again.",
  ENOSPC: "Free space on the disk, then run the command again.",
  EIO: "Stop programs using this case. Preserve the original and copy the case to healthy storage. Check the history, storage binding and outcome of the last command before deciding whether to retry. Resume in one place only.",
  EROFS: "Run the command where the file system is writable.",
  EBUSY: "Wait until no other program uses the file, then run the command again.",
  OTHER: "Check the file and its directory with the system's tools, then run the command again.",
});

function effectOf(code: string, reason: string | undefined, error: unknown, context: CompleteContext): RefusalEffect {
  // A recorded code is recorded on every command, whatever the caller's phase says (MR-175).
  if (RECORDED.has(code)) return "recorded";
  if (context.effect !== undefined) return context.effect;
  const row = GATEWAY_REFUSAL_ROWS[code];
  const coreRow = (CORE_REFUSAL_ROWS as Readonly<Record<string, { effect: RefusalEffect }>>)[code];
  let effect: RefusalEffect = (reason !== undefined ? row?.reasons?.[reason]?.effect : undefined) ?? row?.effect ?? coreRow?.effect ?? "none";
  // MR-183: a refusal proven pre-write for this command keeps "none".
  if (effect === "none" && PROVEN_PRE_WRITE[context.operation]?.has(`${code}{${reason ?? ""}}`) === true && ownData(error, "mayHaveCommitted") !== true) return effect;
  // §3: mayHaveCommitted and the multi-step commands never state "nothing".
  if (effect === "none" && !BEFORE_START.has(code) && (ownData(error, "mayHaveCommitted") === true || OPS_EFFECT_WORDS[context.operation]?.multiStep === true)) effect = "possible";
  // M3: the two unproven buckets on a writing command, and a write-class errno anywhere.
  if (effect === "none" && UNPROVEN_BUCKETS.has(code) && (WRITE_ERRNO.has(String(ownData(error, "code"))) || !READ_ONLY_OPS.has(context.operation))) effect = "possible";
  return effect;
}
/** The table text of a ROTATION_PUBLICATION_BLOCKED detail with a known token and stage, else undefined. */
function blockedText(detail: unknown): ReturnType<typeof rotationBlockedText> | undefined {
  if (detail === null || typeof detail !== "object" || types.isProxy(detail)) return undefined;
  // Own data properties only, copied into a plain object before the table reads them.
  const fields = ["token", "stage", "path", "architecture", "refusedBy", "promptDeclined", "folderCreatedBy", "recordsUnlisted", "storeKey", "recordNotWritten", "recordsFolderMissing", "promptPath", "approveFor"].map((k) => [k, ownData(detail, k)] as const);
  const d = Object.fromEntries(fields.filter(([, v]) => v !== undefined)) as Partial<RotationBlockedDetail>;
  if (typeof d.token !== "string" || !Object.hasOwn(ROTATION_BLOCKED_TEXT, d.token) || (d.stage !== "preparation" && d.stage !== "publication") || typeof d.path !== "string") return undefined;
  const whole = { ...d, reason: "ROTATION_PUBLICATION_BLOCKED", mayHaveCommitted: false } as RotationBlockedDetail, text = rotationBlockedText(whole);
  // MR-225 (5), MR-226: an approval refusal's next step on this surface is Core's approve step itself (the exact command, run by an
  // administrator in an elevated terminal), then the rerun.
  if (d.token === "HELPER_NOT_APPROVED" || d.token === "HELPER_APPROVAL_UNAVAILABLE" || d.token === "HELPER_REFUSED" || d.token === "HELPER_PROMPT_DECLINED")
    return Object.freeze({ ...text, nextStep: rotationBlockedText({ ...whole, token: "HELPER_NOT_APPROVED" }).nextStep });
  return text;
}
function stepOf(code: string, reason: string | undefined, context: CompleteContext, own?: string): string {
  if (context.nextStep !== undefined) return context.nextStep;
  // The refusing site's own step (data.ts withOperatorStep). verify keeps its rule: it reads a snapshot, and evidence is not changed.
  if (own !== undefined && context.operation !== "verify") return own;
  const row = GATEWAY_REFUSAL_ROWS[code];
  const coreRow = (CORE_REFUSAL_ROWS as Readonly<Record<string, { nextStep: string }>>)[code];
  let step = (reason !== undefined ? row?.reasons?.[reason]?.nextStep : undefined)
    ?? (code === "STORAGE_UNAVAILABLE" && reason !== undefined && Object.hasOwn(STORAGE_REMEDIES, reason) ? STORAGE_REMEDIES[reason as keyof typeof STORAGE_REMEDIES] : undefined)
    ?? row?.nextStep ?? coreRow?.nextStep ?? DEFAULT_STEP;
  // r19 A3: verify reads a snapshot directory; a step it cannot carry out becomes the unusable-snapshot step.
  if (context.operation === "verify" && (/--history|--accept-rollback|--config/.test(step) ||
    ["ADMISSION_MISMATCH", "DISPATCH_NOT_STARTED", "DISPATCH_STARTED", "PACK_EXISTS"].includes(code))) step = UNUSABLE_SNAPSHOT;
  return step;
}
/** The detail with the effect sentence (MR-175): a "nothing" claim never stands beside a possible or recorded effect. */
/** MR-346 (Coordinator condition): the detail is clipped at 300 characters, except a text EXACTLY equal to the line-refusal
 * sentence built from Core's fixed template constants (no file content); never a prefix or contains match. */
export function opsDetailBody(text: string, lineSentence?: string): string {
  return lineSentence !== undefined && text === lineSentence ? text.trim() : clip(text.trim());
}
function withEffect(text: string, effect: RefusalEffect, context: CompleteContext, lineSentence?: string): string {
  const words = OPS_EFFECT_WORDS[context.operation];
  let body = opsDetailBody(text, lineSentence);
  if (effect !== "none") body = withoutNoneClaims(body);
  const plain = effectSentence(effect, { none: words?.none ?? "Nothing was changed.", ...(words === undefined ? {} : { where: words.where }) });
  // The caller's outcome (snapshot's phase sentence) stands, and a recorded write still says so.
  const sentence = context.outcome === undefined ? plain : effect === "recorded" && context.effect !== "recorded" ? `${context.outcome} ${plain}` : context.outcome;
  // A site's own "nothing" sentence stands for none; the possible and recorded sentences are always the plain ones (MR-175).
  if (context.outcome === undefined && (effect === "none" ? statesEffect(body, effect) : body.includes(sentence))) return body;
  return body === "" ? sentence : `${body}${/[.!?]$/.test(body) ? "" : "."} ${sentence}`;
}

/** The effect of a refusal for this command (internal, MR-175): for an output step that keeps its own text (the relay form). */
export function refusalEffect(error: unknown, context: CompleteContext): RefusalEffect {
  try {
    if (error === null || typeof error !== "object" || types.isProxy(error)) return effectOf("OPERATION_UNAVAILABLE", undefined, error, context);
    if (fileErrno(error) !== undefined) return effectOf("FILE_UNAVAILABLE", undefined, error, context);
    const inner = innerOf(error), code = ownToken(error, "code", 60) ?? "OPERATION_UNAVAILABLE";
    return effectOf(inner?.lift === "transparent" ? inner.code : code, undefined, error, context);
  } catch { return context.effect ?? "possible"; }
}
/** The completed public refusal for any thrown value (see the module comment). Never throws. */
export function completeRefusal(error: unknown, context: CompleteContext): CompletedRefusal {
  try { return build(error, context); }
  catch {
    // M3: nothing is known of this error, so only a read-only command says that nothing happened.
    return Object.freeze({ reason: "OPERATION_UNAVAILABLE", detail: withEffect("The command stopped on an error it does not name.", context.effect ?? (READ_ONLY_OPS.has(context.operation) ? "none" : "possible"), context),
      nextStep: GATEWAY_REFUSAL_ROWS.OPERATION_UNAVAILABLE!.nextStep });
  }
}
function build(error: unknown, context: CompleteContext): CompletedRefusal {
  const ordinary = error !== null && typeof error === "object" && !types.isProxy(error);
  // §7: a system file error, raw or kept as a code by explained(): FILE_UNAVAILABLE, the errno, the file's role.
  const errno = ordinary ? fileErrno(error) : undefined;
  if (errno !== undefined) {
    const effect = effectOf("FILE_UNAVAILABLE", undefined, error, context);
    // explained() put a fixed label before the cause ("the key file (keyFile) does not exist"): it names the file, never its path.
    // Only when the cause's own fixed words follow it: any other text may repeat the system's message.
    const words = describeError(Object.freeze({ code: ownData(error, "code") })), own = error instanceof GatewayError ? ownData(error, "detail") : undefined;
    const label = typeof own === "string" && words !== ownData(error, "code") && own.endsWith(` ${words}`) ? own.slice(0, -words.length - 1).replace(/:$/, "").replace(/^the /, "The ") : undefined;
    return Object.freeze({ reason: "FILE_UNAVAILABLE", errorReason: errno.errno,
      detail: withEffect(`${label ?? fileRole(errno.path, context.inputs)} could not be used: ${ERRNO_TEXT[errno.errno]} (${errno.errno}).`, effect, context),
      nextStep: context.nextStep ?? operatorStepOf(error) ?? ERRNO_STEP[errno.errno]! });
  }
  // An error whose own message is a code token (throw new Error("INVALID_INPUT")) is that code, as the generic forms read it
  // before; any other message never leaves.
  const message = ordinary && error instanceof Error && ownData(error, "code") === undefined ? ownData(error, "message") : undefined;
  const code = ordinary ? ownToken(error, "code", 60) ?? (typeof message === "string" && CODE.test(message) ? message : undefined) : undefined;
  // Node's own ERR_* codes (ERR_INVALID_ARG_TYPE and friends) are internal: they never become a public reason (REVIEW-LAYER-01 §1.5).
  if (code === undefined || !CODE.test(code) || (!(error instanceof GatewayError) && code.startsWith("ERR_"))) {
    // A plain Error, a TypeError, a non-error value: nothing it says may leave (§5).
    const effect = effectOf("OPERATION_UNAVAILABLE", undefined, error, context);
    return Object.freeze({ reason: "OPERATION_UNAVAILABLE", detail: withEffect(GATEWAY_REFUSAL_ROWS.OPERATION_UNAVAILABLE!.sentence!, effect, context),
      nextStep: stepOf("OPERATION_UNAVAILABLE", undefined, context) });
  }
  const gateway = error instanceof GatewayError;
  // SPEC-HEAP-SELF-RAISE-05 R29: the heap refusal is one text across the CLI, this command and the hook, never cut, and it
  // states its own outcome ("Nothing was written."): it is raised before the command writes anything.
  if (gateway && code === "OWNER_WRITE_HEAP_TOO_SMALL") return Object.freeze({ reason: code, detail: describeError(error), nextStep: stepOf(code, undefined, context) });
  const inner = innerOf(error);
  // f22 step 6: an error with its own code whose message is only a closed token (anchor-profile ProfileCodecError: code
  // TRUST_ROOT_INVALID, message DOMAIN_LITERALS) names that token as its subreason; any other message never leaves.
  const tokenText = !gateway && ownData(error, "code") !== undefined ? ownData(error, "message") : undefined;
  const ownReason = gateway ? ownToken(error, "reason", 64)
    : ownToken(ownData(error, "detail"), "reason", 64) ?? (typeof tokenText === "string" && CODE.test(tokenText) && tokenText !== code ? tokenText : undefined);
  // §6: a transparent wrapper shows the inner pair; a wrapping one keeps its code and shows the inner subreason.
  let reason = code, errorReason: string | undefined;
  if (inner?.lift === "transparent") { reason = inner.code; errorReason = inner.reason ?? (LOADER_CODES.has(inner.code) ? inner.code : undefined); }
  else if (inner?.lift === "wrapping") errorReason = inner.reason ?? (inner.code !== code ? inner.code : undefined) ?? ownReason;
  else errorReason = ownReason ?? (LOADER_CODES.has(code) ? code : undefined);
  if (errorReason !== undefined && !isToken(errorReason, 64)) errorReason = undefined;
  // MR-346: one rule on every surface: INVALID_HISTORY's subreason is shown only when it is one of Core's closed set.
  if (reason === "INVALID_HISTORY" && errorReason !== undefined && !INVALID_HISTORY_REASONS.includes(errorReason)) errorReason = undefined;
  // MR-346: a line Core refuses as rewritten by another tool: Core's finding (the content is intact, IronTrellis has not
  // changed the file) and its next step (the command that lists every affected line), never "damaged" or "restore".
  const lineTemplate = !gateway && reason === "INVALID_HISTORY" && errorReason !== undefined
    ? (LINE_REFUSAL_TEMPLATES as Readonly<Record<string, Readonly<{ finding: string; nextStep: string }> | undefined>>)[errorReason] : undefined;
  const linePosition = ownData(ownData(error, "detail"), "position");
  const lineSentence = lineTemplate === undefined ? undefined : `The history file is not as IronTrellis wrote it: ${typeof linePosition === "number" && Number.isSafeInteger(linePosition) && linePosition >= 0 ? `record ${linePosition}: ` : ""}${lineTemplate.finding}`;
  // MR-352: INTERNAL_INVARIANT is a bug in IronTrellis, not damage: the operator reports it with the code and keeps the file.
  const bugStep = !gateway && reason === "INVALID_HISTORY" && errorReason === "INTERNAL_INVARIANT" ? INTERNAL_INVARIANT_STEP : undefined;
  const rejectedStep = !gateway && reason === "INVALID_HISTORY" && errorReason === "HISTORY_REJECTED" ? HISTORY_REJECTED_STEP : undefined;
  let text: string;
  const detail = gateway ? ownData(error, "detail") : undefined;
  const row = GATEWAY_REFUSAL_ROWS[reason];
  const historyText = !gateway && reason === "INVALID_HISTORY" ? historyReaderText(ownData(error, "message")) : undefined;
  // f22 step 6: an authored detail that starts with its own subreason ("TEST_PROFILE_NOT_ALLOWED: a TEST-class …") drops the
  // prefix: the subreason is errorReason, and a "CODE: " text reads as a code-only explanation.
  if (typeof detail === "string" && detail.trim() !== "" && detail !== code) text = errorReason !== undefined && detail.startsWith(errorReason + ": ") ? detail.slice(errorReason.length + 2) : detail;
  else if (row?.reasons !== undefined && errorReason !== undefined && row.reasons[errorReason]?.sentence !== undefined) text = row.reasons[errorReason]!.sentence!;
  else if (row?.sentence !== undefined) text = row.sentence;
  else if (lineSentence !== undefined) text = lineSentence;
  else if (!gateway && reason === "INVALID_HISTORY" && historyText !== undefined) text = `The history file is damaged: ${historyText}.`;
  else if (!gateway && Object.hasOwn(CORE_REFUSALS, reason)) text = sentenceCase(CORE_REFUSALS[reason]!);
  else if (!gateway) {
    // Another library's code (a JSON or framing refusal): its fixed phrase, never its message.
    const phrase = describeError(Object.freeze({ code }));
    text = phrase === code ? `The command refused (${code}).` : `A file or message this command reads ${phrase}.`;
  } else text = `The command refused (${reason}).`;
  // f24 (MR-225 item 5): the Windows rotation publication refusal is explained by Core's table for its token and stage, so
  // HELPER_NOT_APPROVED names the approve command and who runs it, on this surface as on the irontrellis command.
  const blocked = !gateway && reason === "READ_UNAVAILABLE" && errorReason === "ROTATION_PUBLICATION_BLOCKED" ? blockedText(ownData(error, "detail")) : undefined;
  if (blocked !== undefined) text = blocked.sentence;
  // An unfinished owner key change blocks every other write; a revocation must not have to wait for a silent witness.
  const keyChange = !gateway && reason === "WITNESS_UNAVAILABLE" && errorReason === "ROTATION_PENDING" ? keyChangeStep(ownData(ownData(error, "detail"), "requireOnOpen") === true, ownData(ownData(error, "detail"), "signaturesNeeded") !== undefined) : undefined;
  if (keyChange !== undefined) text = KEY_CHANGE_PENDING;
  const effect = effectOf(reason, errorReason, error, context);
  return Object.freeze({ reason, ...(errorReason === undefined ? {} : { errorReason }),
    detail: withEffect(text, effect, context, lineSentence), nextStep: context.nextStep ?? blocked?.nextStep ?? keyChange ?? lineTemplate?.nextStep ?? bugStep ?? rejectedStep ?? stepOf(reason, errorReason, context, operatorStepOf(error)) });
}
