/**
 * f22 step 5 (LAYER-DESIGN-02 §2 route D, §3, §4; INVENTORY G9, G13; MR-173, MR-175): the hook's public refusal text, one
 * local class-and-code -> {code, nextStep, effect} map at its catch-alls (the command's catch, the hook reply to the agent
 * for an event it cannot read or a configuration it cannot load). Every failure line reads
 *   irontrellis-hook: <message> [<CODE>] <effect sentence> Next: <next step>
 * on one line (the agent sees the same text as the reason of its refused call). The text the hook authored stays (its own
 * HookError, HookConfigError and finding texts); an engine error's own message never leaves (§5): its sentence comes from
 * the map below. The effect is internal (MR-175): the line carries its sentence, never the token.
 */
import { EngineError, IronTrellisError } from "@ramex-labs/irontrellis";
import { HISTORY_REJECTED_STEP } from "@ramex-labs/irontrellis/internal-operator";
import { refusalShape } from "./refusal-shape.ts";
import { HookConfigError } from "./config.ts";
import { HookError } from "./hook-error.ts";
import { FRONT_NEXT_STEPS } from "./front.ts";
import { PrivateFileError } from "./paths.ts";

export { HookError } from "./hook-error.ts";

type Effect = "none" | "possible" | "recorded";
type Row = Readonly<{ nextStep: string; effect: Effect }>;
const row = (effect: Effect, nextStep: string): Row => Object.freeze({ effect, nextStep });
/** The hook's own codes. */
const HOOK_ROWS: Readonly<Record<string, Row>> = Object.freeze({
  USAGE: row("none", "Run irontrellis-hook --help for the commands and their options, then run the command again."),
  HOOK_REFUSED: row("none", "Correct what the message names, then run the command again."),
  CONFIG_INVALID: row("none", "Check the history and policy in the hook configuration. On macOS or Linux, preview a new installation after changing an approved file. Run irontrellis-hook --help for the install options."),
  HOOK_INPUT_INVALID: row("none", "Check that the host sends the expected event and runs the hook installed for this agent. Run irontrellis doctor in your own terminal before retrying the call."),
  INPUT_TOO_LARGE: row("none", "Pass a smaller input, or a regular file instead of a pipe, then run the command again."),
  // FABLE-REVIEW-01 M3 (the MR-183 rule): a raw file error proves nothing about the step it stopped, and the hook's steps write
  // (its configuration, keys, session and the decisions it records); no no-write test lists one, so it is "possible", as
  // INTERNAL_ERROR is.
  FILE_UNAVAILABLE: row("possible", "Check that the files the hook uses (its configuration, the history and its key files) are present and readable by this user, then retry."),
  INTERNAL_ERROR: row("possible", "Run irontrellis verify on the history, then report this to the maintainers with the command or event that failed."),
  // f25 (MR-235 (a)): an agent's irontrellis brief --ack. An acknowledgement of a briefing is the operator's own act.
  BRIEFING_ACK_BY_AGENT: row("none", "Ask the operator to run irontrellis brief --ack themselves: an acknowledgement of a briefing is the operator's own act, not an agent's."),
  PRIVATE_FILE_REFUSED: row("none", "Leave the file or directory named in the path field in place. Ask the operator to check its path, owner and access rights (a private file must be a regular file in a plain directory) and run irontrellis doctor <history> --offline in their own terminal."),
  // MR-439 item 4 (F-C), MR-440 item 2: install claude-code on Windows names a node and a launcher only on a local drive, reached
  // without a junction or symbolic link, and the launcher only inside the account's own profile.
  HOOK_PATH_UNC: row("none", "Use a Node.js and an IronTrellis installed on a local drive, not on a network share, then run irontrellis-hook install claude-code --write again (or pass --command)."),
  HOOK_PATH_OUTSIDE_PROFILE: row("none", "Use an IronTrellis installed inside your own profile folder (for example under %APPDATA%\\npm), then run irontrellis-hook install claude-code --write again (or pass --command)."),
  HOOK_PATH_LINKED: row("none", "Use a Node.js and an IronTrellis reached without a junction or symbolic link (run the node in its real folder), then run irontrellis-hook install claude-code --write again (or pass --command)."),
  // MR-448: a read the path check needs failed (never taken as a pass), and a node.exe that is not the Node.js running install.
  HOOK_PATH_UNREADABLE: row("none", "Check that you can read every folder on the path of the Node.js and the IronTrellis named, then run irontrellis-hook install claude-code --write again (or pass --command)."),
  HOOK_PATH_UNRESOLVED: row("none", "Check that the Node.js and the IronTrellis named exist and that you can read them, then run irontrellis-hook install claude-code --write again (or pass --command)."),
  HOOK_NODE_OTHER_FILE: row("none", "Run irontrellis-hook install claude-code --write with the Node.js you use, so the entry names that node.exe and no other program (or pass --command)."),
  HOOK_NODE_OTHER_PATH: row("none", "Run irontrellis-hook install claude-code --write with the Node.js you use, so the entry names that node.exe itself, not another copy (or pass --command)."),
  // MR-487 (3): the hook started through sudo as another account (the separate-account layout this build does not support).
  HOOK_ACCOUNT_UNSUPPORTED: row("none", "Run the host and hook under the same operating system account. Remove sudo from the hook entry. Review the installation in your own terminal before retrying."),
  // A session start never undoes the owner's unappointment (hook.ts ensureAgent).
  HOOK_AGENT_UNAPPOINTED: row("none", "Ask the owner, who alone decides whether this agent is appointed again. A new session starts only after that."),
  // Item 17, step 1 (STEP-1-DESIGN-04.md L2): the front's three refusals, given whatever failOpen says; nothing was changed.
  HOOK_TIME_LIMIT: row("none", FRONT_NEXT_STEPS.HOOK_TIME_LIMIT),
  HOOK_STILL_WORKING: row("none", FRONT_NEXT_STEPS.HOOK_STILL_WORKING),
  HOOK_NO_ANSWER: row("none", FRONT_NEXT_STEPS.HOOK_NO_ANSWER),
});
/**
 * MR-190 (the Coordinator's ruling 2026-11-29T18:20:32Z): per-reason rows that carry the remedy Core's own message carried
 * (the message itself never leaves). Keyed "CODE{reason}"; the sentence may use the error's closed detail fields.
 */
type Detail = Readonly<Record<string, unknown>>;
const num = (d: Detail, k: string): string => typeof d[k] === "number" ? String(d[k]) : "some";
/** A format-1 or legacy history: the hook's own session refusal (scope SESSION), or Core's enforcement refusal (A-41). */
function readOnlyRow(kind: string): Readonly<{ sentence: (d: Detail) => string } & Row> {
  return { sentence: (d) => d.scope === "SESSION"
    ? `The history is ${kind} and read-only (SPEC §16.1): enforcement from it is read-only, so this session is not admitted and nothing is recorded; run \`irontrellis migrate\` to write.`
    : `The history is a ${kind} file: enforcement callers refuse it (A-41); migrate it to format 2 (irontrellis migrate), or set "enforceFromReadOnlyHistory": true in the hook config to keep enforcing from this never-migrated file.`,
  ...row("none", "Migrate the history to format 2 (irontrellis migrate) and point the hook at the migrated file.") };
}
const REASON_ROWS: Readonly<Record<string, Readonly<{ sentence: (d: Detail) => string } & Row>>> = Object.freeze({
  "READ_UNAVAILABLE{ENOTREGULAR}": { sentence: () => "The history file is not a regular file (a FIFO, a device or a directory), so it is not read.", ...row("none", "Point the hook's configuration at the history file itself (a regular file), then retry the tool call.") },
  "SIGNER_FAILED{NO_AGENT}": { sentence: () => "The owner key is held by an ssh-agent, and no socket was recorded for it.", ...row("none", "Run irontrellis-hook install again in your own terminal where SSH_AUTH_SOCK is set, then start a new session.") },
  "INVALID_HISTORY{HISTORY_REJECTED}": { sentence: () => CORE_ROWS.INVALID_HISTORY!.sentence, ...row("none", HISTORY_REJECTED_STEP) },
  "FORMAT_READ_ONLY{FORMAT_1}": readOnlyRow("format-1"),
  "FORMAT_READ_ONLY{LEGACY}": readOnlyRow("legacy"),
  "FORMAT_READ_ONLY{MIGRATED}": { sentence: () => "The history was migrated: an enforcement caller never acts on a fenced history (A-41); point the hook at the migrated file (the target field).", ...row("none", "Point the hook's configuration at the migrated history (the target field), then retry the tool call.") },
  "WITNESS_UNAVAILABLE{ROTATION_PENDING}": { sentence: () => "An owner key change of this history is not finished. The history takes no other write until an owner command has settled it, and the hook leaves it alone.", ...row("none", "The owner runs irontrellis witness sync while the witnesses answer. Then retry the tool call.") },
  "READ_UNAVAILABLE{ROTATION_RECORD_UNKNOWN}": { sentence: () => "The record of an owner key change beside the history cannot be read by this release: it is damaged, or a later release wrote it. Nothing was written, and nothing was removed.", ...row("none", "Keep the record and the pending key files. Update every IronTrellis package that uses this history to the release that wrote the record, then the owner runs irontrellis witness sync.") },
  // Core's reason for a signer that did not answer at its address (an ssh-agent, or Vault). An ssh-agent's address usually changes at a login.
  // The agent can read this at a session start, so it names no command: docs/reference/custody-signers.md gives the owner's.
  "SIGNER_FAILED{UNREACHABLE}": { sentence: (d) => d.signer === "ssh-agent"
    ? "The ssh-agent that holds the owner key was not reached. On macOS and Linux the hook asks it at the address in the key reference, or without one there at the address kept at the installation; a new login can give the agent another one."
    : "The signer that holds the owner key was not reached.",
  ...row("none", "Ask the owner to check the hook's signing service on this account (custody-signers.md, 4.1). Then start a new session.") },
  "WITNESS_UNAVAILABLE{MAX_UNWITNESSED}": { sentence: (d) => `${num(d, "unwitnessed")} events are not yet witnessed by the remote witnesses (maxUnwitnessedEvents ${num(d, "maxUnwitnessedEvents")}); writes are refused until the witnesses accept the queued head statements (reads continue).`, ...row("none", "Run irontrellis witness sync when a witness is reachable, then retry the tool call.") },
  "KEY_UNAVAILABLE{KEY_NOT_IN_AGENT}": { sentence: () => "The ssh-agent does not hold the owner key that the key reference names.", ...row("none", "Have the operator add that key to the agent (ssh-add with its private key file, or unlock the program that holds it), then start a new session.") },
});
/** Engine codes the hook meets: a plain sentence and a next step each (the engine's own message is never shown). */
const CORE_ROWS: Readonly<Record<string, Readonly<{ sentence: string } & Row>>> = Object.freeze({
  HISTORY_EMPTY: { sentence: "The history file has no events.", ...row("none", "Check that the hook's configuration names the history you meant (irontrellis-hook init creates one), then retry the tool call.") },
  READ_UNAVAILABLE: { sentence: "The history, its key file or its pinned head cannot be read.", ...row("none", "Check that the history and its key files are present and readable by this user, then retry the tool call.") },
  INVALID_INPUT: { sentence: "A hook argument is invalid.", ...row("none", "Check the identifiers and times you supplied, then try again.") },
  INVALID_HISTORY: { sentence: "The history file is damaged, out of order or fails a signature or hash check.", ...row("none", "Stop the agent and keep the history and its side files unchanged. Run irontrellis verify on it and read the failure code. Put nothing in its place before you know what failed: docs/OPERATOR.md, \"Incident playbook\", has the steps for each case.") },
  HISTORY_CONFLICT: { sentence: "Another writer changed the history, or held its writer lock, while the hook was running.", ...row("none", "Retry the tool call.") },
  STORE_BUSY: { sentence: "Another process holds the writer lock on the history.", ...row("none", "Retry the tool call once the other writer has finished.") },
  KEY_UNAVAILABLE: { sentence: "A key file the hook signs with is missing or unreadable.", ...row("none", "Check the hook's key files (irontrellis-hook init writes them), then retry the tool call.") },
  RUNTIME_NOT_CURRENT: { sentence: "The agent's session is not current (fenced, expired or superseded).", ...row("none", "Start a new agent session, then retry the tool call.") },
  SESSION_FENCED: { sentence: "The agent's session belongs to an earlier control epoch; it can no longer sign.", ...row("none", "Start a new agent session, then retry the tool call.") },
  ROLLBACK_DETECTED: { sentence: "The history shows that events were removed or replaced after they were recorded.", ...row("none", "Stop the agent and keep the history and its side files unchanged. An operator settles which copy is the right one: docs/OPERATOR.md, \"When a local copy may have been rolled back\", has the steps.") },
  WITNESS_UNAVAILABLE: { sentence: "A remote witness could not be reached, or does not hold the latest head yet.", ...row("none", "Bring the witness back, run irontrellis witness sync, then retry the tool call.") },
  // Astra 20261213T041451Z section C: a witness side-file conflict may have replaced the side file, whatever its reason.
  // Astra 20261214T064310Z: the generic sentence covers an unconfirmed release of its lock too.
  WITNESS_STATE_CONFLICT: { sentence: "The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again.", ...row("possible", "Stop the other writers of this history, check the witness state file with irontrellis witness status --no-remote --json, then retry the tool call.") },
  FORMAT_READ_ONLY: { sentence: "The history is in an older format and opens read only.", ...row("none", "Migrate the history to format 2 (irontrellis migrate) and point the hook at the migrated file.") },
  CAPACITY_CONTROL_ONLY: { sentence: "The history is full: only control events are admitted.", ...row("none", "Keep this history. Start a new history at a fresh path for new work and point the hook at it. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one.") },
  WRITE_UNCONFIRMED: { sentence: "A write the hook made was not confirmed.", ...row("possible", "Run irontrellis status on the history before retrying.") },
  WRITTEN_UNATTESTED: { sentence: "The event is recorded, but the owner's signer did not attest the new head.", ...row("recorded", "Do not retry: run irontrellis repin once the owner's signer answers.") },
  DISPOSITION_NOT_RECORDED: { sentence: "The override's event was written, but its disposition was not recorded with it.", ...row("recorded", "Record the disposition from the local log with irontrellis dispositions record, and report this to the maintainers.") },
  COMMITTED_WITH_FINDING: { sentence: "The event is recorded, and a step after it found a problem that must not be ignored.", ...row("recorded", "Do not retry: run irontrellis verify and irontrellis witness status, and treat the finding as a security event.") },
});
/** A session start has no tool call to retry, and only a new start admits the session: its next step when another writer was there. */
const START_STEPS: Readonly<Record<string, string>> = Object.freeze({
  HISTORY_CONFLICT: "Start the session again.",
  STORE_BUSY: "Start the session again once the other writer has finished.",
});
/** f22 step 6 (LAYER-DESIGN-02 §10): the hook's tables, read by scripts/generate-refusals.mjs for docs/reference/REFUSALS.md. */
export const HOOK_REFUSAL_TABLES = Object.freeze({ own: HOOK_ROWS, core: CORE_ROWS });
/**
 * f25 G3 (MR-235 (b)): every code a hook reply to an agent can carry besides the rows above, so the refusal rows data (and
 * with it the agent's briefing paragraph) names them: the protection codes, the grant decision codes (Core's DenialCode and
 * IndeterminateCode) and the hook's own session, configuration, read-only and clock codes.
 */
export const HOOK_REPLY_CODES: readonly string[] = Object.freeze([
  "PROTECTED_PATH", "PROTECTED_COMMAND", "UNCHECKABLE_INPUT", "BRIEFING_ACK_BY_AGENT", "PROTECTION_FAILED", "SESSION_NOT_FOUND", "CONFIG_CHANGED", "UNMAPPED",
  "FORMAT_READ_ONLY", "CLOCK_AHEAD_OF_READER", "ROTATION_PENDING", "ROTATION_BATCH_INCOMPLETE", "HELPER_NOT_APPROVED", "REQUEST_REFUSED",
  "INTENT_MISMATCH", "INTENT_REPLAY", "NONCE_ALREADY_ADMITTED", "PROHIBITED", "REVOKED", "NOT_YET_VALID", "EXPIRED", "MISSING_INTERSECTION",
  "ACTION_NOT_ALLOWED", "RESOURCE_NOT_ALLOWED", "AMOUNT_REQUIRED", "AMOUNT_EXCEEDED", "CUMULATIVE_AMOUNT_EXCEEDED", "TRANSACTION_COUNT_EXCEEDED", "NO_AUTHORITY",
  "BUDGET_PER_OPERATION_EXCEEDED", "BUDGET_COUNT_EXCEEDED", "BUDGET_AMOUNT_EXCEEDED", "BUDGET_PERIOD_UNDEFINED", "BUDGET_SET_TOO_LARGE", "AMOUNT_OVERFLOW",
  "INVALID_INPUT", "UNSUPPORTED_VERSION", "STATE_NOT_AUTHORITATIVE", "HISTORY_RELATION_UNVERIFIED", "CAUSAL_TIME_INVALID", "OUTPUT_LIMIT", "OUTPUT_LIMIT_EXCEEDED",
  "EVIDENCE_UNAVAILABLE", "EVIDENCE_DISPUTED",
]);
const CORE_DEFAULT = Object.freeze({ sentence: "The history refused the operation.", ...row("none", "Run irontrellis status on the history to see why, then retry the tool call.") });
const ownData = refusalShape.ownData;
const token = (value: unknown): string | undefined => refusalShape.ownToken({ v: value }, "v", 64);

export type HookFailure = Readonly<{ code: string; subreason?: string; message: string; nextStep: string; effect: Effect }>;
/** The public shape of a failure: the class-and-code map (route D). `message` is the hook's own text when it authored one. */
export function hookFailure(error: unknown, authoredText?: string): HookFailure {
  const ownCode = ownData(error, "code");
  if (error instanceof IronTrellisError || error instanceof EngineError) {
    const detail = (ownData(error, "detail") ?? {}) as Detail;
    const sub = token(ownData(detail, "reason")) ?? token(ownData(detail, "cause"));
    const core = (sub === undefined ? undefined : REASON_ROWS[`${error.code}{${sub}}`]) ?? CORE_ROWS[error.code] ?? CORE_DEFAULT;
    const effect: Effect = core.effect === "none" && ownData(error, "mayHaveCommitted") === true ? "possible" : core.effect;
    return Object.freeze({ code: error.code, ...(sub === undefined ? {} : { subreason: sub }), message: authoredText ?? (typeof core.sentence === "function" ? core.sentence(detail) : core.sentence), nextStep: core.nextStep, effect });
  }
  if (error instanceof HookError || error instanceof HookConfigError || error instanceof PrivateFileError) {
    const r = HOOK_ROWS[error.code] ?? HOOK_ROWS.HOOK_REFUSED!;
    return Object.freeze({ code: error.code, message: authoredText ?? error.message, nextStep: r.nextStep, effect: r.effect });
  }
  const file = refusalShape.fileErrno(error);
  if (file !== undefined) {
    return Object.freeze({ code: "FILE_UNAVAILABLE", subreason: file.errno, message: authoredText ?? "A file the hook needs cannot be used.", ...HOOK_ROWS.FILE_UNAVAILABLE! });
  }
  // Anything else is unexpected: its own closed code (an own code property, or a message that is only a code token) is the
  // subreason; its text is not shown.
  const sub = token(ownCode) ?? (error instanceof Error && /^[A-Z][A-Z0-9_]{2,63}$/.test(error.message) ? error.message : undefined);
  return Object.freeze({ code: "INTERNAL_ERROR", ...(sub === undefined ? {} : { subreason: sub }), message: authoredText ?? "The hook stopped on an internal error; its details are not shown.", ...HOOK_ROWS.INTERNAL_ERROR! });
}

/** The named fields of a refusal (MR-185, MR-190): an own, non-enumerable data property {name: value} the hook set. */
export function withFields<E extends object>(error: E, fields: Readonly<Record<string, string>>): E {
  if (Object.keys(fields).length === 0 || Object.hasOwn(error, "refusalFields")) return error;
  Object.defineProperty(error, "refusalFields", { value: Object.freeze({ ...fields }), enumerable: false });
  return error;
}
/** A start that failed after it had ended the earlier session: the refusal of its last write alone would say "Nothing was changed." */
export function withEndedSession(error: unknown, session: string): unknown {
  if (error instanceof Error && Object.isExtensible(error)) Object.defineProperty(error, "endedSession", { value: session, enumerable: false });
  return error;
}
function fieldsOf(error: unknown, extra: Readonly<Record<string, string>>): Readonly<Record<string, string>> {
  const own = ownData(error, "refusalFields");
  const out: Record<string, string> = {};
  // An engine refusal's path-carrying detail key (the migrated target) is a field too.
  const target = ownData(ownData(error, "detail"), "target");
  if (typeof target === "string") out.target = target;
  for (const source of [own, extra]) if (source !== null && typeof source === "object") for (const [k, v] of Object.entries(source)) if (/^[a-zA-Z]+$/.test(k) && typeof v === "string") out[k] = v;
  return out;
}
/**
 * The one failure line: message, [CODE] (and the subreason), the named fields as quoted values (a path never sits in the
 * message, MR-185), the effect sentence and the next step. `fields` are paths the caller knows (the configured history).
 */
export function hookFailureText(error: unknown, authoredText?: string, fields: Readonly<Record<string, string>> = {}, start = false): string {
  const f = hookFailure(error, authoredText);
  const ended = ownData(error, "endedSession");
  let message = f.effect === "none" && ended === undefined ? f.message : refusalShape.withoutNoneClaims(f.message);
  message = message.trim().replace(/[.;:,]?$/, ".");
  const effect = typeof ended === "string" ? ` The earlier session ${JSON.stringify(ended)} was ended, and the history records that. ${f.effect === "none" ? "No new session was admitted." : "The new session may have been admitted: check the history with irontrellis status."}`
    : refusalShape.statesEffect(message, f.effect) ? "" : " " + refusalShape.effectSentence(f.effect, { none: "Nothing was changed.", where: "the history with irontrellis status" });
  const named = Object.entries(fieldsOf(error, fields)).map(([k, v]) => k + ": " + JSON.stringify(v)).join(", ");
  const tag = f.subreason === undefined ? f.code : f.code + " " + f.subreason;
  return "irontrellis-hook: " + message + " [" + tag + "]" + (named === "" ? "" : " (" + named + ")") + effect + " Next: " + ((start ? START_STEPS[f.code] : undefined) ?? (ended === undefined ? f.nextStep : f.nextStep.replace("then retry the tool call", "then start the session again")));
}

/**
 * The busy answer of a session start whose wait ended with something still there (STEP-1-DESIGN-05-r3 L15; the Builder's B5;
 * Astra's Q2 of 20261213T003250Z): a closed rendering of STORE_BUSY for a start, before its history is opened. The hook's
 * prefix, one of three fixed observations, the tag, an effect and a next step of its own. Only where a writer lock was observed
 * does the writer observation appear.
 */
export const START_BUSY_OBSERVATIONS = Object.freeze({
  pending: "An earlier tool call of this session may still be recording.",
  unresolved: "This session start could not verify that earlier work had finished.",
  writer: "The history's writer lock was busy at the last check.",
} as const);
export type StartBusyObservation = keyof typeof START_BUSY_OBSERVATIONS;
export const startBusyLine = (observation: StartBusyObservation): string =>
  `irontrellis-hook: ${START_BUSY_OBSERVATIONS[observation]} [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.`;
/** The one fixed sentence of a stop or a session end that went on with something still there (STEP-1-DESIGN-05-r3 L15). */
export const EVENT_WAIT_SENTENCES = Object.freeze({
  pending: "An earlier tool call of this session may still be recording; this event went on.",
  unresolved: "This event could not verify that earlier work had finished; it went on.",
} as const);
