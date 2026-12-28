/**
 * The one place that judges whether the call of an admitted job may already have been sent. The file of the attempt is written right
 * before the call, so with it, or with evidence in the history, the call counts as sent. Without it the call is NOT known to be
 * unsent: the file can be lost afterwards (a folder put back from an older copy, a clean-up tool, a hand).
 *
 * Surely not sent, and there is no other proof: the job was admitted in this very run, which has not reached the call.
 *
 * Only this judgement lets "not dispatched" be signed into the history without the owner. These are no proof:
 * - A relay entry that never became ANCHORED. The gateway writes an entry for any admitted job that has none, also for one that was
 *   sent while the relay was off.
 * - A gateway with live anchoring that finds no barrier record. The record is missing too when an older copy of the folder was put
 *   back. Such a gateway may still send then (after DELAYED that is the everyday way); it signs nothing. A job that was admitted before
 *   the host turned anchoring on has no barrier record and no kept request either: nothing is sent, and its outcome is unknown.
 */
export type Sent = "SENT" | "MAYBE" | "NOT_SENT";
export function judgeSent(f: Readonly<{ attempt: boolean; evidence: boolean; admittedNow?: boolean }>): Sent {
  if (f.attempt || f.evidence) return "SENT";
  return f.admittedNow === true ? "NOT_SENT" : "MAYBE";
}

/**
 * What run and status may say is weaker than what may be signed.
 *
 * Without live anchoring no report is waited for: a job of an earlier run is never sent the everyday way, only with the owner's permit. So
 * the outcome is always unknown there; `trace` is true.
 *
 * With live anchoring: the barrier record is written right before the attempt and the call:
 * with one and no proof, a live-anchored gateway says that the outcome is unknown. A used permit of the owner says the same: it is used
 * only after the attempt was made. Without such a trace the job is taken as one that waited for its report: it may still be sent the
 * everyday way, so the answer stays "not dispatched" or DELAYED. A kept request that is gone counts as a trace too (requestLost in gateway.ts).
 * Known gap: a partial loss. When the barrier record and the attempt are gone and the kept request is still there, also with an older
 * copy of the folder from after the admission, nothing shows the loss, and the job is sent again when its report comes.
 */
export const mustSayMaybeSent = (sent: Sent, trace: () => boolean): boolean => sent === "SENT" || sent === "MAYBE" && trace();

/** What the owner is told before the command does something that needs their word. Shown beside the refusal by ops-refusal-output.ts. */
export type OwnerSteps = Readonly<{ operationId: string; businessKey: string; ifTheProviderHasIt: string; ifTheProviderDoesNotHaveIt: string; command: string }>;
const PLAIN = /^[A-Za-z0-9_@%+=:,./-]+$/;
/** In double quotes cmd and PowerShell both take these as they are; not a backslash at the end, which would keep the quote open. */
const WINDOWS_PLAIN = /^[\p{L}\p{N} _@+=:,./\\()&'~#-]+(?<!\\)$/u;
/** One shell word of a path of the owner (Windows: for cmd and PowerShell); one that no terminal shows safely is left for the owner to fill in. */
const word = (value: string, blank: string, platform: string): string =>
  platform === "win32" ? (WINDOWS_PLAIN.test(value) ? `"${value}"` : blank)
  : PLAIN.test(value) ? value
  : /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value) ? blank : `'${value.replaceAll("'", "'\\''")}'`;
export const OWNER_WORDS = Object.freeze({ permit: "--allow-possible-second-send", close: "--provider-shows-no-call" } as const);
export function ownerSteps(kind: keyof typeof OWNER_WORDS, configFile: string, operationId: string, businessKey: string, platform: string = process.platform): OwnerSteps {
  return Object.freeze({ operationId, businessKey,
    ifTheProviderHasIt: "Do not send it again. Leave the job as it is; its outcome stays unknown here. That does no harm. There is no command yet that records the provider's answer.",
    ifTheProviderDoesNotHaveIt: "Only when no gateway still waits for the answer, and the provider has had time to show the call: run exactly this command. " + (kind === "permit" ? "It permits one more send, for 15 minutes." : "It closes the job as not sent, on your word. The history has no field that says whose statement this is; the operator's record names it as yours."),
    command: `irontrellis-mcp-ops reconcile-fenced --config ${word(configFile, "<gateway.json>", platform)} --operation ${operationId} ${OWNER_WORDS[kind]}` });
}
export const MAYBE_SENT_DETAIL = "This call may already have been sent, or still be on its way. First make sure that no gateway still waits for its answer; don't restart one for that. Then look at the provider for the operation id and the business key below, late enough that it would show the call. Nothing was changed.";
/** After a used permit: no option helps, so the text says what does. */
export const PERMIT_USED_NOTICE = "The permit for one more send was used, so this call may have been sent. This command gives no second permit, and neither option changes that. Nothing was changed. Look at the provider for the operation id and the business key. If the work is there, leave this job as it is. If it is not there and is still wanted, start it as a new operation, with a new business key. This job's outcome stays unknown here; that does no harm.";
/** The history itself says what came of the call: no permit could be used, and "not sent" would be a false record. */
export const RESULT_RECORDED_NOTICE = "The history already records what came of this call: its reply, an effect or an outcome. So the job gets no permit and is not closed as not sent, with either option, and no run sends it again. Look at it with irontrellis_status. Nothing was changed.";
/** The operator's line comes first, so that no permit exists that no line names. */
export const NO_LINE_NO_PERMIT = "The operator's record can't be written, so no permit was given. Nothing was sent, and the job is as it was.";
/** The same for a closure on the owner's word: the history can't say whose word it was, so the line has to be there first. */
export const NO_LINE_NO_CLOSURE = "The operator's record can't be written, so the job was not closed.";
/** What makes the record writable, beside those refusals: a detail is cut at 300 characters, these fields are not. */
export type WayOut = Readonly<{ nextStep: string; command: string; ifTheRecordFolderIsMissing?: string }>;
export function wayOutWithoutLine(historyFile: string, platform: string = process.platform): WayOut {
  const history = word(historyFile, "<history>", platform);
  return Object.freeze(platform === "win32" ? {
    nextStep: "Run the command below: it makes this account's record file. Then run this command again.",
    command: `irontrellis brief --history ${history}`,
    ifTheRecordFolderIsMissing: `An administrator first runs, in a terminal opened as administrator: irontrellis windows approve-helper --history ${history} --once. It makes the folder. It also approves one key rotation of this history; irontrellis windows revoke-helper --history ${history} withdraws that.`,
  } : {
    nextStep: "Run the command below: it checks the operator's record. When the record can be written, run this command again.",
    command: `irontrellis doctor ${history} --offline`,
  });
}
/** With the closure on the owner's word: the record in the history has the same form as one that the session or the gateway could prove. */
export const OWNER_STATEMENT_NOTICE = "Closed on your statement that the provider shows no such call. The history's record can't say whose statement that is; the operator's record holds your option, the operation id and the time.";
const steps = new WeakMap<object, OwnerSteps | WayOut>();
export function withOwnerSteps<E extends object>(error: E, value: OwnerSteps | WayOut): E { steps.set(error, value); return error; }
export const ownerStepsOf = (error: unknown): OwnerSteps | WayOut | undefined => error !== null && typeof error === "object" ? steps.get(error) : undefined;
