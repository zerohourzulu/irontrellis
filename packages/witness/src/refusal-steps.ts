/**
 * f22 step 5 (LAYER-DESIGN-02 §2 route D, §4; INVENTORY G10; MR-173, MR-175): the witness's next steps. HTTP refusal
 * bodies keep { error: { code, message } } and gain error.nextStep (keys added only); the command's own refusals (the
 * catch of cli.ts main) gain a closed code for every class, a next step and an effect sentence. A WitnessErrorCode
 * without a next step here fails tsc.
 */
import type { WitnessErrorCode } from "./state.ts";

/** The next step a client (or the witness operator) takes for each HTTP refusal code. */
export const WITNESS_NEXT_STEPS = Object.freeze({
  NOT_FOUND: "Check the request path against the witness protocol (docs/WITNESS.md), then send it again.",
  UNAUTHORIZED: "Send the right token (Authorization: Bearer <token>); the witness operator issues it.",
  INVALID_REQUEST: "Correct the request the message names, then send it again.",
  INVALID_GENESIS: "Register the history with its own genesis event, then send it again.",
  UNSUPPORTED_FORMAT: "Use a history format this witness supports, or a witness release that supports this one.",
  NOT_REGISTERED: "Register the history with this witness first (irontrellis witness add), then submit again.",
  INVALID_STATEMENT: "Sign the head statement again with the history's owner key, then submit it.",
  SIGNATURE_INVALID: "Check the signing key: the signature does not verify under the history's owner keys.",
  STALE_PREVIOUS: "Fetch the witness's latest head for this history and submit the statement that extends it.",
  EQUIVOCATION: "Treat this as evidence of a fork: stop writers and compare the history with the witness's head (irontrellis witness status).",
  RATE_LIMITED: "Wait for the time the retry-after header gives, then send the request again.",
  PAYLOAD_TOO_LARGE: "Send a smaller request body.",
  HISTORY_LIMIT_REACHED: "Ask the witness operator to raise the limit, or use another witness for new histories.",
  INTERNAL: "Retry later; if it repeats, report it to the witness operator.",
  KEY_EVENT_INVALID: "Check the key-event bundle against the history (irontrellis owner status), then submit it again.",
  KEY_EVENT_HEAD_UNKNOWN: "Submit the head statements up to the key event first, then the key event.",
  SUPERSEDED: "Fetch the witness's latest head for this history: this statement was superseded.",
  SUPERSEDE_REFUSED: "Check the supersede request against the witness's record for this history.",
  WITNESS_POLICY_UNKNOWN: "Use a witness policy this witness knows, or a witness release that knows it.",
  WITNESS_SIGNER_UNQUALIFIED: "Sign with a key the history's owner approval policy qualifies.",
  RECOVERY_SIGNER_FORMAT: "Use the recovery signer only with a format-2 history.",
  RECOVERY_SUPERSEDE_GAP: "Name the last good head as previousHead in the recovery supersede.",
  SUPERSEDE_PENDING: "Retry shortly: a supersede is being recorded.",
  SUPERSEDE_SIGNER_CHANGED: "Complete the supersede with the key that started it.",
} as const satisfies Record<WitnessErrorCode, string>);

/** The next step for an HTTP refusal code (a code outside the union gets INTERNAL's). */
export const nextStepFor = (code: string): string => Object.hasOwn(WITNESS_NEXT_STEPS, code) ? WITNESS_NEXT_STEPS[code as WitnessErrorCode] : WITNESS_NEXT_STEPS.INTERNAL;

/** The step for a server lock that is in the way (log.ts acquireServerLock): the lock says nothing about the data, so no backup is named. */
export const WITNESS_LOCK_STEP = "Do not restore a backup for this: the lock says nothing about the data. If a witness server already runs on this data directory, on any computer or in any container, use that one, or stop it first. Only if none runs (a hard stop left the lock), start it once with --force-unlock. The exact commands for Docker and systemd: docs/reference/witness-service.md, \"A lock left after a hard stop\".";

/** The step of a second `init`: the directory holds a witness already. */
export const WITNESS_INITIALIZED_STEP = "This directory already holds a witness, and its key and log stay as they are: start it with irontrellis-witness serve --data <dir>. For another witness, name another directory with --data.";

type Effect = "none" | "possible";
/** FABLE-REVIEW-01 M3: the command's commands that only read; a raw file error elsewhere may have stopped a write part-way. */
export const WITNESS_READ_ONLY: ReadonlySet<string> = new Set(["check-log", "help", "verifier-key"]);
/** Errnos a failed write gives: "possible" on every command. */
export const WITNESS_WRITE_ERRNO: ReadonlySet<string> = new Set(["ENOSPC", "EIO", "EROFS", "EDQUOT", "EFBIG"]);
/** The command's own refusal codes. */
export const WITNESS_COMMAND_ROWS: Readonly<Record<string, Readonly<{ nextStep: string; effect: Effect }>>> = Object.freeze({
  USAGE: { effect: "none", nextStep: "Run irontrellis-witness --help for usage." },
  INPUT_TOO_LARGE: { effect: "none", nextStep: "Pass a smaller input, or a regular file instead of a pipe, then run the command again." },
  CONFIG: { effect: "none", nextStep: "Fix the configuration the message names (irontrellis-witness init writes one), then run the command again." },
  DATA: { effect: "none", nextStep: "Check the witness data directory the message names. If a file is damaged or incomplete, keep the service stopped, preserve the directory and run irontrellis-witness check-log on a private copy. If the only problem is one line of checkpoints.jsonl that is not JSON, follow docs/reference/witness-service.md §4.6 on that copy. Otherwise compare the witness identity and the checkpoint roots with the evidence your clients kept, and do not serve or replace files if that evidence is incomplete. Never put an older backup in place: it is a rollback for clients that saw a later checkpoint." },
  FILE_UNAVAILABLE: { effect: "none", nextStep: "Check that the files the command names are present and readable by this user, then run the command again." },
  REFUSED: { effect: "none", nextStep: "Check the input the command names (a verifier key, a key-event bundle), then run the command again." },
  INTERNAL: { effect: "possible", nextStep: "Check the witness data directory (irontrellis-witness check-log), then report this to the maintainers with the command you ran." },
});
