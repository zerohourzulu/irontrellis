/**
 * Plain-language sentences for every error code the command can print.
 *
 * `CORE_MESSAGES` is typed against the core's `IronTrellisErrorCode` union, so
 * a code added to packages/core/src/input.ts without a sentence here fails the
 * build (`tsc`) instead of surfacing as a bare code at runtime. `CLI_MESSAGES`
 * covers the command's own codes and the engine-level codes that can reach the
 * command through the store, signer and witness layers.
 */
import { basename } from "node:path";
import { OWNER_NEXT_KEY_REF_VERSION, OWNER_NEXT_KEY_VERSION, type IronTrellisErrorCode } from "@ramex-labs/irontrellis";
import { LINE_REFUSAL_TEMPLATES } from "@ramex-labs/irontrellis/internal-operator";

export const CORE_MESSAGES = {
  CAPACITY_RESERVED: "The history's capacity reserve refused this write.",
  CAPACITY_INCOMPATIBLE: "This history's capacity profile is not compatible with the requested operation.",
  CAPACITY_EVENT_LIMIT: "The event is larger than this history's per-event bound allows.",
  CAPACITY_BATCH_UNSUPPORTED: "This history does not admit batched writes.",
  CAPACITY_EXPECTED_HEAD_REQUIRED: "This write needs the expected head to be named.",
  INVALID_INPUT: "An argument is missing, malformed or refers to something the history does not know.",
  OUTPUT_LIMIT_EXCEEDED: "The evidence for this permission check is too large to return. The call was refused.",
  INVALID_HISTORY: "The history file is damaged, out of order or fails a signature or hash check.",
  // Kept for compatibility with Core 0.3 only: no release of the engine raises it (docs/API.md §8).
  HISTORY_LIMIT: "The history has reached a hard limit of the engine (a Core 0.3 code; this release does not raise it).",
  HISTORY_EXISTS: "This destination is unavailable: something is already at that path, or a migration claims it.",
  PROFILE_MISMATCH: "The history was created under another owner, domain or policy than the one selected.",
  CLOCK_INVALID: "The host clock is behind the history's last event; nothing was written.",
  HISTORY_CONFLICT: "Another writer changed the history while this command was running; nothing was written. Run the command again.",
  POLICY_EVIDENCE_UNAVAILABLE: "The policy evidence needed for this decision is not available.",
  RUNTIME_NOT_CURRENT: "The session is not current for its agent (fenced, expired or superseded).",
  OPERATION_CONFLICT: "The same identifier was already recorded with different contents.",
  SIGNER_FAILED: "The signer did not produce a signature; nothing was written.",
  RECEIPT_UNAVAILABLE: "No usable receipt is recorded for that operation yet.",
  TRANSITION_REJECTED: "The history's rules refuse this event in the current state; nothing was written.",
  READ_UNAVAILABLE: "The history, its key file or its pinned head cannot be read.",
  WRITE_UNCONFIRMED: "The write did not complete; inspect the history file before retrying.",
  ROLLBACK_DETECTED: "The pinned head, an anchor log or a remote witness shows that events were removed or replaced after they were recorded.",
  CONTROL_AUTHORIZATION_INVALID: "A control event is unsigned or mis-signed for this history's owner keys.",
  KEY_UNAVAILABLE: "The owner key file for this history is missing or unreadable, so control events cannot be signed.",
  KEY_MISMATCH: "The selected key does not belong to the requested signing session. Nothing was signed.",
  CAPACITY_CONTROL_ONLY: "This write was refused: the declared event budget (maxEvents) has no room for it; nothing was recorded. Revocations, terminations and lifecycle records of declared jobs still fit the event budget, in format 2 every control event. Other limits still apply. Keep this history, and start a new one at a fresh path for new work, with a larger maxEvents (or none) if you need one.",
  HISTORY_FILE_LIMIT: "The history file has reached its size limit.",
  MIGRATION_UNSUPPORTED: "This history cannot be re-recorded under format 2 as it is.",
  KEY_EXISTS: "The requested key path is occupied: an owner key file is already there, perhaps of another history or of an earlier or interrupted run. It is not adopted silently. Leave it in place and check which history or pending operation uses it. Only for a key you made for this new history: pass --reuse-existing-key to make it the owner key.",
  ANCHOR_LOG_UNREADABLE: "An anchor log of this history exists but cannot be read, so a rollback cannot be ruled out. Repair or restore it (or archive it deliberately), then run the command again.",
  WITNESS_UNREADABLE: "The remote witness state file or the witness policy file of this history exists but cannot be read, so a rollback cannot be ruled out. Keep it as it is.",
  WITNESS_STATE_CONFLICT: "The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again.",
  WITNESS_UNAVAILABLE: "A remote witness could not be reached, or does not hold the latest head yet. Events already recorded stay recorded; queued head statements wait in <history>.witness.json (irontrellis witness sync submits them).",
  WITNESS_SPLIT_VIEW: "A remote witness showed two versions of its log that it cannot prove consistent (a split view), so it can no longer vouch for this history. Find out why before you do anything else: removing the witness or adding it again is refused too while <history>.witness.json records this.",
  WITNESS_REJECTED: "A witness refused this history or this request (a missing or wrong registration token, another verifier key, an answer that does not verify, or a statement it does not accept); nothing was recorded for it. Fix the witness policy (irontrellis witness add … --token, or witness remove), then run the command again.",
  // Format 2 (IronTrellis Core).
  FORMAT_READ_ONLY: "This history file is in an older format (or was migrated already) and opens read only; nothing was recorded. Migrate it to format 2 (irontrellis migrate) and run the command against the migrated file.",
  CHALLENGE_PROFILE_READ_ONLY: "This process runs the frozen-r2.3 challenge profile, which only verifies the frozen r2.3 conformance vectors; nothing was recorded. Unset IRONTRELLIS_CHALLENGE_PROFILE (the default is g3) and run the command again.",
  MIGRATION_MARKER_INVALID: "The migration marker beside this history names another file than the one on disk; nothing was recorded. Check which file was migrated before using either.",
  SNAPSHOT_STALE: "The engine's resume snapshot did not match the signed state root and was rebuilt by a full replay (informational).",
  CHECKPOINT_MISMATCH: "The engine refused to sign a checkpoint because the state root recomputed from its records differs from its own (a self-check that must never fire); nothing was recorded. Verify the history and report this.",
  COMMITTED_WITH_FINDING: "The event IS recorded in the history (do not retry it: a retry writes a duplicate), and a step after it found a problem that must not be ignored, such as rollback or tamper evidence from a witness. Run irontrellis verify and irontrellis witness status, and treat the finding as a security event.",
  DISPOSITION_NOT_RECORDED: "The override's event was written, but its disposition was not recorded with it (a self-check that must never fire). The event stays recorded; record the disposition from the local log with irontrellis dispositions record, and report this.",
  DUTY_WRITER_REQUIRED: "A duty finding needs the two-signature writer (prepare, then attach); the one-signature route is refused.",
  CAPACITY_EXCEEDED: "The history reached a hard limit (state records or file size) or its declared record capacity; nothing was recorded.",
  EFFECT_LIMIT: "This intent already has the maximum number of effect records (64); nothing was recorded.",
  COUNTERPARTY_SIGNATURE_INVALID: "The counterparty's envelope signature does not verify under its registered key; nothing was recorded.",
  CLOCK_AHEAD_OF_READER: "The history's latest event is dated more than five minutes ahead of this computer's clock; enforcement denies until the clock or the history is checked.",
  SESSION_FENCED: "The runtime session belongs to an earlier control epoch of its agent; it can no longer sign.",
  OBSERVATION_DUPLICATE: "This provider event is already recorded with the same digest; nothing was written. The reconciler can advance its checkpoint.",
  TRANSITION_INVALID: "The history's replay rules refuse this event (a replay verdict); nothing was written.",
  REFUSAL_NOT_REPRODUCED: "The history's state does not decide this request the way the refusal says (it would be allowed, or refused with another code); nothing was recorded.",
  HISTORY_IDENTITY_MISMATCH: "This file is not the history this handle was configured for: its genesis line hashes to another history id.",
  ATTESTED_STATE_ROOT_MISMATCH: "An owner-signed attestation (pin or anchor log) names a state root this history does not have at that position: the owner key signed a state this history never reached. Treat it as evidence of key misuse.",
  ATTESTED_HEAD_COMMITMENT_MISMATCH: "An owner-signed reader pin names a canonical time this history does not have at that position: the owner key signed a head this history never had. Treat it as misuse of the key.",
} as const satisfies Record<IronTrellisErrorCode, string>;

/**
 * f22 step 2 (LAYER-DESIGN-02 §2 route C, §3; MR-173, MR-175): CORE_MESSAGES gains, per Core code, the default next step and
 * the refusal's effect, in this parallel table typed against the same union (so a Core code without a row fails tsc, and every
 * reader of a sentence is unchanged). The effect is internal: the command prints its sentence (step 4), never the token.
 */
export type CliRefusalRow = Readonly<{ nextStep: string; effect: "none" | "possible" | "recorded" }>;
const cliRow = (effect: CliRefusalRow["effect"], nextStep: string): CliRefusalRow => Object.freeze({ effect, nextStep });
/** The last event is dated after this computer's clock: the date of a recorded event stays, whichever clock wrote it. */
export const CLOCK_AHEAD_STEP = "Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history.";
export const CORE_MESSAGE_ROWS = Object.freeze({
  CAPACITY_RESERVED: cliRow("none", "Only control events can be written to this history now. For new work, stop every gateway, hook and agent of this history. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act."),
  CAPACITY_INCOMPATIBLE: cliRow("none", "Check the capacity settings in the gateway configuration against the history's genesis, then run the command again."),
  CAPACITY_EVENT_LIMIT: cliRow("none", "Make the call with smaller arguments: one event of this history cannot hold it."),
  CAPACITY_BATCH_UNSUPPORTED: cliRow("none", "Write the events one at a time: this history does not admit batched writes."),
  CAPACITY_EXPECTED_HEAD_REQUIRED: cliRow("none", "Name the expected head for this write, then run it again."),
  INVALID_INPUT: cliRow("none", "Correct the argument or file the detail names, then run the command again."),
  OUTPUT_LIMIT_EXCEEDED: cliRow("none", "Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6."),
  INVALID_HISTORY: cliRow("none", "Stop writers and keep the history and its side files unchanged. Run irontrellis verify on it and read the failure code. Put nothing in its place before you know what failed: docs/OPERATOR.md, \"Incident playbook\", has the steps for each case."),
  HISTORY_LIMIT: cliRow("none", "Keep this history as a read-only archive: it has reached a hard limit of an older engine. Start a new history at a fresh path. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one."),
  HISTORY_EXISTS: cliRow("none", "Leave it and its companion files untouched: it may be your live history (look with irontrellis --history <path> status). Check the exact target path and any migration plan and fence. For an unrelated new history, choose a fresh private directory."),
  PROFILE_MISMATCH: cliRow("none", "Check that the configuration names the history this gateway serves (owner, domain and policy), then run the command again."),
  CLOCK_INVALID: cliRow("none", CLOCK_AHEAD_STEP),
  HISTORY_CONFLICT: cliRow("none", "Run the command again: another writer changed the history, or held its writer lock, while it ran."),
  POLICY_EVIDENCE_UNAVAILABLE: cliRow("none", "Supply the policy evidence this decision needs, then run the command again."),
  RUNTIME_NOT_CURRENT: cliRow("none", "Restart the session: it is fenced, expired or superseded."),
  OPERATION_CONFLICT: cliRow("none", "Use a new identifier, or repeat the recorded operation with its original contents."),
  SIGNER_FAILED: cliRow("none", "Check that the signer (key file, ssh-agent or signing command) is available and answers, then run the command again."),
  RECEIPT_UNAVAILABLE: cliRow("none", "Wait until a receipt is recorded for that operation, then run the command again."),
  TRANSITION_REJECTED: cliRow("none", "Check the history's current state with irontrellis status: its rules refuse this event now."),
  READ_UNAVAILABLE: cliRow("none", "Check that the history, its key file and its pinned head are present and readable by this user, then run the command again."),
  WRITE_UNCONFIRMED: cliRow("possible", "Inspect the history before retrying: the write may have reached it."),
  ROLLBACK_DETECTED: cliRow("none", "Stop writers and preserve the history and its pin. Restore a verified copy that contains the pinned head, and compare it with independent anchor or witness evidence before restarting."),
  CONTROL_AUTHORIZATION_INVALID: cliRow("none", "Sign the control event with this history's owner keys (and every cosigner its policy needs), then run the command again."),
  KEY_UNAVAILABLE: cliRow("none", "Make the owner key file (or its signer) available to this user, then run the command again."),
  KEY_MISMATCH: cliRow("none", "Use the key that belongs to this signing session, then run the command again."),
  CAPACITY_CONTROL_ONLY: cliRow("none", "The owner checks irontrellis capacity --json: canDeclareJob says whether a new job fits (it needs 12 free event slots). Keep this history. If no new job fits, start a new history at a fresh path for new work, with a larger capacity if you need one. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one."),
  HISTORY_FILE_LIMIT: cliRow("none", "Stop every gateway, hook and agent of this history: it has reached its size limit. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive."),
  MIGRATION_UNSUPPORTED: cliRow("none", "Check the migration's preconditions in docs/OPERATOR.md: this history cannot be re-recorded under format 2 as it is."),
  KEY_EXISTS: cliRow("none", "Leave the key file in place. Before anything is changed, check which key it is and who holds it: compare its credential with irontrellis owner status of each history that may use it, and look for a pending key change. For a separate new history, use a fresh private directory."),
  ANCHOR_LOG_UNREADABLE: cliRow("none", "Repair or restore the anchor log (or archive it deliberately), then run the command again. If you archive it, start a new log with irontrellis anchor; irontrellis verify misses the old entries from then on, and on each run --accept-missing-anchor-entries --reason <text> counts them as not checked."),
  WITNESS_UNREADABLE: cliRow("none", "Stop writers, keep the file untouched and make a private copy of it before you repair or replace it. For the witness state file, ask for help first: docs/OPERATOR.md, \"Ask for help after a refusal\"."),
  // W1 witness-state fix (WITNESS-STATE-FIX-DESIGN-02): "possible": the refusal's publication may be "replaced" or "uncertain".
  WITNESS_STATE_CONFLICT: cliRow("possible", "Stop the other writers of this history (an older IronTrellis release included), check the side file with irontrellis witness status --no-remote --json, and reconcile it with what you intended before acting again. Do not repeat a creation or a change that was recorded."),
  // MR-190 item 3: "possible" (no no-write proof covers every reason: a queued head statement may have been written).
  WITNESS_UNAVAILABLE: cliRow("possible", "Bring the remote witness back (or wait until it holds the latest head): the operator restores access to it. A command that only reads can then be run again. Any other command may already have written records: the owner should run irontrellis witness status and irontrellis witness sync, and check the original result before deciding whether anything remains to do."),
  WITNESS_SPLIT_VIEW: cliRow("none", "Stop all writers. Leave <history>.witness.json in place and find out why the witness showed two versions of its log. While this file records the alarm, witness remove and witness add are refused. If either the history or the witness was restored from a backup, or you're unsure, preserve both logs and contact us privately. Moving the file can hide lost entries, including a revocation."),
  WITNESS_REJECTED: cliRow("none", "Fix the witness policy (its registration token or verifier key), then run the command again."),
  FORMAT_READ_ONLY: cliRow("none", "Migrate the history to format 2 (irontrellis migrate) and run the command against the migrated file."),
  CHALLENGE_PROFILE_READ_ONLY: cliRow("none", "Unset IRONTRELLIS_CHALLENGE_PROFILE, then run the command again."),
  MIGRATION_MARKER_INVALID: cliRow("none", "Check which file was migrated before using either: the migration marker names another file."),
  SNAPSHOT_STALE: cliRow("none", "No action is needed: the engine rebuilt its resume snapshot from the history."),
  HISTORY_IDENTITY_MISMATCH: cliRow("none", "Check that the configuration names the history this gateway serves, and that historyId is its id, then run the command again."),
  ATTESTED_STATE_ROOT_MISMATCH: cliRow("none", "Keep the history and its attestations as evidence and do not edit them. Handle it as a compromised owner key (the incident playbook in docs/OPERATOR.md)."),
  ATTESTED_HEAD_COMMITMENT_MISMATCH: cliRow("none", "Keep the history and its reader pin as evidence and do not edit them. Handle it as misuse of the owner key (the incident playbook in docs/OPERATOR.md)."),
  CHECKPOINT_MISMATCH: cliRow("none", "Verify the history with irontrellis verify and report this to the maintainers: it is a self-check that must never fire."),
  DISPOSITION_NOT_RECORDED: cliRow("recorded", "Record the disposition from the local log with irontrellis dispositions record, and report this to the maintainers."),
  COMMITTED_WITH_FINDING: cliRow("recorded", "Do not retry: the event is recorded. Run irontrellis verify and irontrellis witness status, and treat the finding as a security event."),
  DUTY_WRITER_REQUIRED: cliRow("none", "Use the two-signature writer (prepare, then attach) for a duty finding."),
  CAPACITY_EXCEEDED: cliRow("none", "Stop every gateway, hook and agent of this history: it reached a hard limit. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive."),
  EFFECT_LIMIT: cliRow("none", "Open a new intent: this one has its maximum number of effect records."),
  COUNTERPARTY_SIGNATURE_INVALID: cliRow("none", "Check the counterparty's registered key and its envelope, then run the command again."),
  REFUSAL_NOT_REPRODUCED: cliRow("none", "Check the request against the history's current state: the recorded refusal does not reproduce."),
  CLOCK_AHEAD_OF_READER: cliRow("none", CLOCK_AHEAD_STEP),
  SESSION_FENCED: cliRow("none", "Start a new session for the agent's current control epoch."),
  OBSERVATION_DUPLICATE: cliRow("none", "No action is needed: the observation is already recorded. Advance the reconciler's checkpoint."),
  TRANSITION_INVALID: cliRow("none", "Check the history's current state with irontrellis status: its replay rules refuse this event."),
} as const satisfies Record<IronTrellisErrorCode, CliRefusalRow>);

/**
 * f22 step 4 (LAYER-DESIGN-02 §2 route C, §3, §4; INVENTORY G8; MR-173, MR-175): every code the command itself raises
 * (CliError, UsageError, InputError's platform codes) or names on its own (INTERNAL_ERROR, FILE_UNAVAILABLE), each with
 * its sentence, its default next step and its effect. A code thrown by the command without a row here fails tsc where
 * it is typed (CliErrorCode), and the render harness (scripts/refusal-render.test.mjs) renders every row.
 *
 * Which sentence prints: for the codes of TABLE_FIRST (the 27 codes CLI_MESSAGES always had) the row's sentence, with the
 * throw site's own text on the line below as before; for the others the throw site's own (authored) text, and the row's
 * sentence only when the site gave none. The effect is internal (MR-175): the command prints its sentence, never the token.
 */
export type CliErrorCode =
  | "USAGE" | "UNKNOWN_COMMAND" | "HISTORY_REQUIRED" | "HISTORY_NOT_FOUND" | "HISTORY_EMPTY" | "ANCHORS_NOT_FOUND" | "UNSUPPORTED_FORMAT" | "UNSUPPORTED_VERSION"
  | "VERIFICATION_FAILED" | "HISTORY_ID_MISMATCH" | "HISTORY_CHANGED" | "OWNER_KEYS_MISMATCH" | "RECEIPT_INVALID" | "FILE_EXISTS" | "FILE_UNWRITABLE" | "STORE_BUSY"
  | "WRITTEN_UNATTESTED" | "ANCHOR_LOG_UNAVAILABLE" | "ANCHOR_LOG_REJECTED" | "ANCHOR_RECEIPT_INVALID" | "REKOR_ANCHOR_UNVERIFIED" | "NO_REKOR_ANCHORS" | "STORE_CONFLICT"
  | "MIGRATED_INTENT" | "DEMO_FAILED" | "NO_WITNESS" | "REPIN_REFUSED"
  // f22 step 4: the 45 codes the command raised without a row (G8), and the codes the output step names itself.
  | "ANCHOR_ATTEMPT_PENDING" | "ANCHOR_DISCLOSURE_SUPERSEDED" | "ANCHOR_DISCLOSURE_SUPERSEDE_FAILED" | "ANCHOR_RECORD_PENDING" | "ANCHOR_WRITER_CONFIRMATION_REQUIRED"
  | "CONTINUITY_DIRECTORY_OPTION" | "COSIGN_BASE_CHANGED" | "COSIGN_BASE_EVIDENCE_INVALID" | "COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT" | "COSIGN_BASE_MISMATCH" | "COSIGN_BASE_REQUIRED"
  | "COSIGN_BASE_UNAVAILABLE" | "COSIGN_CONFIRMATION_REQUIRED" | "COSIGN_CONSENT_REQUIRED" | "COSIGN_DECLINED" | "COSIGN_DIR_UNSAFE" | "COSIGN_ENTRY_INVALID" | "COSIGN_FILE_EXISTS"
  | "COSIGN_NOT_ELIGIBLE" | "COSIGN_OPERATION_INVALID" | "COSIGN_PREFIX_INVALID" | "COSIGN_PREPARED_CHANGED" | "COSIGN_PREPARED_INVALID" | "COSIGN_QUORUM_MISMATCH" | "COSIGN_SIGNER_CHANGED"
  | "COSIGN_TIMEOUT" | "DISPOSITION_IMPORT_UNCONFIRMED" | "DISPOSITION_INPUT_INVALID" | "DISPOSITION_LOG_AMBIGUOUS" | "DISPOSITION_LOG_BINDING_INCOMPLETE" | "DISPOSITION_LOG_BINDING_UNCERTAIN"
  | "DISPOSITION_LOG_BINDING_UNREADABLE" | "DISPOSITION_LOG_CHANGED" | "DISPOSITION_LOG_NOT_TORN" | "DISPOSITION_LOG_TORN" | "DISPOSITION_LOG_UNAVAILABLE" | "FILE_NOT_FOUND" | "NEXT_KEY_NOT_FOUND" | "OVERRIDE_HISTORY_MOVED"
  | "OVERRIDE_NEEDS_VERSION_2_3" | "OVERRIDE_REASON_INVALID" | "OVERRIDE_REASON_REQUIRED" | "OWNER_KEY_REQUIRED" | "OWNER_WRITE_HEAP_TOO_SMALL" | "RECOVERY_CONFIRMATION_REQUIRED"
  | "RECOVERY_DECLINED" | "REFERENCE_NOT_FOUND" | "UPGRADE_CONFIRMATION_REQUIRED" | "UPGRADE_DECLINED"
  | "INPUT_TOO_LARGE" | "FILE_UNAVAILABLE" | "INTERNAL_ERROR"
  // MR-190: an engine code the command explains by its own row (reasonSentence).
  | "ANCHOR_JOURNAL_MISSING"
  // f24: irontrellis windows approve-helper and revoke-helper (Windows only).
  | "HELPER_APPROVAL_FAILED"
  // f25: irontrellis brief --ack, and irontrellis operator-store init (Linux and macOS).
  | "BRIEFING_NOT_ACKNOWLEDGED" | "OPERATOR_STORE_NOT_INITIALIZED";

export type CliMessageRow = Readonly<{ sentence: string; nextStep: string; effect: CliRefusalRow["effect"] }>;
const msg = (effect: CliRefusalRow["effect"], sentence: string, nextStep: string): CliMessageRow => Object.freeze({ sentence, nextStep, effect });
const AGAIN = "then run the command again.";
export const CLI_MESSAGE_ROWS = Object.freeze({
  USAGE: msg("none", "The command line is not valid; run the command with --help.", "Run the command with --help, correct the command line, " + AGAIN),
  UNKNOWN_COMMAND: msg("none", "That command does not exist; run irontrellis --help for the list.", "Run irontrellis --help for the command list."),
  HISTORY_REQUIRED: msg("none", "Name the history file with --history <file> or the IRONTRELLIS_HISTORY environment variable.", "Pass --history <file> (or set IRONTRELLIS_HISTORY), " + AGAIN),
  HISTORY_NOT_FOUND: msg("none", "There is no history file at that path.", "Check the path given with --history (or IRONTRELLIS_HISTORY), " + AGAIN),
  HISTORY_EMPTY: msg("none", "The history file has no events.", "Check that --history names the history you meant; a new history is created with irontrellis init."),
  ANCHORS_NOT_FOUND: msg("none", "There is no anchor log at the path given with --anchors-file.", "Check the path given with --anchors-file, " + AGAIN),
  UNSUPPORTED_FORMAT: msg("none", "This operation needs a format-2 history; migrate the file first (irontrellis migrate).", "Migrate the history to format 2 (irontrellis migrate) and run the command against the migrated file."),
  UNSUPPORTED_VERSION: msg("none", "The history or witness uses a version this command does not support.", "Use a release of irontrellis that supports this version (irontrellis --version shows this one)."),
  VERIFICATION_FAILED: msg("none", "The history did not verify; see the report for the failing check.", "Read the failure code and any check details. Keep the history and its side files unchanged. docs/reference/operator-monitoring-incidents.md, \"Verification failures\", has the first response to each code. If the cause stays unclear, stop and report the code."),
  HISTORY_ID_MISMATCH: msg("none", "The history's id is not the one you gave: this is a different history (or a substitute), so nothing in it is established.", "Check that the file is the history you meant, and compare its id with the one you trust."),
  HISTORY_CHANGED: msg("none", "The history file changed while it was being verified, so the identity checked first may not be the verified file's; verify a copy nothing else writes to.", "Copy the history while nothing writes to it, and verify the copy."),
  OWNER_KEYS_MISMATCH: msg("none", "The history's first owner keys are not the ones you gave: it may be a substitute signed with other keys, so nothing in it is established.", "Check that the file is the history you meant, and compare its owner keys with the ones you trust."),
  RECEIPT_INVALID: msg("none", "The anchor target returned a receipt that cannot be recorded.", "Check the anchor target's configuration (irontrellis anchor --help), " + AGAIN),
  FILE_EXISTS: msg("none", "A file already exists at that path; it was left as it is.", "Leave it in place: it may hold a key in use. Choose another path, " + AGAIN),
  FILE_UNWRITABLE: msg("none", "The file cannot be created at that path (a missing directory, no permission, or a name too long); nothing was recorded.", "Create the directory or choose a path this user can write, " + AGAIN),
  STORE_BUSY: msg("none", "Another process holds the writer lock on this history.", "Wait for the other writer to finish, " + AGAIN),
  WRITTEN_UNATTESTED: msg("recorded", "The event IS recorded in the history (do not retry it), but the owner's signer did not attest the new head afterwards: the pin keeps the owner's attestation of an earlier head (verify notes PIN_ATTESTED_EARLIER). Run irontrellis repin once the signer answers.", "Do not retry the command: run irontrellis repin once the owner's signer answers."),
  ANCHOR_LOG_UNAVAILABLE: msg("none", "The anchor target could not be reached or written; nothing was recorded.", "Check that the anchor target is reachable and writable, " + AGAIN),
  ANCHOR_LOG_REJECTED: msg("none", "The anchor target refused the head attestation; nothing was recorded.", "Check the anchor target's configuration and what it accepts, " + AGAIN),
  ANCHOR_RECEIPT_INVALID: msg("none", "The Rekor log's answer did not verify against the pinned log key, so nothing was recorded in the history (the entry may still be in the log).", "Check the pinned Rekor log key and the network path to the log, " + AGAIN),
  REKOR_ANCHOR_UNVERIFIED: msg("none", "At least one Rekor anchor's receipt did not verify against the pinned log key (or is in a shape this release cannot check).", "Check the pinned Rekor log key; treat the unverified anchors as unproven."),
  NO_REKOR_ANCHORS: msg("none", "The history records no Rekor anchor to check.", "Record a Rekor anchor first (irontrellis anchor), " + AGAIN),
  STORE_CONFLICT: msg("none", "The history head moved while this command was running; retry.", "Run the command again: another writer changed the history while it ran."),
  MIGRATED_INTENT: msg("none", "This intent was admitted before the history was migrated; its recorded admission can only be re-evaluated on the legacy source archive.", "Re-evaluate the intent on the legacy source archive of the migration."),
  DEMO_FAILED: msg("none", "The demo scenario did not complete.", "Run irontrellis demo again; if it fails again, report this to the maintainers."),
  NO_WITNESS: msg("none", "No remote witness is configured for this history or bound in it; add one with irontrellis witness add <url> --verifier-key <key>.", "Add a witness with irontrellis witness add <url> --verifier-key <key>, " + AGAIN),
  REPIN_REFUSED: msg("none", "repin refused to attest the head: the pinned head or an anchor log shows that the file may have been cut back or replaced. Check the file, then run repin --accept-rollback to pin it as it is.", "Check the history against your latest copy; to pin it as it is, run irontrellis repin --accept-rollback."),
  ANCHOR_ATTEMPT_PENDING: msg("none", "An earlier anchor submission is unresolved.", "Finish the earlier anchor attempt (irontrellis anchor --complete <attempt>) before starting another."),
  ANCHOR_DISCLOSURE_SUPERSEDED: msg("none", "This anchor disclosure request was superseded: the history moved while it waited for approvals.", "Start the anchor ceremony again against the current head."),
  ANCHOR_DISCLOSURE_SUPERSEDE_FAILED: msg("possible", "The history moved while this anchor's co-signing ceremony waited, and its prepared request could not be marked superseded.", "Remove the prepared request file the message names so no co-signer approves it, then start the anchor ceremony again."),
  ANCHOR_RECORD_PENDING: msg("possible", "The verified Rekor receipt is retained, but it is not recorded in the history yet.", "Run irontrellis anchor --complete <attempt> with the same history and disposition log."),
  ANCHOR_WRITER_CONFIRMATION_REQUIRED: msg("none", "The original anchor writer ran on another host, so this host cannot tell whether it has stopped.", "Confirm that the original writer has stopped, sign that statement with the command the message names, " + AGAIN),
  CONTINUITY_DIRECTORY_OPTION: msg("none", "A Continuity 0.3 directory opens read-only, so this option does not apply to it.", "Run verify without the option the message names to check the directory read-only."),
  COSIGN_BASE_CHANGED: msg("none", "The base evidence for this co-signing changed after it was checked; nothing was signed.", "Check the base evidence again, then run the co-signing again."),
  COSIGN_BASE_EVIDENCE_INVALID: msg("none", "The base evidence for this co-signing is not authenticated evidence of the exact base; nothing was signed.", "Supply authenticated evidence of the exact base (your own signed pin, a trusted replica or a pinned witness receipt), " + AGAIN),
  COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT: msg("none", "The base evidence is not independent of the requester; nothing was signed.", "Use your own signed pin, a --trusted-history replica or a pinned witness receipt as the base, " + AGAIN),
  COSIGN_BASE_MISMATCH: msg("none", "The prepared event and your independent history name different bases; nothing was signed.", "Refresh the history ID, domain, position and head hash through your trusted source before signing."),
  COSIGN_BASE_REQUIRED: msg("none", "This co-signing needs independently trusted base evidence; nothing was signed.", "Supply your own --trusted-history or independently verified head evidence, " + AGAIN),
  COSIGN_BASE_UNAVAILABLE: msg("none", "The base evidence for this co-signing cannot be read; nothing was signed.", "Check that the base evidence file is present, private and readable, " + AGAIN),
  COSIGN_CONFIRMATION_REQUIRED: msg("none", "Signing needs a confirmation and this is not a terminal; nothing was signed.", "Read the event and its context, then pass --yes to sign it."),
  COSIGN_CONSENT_REQUIRED: msg("none", "This co-signing needs the matching signed disclosure first; nothing was signed.", "Start with the matching disclosure, then sign the resulting control events."),
  COSIGN_DECLINED: msg("none", "The co-signing was declined; nothing was signed.", "Run the command again when you mean to sign."),
  COSIGN_DIR_UNSAFE: msg("none", "The --cosign-dir directory is missing or not private; nothing was signed or written.", "Use a private directory (mode 0700, owned by you, not a symbolic link) for --cosign-dir, " + AGAIN),
  COSIGN_ENTRY_INVALID: msg("none", "A co-signing entry file is not valid; nothing of the event was written.", "Remove or replace the invalid entry file in the co-signing directory, " + AGAIN),
  COSIGN_FILE_EXISTS: msg("none", "A co-signing file already exists at that path; nothing was overwritten.", "Leave it in place: it may hold a signature another owner needs. Choose another file, " + AGAIN),
  COSIGN_NOT_ELIGIBLE: msg("none", "This key has nothing to approve for this operation; nothing was signed.", "Sign with a key the operation still needs."),
  COSIGN_OPERATION_INVALID: msg("none", "The co-signing operation is not valid (its identifiers, head, deadline or rounds); nothing was signed.", "Prepare the operation again and share the new request."),
  COSIGN_PREFIX_INVALID: msg("none", "A preceding signed event does not replay from your independent history; nothing was signed.", "Check the operation against your trusted history before signing."),
  COSIGN_PREPARED_CHANGED: msg("none", "The operation request changed after it was reviewed; nothing was signed.", "Read the request again, then run the co-signing again."),
  COSIGN_PREPARED_INVALID: msg("none", "The operation request is not a stable, privately owned and valid file; nothing was signed.", "Ask for the request again and keep it in a private directory, " + AGAIN),
  COSIGN_QUORUM_MISMATCH: msg("none", "The signature threshold or eligible owners differ from the rule at your verified head; nothing was signed.", "Check the operation's owner rule against your trusted history before signing."),
  COSIGN_SIGNER_CHANGED: msg("none", "The co-signer key changed after the operation was checked; nothing was signed.", "Check which key you sign with, then run the co-signing again."),
  COSIGN_TIMEOUT: msg("possible", "The co-signing deadline passed before every approval arrived.", "Prepare the operation again with a new deadline (--cosign-timeout), and collect the approvals in time."),
  DISPOSITION_IMPORT_UNCONFIRMED: msg("none", "Some lines to import are unsigned or signed by a key this history does not know; nothing was imported.", "Review the lines the message lists, then confirm the import as the message says."),
  DISPOSITION_INPUT_INVALID: msg("none", "An override intent this command needs is missing; nothing was recorded.", "Run the command again from the start so it plans its intent."),
  DISPOSITION_LOG_AMBIGUOUS: msg("none", "This history has more than one disposition log holding lines and none is chosen; nothing was recorded.", "Choose the disposition log with --disposition-log <file>, " + AGAIN),
  DISPOSITION_LOG_BINDING_INCOMPLETE: msg("none", "The record of this history's disposition log is incomplete; nothing was recorded.", "Run irontrellis dispositions show, and choose the log with --disposition-log <file>."),
  DISPOSITION_LOG_BINDING_UNCERTAIN: msg("possible", "The record of this history's disposition log was replaced, but its folder could not be synced.", "Run irontrellis dispositions show to see which log the history names, " + AGAIN),
  DISPOSITION_LOG_BINDING_UNREADABLE: msg("none", "The record of this history's disposition log cannot be read; nothing was recorded.", "Check the record file, or give --disposition-log <file>, " + AGAIN),
  DISPOSITION_LOG_NOT_TORN: msg("none", "The disposition log has no damaged end, so there is nothing to repair.", "Nothing more is needed. irontrellis dispositions show lists the log."),
  DISPOSITION_LOG_TORN: msg("none", "The disposition log ends in a damaged line, as a write that was cut off leaves it. Nothing more is recorded in it until it is repaired.", "Run irontrellis dispositions repair --reason <text>: it keeps the damaged bytes beside the log. Then run the command again."),
  DISPOSITION_LOG_CHANGED: msg("none", "The disposition log or the history changed after it was reviewed; nothing was written.", "Run the dry run again and review the new list."),
  DISPOSITION_LOG_UNAVAILABLE: msg("none", "The disposition log cannot be read or written; nothing was recorded.", "Check that the disposition log is present, private and writable by this user (if this history was moved or copied, name its log with --disposition-log <file>), " + AGAIN),
  FILE_NOT_FOUND: msg("none", "There is no file at the path given.", "Check the path the message names, " + AGAIN),
  NEXT_KEY_NOT_FOUND: msg("none", "There is no next-key file or reference at the path given.", "Bring the next-key file back from offline storage, or pass the right path, " + AGAIN),
  OVERRIDE_HISTORY_MOVED: msg("none", "The history moved after this override was planned; the requested operation was not done.", "Run the command again so the override is planned against the current head."),
  OVERRIDE_NEEDS_VERSION_2_3: msg("none", "This override is recorded in the signed history, which needs version set 2.3; nothing was recorded.", "Upgrade the history first (irontrellis upgrade --to 2.4), " + AGAIN),
  OVERRIDE_REASON_INVALID: msg("none", "The override reason is not valid; nothing was done.", "Pass --reason with one line of up to 200 characters, " + AGAIN),
  OVERRIDE_REASON_REQUIRED: msg("none", "This command uses an override and needs a reason; nothing was done.", "Read the notice, then pass --reason \"<why>\" (one line, up to 200 characters)."),
  OWNER_KEY_REQUIRED: msg("none", "This step needs the owner key, and there is none beside the history; nothing was written.", "Put the owner key file beside the history (or run on the host that holds it), " + AGAIN),
  OWNER_WRITE_HEAP_TOO_SMALL: msg("none", "This process's memory limit is too small for this write; nothing was written.", "Run the command with a larger memory limit, as the message says."),
  RECOVERY_CONFIRMATION_REQUIRED: msg("none", "Owner recovery needs a confirmation and this is not a terminal; nothing was signed or written.", "Read irontrellis owner recover … --dry-run, then pass --yes."),
  RECOVERY_DECLINED: msg("none", "Owner recovery was declined; nothing was signed or written.", "Run the command again when you mean to recover."),
  REFERENCE_NOT_FOUND: msg("none", "There is no key reference at the path given.", "Write the reference (irontrellis signer ref; for an owner key with --key-id <the id owner status names>) or pass the right path, " + AGAIN),
  UPGRADE_CONFIRMATION_REQUIRED: msg("none", "The upgrade needs a confirmation and this is not a terminal; nothing was written.", "Read irontrellis upgrade --to <set> --dry-run, then pass --yes."),
  UPGRADE_DECLINED: msg("none", "The upgrade was declined; nothing was written.", "Run the command again when you mean to upgrade."),
  INPUT_TOO_LARGE: msg("none", "An input named on the command line is larger than this command reads.", "Pass a smaller input, or a regular file instead of a pipe, " + AGAIN),
  FILE_UNAVAILABLE: msg("none", "A file this command needs cannot be used.", "Check that the files the command names are present and readable by this user, " + AGAIN),
  ANCHOR_JOURNAL_MISSING: msg("none", "The disposition journal of an anchor attempt is missing.", "Restore the journal; if it is lost and the original submitting command has finished, use anchor --abandon <attempt> --lost-journal --reason '<why>' with the original history and journal paths."),
  HELPER_APPROVAL_FAILED: msg("none", "The approval step did not write the approval of the Windows publication helper.", "An administrator must run the command in an elevated terminal on this computer (a terminal opened with Run as administrator)."),
  BRIEFING_NOT_ACKNOWLEDGED: msg("none", "The briefing was not marked as seen. Nothing was recorded.", "Run irontrellis doctor <history> --offline to check local records for the same history. After resolving the problem, retry irontrellis brief --history <history> --ack. Nothing else waits for this mark."),
  OPERATOR_STORE_NOT_INITIALIZED: msg("none", "The shared operator-record store was not set up.", "An administrator runs, as root: sudo irontrellis operator-store init --shared --group <group>, naming a group that exists; irontrellis operator-store status shows what is there now."),
  INTERNAL_ERROR: msg("none", "The command stopped on an internal error; its details are not shown.", "Run irontrellis verify on the history, then report this to the maintainers with the command you ran."),
} as const satisfies Record<CliErrorCode, CliMessageRow>);

/** The codes whose row sentence prints first (the 27 sentences CLI_MESSAGES always had; unchanged). */
const TABLE_FIRST: readonly CliErrorCode[] = ["USAGE", "UNKNOWN_COMMAND", "HISTORY_REQUIRED", "HISTORY_NOT_FOUND", "HISTORY_EMPTY", "ANCHORS_NOT_FOUND", "UNSUPPORTED_FORMAT",
  "UNSUPPORTED_VERSION", "VERIFICATION_FAILED", "HISTORY_ID_MISMATCH", "HISTORY_CHANGED", "OWNER_KEYS_MISMATCH", "RECEIPT_INVALID", "FILE_EXISTS", "FILE_UNWRITABLE", "STORE_BUSY",
  "WRITTEN_UNATTESTED", "ANCHOR_LOG_UNAVAILABLE", "ANCHOR_LOG_REJECTED", "ANCHOR_RECEIPT_INVALID", "REKOR_ANCHOR_UNVERIFIED", "NO_REKOR_ANCHORS", "STORE_CONFLICT", "MIGRATED_INTENT",
  "DEMO_FAILED", "NO_WITNESS", "REPIN_REFUSED"];
export const CLI_MESSAGES: Readonly<Record<string, string>> = Object.freeze(Object.fromEntries(TABLE_FIRST.map((code) => [code, CLI_MESSAGE_ROWS[code].sentence])));
/** A code with no row (an engine code outside IronTrellisErrorCode): the default row. */
export const DEFAULT_ROW: CliMessageRow = msg("none", "The command was refused.", "Run irontrellis verify on the history; if the refusal repeats, report it to the maintainers with its code.");
/** The row for any code the command prints. */
export function messageRow(code: string): CliMessageRow {
  if (Object.hasOwn(CLI_MESSAGE_ROWS, code)) return (CLI_MESSAGE_ROWS as Readonly<Record<string, CliMessageRow>>)[code]!;
  if (Object.hasOwn(CORE_MESSAGE_ROWS, code)) {
    const r = (CORE_MESSAGE_ROWS as Readonly<Record<string, CliRefusalRow>>)[code]!;
    return Object.freeze({ sentence: (CORE_MESSAGES as Readonly<Record<string, string>>)[code]!, nextStep: r.nextStep, effect: r.effect });
  }
  return DEFAULT_ROW;
}

/** How long a write command tries again after its first HISTORY_CONFLICT / STORE_BUSY (history.ts `withRetry`). */
export const WRITE_WAIT_SECONDS = 15;
const NOT_YET: Readonly<Record<string, string>> = Object.freeze({ "agent terminate": "The agent is NOT stopped yet. ", revoke: "The revocation is NOT recorded yet. ", prohibit: "The prohibition is NOT recorded yet. " });
/** The step after `withRetry` gave up: the code's step; a command that stops something says first that it did not. */
export const gaveUpStep = (context: unknown, command: string | undefined, codeStep: string): string | undefined => typeof recordOf(context).gaveUpAfterSeconds !== "number" ? undefined
  : `${command !== undefined && Object.hasOwn(NOT_YET, command) ? NOT_YET[command] : ""}${codeStep}`;

const recordOf = (value: unknown): Readonly<Record<string, unknown>> => (value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {});
/** The engine message when it says more than the bare code. */
const engineText = (code: string, message: string | undefined): string | undefined =>
  message !== undefined && message.length > 0 && message !== code ? message.replace(/\.$/, "") : undefined;

const CREATION_ONLY = "The history holds only the first records of its creation: its creation was not finished, or the file was cut back to them. No agent and no permission is in it.";
const SET_ASIDE = "preserve this history and its identified side files in a new private folder. If you are unsure which files belong to it, leave the originals in place and choose a fresh path. Then run the command that was making it (init, for example) again with the same options. With --reuse-existing-key, it needs the key files at the path you use.";
/** The next step for a history that holds only the beginning of its creation (Core's and this command's `creationOnly`), or whose init was cut off just now. */
export function creationStep(context: unknown): string | undefined {
  const c = recordOf(context);
  if (c.creationCut === true) return `Stop writers. Free some space if the disk is full. If the history file is there, ${SET_ASIDE}`;
  if (c.creationOnly !== true) return undefined;
  return `Stop writers. Look for this path in your backups and in the hook and gateway configurations. If the history was ever used (an agent, a grant, a hook or a gateway), keep these files, verify your latest copy apart from them and compare the history id: docs/OPERATOR.md, "When a local copy may have been rolled back", has the steps. If its creation was cut off, ${SET_ASIDE}`;
}

/**
 * What a pin, anchor-log or witness finding (`detail.reason` of ROLLBACK_DETECTED, ANCHOR_LOG_UNREADABLE or REPIN_REFUSED) says,
 * and how to recover from it, as two sentences.
 */
function rollbackFinding(c: Readonly<Record<string, unknown>>): { what: string; remedy: string } | undefined {
  // MR-185/MR-190: the pin and anchor-log paths are named fields (error-output.ts), never part of the sentence.
  const pin = "", log = "";
  const position = (value: unknown): string => {
    const p = recordOf(value).position;
    return typeof p === "number" ? ` ${p}` : "";
  };
  const compare = "Stop writers. Keep the history, its pin and its anchors as they are, and a verified private copy of them. Compare the identity and the head with independently kept records and witness evidence (irontrellis witness status). Leave the pin unchanged until that is settled: docs/OPERATOR.md, \"When a local copy may have been rolled back\", has the steps.";
  switch (c.reason) {
    case "PIN_MALFORMED":
      return { what: `The pinned head file${pin} is malformed, so it cannot vouch for the history.`, remedy: compare };
    case "PIN_MISSING":
      if (c.creationOnly === true) return { what: `${CREATION_ONLY} Its pinned head is missing.`, remedy: "Do not accept it as it is: what its creation was asked to record, such as a witness, may be missing." };
      return { what: `The history has events after genesis but its pinned head file${pin} is missing; a deleted pin hides a truncation, so the file is not trusted.`, remedy: compare };
    case "BEHIND_PIN":
      return { what: "The history file does not contain its pinned head: events were removed or replaced after they were pinned.", remedy: compare };
    case "PIN_UNATTESTED":
      return {
        what: `The pinned head file${pin} carries no owner attestation, so it cannot rule out a truncation: anyone who can write the history's directory can write such a pin for a cut-down file.`,
        remedy: compare,
      };
    case "PIN_ATTESTATION_INVALID":
      return { what: `The pinned head file${pin} carries an attestation that is not a valid signature by this history's owner key, so it cannot vouch for the file.`, remedy: compare };
    case "PIN_ATTESTED_NOT_PREFIX":
      return {
        what: `The owner attested a head at position${position(c.attestedHead)} that this history file does not contain: events the owner vouched for were removed or replaced.`,
        remedy: compare,
      };
    case "ANCHOR_LOG_ROLLBACK":
      return {
        what: `The anchor log${log} holds an owner-attested head at position${position(c.anchoredHead)} that this history file does not contain: events were removed, or the file was replaced by an older copy.`,
        remedy: compare,
      };
    case "ANCHOR_LOG_UNREADABLE":
      return { what: `The anchor log${log} exists but cannot be read, so a rollback cannot be ruled out.`, remedy: "Repair or restore the log (or archive it deliberately), then run the command again." };
    case "WITNESS_AHEAD": {
      const file = newKeyFileOf(c);
      if (file !== undefined) return {
        what: `The remote witness ${typeof c.witness === "string" ? `${c.witness} ` : ""}holds an owner key change that was prepared here and that this history does not hold yet (an interrupted key change), and ${file.gone ? "a new key file that belongs to it is gone, so it is not taken over: nobody would hold that key" : NEW_KEY_FILE_UNUSABLE}. No event was removed.`,
        remedy: "Nothing was written, and no statement was signed for this copy.",
      };
      return {
        what: `The remote witness ${typeof c.witness === "string" ? `${c.witness} ` : ""}holds an owner-signed head at position${position(c.witnessedHead)}, past the end of this history file (position${position(c.observedHead)}): events were removed, or the file was replaced by an older copy.${typeof c.unknownRecord === "string"
          ? ` Or the head belongs to an owner key change prepared here: this release cannot read its record ${JSON.stringify(c.unknownRecord)}, which is damaged or was written by a later release.` : ""}`,
        remedy: "Stop writers and keep this copy with its side files. Look for a copy that holds the witness's head: docs/reference/witness-operations.md, \"Recovering from a detected rollback\", has the steps. If an owner key change was dropped here shortly before because its new key file was gone, the witness may hold that change. Then no copy has this head, and going on without that witness (irontrellis witness remove --accept-loss) gives up its protection: a separate owner decision. Nothing was written, and no statement was signed for this copy.",
      };
    }
    case "WITNESS_FORK":
      if (typeof c.equivocationIndex === "number") {
        // docs/reference/witness-operations.md §6.1: the witness answered EQUIVOCATION to a statement signed for this copy; it recorded it as evidence and stays open.
        return {
          what: `The remote witness ${typeof c.witness === "string" ? `${c.witness} ` : ""}holds an owner-signed head at position${position(c.witnessedHead)} that differs from this history file there: the file was rewritten, replaced or rolled back while it was being written. The witness recorded the conflicting statement signed for this copy as evidence (leaf ${c.equivocationIndex}).`,
          remedy: "Restore a copy that is on the witness chain (a backup of the history and its pin), then write again: the witness keeps accepting heads that extend its latest one. This handle signs nothing more. If no copy was restored or rolled back on purpose, treat the owner key as compromised and rotate it (irontrellis owner rotate-key).",
        };
      }
      return {
        what: `The remote witness ${typeof c.witness === "string" ? `${c.witness} ` : ""}holds an owner-signed head at position${position(c.witnessedHead)} that differs from this history file there: the file was rewritten or replaced by another copy.`,
        remedy: "Stop writers and keep this copy with its side files. Look for a copy that holds the witness's head: docs/reference/witness-operations.md, \"Recovering from a detected rollback\", has the steps. Nothing was written, and no statement was signed for this copy.",
      };
    default:
      return undefined;
  }
}

/** A witness check refused because a witness holds the head of an interrupted key change and too few witnesses count (a refused write has no `errors`). */
const rotationHeldByWitness = (c: Readonly<Record<string, unknown>>): boolean => c.reason === "ROTATION_PENDING" && Array.isArray(c.errors);
/** The new key file of an interrupted key change that Core names in a refusal: gone, or there and not to be used now. */
const newKeyFileOf = (c: Readonly<Record<string, unknown>>): Readonly<{ path: string; gone: boolean }> | undefined =>
  typeof c.keyFile === "string" ? { path: c.keyFile, gone: c.keyFileGone === true } : undefined;
/** What can keep a key file that is there from being used; Windows has no mode and no owner check there, its access list decides. */
export const KEY_FILE_FAULTS = process.platform === "win32" ? "its access list or its content" : "its permissions, its owner or its content";
const KEY_FILE_RIGHT = process.platform === "win32" ? "its own content, and an access list that lets the account that runs IronTrellis read it and keeps other accounts out"
  : "its own content, mode 0600, owned by the user that runs IronTrellis";
const NEW_KEY_FILE_UNUSABLE = `IronTrellis cannot confirm or use a new key file that belongs to it (${KEY_FILE_FAULTS})`;
/** SR-3: the recovery is recorded: `owner recover` run again, or the `witness sync` that finished it. */
export const RECOVERY_RECORDED_STEP = "Do not run the recovery again. irontrellis owner status names the owner keys. If the owner key file beside the history still holds the retired key, move it aside (don't delete it) and put a reference to the new key there. From a key reference: irontrellis signer ref --from <next-key reference> --key-id <key id> --out <history>.owner-key.json. From a next-key file: irontrellis signer to-ssh --from <next-key file> --out <next-key file>.ssh, then ssh-add <next-key file>.ssh, then irontrellis signer ref --signer ssh-agent --public-key <new public key> --key-id <key id> --out <history>.owner-key.json.";
/** What takes the place of `owner rotate-key --emergency` where no owner key in force is held: that command can't record the prepared change then either. */
const KEY_CHANGE_NO_OWNER_KEY = "Without the owner key this change can't be recorded here before a witness decides. If no witness will ever decide, follow \"A key change that can't be finished\" in docs/reference/operator-keys.md.";
/** What takes the place of `owner rotate-key --emergency` where a key change needs more than one signature: that command can't record the prepared change then. */
const KEY_CHANGE_SIGNATURES = "The owner policy asks for more than one signature for a key change, so the prepared change can't be recorded here without a witness: wait for one. If a revocation can't wait, stop the agent outside IronTrellis. If no witness will ever decide, follow \"A key change that can't be finished\" in docs/reference/operator-keys.md.";
/** The history asks its witnesses before every read (requireOnOpen): a change recorded here first can lock it, so `owner rotate-key --emergency` is no way out. */
const KEY_CHANGE_UNDECIDED_CLOSED = "Run irontrellis witness sync again. If a witness keeps replying without deciding this key change, ask its operator to fix the problem first. Do not use irontrellis owner rotate-key --emergency here. With checks before reads, a refused key change can leave the history locked even after service returns (known issue 171).";
/** The witnesses that answered questions and gave no decision about a kept key change (`witness sync` and a refused owner write say the same). */
export const undecidedKeyChangeStep = (closed: boolean, severalSignatures: boolean, noOwnerKey: boolean): string => closed && !severalSignatures && !noOwnerKey ? KEY_CHANGE_UNDECIDED_CLOSED : `Run irontrellis witness sync again. If a witness keeps answering without a decision on this key change, ask its operator why${severalSignatures ? `. ${KEY_CHANGE_SIGNATURES}` : noOwnerKey ? `. ${KEY_CHANGE_NO_OWNER_KEY}`
  : ", or run irontrellis owner rotate-key --emergency: it records the prepared change here without that witness, which accepts statements by the retired key until it records the change too."}`;
/**
 * What an owner can do about a revocation that cannot wait until the witnesses answer for an unfinished key change. `closed`: the history asks them
 * before every read (requireOnOpen, the default of init --witness); then no owner command works without them, --emergency included (docs/reference/witness-operations.md §6.4).
 */
const KEY_CHANGE_WAIT = {
  open: "If it can't wait for them (a revocation), run irontrellis owner rotate-key --emergency first: it records the prepared key change here without their answer. Then run the command again. Until a revocation has gone through, stop the programs that act for the agent.",
  closed: "This history takes no owner command without its witnesses, revocations included. If a revocation can't wait for them, stop the programs that act for the agent.",
};
/** A witness gave evidence of a split view while it answered a key change that was sent to it. */
const splitViewDuring = (c: Readonly<Record<string, unknown>>): boolean => Array.isArray(c.unknown) && c.unknown.some((w) => recordOf(w).code === "WITNESS_SPLIT_VIEW");
/** A cut-off key change is bound to its files; the history here is another file than the one its pending record names. Nothing tells why. */
export const OTHER_FILE_SENTENCE = "The history file identity differs from the pending record.";
export const OTHER_FILE_STEP = "Keep all files. Use the original folder on its original disk. If its identity still differs, stay stopped and ask for help.";
/** ROTATION_BATCH_INCOMPLETE also answers for a quarantine and an unfinished batch. Only Core's sentence tells this case apart; any other text gets their step. */
export const isOtherFile = (reason: unknown, engineMessage: string | undefined): boolean =>
  reason === "ROTATION_BATCH_INCOMPLETE" && engineMessage?.includes("does not match the file in the sealed publication") === true;
/** The next step of a refusal about an interrupted key change, or undefined for any other. `headRefused`: witnesses that hold it and are left out of the count. */
export function keyChangeStep(context: unknown, engineMessage?: string): string | undefined {
  const c = recordOf(context), file = newKeyFileOf(c);
  if (isOtherFile(c.reason, engineMessage)) return OTHER_FILE_STEP;
  if (c.reason === "ROTATION_BATCH_INCOMPLETE") return "Keep the history and side files. Inspect with irontrellis inspect rotation-batch --history <file>.";
  if (c.reason === "ROTATION_OUTCOME_UNKNOWN" && splitViewDuring(c)) return "Find out why the witness showed two versions of its log before you do anything else (irontrellis witness status). The prepared key change is kept. Do not start another rotation.";
  if (c.reason === "ROTATION_OUTCOME_UNKNOWN") return "Run irontrellis witness sync when the witnesses answer. Check the result before doing anything else. Do not start another rotation.";
  if (c.reason === "ROTATION_ABORTED") return "Check the reason with each operator, including any proxy or sign-in gate. If the history is locked, follow known issue 171. Otherwise resolve the cause before retrying.";
  if (c.reason === "ROTATION_RECORD_UNKNOWN") return "Keep the record and the new key files. Update every IronTrellis package that uses this history to the release that wrote the record, then run irontrellis witness sync. If the record is damaged, put a trusted copy of it back, or follow \"A key change that can't be finished\" in docs/reference/operator-keys.md.";
  if (c.reason !== "ROTATION_PENDING" && file === undefined) return undefined;
  if (file?.gone === true && c.reason === "ROTATION_PENDING") return `Put ${JSON.stringify(file.path)} back if you have a trusted copy, then run irontrellis witness sync. Without a copy, run irontrellis witness sync when every witness answers: it drops this key change, and the key in force stays. If a witness never answers again, follow "A key change that can't be finished" in docs/reference/operator-keys.md.`;
  if (Array.isArray(c.undecided)) return undecidedKeyChangeStep(c.requireOnOpen === true, c.signaturesNeeded !== undefined, c.noOwnerKey === true);
  if (c.earlierKeyChange === true && file === undefined) return "Run irontrellis witness sync when the witnesses answer: it tries to settle that key change. Run irontrellis owner rotate-key again only for one more new key.";
  if (file?.gone === false) return `Put ${JSON.stringify(file.path)} right (${KEY_FILE_RIGHT}), then run irontrellis witness sync.${c.reason === "ROTATION_PENDING" && !rotationHeldByWitness(c) ? " If it is beyond repair, move it to a private folder and keep it there, then run irontrellis witness sync when every witness answers: it drops this key change, and the key in force stays." : ""}`;
  if (file?.gone === true) return `Put ${JSON.stringify(file.path)} back if you have a trusted copy, then run irontrellis witness sync. Without a copy, the history can go on only without that witness. That gives up its protection, so it is a decision of its own. If several witnesses hold the change, name them all in this one command: irontrellis witness remove${typeof c.witness === "string" ? ` ${c.witness}` : " <url>"} --accept-loss --reason <text>.`;
  // The witness answered; the files of the key change here could not be used. No later answer changes that.
  if (c.reason === "ROTATION_PENDING" && Array.isArray(c.errors) && c.errors.some((e) => recordOf(e).code === "READ_UNAVAILABLE"))
    return "The files of the prepared key change could not be used. Keep all files. Use the original folder on its original disk. If it is still refused, stay stopped and ask for help.";
  return Array.isArray(c.headRefused)
    ? "Run irontrellis witness status. The \"remembered\" line identifies the earlier refusal. Run irontrellis witness sync when enough witnesses can answer, including one that holds the change and can count."
    : c.reason === "ROTATION_PENDING" && c.errors === undefined
      ? `Run irontrellis witness sync while the witnesses can be reached, then run the command again. ${c.requireOnOpen === true ? KEY_CHANGE_WAIT.closed : c.signaturesNeeded !== undefined ? KEY_CHANGE_SIGNATURES : c.noOwnerKey === true ? KEY_CHANGE_NO_OWNER_KEY : KEY_CHANGE_WAIT.open}`
      : "Run irontrellis witness sync while the witnesses can be reached, then run the command again.";
}
const RECOVERY_WITNESS_REASONS: ReadonlySet<unknown> = new Set(["RECOVERY_SUPERSEDE_GAP", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES"]);
/** W2-2: the witnesses that stop a recovery with no current owner key, each with its state, from the closed detail (evidence, lacking). */
function recoveryWitnesses(c: Readonly<Record<string, unknown>>): string | undefined {
  const rows = (value: unknown): Readonly<Record<string, unknown>>[] => (Array.isArray(value) ? value.map(recordOf).filter((w) => typeof w.url === "string") : []);
  const found = [...rows(c.evidence).filter((w) => w.status !== "HELD").map((w) => `${String(w.url)} ${w.status === "BEHIND" ? `was last seen at position ${String(w.position)}, before this copy's last event` : "has given no checked answer that it holds this copy's last event"}`),
    ...rows(c.lacking).map((w) => `${String(w.url)} did not confirm that it takes a recovery (it cannot be reached, or it is an older release)`)];
  return found.length === 0 ? undefined : found.join("; ");
}
/** Its next step: the way that also works while a witness is away or behind. */
export const recoveryWitnessStep = (context: unknown): string | undefined => !RECOVERY_WITNESS_REASONS.has(recordOf(context).reason) ? undefined
  : "If another owner still holds a key in force, that owner starts the recovery from an own up-to-date copy: irontrellis owner recover --reveal-elsewhere <key id>=<your next public key> --cosign-dir <directory> with the other options as here, and --emergency only while a witness is away. You sign the request there: irontrellis cosign <request> --key <next-key file> --trusted-history <your copy>. Afterwards that owner runs irontrellis witness sync. If nobody holds a key in force, see docs/OPERATOR.md 4.3.";
/** W2-5: a head statement that only a retired owner key can sign (KEY_UNAVAILABLE, or that as the cause after a recorded write). The detail holds its facts. */
const retiredKeyOf = (context: unknown): Readonly<Record<string, unknown>> | undefined => {
  const c = recordOf(context), at = c.retiredKey === true ? c : recordOf(recordOf(c.cause).detail);
  return at.retiredKey === true && typeof at.url === "string" ? at : undefined;
};
const RETIRED_FILE = "<history>.owner-key.<key id>.retired.json";
/** Its next step: the retired key file, or the history without the witness that is behind. */
export function retiredKeyStep(context: unknown): string | undefined {
  const at = retiredKeyOf(context);
  if (at === undefined) return undefined;
  if (Array.isArray(at.positions)) return `Put ${RETIRED_FILE} back beside the history, then run the command again. If that file is gone for good, no new witness can be added to this history.`;
  return `Put ${RETIRED_FILE} back beside the history, then run irontrellis witness sync. If that file is gone for good, remove the witness that is behind: irontrellis witness remove ${String(at.url)} (with --accept-loss --reason <text> only if that is refused with ROLLBACK_DETECTED). That witness then no longer vouches for this history, and no new witness can be added without the retired key.`;
}
/** The next step when witness remove --accept-loss is refused: another witness is ahead too (`named`: the witnesses the command named), or no loss was shown. */
export function acceptLossStep(context: unknown, named?: string): string | undefined {
  const c = recordOf(context);
  if (named !== undefined && typeof c.witness === "string") return `This witness holds a head that this copy lacks, too. If no copy holds it, name every such witness in one command: irontrellis witness remove ${named} ${c.witness} --accept-loss --reason <text>.`;
  if (c.reason !== "NO_LOSS") return undefined;
  return c.cause === "NO_ANSWER" ? "Run the command again when the witness answers (irontrellis witness status shows its last error)." : c.cause === "NOTHING_LOST" ? "To remove the witness, run the command without --accept-loss and --reason. If that is refused too, see docs/reference/witness-operations.md 7.4." : undefined;
}
/** WITNESS_UNAVAILABLE {UNREACHABLE} whose detail lists no error although fewer witnesses count than the policy needs. */
export const answeredButNotCounted = (context: unknown): boolean => {
  const c = recordOf(context);
  return c.reason === "UNREACHABLE" && Array.isArray(c.errors) && c.errors.length === 0 && typeof c.consulted === "number" && typeof c.required === "number" && c.consulted < c.required;
};
/** W7-1: a next-key file or next-key reference lies in the owner key's place (the loader's own detail): it is never used as the owner key file. */
export function nextKeyInPlace(context: unknown): Readonly<{ what: string; step: string }> | undefined {
  const c = recordOf(context), path = c.path;
  if (typeof path !== "string" || !path.endsWith(".owner-key.json") || (c.version !== OWNER_NEXT_KEY_VERSION && c.version !== OWNER_NEXT_KEY_REF_VERSION)) return undefined;
  const reference = c.version === OWNER_NEXT_KEY_REF_VERSION, history = JSON.stringify(path.slice(0, -".owner-key.json".length));
  return { what: `a next-key ${reference ? "reference" : "file"}, not an owner key file`,
    step: `Move ${JSON.stringify(basename(path))} (its full path: path) aside and keep it, offline. If its key is the owner key in force now, ${reference
      ? `write the reference again at that path without --next (irontrellis signer ref, with --key-id <the id irontrellis owner status names>).`
      : `run irontrellis --history ${history} signer to-ssh --from <the file you moved> --out <new file>: it prints the commands that put this key to use.`} Otherwise put a copy of the owner key file itself back there.` };
}

/** Its next step: the generic one (bring the witness back, run witness sync) does not fit a witness that answers. */
export const HEAD_REFUSAL_STEP = "Run irontrellis witness status: its line \"remembered\" names the witness and the head statement it refused. Then see the known issue on a remembered head refusal for the way out.";
/** The Windows profile rule for key references (Core custody/profile.ts), as signer ref, signer to-ssh and the refusal say it. */
export const REFERENCE_PLACE_RULE = "On Windows a key reference, and every file it names, is used only from inside your own profile folder, with no link or junction on the path.";
const HISTORY_FILES = "the history with every file beside it whose name begins with the history's name";
/** The refusal under that rule (reason OUTSIDE_PROFILE). `field`: a file that the reference names broke it; only its kind is said (MR-493). */
function outsideProfileCause(path: string, field: unknown): Readonly<{ path: string; what: string; nextStep: string }> {
  const ifNotYours = "If you did not put the reference there, find out who did.";
  if (field !== undefined) {
    const kind = field === "tokenFile" ? "token file" : field === "caFile" ? "CA file" : "file";
    return { path, what: `${REFERENCE_PLACE_RULE} The ${kind} that this reference names breaks this rule, so the reference was not used.`, nextStep: `Put the ${kind} inside your profile folder, move this reference aside and write it again with the new path (irontrellis signer ref). ${ifNotYours}` };
  }
  return { path, what: `${REFERENCE_PLACE_RULE} This file was not used.`,
    nextStep: `If the reference lies beside its history: stop everything that uses the history, move ${HISTORY_FILES} into your profile folder, and use the new path everywhere; or put the owner key file itself back in the reference's place. Any other reference: write it again inside your profile folder (irontrellis signer ref). ${ifNotYours}` };
}
/** The step signer to-ssh prints on Windows before the owner moves the key: `place` is where its reference line writes (quoted). */
export const referencePlaceStep = (place: string): string =>
  `${REFERENCE_PLACE_RULE} If ${place} is elsewhere, stop here and destroy this export. Move the key file into your profile folder. If this place is beside a history, move ${HISTORY_FILES} there too. Then run this command again with the new path.`;
/** KEY_UNAVAILABLE for a key file on this computer: what is wrong with it and the step for it, from the loader's detail (Core signer.ts). */
export function keyFileCause(context: unknown): Readonly<{ path: string; what: string; nextStep: string }> | undefined {
  const c = recordOf(context);
  if (typeof c.path === "string" && c.reason === "OUTSIDE_PROFILE") return outsideProfileCause(c.path, c.field);
  if (typeof c.path !== "string" || c.reason !== undefined || c.signer !== undefined || c.nextKeyDigests !== undefined) return undefined;
  const path = c.path, file = `${JSON.stringify(basename(path))} (its full path: path)`, again = "then run the command again.";
  if (typeof c.mode === "number") return { path, what: `Other accounts can read or change the key file (mode 0${c.mode.toString(8)}), so it is not used.`, nextStep: `Run chmod 600 on ${file}, ${again}` };
  if (typeof c.version === "string") return { path, what: "The file in the place of the owner key file is a next-key file.", nextStep: `Move ${file} aside and keep it, put the owner key file there, ${again}` };
  if (c.cause === "ENOENT" || c.cause === "ENOTDIR") return { path, what: "The key file is missing.", nextStep: `Put the key file back at ${file} from your protected copy, ${again}` };
  if (c.cause === "EACCES" || c.cause === "EPERM") return { path, what: "This account may not read the key file.", nextStep: `Use the account that owns ${file}, ${again}` };
  return c.cause !== undefined ? undefined : { path, what: "The key file is damaged, or it is not a key file of this kind.", nextStep: `Move ${file} aside and keep it, put your protected copy of the key file there, ${again}` };
}
/** The two positions of a co-signed operation that lost its place (Core's detail of HISTORY_CONFLICT), or undefined. */
const movedFrom = (c: Readonly<Record<string, unknown>>): readonly [number, number] | undefined => {
  const from = recordOf(c.prepared).position, to = recordOf(c.head).position;
  return typeof from === "number" && typeof to === "number" ? [from, to] : undefined;
};
/** Its next step: a signature is never moved to a new head, so running the command again among busy writers can fail again. */
export const cosignMovedStep = (context: unknown): string | undefined => movedFrom(recordOf(context)) === undefined ? undefined
  : "Pause the agent and all writers to this history, check the current state, then prepare again and collect fresh signatures.";
/** A recorded time as a date; one past the last date JavaScript can write, as milliseconds. */
export const dateOf = (ms: number): string => ms <= 8.64e15 ? new Date(ms).toISOString() : `${ms} ms`;
/** Sentences that depend on what the engine found (`context` is the error's machine-readable `detail`). */
function specific(code: string, message: string | undefined, context: unknown): string | undefined {
  const c = recordOf(context);
  const engine = engineText(code, message);
  switch (code) {
    case "READ_UNAVAILABLE":
      return c.reason === "ROTATION_PRIOR_USE_UNKNOWN" ? engine : undefined;
    // The anchor target's reason (a Rekor v1 endpoint, a public log, a host not allowed) is what the user needs to act on.
    case "ANCHOR_LOG_REJECTED":
      if (c.externalOutcome === "not-delivered" || c.recoveryAdvice) return engine;
      return engine === undefined ? undefined : `The anchor target refused the head attestation: ${engine}. Nothing was recorded.`;
    case "ANCHOR_RECEIPT_INVALID":
      return engine === undefined ? undefined : `${engine}. Nothing was recorded in the history (the entry may still be in the log).`;
    case "INVALID_INPUT":
      if (c.reason === "POLICY_RESET") return "The owner keys in force have an owner approval policy, and this rotation would return it to the default (any one owner key signs). Nothing was written. Pass --owner-policy <file> with the policy the new keys should have (restate the current one to keep it), or --reset-policy to return to the default; irontrellis owner status shows the policy in force.";
      return engine === undefined ? undefined : `An argument is not valid: ${engine}.`;
    case "WRITE_UNCONFIRMED":
      return c.creationCut === true ? "The creation of this history did not finish. No agent and no permission is in it." : undefined;
    case "INVALID_HISTORY":
      if (c.creationOnly === true) return CREATION_ONLY;
      return engine === undefined ? undefined : `The history file is damaged, out of order or fails a signature or hash check: ${engine}.`;
    case "TRANSITION_REJECTED":
      // A-172.2: the human-attestation writer pre-checks (A-109.1, A-119.4).
      if (c.reason === "ATTESTATION_EXPIRY") return `Under the human-attestation policy this write would pass an attestation's expiry (${String(c.expiresAt)}); a session may not move history time past it, so only the owner can. Nothing was written.`;
      if (c.reason === "ATTESTATION_HORIZON") return `Under the human-attestation policy this control event, with one human signer, would move history time past the attestation horizon (${String(c.horizon)}); it needs a second human signer or the head's time. Nothing was written.`;
      return engine === undefined ? undefined : `The history's rules refuse this event in the current state (${engine}); nothing was written.`;
    case "ROLLBACK_DETECTED": {
      const found = rollbackFinding(c);
      return found === undefined ? undefined : `${found.what} ${found.remedy}`;
    }
    case "WITNESS_UNAVAILABLE":
      if (c.reason === "MAX_UNWITNESSED") {
        return `${typeof c.unwitnessed === "number" ? c.unwitnessed : "Too many"} events are not yet held by the remote witnesses (the policy allows ${String(c.maxUnwitnessedEvents)}), so writes are refused until they accept a statement for the current head; reads continue. Bring the witnesses back, then run irontrellis witness sync.`;
      }
      if (c.reason === "NOT_CHECKED") return "This history's witness policy requires a remote witness check before it is read (requireOnOpen), and the check could not be completed.";
      if (c.reason === "INVALID_ANSWER") {
        return `${engine ?? "A remote witness gave an answer that does not verify."} Nothing was written. An answer that does not verify (a missing or wrong signed latest note, a tampered receipt) may be an older genuine answer replayed to hide a rollback: check the network path to the witness (use https), then run the command again.`;
      }
      if (c.reason === "REGISTRATION_DENIED") {
        return `${engine ?? "A remote witness denies a registration it signed."} Owner writes and checks are refused until the witness knows the history again: ask its operator whether its data directory was restored or lost, and check the network path to it.`;
      }
      if (rotationHeldByWitness(c)) {
        return `A witness holds the prepared owner key change. This history has yet to record it. ${Array.isArray(c.headRefused)
          ? "At least one witness holding the change refused an earlier head statement. Its answer cannot count until it accepts one."
          : "Too few witness answers counted to finish the check."}`;
      }
      if (c.reason === "ROTATION_PENDING") {
        const file = newKeyFileOf(c);
        return `An owner key change was prepared here and is not finished: a bound witness may have recorded it already, so nothing else is written to the history until the witnesses have answered for it.${file?.gone === false ? ` ${NEW_KEY_FILE_UNUSABLE}.` : ""}${Array.isArray(c.undecided) ? " A witness answered questions and gave no decision on this key change." : ""}`;
      }
      // The address and the code only (one of Core's closed set of decisions): the witness's or a proxy's own text is under --json, context.refused.
      if (c.reason === "ROTATION_ABORTED") return `Every bound witness address returned a refusal${Array.isArray(c.refused) && c.refused.length > 0 ? ` (${c.refused.map((r) => `${String(recordOf(r).url)}: ${String(recordOf(r).code)}`).join("; ")})` : ""}. The owner key change was dropped: the history and the owner key are as they were.`;
      if (c.reason === "ROTATION_OUTCOME_UNKNOWN") {
        return "The owner key change was prepared and sent, but no bound witness confirmed it, and at least one may still record it: its outcome is unknown. The history and the owner key in force are as they were; the prepared key change and its new key files are kept." +
          (splitViewDuring(c) ? " A witness also showed two versions of its log that it cannot prove consistent (WITNESS_SPLIT_VIEW)." : "");
      }
      // Every witness answered (no error is listed) and still too few count: a witness with a remembered head refusal is left
      // out of the count until it accepts a head statement (docs/WITNESS.md §6). "Could not be reached" would be false here.
      // W2-2: witness add of a bound key at a new address (a move) while a witness did not answer (witness-commands.ts).
      if (typeof c.movedFrom === "string") return `This key is still bound at ${c.movedFrom}. The required witness check failed. Check which witnesses did not answer. Restore the necessary access before retrying the move. (The history is confirmed with its bound witnesses before a new address is bound, so a witness can be moved only while its old address still answers, or its port is forwarded to the new one.)`;
      if (answeredButNotCounted(c)) return `The remote witnesses answered, but too few of them count (${String(c.consulted)} of the ${String(c.required)} the policy needs): a witness that refused an earlier head statement is left out until it accepts one.`;
      return engine === undefined ? undefined : `A remote witness could not be reached or does not hold the latest head yet: ${engine}.`;
    case "WITNESS_REJECTED":
      return engine === undefined ? undefined : `${engine}${/nothing was written|was not created/.test(engine) ? "" : "; nothing was recorded for it"}.`;
    case "ANCHOR_LOG_UNREADABLE": {
      const log = typeof c.anchorLogPath === "string" ? ` ${c.anchorLogPath}` : "";
      return `The anchor log exists but cannot be read, so a rollback cannot be ruled out${engine === undefined ? "" : ` (${engine})`}. Repair or restore the log (or archive it deliberately), then run the command again.`;
    }
    case "WITNESS_UNREADABLE": {
      if (c.reason === "WITNESS_POLICY_UNREADABLE") {
        return `${engine ?? "The out-of-band witness policy file cannot be used"}. Fix the file (or the IRONTRELLIS_WITNESS_POLICY variable), then run the command again.`;
      }
      if (c.reason === "WITNESS_STATE_UNREADABLE") {
        return `The witness state file cannot be used to rule out a rollback. Stop writers, keep it untouched and make a private copy of it. Check the reported path, access and failure code. Ask for help before you replace or move it: it can hold alarms, queued statements and credentials that nothing else has (docs/OPERATOR.md, "Ask for help after a refusal").`;
      }
      return engine === undefined ? undefined : `${engine}.`;
    }
    case "REPIN_REFUSED": {
      const found = rollbackFinding(c);
      if (found === undefined) return undefined;
      if (c.creationOnly === true) return `${found.what} ${found.remedy}`;
      if (c.reason === "ANCHOR_LOG_UNREADABLE") return `${found.what} repin attests nothing it cannot check: ${found.remedy}`;
      return `${found.what} repin did not attest this head, because that would vouch for a file that may have been cut back or replaced. Check the file against your latest copy; to pin it as it is, run repin --accept-rollback.`;
    }
    case "CLOCK_INVALID":
    case "CLOCK_AHEAD_OF_READER":
      if (typeof c.headTime !== "number" || typeof c.now !== "number") return undefined;
      return `The last event of this history is dated ${dateOf(c.headTime)}, but this computer's clock says ${dateOf(c.now)}. Nothing was written.`;
    case "HISTORY_CONFLICT":
    case "STORE_BUSY": {
      const moved = code === "HISTORY_CONFLICT" ? movedFrom(c) : undefined;
      if (moved !== undefined) return `The history moved from position ${moved[0]} to ${moved[1]} after this operation was prepared for signing.${c.stop === true ? " This submission did not record the stop." : ""} Nothing was written, and the signatures already given can't be used for another position.`;
      if (typeof c.lockPath !== "string") return undefined;
      const holder = recordOf(c.holder);
      const who = typeof holder.pid === "number" ? ` (pid ${holder.pid}${typeof holder.hostname === "string" ? ` on ${holder.hostname}` : ""})` : "";
      const waited = typeof c.gaveUpAfterSeconds === "number" ? `the command gave up after ${c.gaveUpAfterSeconds} seconds` : code === "HISTORY_CONFLICT" ? "the command did not try again" : "the command waited for it";
      return `${who === "" ? "The history's writer lock could not be acquired" : `Another process holds the history's writer lock${who}`}; ${waited}, and nothing was written. Check the recorded host and process, and run the command again when that writer has finished. If the lock stays, leave it in place and follow "Stale writer lock" in docs/OPERATOR.md, "Incident playbook".`;
    }
    case "CONTROL_AUTHORIZATION_INVALID":
      return ["REBIND_COSIGNERS_REQUIRED", "COMMITMENT_COSIGNERS_REQUIRED", "ROTATION_COSIGNERS_REQUIRED", "DISPOSITION_SIGNATURE_REQUIRED", "WITNESS_COSIGNERS_REQUIRED", "WITNESS_DISCLOSURE_APPROVAL_REQUIRED", "NEEDS_COSIGNERS", "ANCHOR_SIGNATURES_REQUIRED", "ANCHOR_SIGNER_INELIGIBLE", "UPGRADE_COSIGNERS_REQUIRED"].includes(String(c.reason)) ? engine : undefined;
    case "SIGNER_FAILED":
      // A key held by a signer (ssh-agent, command): the engine's message says what the signer did and whether anything was written.
      return typeof c.signer === "string" || typeof c.reason === "string" ? engine : undefined;
    case "KEY_UNAVAILABLE":
      if (typeof c.signer === "string" || c.reason === "PUBLIC_KEY_ONLY" || c.reason === "REFERENCE_INVALID" || c.reason === "UNKNOWN_SIGNER") return engine;
      // Pre-rotation: the owner keys in force committed to a next key, and the rotation needs that key.
      if (Array.isArray(c.nextKeyDigests)) {
        if (typeof c.digest === "string") return `${engine ?? "The key given is not the committed next key"}. Nothing was written. Pass the next-key file that init, owner commit-next-key or the last rotation wrote (irontrellis owner status shows the committed digest).`;
        return `This history's owner keys committed to a next key (pre-rotation), and only that key can replace them${typeof c.nextKeyFile === "string" ? "; it is not at the next-key file's path" : ""}. Bring the next-key file back from offline storage and run irontrellis owner rotate-key --next-key <file>. The current owner key alone cannot rotate; nothing was written.`;
      }
      return keyFileCause(c)?.what ?? (engine !== undefined && typeof c.nextKeyFile === "string" ? `${engine}. Nothing was written.` : undefined);
    case "KEY_EXISTS":
      if (c.reason === "REUSE_MISMATCH") return `${engine ?? "The existing owner key file is not a reference to the same key in the same signer"}. Nothing was written: with --reuse-existing-key and a signer, only a reference to that key in that signer is adopted.`;
      if (typeof c.keyPath === "string" && c.keyPath.endsWith(".owner-next-key.json") && /reuseExistingKey/.test(message ?? "")) {
        return "The requested key path is occupied: a next-key file is already there, perhaps of another history or of an earlier or interrupted run. It is not adopted silently. Leave it in place and check which history or pending operation uses it. Only for a key you made for this new history: pass --reuse-existing-key to commit the new history to it.";
      }
      if (typeof c.keyPath === "string" && /(\.pending\.json|\.owner-next-key\.json)$/.test(c.keyPath)) return `${engine ?? "A key file is in the way"}. Nothing was written.`;
      return undefined;
    case "MIGRATION_UNSUPPORTED":
      if (c.reason === "SOURCE_UNPINNED") {
        return "The legacy source has no pinned head, so an edit or truncation of it cannot be ruled out, and migration would sign whatever it holds under the new owner key. Continuity-written histories never have a pin: check the source against a copy you trust, then pass --accept-unpinned-source.";
      }
      if (c.reason === "SOURCE_PIN_MISMATCH") {
        return `The legacy source does not match its pinned head (${String(c.pinnedHeadStatus)}); migration would sign an edited or truncated file under the new owner key. Restore the source, or pass --accept-unpinned-source to migrate it as it is.`;
      }
      return engine === undefined ? undefined : `This history cannot be re-recorded under format 2 as it is: ${engine}.`;
    default:
      return undefined;
  }
}

/**
 * f22 MR-190 (the Coordinator's ruling 2026-11-29T18:20:32Z): per-reason sentences for engine refusals, built from the
 * error's closed detail fields only (Core's own message never leaves). Each carries the remedy Core's message carried:
 * --cosign-dir, --emergency, --reuse-existing-key, the Rekor reasons, rejected positions, the store's reasons. `command` is
 * the command the operator ran. Undefined: no per-reason sentence (the table row applies).
 */
const DISPOSITION_LINE: Readonly<Record<string, string>> = Object.freeze({
  INCOMPLETE_RECORD: "the history file has an incomplete record (its last line is cut off)",
  RECORD_INTEGRITY: "record integrity check failed",
});
/** MR-346: the line refusal template (Core's finding and next step) for a closed INVALID_HISTORY reason, or undefined. */
export const lineTemplate = (reason: unknown): Readonly<{ finding: string; nextStep: string }> | undefined =>
  typeof reason === "string" && Object.hasOwn(LINE_REFUSAL_TEMPLATES, reason) ? (LINE_REFUSAL_TEMPLATES as Readonly<Record<string, Readonly<{ finding: string; nextStep: string }>>>)[reason] : undefined;
const ANCHOR_RECEIPT_REASONS: Readonly<Record<string, string>> = Object.freeze({
  ATTEMPT_ID_INVALID: "The anchor attempt identifier is not valid.", ARCHIVE_CHECKS_FAILED: "The archived entry failed its log or inclusion checks.",
  SUBMISSION_MISMATCH: "The archived log entry differs from the exact signed submission.", CONSISTENCY_PROOF_REQUIRED: "The archive needs a verified consistency proof from the original prior checkpoint.",
  PREFIX_SEAL_INVALID: "The original anchor prefix or its owner's attempt seal does not verify.", RESPONSE_UNVERIFIED: "The retained response does not verify for the authorized attempt and pinned Rekor key.",
  RECEIPT_SEAL_INVALID: "The retained receipt seal does not verify.", DISPATCH_SEAL_INVALID: "The original dispatch seal does not verify.",
  EVIDENCE_MISMATCH: "The archived evidence differs from the authorized recovery.", INTENT_MISMATCH: "The anchor intent differs from the one in the disposition journal.",
  RETENTION_UNAUTHORIZED: "The owner could not authorize receipt retention.", RECEIPT_TOO_LARGE: "The anchor receipt exceeds the retention limit.",
  ATTEMPT_ABANDONED: "This anchor attempt was abandoned by the operator.", DISPATCH_REQUIRED: "A unique original signed dispatch is required to import a log entry.",
  ARCHIVE_SHAPE_INVALID: "The archive requires an entry and optional consistencyProof.", OTHER_HISTORY: "The archived attempt belongs to another history or journal.",
  ARCHIVE_DISAGREES: "The supplied archive and retained receipt disagree.", OTHER_ATTEMPT: "The receipt belongs to another attempt, history file or disposition journal.",
});
const str = (v: unknown): string | undefined => (typeof v === "string" && v.length > 0 && v.length <= 300 ? v : undefined);
const int = (v: unknown): number | undefined => (typeof v === "number" && Number.isSafeInteger(v) ? v : undefined);
const tok = (v: unknown): string | undefined => (typeof v === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(v) ? v : undefined);
const list = (v: unknown): string | undefined => (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string") ? (v as string[]).join(", ") : undefined);
/** The system's own reason under a refusal: no room left on the disk, or none left for this account. */
export const isDiskFull = (context: unknown): boolean => { const { cause } = recordOf(context); return cause === "ENOSPC" || cause === "EDQUOT"; };
const COSIGN_DIR = "--cosign-dir <private-directory>";
export function reasonSentence(code: string, context: unknown, command?: string): string | undefined {
  const c = recordOf(context), reason = tok(c.reason);
  switch (code) {
    case "CONTROL_AUTHORIZATION_INVALID": {
      const required = int(c.required), present = int(c.present);
      switch (reason) {
        case "ROTATION_COSIGNERS_REQUIRED": return `This owner rotation requires co-signers. Supply ${COSIGN_DIR}, or configure an operation-aware SDK authorizer.`;
        case "COMMITMENT_COSIGNERS_REQUIRED": return `This next-key commitment needs another owner signature. Pass ${COSIGN_DIR}, or configure an operation-aware SDK authorizer.`;
        case "REBIND_COSIGNERS_REQUIRED": return `This counterparty rebind requires another owner signature. Pass ${COSIGN_DIR} (in the SDK, configure an operation-aware authorizer).`;
        case "WITNESS_COSIGNERS_REQUIRED": return `The witness binding or its disposition needs additional owner signatures. Supply ${COSIGN_DIR}.`;
        case "WITNESS_DISCLOSURE_APPROVAL_REQUIRED": return `Both witness binding and its disposition need sufficient owner approval before disclosure. Add ${COSIGN_DIR} to the original irontrellis witness add command.`;
        case "NEEDS_COSIGNERS": return `This needs ${required ?? "more"} counting signatures${present === undefined ? "" : ` (${present} made here)`}: pass ${COSIGN_DIR} to collect the others (in the SDK, prepare and commit the operation); nothing was written.`;
        case "DISPOSITION_SIGNATURE_REQUIRED":
          if (c.condition === "NO_RECOVERED_KEY_HERE") return `Owner recovery refused. No recovered owner key is available here to sign the disposition. Add ${COSIGN_DIR} to the original irontrellis owner recover command to collect proofs from revealed keys and approvals from eligible owners.`;
          if (c.condition === "NO_HUMAN_RECOVERED_KEY") return `Owner recovery refused. No locally held recovered key qualifies as HUMAN under the recovered policy at the disposition timestamp. Add ${COSIGN_DIR} to the original irontrellis owner recover command to collect approvals from eligible owners.`;
          if (c.scope === "recovery" || command === "owner recover") return `Owner recovery refused. The recovered owner policy needs ${required ?? "more"} signatures for the disposition. Add ${COSIGN_DIR} to the original irontrellis owner recover command to collect proofs from revealed keys and approvals from eligible owners. Otherwise, if enough current owners can approve an ordinary rotation, use owner rotate-key with its committed key and a compatible policy. See OPERATOR.md section 4.3.`;
          return `Override refused. The owner policy needs ${required ?? "more"} signatures for the disposition. Nothing was changed in the history. ${str(c.command) === undefined ? `Add ${COSIGN_DIR} to the original command` : `Run ${String(c.command)} ${COSIGN_DIR}`} with the same history and options, or use an operation-aware SDK authorizer.`;
        case "ANCHOR_SIGNATURES_REQUIRED": case "ANCHOR_SIGNER_INELIGIBLE": case "UPGRADE_COSIGNERS_REQUIRED":
          return `This needs more owner signatures than this host holds. Add ${COSIGN_DIR} to the original command to collect them.`;
        default:
          // As many signatures as needed, and still refused: more of the same kind would not help.
          if (required !== undefined && present !== undefined && present >= required) return `This control event has ${present} of ${required} owner signature(s), but they do not authorize it. A key of class AGENT never authorizes alone: an owner key of class HUMAN must sign too, each signer with another key and a valid signature.`;
          return required !== undefined ? `This control event needs ${required} owner signature(s) under the owner approval policy in force${present === undefined ? "" : ` (${present} present)`}; collect the co-signatures with ${COSIGN_DIR}.` : undefined;
      }
    }
    case "INVALID_INPUT":
      if (reason === "POLICY_EXCEEDS_CREDENTIALS" && int(c.value) !== undefined && int(c.credentials) !== undefined)
        return `The owner policy's ${str(c.field) ?? "threshold"} is ${int(c.value)}, which exceeds the ${int(c.credentials)} distinct owner credential(s) of the owner keys (A-91.2 rule 1); nothing was written.`;
      if (reason === "POLICY_NAMES_NO_OWNER_KEY" && str(c.keyId) !== undefined)
        return `The owner policy's ${str(c.field) ?? "labels"} names ${String(c.keyId)}, which will not be an owner key after this change. Pass an --owner-policy <file> without it. Nothing was written.`;
      if (reason === "INSECURE_HTTP") return "Plain http is refused for a remote witness that is not on loopback: every answer is signed, but anyone on the path could read the traffic and suppress or delay answers and statements. Use https, or pass --allow-insecure-http to accept that.";
      if (reason === "NO_LOSS" && c.cause === "NO_ANSWER") return "The witness gave no usable answer, and a loss can be accepted only on the witness's own answer that it holds a head this copy lacks.";
      if (reason === "NO_LOSS" && c.cause === "NOTHING_LOST") return "This copy holds the witness's latest head, so there is no loss to accept.";
      if (reason === "NOT_IN_FORCE" && str(c.keyId) !== undefined) return `Cannot keep ${String(c.keyId)}: it is not an owner key in force.`;
      if (reason === "ALREADY_IN_FORCE" && str(c.eventId) !== undefined) return `This recovery is already recorded (${String(c.eventId)}): ${String(c.keyId)} is the owner key in force.`;
      if (reason === "ALREADY_IN_FORCE") return "A key given with --next-key or --reveal-elsewhere is an owner key in force already: a recovery takes a committed next key (--keep-owner-key keeps a current one).";
      if (reason === "KEY_ID_USED") return "This history used the key id given with --reveal-elsewhere for another key, and an id is never used twice: give the key another id.";
      return undefined;
    case "INVALID_HISTORY": {
      const at = int(c.position);
      // MR-341 (P1), MR-346: a line rewritten by another tool (LINE_ENDING, DUPLICATE_KEY, NOT_CANONICAL) is not damaged
      // content: Core's finding, as the gateway gives it; the next step is the template's (error-output.ts lineNextStep).
      const template = reason === undefined ? undefined : lineTemplate(reason);
      if (template !== undefined) return `The history file is not as IronTrellis wrote it: ${at === undefined ? "" : `record ${at}: `}${template.finding}`;
      const line = reason === undefined ? undefined : DISPOSITION_LINE[reason];
      if (line === undefined) return undefined;
      return `The history file is damaged, out of order or fails a signature or hash check: ${at === undefined || reason === "INCOMPLETE_RECORD" ? "" : `record ${at}: `}${line}.`;
    }
    case "READ_UNAVAILABLE":
      if (reason === "ROTATION_PRIOR_USE_UNKNOWN") return "Reopening is refused because the partial rotation may already have been used. Matching bytes and a valid seal cannot show when readers lost access. Keep this history, its pending record and quarantine marker together. Restore a known-good complete backup to a separate location and verify it against your trusted head before use.";
      if (reason === "ROTATION_BATCH_INCOMPLETE") return "This history cannot be used for writes.";
      if (reason === "ROTATION_RECORD_UNKNOWN") return "The record of an owner key change beside the history cannot be read by this release: it is damaged, or a later release wrote it. A witness may hold that change. Nothing was written, and the record and the new key files are kept.";
      if (tok(c.cause) === "ENOTREGULAR") return "The history file is not a regular file (a FIFO, a device or a directory), so it is not read.";
      if (isDiskFull(c)) return `${c.cause === "EDQUOT" ? "This account has used up its share of the disk that holds the history" : "The disk that holds the history is full"} (${String(c.cause)}).`;
      return undefined;
    case "TRANSITION_REJECTED":
      if (reason === "RECOVERY_NOT_ENABLED") return "Recovery with a next key was not set up in this history beforehand, so a next key cannot replace its owner key.";
      if (reason === "DAMAGE_NOT_CONFIRMED") return `Could not confirm an unfinished key change or damaged content: reading the history stopped with ${str(c.cause) ?? "an unknown cause"}. A newer release, another computer or a second try may read it, so it was not quarantined. Nothing was changed.`;
      if (reason === "NO_KEY_CHANGE_SUSPECTED") return "Nothing suggests an unfinished key change, and the content of the history verifies. It was not quarantined, because no irontrellis command opens a quarantined history again. Nothing was changed.";
      if (RECOVERY_WITNESS_REASONS.has(reason) && recoveryWitnesses(c) !== undefined) return `With no owner key in force here, a recovery needs every remote witness to hold this copy's last event and to answer: ${recoveryWitnesses(c)}.`;
      if (reason === "COMMITMENT_EXISTS") return "The owner keys in force already have a next-key commitment; it cannot be replaced: only a rotation to the committed key (irontrellis owner rotate-key) starts a new one. Nothing was written.";
      // A refused grant, delegation, prohibition or revocation whose cause the history shows (commands.ts authorityCause).
      if (int(c.position) !== undefined) {
        const cause = reason === "NAME_ALREADY_USED" ? "a permission or prohibition of this name was already recorded, and a name is never used twice, also after a withdrawal"
          : reason === "ALREADY_WITHDRAWN" ? "it was already withdrawn, and stays withdrawn"
            : reason === "PERMISSION_UNKNOWN" ? `this history has no ${c.option === "parent" ? "permission of the name given with --parent" : "permission or prohibition of the name given"}`
              : reason === "AGENT_UNKNOWN" && str(c.option) !== undefined ? `this history has no agent of the name given with --${String(c.option)}`
                : reason === "ALREADY_RECORDED" && str(c.kind) !== undefined ? `the history already has ${String(c.kind)}${/epoch/.test(String(c.kind)) ? "" : " of this name"}` : undefined;
        if (cause !== undefined) return `The history's rules refuse this event in the current state (event at position ${int(c.position)} rejected: ${cause}); nothing was written.`;
      }
      if (reason === undefined && int(c.position) !== undefined && tok(c.code) !== undefined) return `The history's rules refuse this event in the current state (event at position ${int(c.position)} rejected: ${tok(c.code)}); nothing was written.`;
      return undefined;
    case "WRITTEN_UNATTESTED":
      return retiredKeyOf(c) === undefined ? undefined : `The event IS recorded in the history (do not retry it). The witness ${String(retiredKeyOf(c)!.url)} has not recorded an owner key change yet, and only the owner key that this change retired can sign it for that witness. The present owner key is not what is missing.`;
    case "KEY_UNAVAILABLE":
      if (nextKeyInPlace(c) !== undefined) return `The file in the owner key's place is ${nextKeyInPlace(c)!.what}, so control events cannot be signed.`;
      if (retiredKeyOf(c) !== undefined) return `The witness ${String(retiredKeyOf(c)!.url)} needs an owner key change signed by the owner key that this change retired, and the retired key file is not here. The present owner key is not what is missing.`;
      // MR-493: the key id and public key the reference names are not in the context: the sentence names neither.
      if (c.signer === "ssh-agent" && reason === "KEY_NOT_IN_AGENT") return `The ssh-agent does not hold the key the key reference names; add it (ssh-add <private key file>, or unlock it in 1Password / insert the card for gpg-agent) and try again: nothing was signed. On Linux and macOS, the OpenSSH agent forgets its keys at logout or restart. If the private key file is gone, make it again from the offline original: irontrellis signer to-ssh --from <the original> --out <new file>.`;
      return undefined;
    case "KEY_EXISTS":
      if (reason === "REUSE_MISMATCH") {
        const what = c.existing === "KEY_FILE" ? "a key file (not a reference)" : c.existing === "OTHER_KEY" ? "a reference to another key" : c.existing === "OTHER_SIGNER" ? "a reference to the same key in another signer" : c.existing === "UNREADABLE_REFERENCE" ? "an unreadable reference" : undefined;
        if (what !== undefined) return `The owner key file is ${what}, not a reference to the key --owner-key-ref names in the same signer. Leave it in place and check which key it is and who holds it before anything is changed; for the new reference, use a fresh private directory. Nothing was written.`;
      }
      if (reason === undefined && typeof c.keyPath === "string" && c.keyPath.endsWith(".owner-next-key.json") && (command === "init" || command === "migrate"))
        return "The requested key path is occupied: a next-key file is already there, perhaps of another history or of an earlier or interrupted run. It is not adopted silently. Leave it in place and check which history or pending operation uses it. Only for a key you made for this new history: pass --reuse-existing-key to commit the new history to it.";
      return undefined;
    case "MIGRATION_UNSUPPORTED":
      if (reason === "PLAN_MISMATCH") return `The migration plan was made with ${list(c.planOverrides) ?? "no override options"}; this run uses ${list(c.overrides) ?? "no override options"}. Re-run with exactly the plan's override options, or keep the plan and migrate to another target; nothing was written.`;
      return undefined;
    case "ANCHOR_RECEIPT_INVALID": {
      const what = reason === undefined ? undefined : ANCHOR_RECEIPT_REASONS[reason];
      return what === undefined ? undefined : `${what} Nothing was recorded in the history (the entry may still be in the log).`;
    }
    case "ANCHOR_LOG_REJECTED": {
      const host = str(c.host) ?? "The log";
      // f22 step 6 (MR-193): the reason row for an attempt whose connection was never made (anchor-disclosure.ts NOT_CONNECTED).
      if (reason === "NOT_CONNECTED") return "The connection to the Rekor log was never made: the submission was not delivered and the attempt is closed. Nothing was recorded.";
      if (reason === "REKOR_V1_API") return `${host} serves the Rekor v1 API, which this release does not write to; pass the URL of a Rekor v2 (rekor-tiles) log. Nothing was recorded.`;
      if (reason === "PUBLIC_LOG") return `${host} is a public Sigstore log: its entries are public and permanent; pass --allow-public-log to write there. Nothing was recorded.`;
      if (reason === "REMOTE_NOT_ALLOWED") return `${host} is not a loopback host; pass --allow-remote to write to a remote Rekor log. Nothing was recorded.`;
      if (reason === "NOT_HTTPS") return `A remote Rekor log (${host}) must be reached over https. Nothing was recorded.`;
      if (reason === "NOT_REKOR_V2") return `The anchor target does not serve the Rekor v2 write API (POST /api/v2/log/entries answered ${int(c.status) ?? "an error"}); it may be a Rekor v1 log, which this release does not write to. Pass the URL of a Rekor v2 (rekor-tiles) log. Nothing was recorded.`;
      if (reason === "LOG_REFUSED") return `The Rekor log answered ${int(c.status) ?? "an error"} and did not record the entry. Check the log's status, then run the command again. Nothing was recorded.`;
      return undefined;
    }
    case "ANCHOR_JOURNAL_MISSING": {
      const attempt = typeof c.attempt === "string" && /^[a-f0-9]{32}$/.test(c.attempt) ? c.attempt : "<attempt>";
      return `The disposition journal of anchor attempt ${attempt} is missing. Restore it; if it is lost and the original submitting command has finished, use anchor --abandon ${attempt} --lost-journal --reason '<why>' with the original history and journal paths. The entry may already be public.`;
    }
    case "HELPER_APPROVAL_FAILED": {
      // f24 A7: the approval step's own refusals (its exit status), each with what to do.
      const key = str(c.storeKey);
      if (reason === "NOT_ELEVATED") return "This terminal is not running as administrator, so the approval was not written. An administrator must run it in an elevated terminal on this computer (a terminal opened with Run as administrator).";
      if (reason === "STORE_NOT_ADMINISTRATORS") return `The approval store under HKLM is not owned by Administrators or SYSTEM, or another account can change it, so nothing was written there${key === undefined ? "" : ` (HKLM\\${key})`}. An administrator inspects and removes that key, then runs the command again.`;
      if (reason === "NOTHING_TO_REVOKE") return "There is no approval to revoke for this history and account; nothing was changed.";
      if (reason === "INVALID_ARGUMENT") return "The approval step refused the values it was given; nothing was written.";
      if (reason === "ACCOUNT_UNKNOWN") return "Windows does not know the account given with --account; nothing was written.";
      if (reason === "CALLS_UNAVAILABLE") return "Windows PowerShell could not run the approval step in full language mode; nothing was written.";
      return undefined;
    }
    case "BRIEFING_NOT_ACKNOWLEDGED":
      // f25 (SPEC-F25-02 B12, K6): brief --ack could not write its line; the cursor stays where it was.
      if (reason === "HISTORY_UNREADABLE") return "The history could not be read, so there is no head to mark as seen. Nothing was recorded. Fix the refusal the briefing shows for the history (irontrellis verify names it), then run irontrellis brief --ack again.";
      if (reason === "STORE_NOT_WRITABLE" && c.unconfirmed === true) return "The mark was written, but closing the record file failed, so it is not certain that it was kept. Run irontrellis brief --ack again: it says Already marked as seen when the mark is there, and writes it when it is not.";
      if (reason === "STORE_NOT_WRITABLE") return "The operator records on this computer could not be written (the folder is missing and cannot be made, or the disk is full). Nothing was recorded. Run irontrellis doctor, which names the folder, then run irontrellis brief --ack again.";
      // MR-436 F-A: Windows keeps the records only in %ProgramData%\IronTrellis\operator-records, made by an administrator's approval step.
      if (reason === "WINDOWS_RECORDS_NOT_SET_UP") return "There is no Windows operator-records file for this account in %ProgramData%\\IronTrellis\\operator-records (the folder may not be set up on this computer yet), so the mark could not be written. Nothing was recorded. To make it, an administrator runs, in a terminal opened as administrator: irontrellis windows approve-helper --history <path> --once (this also approves one key rotation of that history; irontrellis windows revoke-helper --history <path> withdraws it). Then run irontrellis brief --ack again.";
      if (reason === "STORE_NOT_PRIVATE") return "The operator-record folder or file can be read or changed by other accounts, or is a link, so nothing was written there. Nothing was recorded. Make the folder private to this account (mode 0700, the file 0600, no links), then run irontrellis brief --ack again.";
      if (reason === "STORE_NOT_YOURS") return "The operator-record folder or file belongs to another account (for example after a command was run with sudo), so nothing was written there. Nothing was recorded. Run irontrellis doctor, which names the folder, its owner and the command that gives it back to you.";
      if (reason === "NOTHING_SHOWN") return "No briefing was printed in this run, so there is nothing to mark as seen. Nothing was recorded. Run irontrellis brief --ack again and read the briefing it prints.";
      // MR-480: today's count of marks is kept in the operator state; when that file cannot be loaded the count is unknown.
      if (reason === "STATE_UNREADABLE") return "This account's operator state (operator-state.json in the IronTrellis home) could not be loaded, so today's count of marked briefings cannot be checked. Nothing was recorded. Check that file (it must be this account's, private to it, and valid), or move it aside, then run irontrellis brief --ack again.";
      if (reason === "DAILY_LIMIT") return "This account has already marked 100 changed briefings of this history as seen today (UTC), the most one day takes. Nothing was recorded. Run irontrellis brief --ack again after midnight UTC; no command waits for the mark.";
      return undefined;
    case "OPERATOR_STORE_NOT_INITIALIZED":
      // f25 (SPEC-F25-02 B12, L4): the shared store's set-up creates and never adopts; it never starts sudo itself.
      // MR-436 U2: operator-store is a Linux and macOS command; Windows keeps its records in the folder an approval step makes.
      if (reason === "NOT_ON_WINDOWS") return "There is no operator-store command on Windows: Windows keeps the operator records in %ProgramData%\\IronTrellis\\operator-records, which an administrator's approval step makes, and has no shared store to set up. Nothing was created.";
      if (reason === "NOT_ROOT") return "Setting up the shared operator-record store needs root, and IronTrellis never starts sudo or asks for a password itself; nothing was created. An administrator runs: sudo irontrellis operator-store init --shared --group <group>.";
      if (reason === "GROUP_REQUIRED") return "The shared store needs --group <group>: only that group's members can read and add records, and there is no form every account can write; nothing was created. Run the command again with --group.";
      if (reason === "GROUP_NOT_FOUND") return "There is no group of that name on this computer; nothing was created. Create the group, add the accounts that share histories to it, then run the command again.";
      if (reason === "PATH_NOT_SAFE") return "A folder on the store's path is a symbolic link, or an account other than root can write it, so the store was not made there. An administrator makes each folder on the path root's alone (not a link, not writable by group or others), then runs the command again.";
      if (reason === "ALREADY_PRESENT") return `The shared store, or its administrators.jsonl file, already exists, and this command never adopts what exists; nothing was changed${c.passes === true ? " (what exists passes the checks)" : c.passes === false ? " (what exists does not pass the checks)" : ""}. `;
      return undefined;
    case "WITNESS_UNAVAILABLE":
      if (reason === "ROTATION_NEEDS_WITNESSES") return `This rotation needs every bound witness; retry, or rotate with --emergency${list(c.witnesses) === undefined ? "" : ` (not confirmed at the current head: ${list(c.witnesses)})`}.`;
      return undefined;
    case "WITNESS_REJECTED":
      if (reason === "VERIFIER_KEY_MISMATCH" && str(c.served) !== undefined) return `The witness serves verifier key ${String(c.served)}, not the configured ${str(c.configured) ?? "one"}; nothing was recorded for it. Fix the witness policy (irontrellis witness add with the key the witness serves, or witness remove), then run the command again.`;
      return undefined;
    case "DISPOSITION_NOT_RECORDED": {
      const cause = tok(c.causeCode);
      if (cause === undefined) return undefined;
      return `The override's event was written, but its disposition was not recorded with it: the override then failed (${cause}${tok(c.causeReason) === undefined ? "" : ` ${tok(c.causeReason)}`}). The event stays recorded; record the disposition from the local log with irontrellis dispositions record.`;
    }
    default:
      return undefined;
  }
}
/**
 * The sentence for a code. `message` is the engine's message and `context` its
 * `detail`: some codes (INVALID_INPUT, INVALID_HISTORY, TRANSITION_REJECTED, ROLLBACK_DETECTED,
 * ANCHOR_LOG_UNREADABLE, WITNESS_UNREADABLE, REPIN_REFUSED, HISTORY_CONFLICT with a held lock, MIGRATION_UNSUPPORTED) get a sentence that
 * names what the engine found. Unknown codes get the engine's message, or a
 * generic sentence.
 */
export function describe(code: string, message?: string, context?: unknown, command?: string): string {
  // MR-190: an engine refusal (no authored message) is explained from its closed detail first.
  const byReason = message === undefined ? reasonSentence(code, context, command) : undefined;
  if (byReason !== undefined) return byReason;
  const found = specific(code, message, context);
  if (found !== undefined) return found;
  const known = (CORE_MESSAGES as Readonly<Record<string, string>>)[code] ?? CLI_MESSAGES[code];
  if (known !== undefined) return known;
  if (message !== undefined && message.length > 0 && message !== code) return message;
  // f22 step 4: a code with a row and no text of its own gets its row's sentence, never the bare code.
  return Object.hasOwn(CLI_MESSAGE_ROWS, code) ? (CLI_MESSAGE_ROWS as Readonly<Record<string, CliMessageRow>>)[code]!.sentence : "The command failed.";
}
