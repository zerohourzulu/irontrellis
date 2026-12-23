/**
 * Plain-language sentences for every error code the command can print.
 *
 * `CORE_MESSAGES` is typed against the core's `IronTrellisErrorCode` union, so
 * a code added to packages/core/src/input.ts without a sentence here fails the
 * build (`tsc`) instead of surfacing as a bare code at runtime. `CLI_MESSAGES`
 * covers the command's own codes and the engine-level codes that can reach the
 * command through the store, signer and witness layers.
 */
import type { IronTrellisErrorCode } from "@ramex-labs/irontrellis";
import { LINE_REFUSAL_TEMPLATES } from "@ramex-labs/irontrellis/internal-operator";

export const CORE_MESSAGES = {
  CAPACITY_RESERVED: "The history's capacity reserve refused this write.",
  CAPACITY_INCOMPATIBLE: "This history's capacity profile is not compatible with the requested operation.",
  CAPACITY_EVENT_LIMIT: "The event is larger than this history's per-event bound allows.",
  CAPACITY_BATCH_UNSUPPORTED: "This history does not admit batched writes.",
  CAPACITY_EXPECTED_HEAD_REQUIRED: "This write needs the expected head to be named.",
  INVALID_INPUT: "An argument is missing, malformed or refers to something the history does not know.",
  INVALID_HISTORY: "The history file is damaged, out of order or fails a signature or hash check.",
  // Kept for compatibility with Core 0.3 only: no release of the engine raises it (docs/API.md §8).
  HISTORY_LIMIT: "The history has reached a hard limit of the engine (a Core 0.3 code; this release does not raise it).",
  HISTORY_EXISTS: "A history already exists at that path; choose another path or remove it first.",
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
  CAPACITY_CONTROL_ONLY: "The history is full: only revocations, terminations and lifecycle records of declared jobs are admitted; nothing was recorded. Start a new history for new work, or declare a larger maxEvents (or none) when you create the next one.",
  HISTORY_FILE_LIMIT: "The history file has reached its size limit.",
  MIGRATION_UNSUPPORTED: "This history cannot be re-recorded under format 2 as it is.",
  KEY_EXISTS: "An owner key file already exists where the new history's key would go (left by an earlier or interrupted run, or planted); it is not adopted silently. Remove it, or pass --reuse-existing-key to make it the owner key.",
  ANCHOR_LOG_UNREADABLE: "An anchor log of this history exists but cannot be read, so a rollback cannot be ruled out. Repair or restore it (or archive it deliberately), then run the command again.",
  WITNESS_UNREADABLE: "The remote witness state file or the witness policy file of this history exists but cannot be read, so a rollback cannot be ruled out. Repair or restore it, then run the command again.",
  WITNESS_STATE_CONFLICT: "The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again.",
  WITNESS_UNAVAILABLE: "A remote witness could not be reached, or does not hold the latest head yet. Events already recorded stay recorded; queued head statements wait in <history>.witness.json (irontrellis witness sync submits them).",
  WITNESS_SPLIT_VIEW: "A remote witness showed two versions of its log that it cannot prove consistent (a split view), so it can no longer vouch for this history. Investigate the witness, then remove it (irontrellis witness remove) or add it again deliberately.",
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
  CAPACITY_EXCEEDED: "The history reached a hard limit (state records or file size) or its declared record capacity; nothing was recorded. Migrate the history to continue.",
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
export const CORE_MESSAGE_ROWS = Object.freeze({
  CAPACITY_RESERVED: cliRow("none", "Only control events can be written to this history now. Start a new history for new work, or migrate it to a larger capacity."),
  CAPACITY_INCOMPATIBLE: cliRow("none", "Check the capacity settings in the gateway configuration against the history's genesis, then run the command again."),
  CAPACITY_EVENT_LIMIT: cliRow("none", "Make the call with smaller arguments: one event of this history cannot hold it."),
  CAPACITY_BATCH_UNSUPPORTED: cliRow("none", "Write the events one at a time: this history does not admit batched writes."),
  CAPACITY_EXPECTED_HEAD_REQUIRED: cliRow("none", "Name the expected head for this write, then run it again."),
  INVALID_INPUT: cliRow("none", "Correct the argument or file the detail names, then run the command again."),
  INVALID_HISTORY: cliRow("none", "Stop writers and keep the history as evidence. Run irontrellis verify on it, and restore it from your last verified snapshot or backup."),
  HISTORY_LIMIT: cliRow("none", "Start a new history: this one has reached a hard limit of an older engine."),
  HISTORY_EXISTS: cliRow("none", "Choose another history path, or remove the existing file deliberately, then run the command again."),
  PROFILE_MISMATCH: cliRow("none", "Check that the configuration names the history this gateway serves (owner, domain and policy), then run the command again."),
  CLOCK_INVALID: cliRow("none", "Check this host's clock against the history's last event, correct it, then run the command again."),
  HISTORY_CONFLICT: cliRow("none", "Run the command again: another writer changed the history while it ran."),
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
  CAPACITY_CONTROL_ONLY: cliRow("none", "Start a new history for new work, or declare a larger capacity when you create the next one: this history admits only control events now."),
  HISTORY_FILE_LIMIT: cliRow("none", "Migrate the history to continue: its file has reached its size limit."),
  MIGRATION_UNSUPPORTED: cliRow("none", "Check the migration's preconditions in docs/OPERATOR.md: this history cannot be re-recorded under format 2 as it is."),
  KEY_EXISTS: cliRow("none", "Remove the key file that is in the way deliberately, or choose another location, then run the command again."),
  ANCHOR_LOG_UNREADABLE: cliRow("none", "Repair or restore the anchor log (or archive it deliberately), then run the command again."),
  WITNESS_UNREADABLE: cliRow("none", "Repair or restore the witness state or witness policy file, then run the command again."),
  // W1 witness-state fix (WITNESS-STATE-FIX-DESIGN-02): "possible": the refusal's publication may be "replaced" or "uncertain".
  WITNESS_STATE_CONFLICT: cliRow("possible", "Stop the other writers of this history (an older IronTrellis release included), check the side file with irontrellis witness status --no-remote --json, and reconcile it with what you intended before acting again. Do not repeat a creation or a change that was recorded."),
  // MR-190 item 3: "possible" (no no-write proof covers every reason: a queued head statement may have been written).
  WITNESS_UNAVAILABLE: cliRow("possible", "Bring the remote witness back (or wait until it holds the latest head), run irontrellis witness sync, then run the command again."),
  WITNESS_SPLIT_VIEW: cliRow("none", "Investigate the witness: it showed two versions of its log. Remove it (irontrellis witness remove) or add it again deliberately."),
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
  CAPACITY_EXCEEDED: cliRow("none", "Migrate the history to continue: it reached a hard limit."),
  EFFECT_LIMIT: cliRow("none", "Open a new intent: this one has its maximum number of effect records."),
  COUNTERPARTY_SIGNATURE_INVALID: cliRow("none", "Check the counterparty's registered key and its envelope, then run the command again."),
  REFUSAL_NOT_REPRODUCED: cliRow("none", "Check the request against the history's current state: the recorded refusal does not reproduce."),
  CLOCK_AHEAD_OF_READER: cliRow("none", "Check this host's clock and the history's latest event time, and correct whichever is wrong."),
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
  | "DISPOSITION_LOG_BINDING_UNREADABLE" | "DISPOSITION_LOG_CHANGED" | "DISPOSITION_LOG_UNAVAILABLE" | "FILE_NOT_FOUND" | "NEXT_KEY_NOT_FOUND" | "OVERRIDE_HISTORY_MOVED"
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
  VERIFICATION_FAILED: msg("none", "The history did not verify; see the report for the failing check.", "Keep the history as evidence, read the failing check in the report, and restore the history from your last verified copy."),
  HISTORY_ID_MISMATCH: msg("none", "The history's id is not the one you gave: this is a different history (or a substitute), so nothing in it is established.", "Check that the file is the history you meant, and compare its id with the one you trust."),
  HISTORY_CHANGED: msg("none", "The history file changed while it was being verified, so the identity checked first may not be the verified file's; verify a copy nothing else writes to.", "Copy the history while nothing writes to it, and verify the copy."),
  OWNER_KEYS_MISMATCH: msg("none", "The history's first owner keys are not the ones you gave: it may be a substitute signed with other keys, so nothing in it is established.", "Check that the file is the history you meant, and compare its owner keys with the ones you trust."),
  RECEIPT_INVALID: msg("none", "The anchor target returned a receipt that cannot be recorded.", "Check the anchor target's configuration (irontrellis anchor --help), " + AGAIN),
  FILE_EXISTS: msg("none", "A file already exists at that path; choose another path.", "Choose another path, or remove the existing file deliberately, " + AGAIN),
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
  COSIGN_FILE_EXISTS: msg("none", "A co-signing file already exists at that path; nothing was overwritten.", "Remove the existing file deliberately or choose another, " + AGAIN),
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
  DISPOSITION_LOG_BINDING_INCOMPLETE: msg("none", "The record of this history's disposition log is incomplete; nothing was recorded.", "Run irontrellis dispositions status, and choose the log with --disposition-log <file>."),
  DISPOSITION_LOG_BINDING_UNCERTAIN: msg("possible", "The record of this history's disposition log was replaced, but its folder could not be synced.", "Run irontrellis dispositions status to see which log the history names, " + AGAIN),
  DISPOSITION_LOG_BINDING_UNREADABLE: msg("none", "The record of this history's disposition log cannot be read; nothing was recorded.", "Check the record file, or give --disposition-log <file>, " + AGAIN),
  DISPOSITION_LOG_CHANGED: msg("none", "The disposition log or the history changed after it was reviewed; nothing was written.", "Run the dry run again and review the new list."),
  DISPOSITION_LOG_UNAVAILABLE: msg("none", "The disposition log cannot be read or written; nothing was recorded.", "Check that the disposition log is present, private and writable by this user, " + AGAIN),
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
  REFERENCE_NOT_FOUND: msg("none", "There is no key reference at the path given.", "Write the reference (irontrellis signer ref) or pass the right path, " + AGAIN),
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

/** How many times a write command retries after HISTORY_CONFLICT / STORE_BUSY (history.ts `withRetry`). */
export const WRITE_RETRIES = 5;

const recordOf = (value: unknown): Readonly<Record<string, unknown>> => (value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {});
/** The engine message when it says more than the bare code. */
const engineText = (code: string, message: string | undefined): string | undefined =>
  message !== undefined && message.length > 0 && message !== code ? message.replace(/\.$/, "") : undefined;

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
  const accept = "Check the history file, then run verify --accept-rollback (with the owner key beside the history) to re-pin it as it is.";
  switch (c.reason) {
    case "PIN_MALFORMED":
      return { what: `The pinned head file${pin} is malformed, so it cannot vouch for the history.`, remedy: accept };
    case "PIN_MISSING":
      return { what: `The history has events after genesis but its pinned head file${pin} is missing; a deleted pin hides a truncation, so the file is not trusted.`, remedy: accept };
    case "BEHIND_PIN":
      return { what: "The history file does not contain its pinned head: events were removed or replaced after they were pinned.", remedy: "Restore the latest copy, or run verify --accept-rollback to accept the file as it is." };
    case "PIN_UNATTESTED":
      return {
        what: `The pinned head file${pin} carries no owner attestation, so it cannot rule out a truncation: anyone who can write the history's directory can write such a pin for a cut-down file.`,
        remedy: "Compare the history with your latest copy and restore it if events are missing; if the file is right, run verify --accept-rollback (with the owner key beside the history) to re-pin it as it is.",
      };
    case "PIN_ATTESTATION_INVALID":
      return { what: `The pinned head file${pin} carries an attestation that is not a valid signature by this history's owner key, so it cannot vouch for the file.`, remedy: accept };
    case "PIN_ATTESTED_NOT_PREFIX":
      return {
        what: `The owner attested a head at position${position(c.attestedHead)} that this history file does not contain: events the owner vouched for were removed or replaced.`,
        remedy: "Restore the latest copy, or run verify --accept-rollback to accept the file as it is.",
      };
    case "ANCHOR_LOG_ROLLBACK":
      return {
        what: `The anchor log${log} holds an owner-attested head at position${position(c.anchoredHead)} that this history file does not contain: events were removed, or the file was replaced by an older copy.`,
        remedy: "Restore the latest copy. To accept the file as it is, run verify --accept-rollback, then archive the anchor log deliberately (readers refuse the file while the log holds heads it lacks).",
      };
    case "ANCHOR_LOG_UNREADABLE":
      return { what: `The anchor log${log} exists but cannot be read, so a rollback cannot be ruled out.`, remedy: "Repair or restore the log (or archive it deliberately), then run the command again." };
    case "WITNESS_AHEAD":
      return {
        what: `The remote witness ${typeof c.witness === "string" ? `${c.witness} ` : ""}holds an owner-signed head at position${position(c.witnessedHead)}, past the end of this history file (position${position(c.observedHead)}): events were removed, or the file was replaced by an older copy.`,
        remedy: "Restore the latest copy of the history. Nothing was written, and no statement was signed for this copy.",
      };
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
        remedy: "Restore the copy the witness holds. Nothing was written, and no statement was signed for this copy.",
      };
    default:
      return undefined;
  }
}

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
    case "INVALID_HISTORY":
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
        return `${typeof c.unwitnessed === "number" ? c.unwitnessed : "Too many"} events are not yet held by the remote witnesses (the policy allows ${String(c.maxUnwitnessedEvents)}), so writes are refused until they accept the queued head statements; reads continue. Bring the witnesses back, then run irontrellis witness sync.`;
      }
      if (c.reason === "NOT_CHECKED") return "This history's witness policy requires a remote witness check before it is read (requireOnOpen), and the check could not be completed.";
      if (c.reason === "INVALID_ANSWER") {
        return `${engine ?? "A remote witness gave an answer that does not verify."} Nothing was written. An answer that does not verify (a missing or wrong signed latest note, a tampered receipt) may be an older genuine answer replayed to hide a rollback: check the network path to the witness (use https), then run the command again.`;
      }
      if (c.reason === "REGISTRATION_DENIED") {
        return `${engine ?? "A remote witness denies a registration it signed."} Owner writes and checks are refused until the witness knows the history again: ask its operator whether its data directory was restored or lost, and check the network path to it.`;
      }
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
        return `The witness state file is malformed, so it cannot be used to rule out a rollback. Restore it, or move it aside deliberately: the remote witnesses are asked again and the history's bound witnesses stay in force.`;
      }
      return engine === undefined ? undefined : `${engine}.`;
    }
    case "REPIN_REFUSED": {
      const found = rollbackFinding(c);
      if (found === undefined) return undefined;
      if (c.reason === "ANCHOR_LOG_UNREADABLE") return `${found.what} repin attests nothing it cannot check: ${found.remedy}`;
      return `${found.what} repin did not attest this head, because that would vouch for a file that may have been cut back or replaced. Check the file against your latest copy; to pin it as it is, run repin --accept-rollback.`;
    }
    case "HISTORY_CONFLICT":
    case "STORE_BUSY": {
      if (typeof c.lockPath !== "string") return undefined;
      const holder = recordOf(c.holder);
      const who = typeof holder.pid === "number" ? ` (pid ${holder.pid}${typeof holder.hostname === "string" ? ` on ${holder.hostname}` : ""})` : "";
      const waited = code === "HISTORY_CONFLICT" ? `the command retried ${WRITE_RETRIES} times` : "the command waited for it";
      return `Another process holds the history's writer lock${who}; ${waited}, and nothing was written. If no writer is running, the lock is stale: it is reclaimed once it is 60 s old and its process has exited, or remove the file.`;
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
      return engine !== undefined && typeof c.nextKeyFile === "string" ? `${engine}. Nothing was written.` : undefined;
    case "KEY_EXISTS":
      if (c.reason === "REUSE_MISMATCH") return `${engine ?? "The existing owner key file is not a reference to the same key in the same signer"}. Nothing was written: with --reuse-existing-key and a signer, only a reference to that key in that signer is adopted.`;
      if (typeof c.keyPath === "string" && c.keyPath.endsWith(".owner-next-key.json") && /reuseExistingKey/.test(message ?? "")) {
        return `A next-key file already exists where the new history's next key would go (left by an earlier or interrupted run, or planted); it is not adopted silently. Remove it, or pass --reuse-existing-key to commit the new history to it.`;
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
          return required !== undefined ? `This control event needs ${required} owner signature(s) under the owner approval policy in force${present === undefined ? "" : ` (${present} present)`}; collect the co-signatures with ${COSIGN_DIR}.` : undefined;
      }
    }
    case "INVALID_INPUT":
      if (reason === "POLICY_EXCEEDS_CREDENTIALS" && int(c.value) !== undefined && int(c.credentials) !== undefined)
        return `The owner policy's ${str(c.field) ?? "threshold"} is ${int(c.value)}, which exceeds the ${int(c.credentials)} distinct owner credential(s) of the owner keys (A-91.2 rule 1); nothing was written.`;
      if (reason === "INSECURE_HTTP") return "Plain http is refused for a remote witness that is not on loopback: every answer is signed, but anyone on the path could read the traffic and suppress or delay answers and statements. Use https, or pass --allow-insecure-http to accept that.";
      if (reason === "NOT_IN_FORCE" && str(c.keyId) !== undefined) return `Cannot keep ${String(c.keyId)}: it is not an owner key in force.`;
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
      if (tok(c.cause) === "ENOTREGULAR") return "The history file is not a regular file (a FIFO, a device or a directory), so it is not read.";
      return undefined;
    case "TRANSITION_REJECTED":
      if (reason === "COMMITMENT_EXISTS") return "The owner keys in force already have a next-key commitment; it cannot be replaced: only a rotation to the committed key (irontrellis owner rotate-key) starts a new one. Nothing was written.";
      if (reason === undefined && int(c.position) !== undefined && tok(c.code) !== undefined) return `The history's rules refuse this event in the current state (event at position ${int(c.position)} rejected: ${tok(c.code)}); nothing was written.`;
      return undefined;
    case "KEY_UNAVAILABLE":
      // MR-493: the key id and public key the reference names are not in the context: the sentence names neither.
      if (c.signer === "ssh-agent" && reason === "KEY_NOT_IN_AGENT") return `The ssh-agent does not hold the key the key reference names; add it (ssh-add <private key file>, or unlock it in 1Password / insert the card for gpg-agent) and try again: nothing was signed.`;
      return undefined;
    case "KEY_EXISTS":
      if (reason === "REUSE_MISMATCH") {
        const what = c.existing === "KEY_FILE" ? "a key file (not a reference)" : c.existing === "OTHER_KEY" ? "a reference to another key" : c.existing === "OTHER_SIGNER" ? "a reference to the same key in another signer" : c.existing === "UNREADABLE_REFERENCE" ? "an unreadable reference" : undefined;
        if (what !== undefined) return `The owner key file is ${what}, not a reference to the key --owner-key-ref names in the same signer; move it aside first. Nothing was written.`;
      }
      if (reason === undefined && typeof c.keyPath === "string" && c.keyPath.endsWith(".owner-next-key.json") && (command === "init" || command === "migrate"))
        return "A next-key file already exists where the new history's next key would go (left by an earlier or interrupted run, or planted); it is not adopted silently. Remove it, or pass --reuse-existing-key to commit the new history to it. Nothing was written.";
      return undefined;
    case "MIGRATION_UNSUPPORTED":
      if (reason === "PLAN_MISMATCH") return `The migration plan was made with ${list(c.planOverrides) ?? "no override options"}; this run uses ${list(c.overrides) ?? "no override options"}. Re-run with exactly the plan's override options, or remove the plan deliberately; nothing was written.`;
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
      if (reason === "ALREADY_PRESENT") return `The shared store, or its administrators.jsonl file, already exists, and this command never adopts what exists; nothing was changed${c.passes === true ? " (what exists passes the checks)" : c.passes === false ? " (what exists does not pass the checks)" : ""}. Run irontrellis operator-store status; to start again, an administrator removes the folder and runs the command again.`;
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
