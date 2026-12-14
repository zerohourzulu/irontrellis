/**
 * f22 steps 2 and 3 (LAYER-DESIGN-02 §2 routes C and E, §3; MR-173, MR-175): the gateway's refusal rows. A leaf module (no
 * gateway imports), so every output step can read it.
 *
 * - CORE_REFUSAL_ROWS: CORE_REFUSALS (gateway.ts) gains, per Core code, the operator's default next step and the refusal's
 *   effect, in this parallel table over the same key set, typed against Core's own union (no new Core export, no d.ts change,
 *   refusal-codes.test.mjs untouched). clientStep is what an MCP client is told: addressed to the operator, naming no
 *   command the agent could run (REVIEW-LAYER-01 §3.3).
 * - GATEWAY_REFUSAL_ROWS: one default row per gateway code (route E); reason overrides only where the default is wrong.
 * - The effect (none | possible | recorded) is internal (MR-175): an output step prints its sentence, never the token.
 *   Core writes are atomic, so a refused Core write changed nothing unless the error says mayHaveCommitted.
 */
import type { IronTrellisErrorCode } from "@ramex-labs/irontrellis";
import type { RefusalEffect, RefusalRow } from "@ramex-labs/irontrellis/internal-memory/gateway";

export type CoreRefusalRow = RefusalRow & Readonly<{ clientStep: string }>;
export type GatewayRefusalRow = RefusalRow & Readonly<{ sentence?: string; clientStep?: string; reasons?: Readonly<Record<string, Readonly<{ nextStep?: string; effect?: RefusalEffect; sentence?: string }>>> }>;
const OPERATOR_CHECK = "Ask the operator of this gateway to check the gateway's history and records.";
const core = (effect: RefusalEffect, nextStep: string, clientStep = OPERATOR_CHECK): CoreRefusalRow => Object.freeze({ effect, nextStep, clientStep });
export const CORE_REFUSAL_ROWS = Object.freeze({
  CAPACITY_RESERVED: core("none", "Only control events can be written to this history now. Start a new history for new work, or migrate it to a larger capacity.", "Only control calls are accepted now; ask the operator of this gateway to start a new history for new work."),
  CAPACITY_INCOMPATIBLE: core("none", "Check the capacity settings in the gateway configuration against the history's genesis, then run the command again."),
  CAPACITY_EVENT_LIMIT: core("none", "Make the call with smaller arguments: one event of this history cannot hold it.", "Make the call again with smaller arguments."),
  CAPACITY_BATCH_UNSUPPORTED: core("none", "Write the events one at a time: this history does not admit batched writes."),
  CAPACITY_EXPECTED_HEAD_REQUIRED: core("none", "Name the expected head for this write, then run it again."),
  INVALID_INPUT: core("none", "Correct the argument or file the detail names, then run the command again.", "Correct the arguments of the call, then make it again."),
  INVALID_HISTORY: core("none", "Stop writers and keep the history as evidence. Run irontrellis verify on it, and restore it from your last verified snapshot or backup."),
  HISTORY_LIMIT: core("none", "Start a new history: this one has reached a hard limit of an older engine."),
  HISTORY_EXISTS: core("none", "Choose another history path, or remove the existing file deliberately, then run the command again."),
  PROFILE_MISMATCH: core("none", "Check that the configuration names the history this gateway serves (owner, domain and policy), then run the command again."),
  CLOCK_INVALID: core("none", "Check this host's clock against the history's last event, correct it, then run the command again.", "Ask the operator of this gateway to check the host clock."),
  HISTORY_CONFLICT: core("none", "Run the command again: another writer changed the history while it ran.", "Make the call again."),
  POLICY_EVIDENCE_UNAVAILABLE: core("none", "Supply the policy evidence this decision needs, then run the command again."),
  RUNTIME_NOT_CURRENT: core("none", "Restart the session: it is fenced, expired or superseded.", "Start a new session, then make the call again."),
  OPERATION_CONFLICT: core("none", "Use a new identifier, or repeat the recorded operation with its original contents.", "Repeat the call with its original arguments, or use a new business key."),
  SIGNER_FAILED: core("none", "Check that the signer (key file, ssh-agent or signing command) is available and answers, then run the command again."),
  RECEIPT_UNAVAILABLE: core("none", "Wait until a receipt is recorded for that operation, then run the command again.", "Make the call again later."),
  TRANSITION_REJECTED: core("none", "Check the history's current state with irontrellis status: its rules refuse this event now."),
  READ_UNAVAILABLE: core("none", "Check that the history, its key file and its pinned head are present and readable by this user, then run the command again."),
  WRITE_UNCONFIRMED: core("possible", "Inspect the history before retrying: the write may have reached it.", "Do not repeat the call until the operator of this gateway has checked the history: the write may have reached it."),
  ROLLBACK_DETECTED: core("none", "Stop writers and preserve the history and its pin. Restore a verified copy that contains the pinned head, and compare it with independent anchor or witness evidence before restarting."),
  CONTROL_AUTHORIZATION_INVALID: core("none", "Sign the control event with this history's owner keys (and every cosigner its policy needs), then run the command again."),
  KEY_UNAVAILABLE: core("none", "Make the owner key file (or its signer) available to this user, then run the command again."),
  KEY_MISMATCH: core("none", "Use the key that belongs to this signing session, then run the command again."),
  CAPACITY_CONTROL_ONLY: core("none", "Start a new history for new work, or declare a larger capacity when you create the next one: this history admits only control events now.", "Only control calls are accepted now; ask the operator of this gateway to start a new history for new work."),
  HISTORY_FILE_LIMIT: core("none", "Migrate the history to continue: its file has reached its size limit."),
  MIGRATION_UNSUPPORTED: core("none", "Check the migration's preconditions in docs/OPERATOR.md: this history cannot be re-recorded under format 2 as it is."),
  KEY_EXISTS: core("none", "Remove the key file that is in the way deliberately, or choose another location, then run the command again."),
  ANCHOR_LOG_UNREADABLE: core("none", "Repair or restore the anchor log (or archive it deliberately), then run the command again."),
  WITNESS_UNREADABLE: core("none", "Repair or restore the witness state or witness policy file, then run the command again."),
  // W1 witness-state fix (WITNESS-STATE-FIX-DESIGN-02): the side file may have been replaced ("possible"); never "run it again" blindly.
  WITNESS_STATE_CONFLICT: core("possible", "Stop the other writers of this history (an older IronTrellis release included), check the side file with irontrellis witness status --no-remote --json, and reconcile it with what you intended before acting again. Do not repeat a creation or a change that was recorded."),
  WITNESS_UNAVAILABLE: core("none", "Bring the remote witness back (or wait until it holds the latest head), run irontrellis witness sync, then run the command again."),
  WITNESS_SPLIT_VIEW: core("none", "Investigate the witness: it showed two versions of its log. Remove it (irontrellis witness remove) or add it again deliberately."),
  WITNESS_REJECTED: core("none", "Fix the witness policy (its registration token or verifier key), then run the command again."),
  FORMAT_READ_ONLY: core("none", "Migrate the history to format 2 (irontrellis migrate) and run the command against the migrated file."),
  CHALLENGE_PROFILE_READ_ONLY: core("none", "Unset IRONTRELLIS_CHALLENGE_PROFILE, then run the command again."),
  MIGRATION_MARKER_INVALID: core("none", "Check which file was migrated before using either: the migration marker names another file."),
  SNAPSHOT_STALE: core("none", "No action is needed: the engine rebuilt its resume snapshot from the history.", "Make the call again."),
  HISTORY_IDENTITY_MISMATCH: core("none", "Check that the configuration names the history this gateway serves, and that historyId is its id, then run the command again."),
  ATTESTED_STATE_ROOT_MISMATCH: core("none", "Keep the history and its attestations as evidence and do not edit them. Handle it as a compromised owner key (the incident playbook in docs/OPERATOR.md)."),
  ATTESTED_HEAD_COMMITMENT_MISMATCH: core("none", "Keep the history and its reader pin as evidence and do not edit them. Handle it as misuse of the owner key (the incident playbook in docs/OPERATOR.md)."),
  CHECKPOINT_MISMATCH: core("none", "Verify the history with irontrellis verify and report this to the maintainers: it is a self-check that must never fire."),
  DISPOSITION_NOT_RECORDED: core("recorded", "Record the disposition from the local log with irontrellis dispositions record, and report this to the maintainers.", "Do not repeat the call: it is recorded. Ask the operator of this gateway to record its disposition."),
  COMMITTED_WITH_FINDING: core("recorded", "Do not retry: the event is recorded. Run irontrellis verify and irontrellis witness status, and treat the finding as a security event.", "Do not repeat the call: it is recorded. Ask the operator of this gateway to check the finding."),
  DUTY_WRITER_REQUIRED: core("none", "Use the two-signature writer (prepare, then attach) for a duty finding."),
  CAPACITY_EXCEEDED: core("none", "Migrate the history to continue: it reached a hard limit."),
  EFFECT_LIMIT: core("none", "Open a new intent: this one has its maximum number of effect records."),
  COUNTERPARTY_SIGNATURE_INVALID: core("none", "Check the counterparty's registered key and its envelope, then run the command again."),
  REFUSAL_NOT_REPRODUCED: core("none", "Check the request against the history's current state: the recorded refusal does not reproduce."),
  CLOCK_AHEAD_OF_READER: core("none", "Check this host's clock and the history's latest event time, and correct whichever is wrong.", "Ask the operator of this gateway to check the host clock."),
  SESSION_FENCED: core("none", "Start a new session for the agent's current control epoch.", "Start a new session, then make the call again."),
  OBSERVATION_DUPLICATE: core("none", "No action is needed: the observation is already recorded. Advance the reconciler's checkpoint.", "Do not repeat the call: it is already recorded."),
  TRANSITION_INVALID: core("none", "Check the history's current state with irontrellis status: its replay rules refuse this event."),
} as const satisfies Record<IronTrellisErrorCode, CoreRefusalRow>);

/** f22 G7: what an MCP client is told to do for a gateway code (SAFE_CODES and the flattened GATEWAY_UNAVAILABLE): addressed to
 * the operator or to the call itself, naming no command the agent could run (REVIEW-LAYER-01 §3.3; Q1). */
export const CLIENT_STEPS: Readonly<Record<string, string>> = Object.freeze({
  GATEWAY_UNAVAILABLE: "Ask the operator of this gateway to look at the refusal on the gateway's side: its reason is not returned to clients.",
  STORAGE_UNAVAILABLE: "Ask the operator of this gateway to check its record directory; the remedy says what to restore.",
  INSPECTION_DENIED: "This inspection is not available to this client.",
  UNKNOWN_TOOL: "Call one of the tools the gateway lists.",
  INVALID_ARGUMENTS: "Correct the call's arguments to match the tool's input schema, then make it again.",
  TOOL_CHANGED: "List the tools again and use the current definition.",
  CATALOG_LIMIT: "Ask the operator of this gateway to reduce the number of tools it serves.",
  CATALOG_CONFLICT: "Ask the operator of this gateway to resolve the conflicting tool names.",
  NOT_A_JOB: "Call it as an ordinary tool: it is not a gateway job.",
  RESPONSE_LIMIT: "Make a call whose answer is smaller.",
  UNSUPPORTED_RESULT: "Ask the operator of this gateway about the upstream tool's result form.",
  UPSTREAM_UNAVAILABLE: "Make the call again later; ask the operator of this gateway if it repeats.",
  UPSTREAM_RATE_LIMIT: "Make the call again after the time the refusal names.",
  HOST_NOT_OWNED: "Ask the operator of this gateway: another process holds its record directory.",
  ACCESS_NOT_CURRENT: "Start a new session, then make the call again.",
});
/** The step verify gives for any refusal of the snapshot it reads (r19 A3): verify takes no --history, --config or owner key. */
export const UNUSABLE_SNAPSHOT = "This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that.";
const PRESERVE_PACKED = "Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying.";
const INSPECT = "irontrellis-mcp-ops inspect --config <gateway.json>";
const gw = (nextStep: string, extra: Omit<GatewayRefusalRow, "nextStep" | "effect"> & { effect?: RefusalEffect } = {}): GatewayRefusalRow => Object.freeze({ effect: "none", ...extra, nextStep });
export const GATEWAY_REFUSAL_ROWS: Readonly<Record<string, GatewayRefusalRow>> = Object.freeze({
  USAGE: gw("Run irontrellis-mcp-ops --help and check the command's options."),
  // MR-513: refused at start on Node < 24 with --lite-mode (heap-start.ts liteModeUnsupported), before anything is read or written.
  NODE_LITE_MODE_UNSUPPORTED: gw("Remove --lite-mode or use Node 24.", { sentence: "Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off." }),
  INVALID_INPUT: gw("Correct the argument or file the detail names, then run the command again.", { sentence: "An argument or a file this command reads is not valid." }),
  INVALID_ARGUMENTS: gw("Correct the call's arguments to match the tool's input schema.", { sentence: "The call's arguments do not match the tool's input schema." }),
  INVALID_CONFIG: gw("Correct gateway.json as the detail says, then run the command again.", { sentence: "gateway.json is not valid." }),
  STORAGE_UNAVAILABLE: gw("Check that the record directory is an owner-only (0700) directory of this user and that its files are intact, then run the command again.",
    { sentence: "The record directory cannot be used as it is." }),
  ADMISSION_MISMATCH: gw("Run " + INSPECT + " and follow what it names. Do not edit the record directory by hand.", { sentence: "A record in the record directory does not match the admission the history holds for it." }),
  SNAPSHOT_INVALID: gw(UNUSABLE_SNAPSHOT, { sentence: "The snapshot directory does not verify." }),
  SNAPSHOT_MISMATCH: gw(UNUSABLE_SNAPSHOT, { sentence: "The snapshot directory does not match its manifest." }),
  SNAPSHOT_UNSUPPORTED: gw("Take the snapshot with a release that supports this case's format, or migrate the history first.", { sentence: "This release cannot snapshot or verify a case in this form." }),
  SNAPSHOT_TOO_LARGE: gw("Pack the record directory (irontrellis-mcp-ops pack --config <gateway.json>), then take the snapshot again.", { sentence: "The case holds more entries than a snapshot of this history may." }),
  SNAPSHOT_TARGET_INVALID: gw("Name a new, absent directory inside an owner-only parent with --directory, then run snapshot again.", { sentence: "The snapshot target cannot be used." }),
  HISTORY_CHANGED_DURING_SNAPSHOT: gw("Make sure no gateway, restore, copy, backup or sync tool is writing to the history or the files beside it, then run snapshot again."),
  READ_UNAVAILABLE: gw("Check that the files the detail names are present and readable by this user, then run the command again.", { sentence: "A file this command reads could not be read." }),
  PACK_INVALID: gw(PRESERVE_PACKED, { sentence: "A file in packed/ is not in the form packing writes." }),
  PACK_TAMPERED: gw(PRESERVE_PACKED, { sentence: "A file in packed/ does not match the record it belongs to." }),
  PACK_UNKNOWN_ENTRY: gw("Compare packed/ with your last snapshot, move the file the detail names out of packed/, then run the command again.", { sentence: "packed/ holds a file that packing does not write." }),
  PACK_NAMESPACE_TOO_LARGE: gw("Compare packed/ with your last snapshot and restore it; remove nothing by hand.", { sentence: "packed/ holds more files than this history accounts for.",
    reasons: { HIGH_WATER_MISSING: { nextStep: "Put packed/high-water.json back from your last snapshot. If there is none and the index files are yours, the owner states their number with irontrellis-mcp-ops recover-storage --config <gateway.json> --accept-segments <n>." } } }),
  PACK_EXISTS: gw("Run " + INSPECT + " before anything else: a file this pack would create already exists. Do not remove it by hand."),
  PACK_STALE: gw("Run pack again: a call changed while it was being packed."),
  PACK_ITEM_TOO_LARGE: gw("Leave the call unpacked: one of its files is larger than a packed segment may hold."),
  PACK_DUPLICATE_OPERATION: gw(PRESERVE_PACKED),
  PACK_SEGMENT_FULL: gw("Run pack again: the next segment takes the rest."),
  PACK_FOREIGN_STORAGE: gw("Check that gateway.json names this record directory's storage binding, then run pack again."),
  PRIVATE_FILE_INVALID: gw("Make the file or directory the detail names owner-only (0600 for a file, 0700 for a directory), with one link and no group- or other-writable ancestor, then run the command again."),
  PRIVATE_FILE_TOO_LARGE: gw("Check where the file came from, and restore it from a verified copy.", { sentence: "A file this command reads is larger than its limit." }),
  PROFILE_MISMATCH: gw("Check that gateway.json names the history this gateway serves (its id, domain and binding), then run the command again.", { sentence: "gateway.json does not match the history it names." }),
  WALK_CHANGED: gw("Make sure nothing else writes to the case while the command runs, then run it again.", { sentence: "A file of the case changed while the command read it." }),
  FILE_CHANGED: gw("Make sure nothing else writes to the file while the command runs, then run it again."),
  DISPATCH_STARTED: gw("Run " + INSPECT + " for this call before any other action, and resolve its outcome with the provider.", { sentence: "A dispatch was started for this call." }),
  DISPATCH_NOT_STARTED: gw("Run " + INSPECT + " and follow what it names."),
  TRUST_ROOT_INVALID: gw("Restore the trust root file gateway.json names from a verified copy, then run the command again.", { sentence: "The trust root file is not valid." }),
  GATEWAY_UNAVAILABLE: gw("Run the command again. If it repeats, report it to the maintainers with the command you ran."),
  GATEWAY_CONFIGURATION_UNAVAILABLE: gw("Correct gateway.json as the detail says, then start the gateway again."),
  RECORD_NAME_INVALID: gw("Compare the record directory with your last snapshot and move out the file whose name the gateway does not write.", { sentence: "The record directory holds a file whose name the gateway does not write." }),
  RECORD_CAPACITY: gw("Review the entries the detail names and move them out of the record directory, then run the command again."),
  INSPECTION_DENIED: gw("Run inspect as the owner of the record directory, with this case's history and storage.", { sentence: "This inspection is not allowed here." }),
  RELAY_WRITER_REQUIRED: gw("Add a connector session to the gateway configuration, or run the relay command against the gateway that holds this history's writer.", { sentence: "The relay needs the history's writer, and this command does not hold it." }),
  RELAY_VERSION_REQUIRED: gw("Upgrade the history's version set as docs/OPERATOR.md describes, then run the relay command again."),
  HOST_NOT_OWNED: gw("Another process holds this record directory's host lease. Stop it, or run irontrellis-mcp-ops recover-dead-host --storage <records> if its host is gone, then run the command again.", { sentence: "This command does not hold the record directory's host lease." }),
  HOST_STILL_RUNNING: gw("Stop the gateway that holds the host lease, then run the command again."),
  HOST_RECOVERY_UNVERIFIED: gw("Confirm that the old host is stopped, then run recover-dead-host again.", {
    // MR-224 N1: a lease of another container, boot or namespace, an older format, or an unreadable machine id: recover-dead-host cannot judge it.
    reasons: { PLACE_UNPROVEN: { nextStep: "Confirm on the machine, boot and container that wrote it that the recorded holder has stopped. Then stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, and start again." },
      // Batch 15 (EMPTY-LEASE-DESIGN-03.md sections 3 and 6; Astra round 3): a lease that is not a supported record. The same texts
      // as operations.ts's constants (W1r, W3 as amended, W4, W8, W9, W11, W12); refused, and the file kept.
      LEASE_UNFINISHED: { nextStep: "Nothing was removed. gateway-host.lock.json is empty, and a gateway that is starting leaves it empty for a moment, so it is removed only when you confirm that nothing is running. Stop every gateway and operator command for this storage directory, then run recover-dead-host again with --confirm-all-stopped." },
      LEASE_RECORD_INVALID: { nextStep: "Nothing was removed. If a newer gateway uses this storage directory, use that version. Otherwise stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again." },
      LEASE_UNREADABLE: { nextStep: "Nothing was removed. Stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again." },
      LEASE_NOT_EXAMINED: { nextStep: "Nothing was removed. Check that this account can read the storage directory and that no other program holds the file, then try again." },
      LEASE_CHANGED: { nextStep: "Nothing was removed. Something is still using this storage directory: wait for it to finish or stop it, then try again." },
      EXCLUSIVE_ACCESS_NOT_ESTABLISHED: { nextStep: "Nothing was removed. Exclusive access to gateway-host.lock.json could not be established: another program may have it open, or access was refused. Close any program that may use this storage directory (a gateway, an operator command, a backup or virus scanner), then run the command again." },
      EXCLUSION_UNPROVEN: { nextStep: "Nothing was removed. Stop every gateway and operator command for this storage directory, then have the owner of the storage directory check gateway-host.lock.json before anything else is done with it." } } }),
  // Batch 15 (design-03 section 4, W5): the empty lease was removed; the removal could not be confirmed on disk.
  HOST_RECOVERY_INCOMPLETE: gw("Run the command again: if gateway-host.lock.json is no longer there, start the gateway.", { effect: "possible", sentence: "The empty lease file was removed, but the removal could not be confirmed on disk." }),
  // Batch 15 (Astra round 3 point 2): a link-back removed its set-aside name and could not verify the restoration.
  HOST_ROLLBACK_INCOMPLETE: gw("Stop every gateway and operator command for this storage directory, and have the owner of the storage directory check gateway-host.lock.json and gateway-host.lock.json.guard before starting again.", { effect: "possible", sentence: "The temporary name was removed, but the original name could not be verified." }),
  HOST_LOCK_INVALID: gw("Compare the record directory's lease file with your last snapshot; restore it, then run the command again."),
  ACCESS_NOT_CURRENT: gw("Start a new session, then run the command again.", { sentence: "The session's access is not current." }),
  FORMAT_READ_ONLY: gw("Migrate the history to format 2 (irontrellis migrate) and point gateway.json at the migrated file."),
  WRITTEN_PENDING: gw("Do not retry. Run " + INSPECT + " and settle the history's pin or witnesses before another action.", { effect: "recorded" }),
  WRITTEN_UNATTESTED: gw("Do not retry. Run irontrellis repin once the signer answers.", { effect: "recorded" }),
  WRITE_UNCONFIRMED: gw("Inspect the history before retrying: the write may have reached it.", { effect: "possible" }),
  // The pack codes and OUTCOME_UNKNOWN arise inside multi-step commands, which state "possible" by operation (§3).
  OUTCOME_UNKNOWN: gw("Resolve the call's outcome with the provider before repeating it."),
  EVIDENCE_INVALID: gw("Run the command again. If it repeats, report it to the maintainers with the command you ran."),
  OWNER_WRITE_HEAP_TOO_SMALL: gw("Run the command again with the larger heap the detail names."),
  UNKNOWN_AUTHORITY: gw("Check the authority id with irontrellis status, then run revoke again."),
  DELAYED: gw("Wait, then make the call again."),
  OPERATION_UNAVAILABLE: gw("This is a defect: report it to the maintainers with the command you ran.", { sentence: "The command stopped on an error it does not name." }),
  LOGICAL_INDEX_CHECKSUM: gw("Make sure nothing else writes to the temporary directory, then run the command again.", { sentence: "This command's own temporary file (a spilled index page) was changed while it ran. The command stopped." }),
  FILE_UNAVAILABLE: gw("Check that the file is present and readable by this user, then run the command again."),
});
export const DEFAULT_STEP = "Correct the cause the detail names, then run the command again. If the detail names none, report it to the maintainers with the command you ran.";

/** The words of the effect sentence per ops operation (MR-175). Multi-step commands never state "nothing" (§3). */
export const OPS_EFFECT_WORDS: Readonly<Record<string, Readonly<{ none: string; where: string; multiStep?: true }>>> = Object.freeze({
  inspect: { none: "Nothing was reported.", where: INSPECT },
  verify: { none: "Nothing was verified.", where: "the snapshot directory" },
  snapshot: { none: "No snapshot was created.", where: "the snapshot directory" },
  revoke: { none: "Nothing was revoked.", where: "irontrellis-mcp-ops inspect --history <history> --storage <records>" },
  "recover-dead-host": { none: "Nothing was changed.", where: "the record directory's host lease" },
  "recover-storage": { none: "Nothing was changed.", where: INSPECT, multiStep: true },
  pack: { none: "Nothing was packed.", where: INSPECT, multiStep: true },
  "reconcile-fenced": { none: "Nothing was changed.", where: INSPECT, multiStep: true },
  "relay-queue": { none: "Nothing was changed.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-cancel": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-hold": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-release": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-reschedule": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  start: { none: "Nothing was started: the gateway is not running.", where: "the record directory" },
  setup: { none: "Nothing was created.", where: "the setup directory", multiStep: true },
});
