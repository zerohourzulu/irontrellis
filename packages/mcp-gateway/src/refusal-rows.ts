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
  CAPACITY_RESERVED: core("none", "Only control events can be written to this history now. For new work, stop every gateway, hook and agent of this history. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act.", "Only control calls are accepted now; ask the operator of this gateway to start a new history for new work."),
  CAPACITY_INCOMPATIBLE: core("none", "Check the capacity settings in the gateway configuration against the history's genesis, then run the command again."),
  CAPACITY_EVENT_LIMIT: core("none", "Make the call with smaller arguments: one event of this history cannot hold it.", "Make the call again with smaller arguments."),
  CAPACITY_BATCH_UNSUPPORTED: core("none", "Write the events one at a time: this history does not admit batched writes."),
  CAPACITY_EXPECTED_HEAD_REQUIRED: core("none", "Name the expected head for this write, then run it again."),
  INVALID_INPUT: core("none", "Correct the argument or file the detail names, then run the command again.", "Correct the arguments of the call, then make it again."),
  OUTPUT_LIMIT_EXCEEDED: core("none", "Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6.", "Stop and report this permission check to the operator."),
  INVALID_HISTORY: core("none", "Stop writers and keep the history and its side files unchanged. Run irontrellis verify on it and read the failure code. Put nothing in its place before you know what failed: docs/OPERATOR.md, \"Incident playbook\", has the steps for each case."),
  HISTORY_LIMIT: core("none", "Keep this history as a read-only archive: it has reached a hard limit of an older engine. Start a new history at a fresh path. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one."),
  HISTORY_EXISTS: core("none", "Leave it and its companion files untouched: it may be your live history (look with irontrellis --history <path> status). Check the exact target path and any migration plan and fence. For an unrelated new history, choose a fresh private directory."),
  PROFILE_MISMATCH: core("none", "Check that the configuration names the history this gateway serves (owner, domain and policy), then run the command again."),
  CLOCK_INVALID: core("none", "If this host's clock gives no valid time, correct it. Otherwise check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history.", "Ask the operator of this gateway to check the host clock."),
  HISTORY_CONFLICT: core("none", "Run the command again: another writer changed the history while it ran.", "Make the call again."),
  POLICY_EVIDENCE_UNAVAILABLE: core("none", "Supply the policy evidence this decision needs, then run the command again."),
  RUNTIME_NOT_CURRENT: core("none", "Restart the session: it is fenced, expired or superseded. First check irontrellis handover <agent> --history <file> with the owner and confirm why it ended.", "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT."),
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
  CAPACITY_CONTROL_ONLY: core("none", "Keep this history: it admits only control events now. Start a new history at a fresh path for new work, with a larger capacity if you need one. Follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one.", "Only control calls are accepted now; ask the operator of this gateway to start a new history for new work."),
  HISTORY_FILE_LIMIT: core("none", "Stop every gateway, hook and agent of this history: it has reached its size limit. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive."),
  MIGRATION_UNSUPPORTED: core("none", "Check the migration's preconditions in docs/OPERATOR.md: this history cannot be re-recorded under format 2 as it is."),
  KEY_EXISTS: core("none", "Leave the key file in place. Before anything is changed, check which key it is and who holds it: compare its credential with irontrellis owner status of each history that may use it, and look for a pending key change. For a separate new history, use a fresh private directory."),
  ANCHOR_LOG_UNREADABLE: core("none", "Repair or restore the anchor log (or archive it deliberately), then run the command again."),
  WITNESS_UNREADABLE: core("none", "Stop writers, keep the file untouched and make a private copy of it before you repair or replace it. For the witness state file, ask for help first: docs/OPERATOR.md, \"Ask for help after a refusal\"."),
  // W1 witness-state fix (WITNESS-STATE-FIX-DESIGN-02): the side file may have been replaced ("possible"); never "run it again" blindly.
  WITNESS_STATE_CONFLICT: core("possible", "Stop the other writers of this history (an older IronTrellis release included), check the side file with irontrellis witness status --no-remote --json, and reconcile it with what you intended before acting again. Do not repeat a creation or a change that was recorded."),
  WITNESS_UNAVAILABLE: core("none", "Bring the remote witness back (or wait until it holds the latest head), run irontrellis witness sync, then run the command again. For a refused tool call, check irontrellis witness status --history <file> and compare the original job with provider receipts first.",
    "Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under WITNESS_UNAVAILABLE. Do not submit the call again while its outcome is unknown."),
  WITNESS_SPLIT_VIEW: core("none", "Stop all writers. Leave <history>.witness.json in place and find out why the witness showed two versions of its log. While this file records the alarm, witness remove and witness add are refused. If either the history or the witness was restored from a backup, or you're unsure, preserve both logs and contact us privately. Moving the file can hide lost entries, including a revocation."),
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
  CAPACITY_EXCEEDED: core("none", "Stop every gateway, hook and agent of this history: it reached a hard limit. Start a new history with irontrellis init and follow \"Moving to a new history\" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive."),
  EFFECT_LIMIT: core("none", "Open a new intent: this one has its maximum number of effect records."),
  COUNTERPARTY_SIGNATURE_INVALID: core("none", "Check the counterparty's registered key and its envelope, then run the command again."),
  REFUSAL_NOT_REPRODUCED: core("none", "Check the request against the history's current state: the recorded refusal does not reproduce."),
  CLOCK_AHEAD_OF_READER: core("none", "Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history.", "Ask the operator of this gateway to check the host clock."),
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
  TOOL_CHANGED: "This tool no longer is what the operator of this gateway approved, so it is not called. Tell the operator; listing the tools or making the call again does not help.",
  CATALOG_LIMIT: "Tell the operator of this gateway: the server behind it now lists more tools than the gateway can check. Making the call again does not help.",
  CATALOG_CONFLICT: "Ask the operator of this gateway to resolve the conflicting tool names.",
  NOT_A_JOB: "Call it as an ordinary tool: it is not a gateway job.",
  RESPONSE_LIMIT: "Make a call whose answer is smaller.",
  UNSUPPORTED_RESULT: "Ask the operator of this gateway about the upstream tool's result form.",
  UPSTREAM_UNAVAILABLE: "Make the call again later; ask the operator of this gateway if it repeats.",
  UPSTREAM_RATE_LIMIT: "Make the call again after the time the refusal names.",
  HOST_NOT_OWNED: "Ask the operator of this gateway: another process holds its record directory.",
  ACCESS_NOT_CURRENT: "Ask the gateway operator to look at the gateway's log, and check whether the earlier request took effect before trying again.",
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
  ADMISSION_MISMATCH: gw("Keep the history and record directory together. Check that both belong to the same case and compare them with a verified backup. Do not edit the records by hand.", { sentence: "A record in the record directory does not match the admission the history holds for it." }),
  SNAPSHOT_INVALID: gw(UNUSABLE_SNAPSHOT, { sentence: "The snapshot directory does not verify." }),
  SNAPSHOT_MISMATCH: gw(UNUSABLE_SNAPSHOT, { sentence: "The snapshot does not match its manifest, or a record in it does not match the signed history." }),
  SNAPSHOT_UNSUPPORTED: gw("Take the snapshot with a release that supports this case's format, or migrate the history first.", { sentence: "This release cannot snapshot or verify a case in this form.",
    reasons: {
      PACK_RECOVERY_NEEDED: { nextStep: "Run irontrellis-mcp-ops pack --config <gateway.json>, then take the snapshot again. If pack answers with held, follow the nextStep it gives first." },
      CONFIGURATION_REQUIRED: { nextStep: "Take the snapshot again with --config <gateway.json>. If it was given, check that it is the gateway.json of this history and names its present storage id." },
    } }),
  SNAPSHOT_TOO_LARGE: gw("Pack the record directory (irontrellis-mcp-ops pack --config <gateway.json>), then take the snapshot again.", { sentence: "The case holds more entries than a snapshot of this history may." }),
  SNAPSHOT_TARGET_INVALID: gw("Name a new, absent directory inside an owner-only parent with --directory, then run snapshot again.", { sentence: "The snapshot target cannot be used." }),
  HISTORY_CHANGED_DURING_SNAPSHOT: gw("Make sure no gateway, restore, copy, backup or sync tool is writing to the history or the files beside it, then run snapshot again."),
  READ_UNAVAILABLE: gw("Check that the files the detail names are present and readable by this user, then run the command again.", { sentence: "A file this command reads could not be read." }),
  PACK_INVALID: gw(PRESERVE_PACKED, { sentence: "A file in packed/ is not in the form packing writes." }),
  PACK_TAMPERED: gw(PRESERVE_PACKED, { sentence: "A file in packed/ does not match the record it belongs to.",
    // A release before this one could leave such a gap after an interrupted pack: no backup holds that index, and the loose originals are all there.
    reasons: {
      PACK_INDEX_MISSING: { nextStep: "Preserve the history and packed files as evidence. Restore the missing index from a verified backup. If no backup ever held it, an interrupted pack left the gap: stop the gateway, move the files of that number and of every higher number out of the record directory, keep them (they may hold the only copy of a call), and run irontrellis-mcp-ops pack --config <gateway.json>. It packs again only calls whose original record files are intact and names the others under ineligible; a later snapshot does not name them." },
      SEGMENT_MISSING: { nextStep: "Preserve the history and packed files as evidence. Restore the missing segment from a verified backup, then take the snapshot again. If no backup holds it, stop the gateway, move the files of that number and of every higher number out of the record directory, keep them (they may hold the only copy of a call), and run irontrellis-mcp-ops pack --config <gateway.json>. It packs again only calls whose original record files are intact and names the others under ineligible; a later snapshot does not name them." },
    } }),
  PACK_UNKNOWN_ENTRY: gw("Compare packed/ with your last snapshot, move the file the detail names out of packed/, then run the command again.", { sentence: "packed/ holds a file that packing does not write." }),
  PACK_NAMESPACE_TOO_LARGE: gw("Compare packed/ with your last snapshot and restore it; remove nothing by hand.", { sentence: "packed/ holds more files than this history accounts for.",
    reasons: { HIGH_WATER_MISSING: { nextStep: "Put back the history and the record directory that belong together, from the same backup." } } }),
  PACK_EXISTS: gw("A file this pack would create already exists. Preserve the record directory and compare the packed files with a verified backup. Do not remove the file by hand."),
  PACK_STALE: gw("Run pack again: a call changed while it was being packed."),
  PACK_ITEM_TOO_LARGE: gw("Leave the call unpacked: one of its files is larger than a packed segment may hold."),
  PACK_DUPLICATE_OPERATION: gw(PRESERVE_PACKED),
  PACK_SEGMENT_FULL: gw("Run pack again: the next segment takes the rest."),
  PACK_FOREIGN_STORAGE: gw("Check that gateway.json names this record directory's storage binding, then run pack again."),
  PRIVATE_FILE_INVALID: gw("Move the case to a private location. Leave shared system folders such as /tmp unchanged. Use owner-only case directories (0700) and regular files (0600) with one link each. Check the path for links and writable ancestors before retrying."),
  PRIVATE_FILE_TOO_LARGE: gw("Check where the file came from, and restore it from a verified copy.", { sentence: "A file this command reads is larger than its limit." }),
  PROFILE_MISMATCH: gw("Check that gateway.json names the history this gateway serves (its id, domain and binding), then run the command again.", { sentence: "gateway.json does not match the history it names." }),
  WALK_CHANGED: gw("Make sure nothing else writes to the case while the command runs, then run it again.", { sentence: "A file of the case changed while the command read it." }),
  FILE_CHANGED: gw("Make sure nothing else writes to the file while the command runs, then run it again."),
  DISPATCH_STARTED: gw("Do not send the work again. For an exactly-once job, check irontrellis_status with inspection permission. Resolve any uncertainty with the provider.", { sentence: "A dispatch was started for this call." }),
  DISPATCH_NOT_STARTED: gw("For an exactly-once job, check irontrellis_status with inspection permission. If the outcome remains unclear, check with the provider before starting the work another way."),
  TRUST_ROOT_INVALID: gw("Restore the trust root file gateway.json names from a verified copy, then run the command again.", { sentence: "The trust root file is not valid." }),
  GATEWAY_UNAVAILABLE: gw("Read the gateway's standard error (an MCP client keeps it in its log): an upstream program that could not be reached is named there. If it names none, run the command again, and if it repeats, report it to the maintainers with the command you ran."),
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
  ACCESS_NOT_CURRENT: gw("Ask the gateway operator to look at the gateway's log, and check whether the earlier request took effect before trying again.", { sentence: "The gateway could not confirm that the session's access is current." }),
  FORMAT_READ_ONLY: gw("Migrate the history to format 2 (irontrellis migrate) and point gateway.json at the migrated file."),
  WRITTEN_PENDING: gw("Do not retry. Run irontrellis-mcp-ops inspect --config <gateway.json> to check the local pin. Check any remote witnesses separately and settle the recorded change before continuing.", { effect: "recorded" }),
  WRITTEN_UNATTESTED: gw("Do not retry. Run irontrellis repin once the signer answers.", { effect: "recorded" }),
  WRITE_UNCONFIRMED: gw("Inspect the history before retrying: the write may have reached it.", { effect: "possible" }),
  // The pack codes arise inside multi-step commands, which state "possible" by operation (§3).
  OUTCOME_UNKNOWN: gw("Resolve the call's outcome with the provider before repeating it.", { effect: "possible" }),
  EVIDENCE_INVALID: gw("Run the command again. If it repeats, report it to the maintainers with the command you ran."),
  OWNER_WRITE_HEAP_TOO_SMALL: gw("Run the command again with the larger heap the detail names."),
  UNKNOWN_AUTHORITY: gw("Find the authority id with irontrellis handover <agent>, which lists the permissions of an agent, then run revoke again."),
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
  revoke: { none: "Nothing was revoked.", where: "the history for the authority revocation" },
  "recover-dead-host": { none: "Nothing was changed.", where: "the record directory's host lease" },
  "recover-storage": { none: "Nothing was changed.", where: "the recorded storage generation and its publication in the record directory", multiStep: true },
  pack: { none: "Nothing was packed.", where: "the packed files and indexes in the record directory with " + INSPECT, multiStep: true },
  "reconcile-fenced": { none: "Nothing was changed.", where: "the admission in the history and its local stop or recovery permit", multiStep: true },
  "relay-queue": { none: "Nothing was changed.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-cancel": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-hold": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-release": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  "relay-reschedule": { none: "Nothing was written.", where: "irontrellis-mcp-ops relay-queue --config <gateway.json>" },
  start: { none: "Nothing was started: the gateway is not running.", where: "the record directory" },
  setup: { none: "Nothing was created.", where: "the setup directory", multiStep: true },
  create: { none: "Nothing was created.", where: "the history named with --history" },
  renew: { none: "Nothing was changed.", where: "the history and gateway.json" },
});
