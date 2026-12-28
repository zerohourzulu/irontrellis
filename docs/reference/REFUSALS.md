# Refusals: what each one means and what to do next

When an IronTrellis command refuses, it says why with a short code, an optional subreason, a sentence, a next step and
what the refusal did to your files. This page lists those for every command, so you can look a code up and see what
it asks of you. It is generated from the tables the commands print from. For some codes the command picks a more exact
step while it runs, from what it found. When the step it prints differs from this page, follow the printed one.

Each table has the same columns:

- **Code**: the value a script can branch on (`reason`, `code` or `error.code`, depending on the command).
- **Meaning**: the sentence the command prints when the refusal has no more specific text.
- **Next step**: what to do. Some refusals give a more specific step for a subreason; those rows follow the code.
- **Effect**: what happened to your files. *Nothing changed* means the refusal came before any write. *May have
  written: check first* means a write may have reached a file; follow the next step before you try again. *Recorded*
  means the change is in the history and only a later step failed; do not repeat it.

A command never prints an internal message, a stack trace or a file path as its only explanation. A path the refusal
names is printed as its own field (`path`, `target` and so on), so you can copy it without parsing a sentence.

The command tries to record each refusal for the operator, as one line in the operator-record store on this computer, so that
the next operator's briefing (`irontrellis brief`) can show it. Above the daily limit it can count a refusal without adding a line.
Usage errors, unknown commands, `--help` and a confirmation you
declined yourself are not recorded. The line holds the code, the subreason, the effect, the command and the history's path,
never a sentence or anything you typed. The Effect column speaks of the history and its files; that line is not one of
them. The store is advisory and not signed: see [sign-in briefings](operator-briefings.md).

## How each command shows a refusal

| Command | Where it goes | Fields |
|---|---|---|
| irontrellis | stderr (text) or stdout (--json) | Text: `error: CODE [SUBREASON] — sentence` and a `Next:` line. JSON: error.code, error.message, error.context, error.nextStep, error.outcome, error.fields |
| irontrellis-mcp-ops (inspect, verify, snapshot and the others) | stderr, one JSON line | status, reason, errorReason, detail, nextStep, and any path fields |
| irontrellis-mcp-ops relay-* | stdout, one JSON line | status, reason, errorReason, written, relay, message, nextStep |
| irontrellis-mcp-gateway start | stderr, one JSON line | status, reason, code, errorReason, detail, nextStep |
| MCP client of the gateway | the tool call's answer | status, reason, mayHaveCommitted, detail, nextStep, outcome; storageReason and remedy for storage refusals |
| irontrellis-hook | stderr, and the reply to the agent | `irontrellis-hook: message [CODE SUBREASON] effect Next: step` |
| irontrellis-witness | stderr (text) or stdout (--json) | Text: `message [CODE]` and a `Next:` line. JSON: error.code, error.message, error.errorReason, error.nextStep, error.outcome |
| irontrellis-evidence | stderr (start) or the tool call's answer | status, reason, code, errorReason, detail, nextStep, outcome |

## irontrellis

The command's own codes:

| Code | Meaning | Next step | Effect |
|---|---|---|---|
| `ANCHORS_NOT_FOUND` | There is no anchor log at the path given with --anchors-file. | Check the path given with --anchors-file, then run the command again. | Nothing changed |
| `ANCHOR_ATTEMPT_PENDING` | An earlier anchor submission is unresolved. | Finish the earlier anchor attempt (irontrellis anchor --complete `<attempt>`) before starting another. | Nothing changed |
| `ANCHOR_DISCLOSURE_SUPERSEDED` | This anchor disclosure request was superseded: the history moved while it waited for approvals. | Start the anchor ceremony again against the current head. | Nothing changed |
| `ANCHOR_DISCLOSURE_SUPERSEDE_FAILED` | The history moved while this anchor's co-signing ceremony waited, and its prepared request could not be marked superseded. | Remove the prepared request file the message names so no co-signer approves it, then start the anchor ceremony again. | May have written: check first |
| `ANCHOR_JOURNAL_MISSING` | The disposition journal of an anchor attempt is missing. | Restore the journal; if it is lost and the original submitting command has finished, use anchor --abandon `<attempt>` --lost-journal --reason '`<why>`' with the original history and journal paths. | Nothing changed |
| `ANCHOR_LOG_REJECTED` | The anchor target refused the head attestation; nothing was recorded. | Check the anchor target's configuration and what it accepts, then run the command again. | Nothing changed |
| `ANCHOR_LOG_UNAVAILABLE` | The anchor target could not be reached or written; nothing was recorded. | Check that the anchor target is reachable and writable, then run the command again. | Nothing changed |
| `ANCHOR_RECEIPT_INVALID` | The Rekor log's answer did not verify against the pinned log key, so nothing was recorded in the history (the entry may still be in the log). | Check the pinned Rekor log key and the network path to the log, then run the command again. | Nothing changed |
| `ANCHOR_RECORD_PENDING` | The verified Rekor receipt is retained, but it is not recorded in the history yet. | Run irontrellis anchor --complete `<attempt>` with the same history and disposition log. | May have written: check first |
| `ANCHOR_WRITER_CONFIRMATION_REQUIRED` | The original anchor writer ran on another host, so this host cannot tell whether it has stopped. | Confirm that the original writer has stopped, sign that statement with the command the message names, then run the command again. | Nothing changed |
| `BRIEFING_NOT_ACKNOWLEDGED` | The briefing was not marked as seen. Nothing was recorded. | Run irontrellis doctor `<history>` --offline to check local records for the same history. After resolving the problem, retry irontrellis brief --history `<history>` --ack. Nothing else waits for this mark. | Nothing changed |
| `CONTINUITY_DIRECTORY_OPTION` | A Continuity 0.3 directory opens read-only, so this option does not apply to it. | Run verify without the option the message names to check the directory read-only. | Nothing changed |
| `COSIGN_BASE_CHANGED` | The base evidence for this co-signing changed after it was checked; nothing was signed. | Check the base evidence again, then run the co-signing again. | Nothing changed |
| `COSIGN_BASE_EVIDENCE_INVALID` | The base evidence for this co-signing is not authenticated evidence of the exact base; nothing was signed. | Supply authenticated evidence of the exact base (your own signed pin, a trusted replica or a pinned witness receipt), then run the command again. | Nothing changed |
| `COSIGN_BASE_EVIDENCE_NOT_INDEPENDENT` | The base evidence is not independent of the requester; nothing was signed. | Use your own signed pin, a --trusted-history replica or a pinned witness receipt as the base, then run the command again. | Nothing changed |
| `COSIGN_BASE_MISMATCH` | The prepared event and your independent history name different bases; nothing was signed. | Refresh the history ID, domain, position and head hash through your trusted source before signing. | Nothing changed |
| `COSIGN_BASE_REQUIRED` | This co-signing needs independently trusted base evidence; nothing was signed. | Supply your own --trusted-history or independently verified head evidence, then run the command again. | Nothing changed |
| `COSIGN_BASE_UNAVAILABLE` | The base evidence for this co-signing cannot be read; nothing was signed. | Check that the base evidence file is present, private and readable, then run the command again. | Nothing changed |
| `COSIGN_CONFIRMATION_REQUIRED` | Signing needs a confirmation and this is not a terminal; nothing was signed. | Read the event and its context, then pass --yes to sign it. | Nothing changed |
| `COSIGN_CONSENT_REQUIRED` | This co-signing needs the matching signed disclosure first; nothing was signed. | Start with the matching disclosure, then sign the resulting control events. | Nothing changed |
| `COSIGN_DECLINED` | The co-signing was declined; nothing was signed. | Run the command again when you mean to sign. | Nothing changed |
| `COSIGN_DIR_UNSAFE` | The --cosign-dir directory is missing or not private; nothing was signed or written. | Use a private directory (mode 0700, owned by you, not a symbolic link) for --cosign-dir, then run the command again. | Nothing changed |
| `COSIGN_ENTRY_INVALID` | A co-signing entry file is not valid; nothing of the event was written. | Remove or replace the invalid entry file in the co-signing directory, then run the command again. | Nothing changed |
| `COSIGN_FILE_EXISTS` | A co-signing file already exists at that path; nothing was overwritten. | Leave it in place: it may hold a signature another owner needs. Choose another file, then run the command again. | Nothing changed |
| `COSIGN_NOT_ELIGIBLE` | This key has nothing to approve for this operation; nothing was signed. | Sign with a key the operation still needs. | Nothing changed |
| `COSIGN_OPERATION_INVALID` | The co-signing operation is not valid (its identifiers, head, deadline or rounds); nothing was signed. | Prepare the operation again and share the new request. | Nothing changed |
| `COSIGN_PREFIX_INVALID` | A preceding signed event does not replay from your independent history; nothing was signed. | Check the operation against your trusted history before signing. | Nothing changed |
| `COSIGN_PREPARED_CHANGED` | The operation request changed after it was reviewed; nothing was signed. | Read the request again, then run the co-signing again. | Nothing changed |
| `COSIGN_PREPARED_INVALID` | The operation request is not a stable, privately owned and valid file; nothing was signed. | Ask for the request again and keep it in a private directory, then run the command again. | Nothing changed |
| `COSIGN_QUORUM_MISMATCH` | The signature threshold or eligible owners differ from the rule at your verified head; nothing was signed. | Check the operation's owner rule against your trusted history before signing. | Nothing changed |
| `COSIGN_SIGNER_CHANGED` | The co-signer key changed after the operation was checked; nothing was signed. | Check which key you sign with, then run the co-signing again. | Nothing changed |
| `COSIGN_TIMEOUT` | The co-signing deadline passed before every approval arrived. | Prepare the operation again with a new deadline (--cosign-timeout), and collect the approvals in time. | May have written: check first |
| `DEMO_FAILED` | The demo scenario did not complete. | Run irontrellis demo again; if it fails again, report this to the maintainers. | Nothing changed |
| `DISPOSITION_IMPORT_UNCONFIRMED` | Some lines to import are unsigned or signed by a key this history does not know; nothing was imported. | Review the lines the message lists, then confirm the import as the message says. | Nothing changed |
| `DISPOSITION_INPUT_INVALID` | An override intent this command needs is missing; nothing was recorded. | Run the command again from the start so it plans its intent. | Nothing changed |
| `DISPOSITION_LOG_AMBIGUOUS` | This history has more than one disposition log holding lines and none is chosen; nothing was recorded. | Choose the disposition log with --disposition-log `<file>`, then run the command again. | Nothing changed |
| `DISPOSITION_LOG_BINDING_INCOMPLETE` | The record of this history's disposition log is incomplete; nothing was recorded. | Run irontrellis dispositions show, and choose the log with --disposition-log `<file>`. | Nothing changed |
| `DISPOSITION_LOG_BINDING_UNCERTAIN` | The record of this history's disposition log was replaced, but its folder could not be synced. | Run irontrellis dispositions show to see which log the history names, then run the command again. | May have written: check first |
| `DISPOSITION_LOG_BINDING_UNREADABLE` | The record of this history's disposition log cannot be read; nothing was recorded. | Check the record file, or give --disposition-log `<file>`, then run the command again. | Nothing changed |
| `DISPOSITION_LOG_CHANGED` | The disposition log or the history changed after it was reviewed; nothing was written. | Run the dry run again and review the new list. | Nothing changed |
| `DISPOSITION_LOG_NOT_TORN` | The disposition log has no damaged end, so there is nothing to repair. | Nothing more is needed. irontrellis dispositions show lists the log. | Nothing changed |
| `DISPOSITION_LOG_TORN` | The disposition log ends in a damaged line, as a write that was cut off leaves it. Nothing more is recorded in it until it is repaired. | Run irontrellis dispositions repair --reason `<text>`: it keeps the damaged bytes beside the log. Then run the command again. | Nothing changed |
| `DISPOSITION_LOG_UNAVAILABLE` | The disposition log cannot be read or written; nothing was recorded. | Check that the disposition log is present, private and writable by this user (if this history was moved or copied, name its log with --disposition-log `<file>`), then run the command again. | Nothing changed |
| `FILE_EXISTS` | A file already exists at that path; it was left as it is. | Leave it in place: it may hold a key in use. Choose another path, then run the command again. | Nothing changed |
| `FILE_NOT_FOUND` | There is no file at the path given. | Check the path the message names, then run the command again. | Nothing changed |
| `FILE_UNAVAILABLE` | A file this command needs cannot be used. | Check that the files the command names are present and readable by this user, then run the command again. | Nothing changed |
| `FILE_UNWRITABLE` | The file cannot be created at that path (a missing directory, no permission, or a name too long); nothing was recorded. | Create the directory or choose a path this user can write, then run the command again. | Nothing changed |
| `HELPER_APPROVAL_FAILED` | The approval step did not write the approval of the Windows publication helper. | An administrator must run the command in an elevated terminal on this computer (a terminal opened with Run as administrator). | Nothing changed |
| `HISTORY_CHANGED` | The history file changed while it was being verified, so the identity checked first may not be the verified file's; verify a copy nothing else writes to. | Copy the history while nothing writes to it, and verify the copy. | Nothing changed |
| `HISTORY_EMPTY` | The history file has no events. | Check that --history names the history you meant; a new history is created with irontrellis init. | Nothing changed |
| `HISTORY_ID_MISMATCH` | The history's id is not the one you gave: this is a different history (or a substitute), so nothing in it is established. | Check that the file is the history you meant, and compare its id with the one you trust. | Nothing changed |
| `HISTORY_NOT_FOUND` | There is no history file at that path. | Check the path given with --history (or IRONTRELLIS_HISTORY), then run the command again. | Nothing changed |
| `HISTORY_REQUIRED` | Name the history file with --history `<file>` or the IRONTRELLIS_HISTORY environment variable. | Pass --history `<file>` (or set IRONTRELLIS_HISTORY), then run the command again. | Nothing changed |
| `INPUT_TOO_LARGE` | An input named on the command line is larger than this command reads. | Pass a smaller input, or a regular file instead of a pipe, then run the command again. | Nothing changed |
| `INTERNAL_ERROR` | The command stopped on an internal error; its details are not shown. | Run irontrellis verify on the history, then report this to the maintainers with the command you ran. | Nothing changed |
| `MIGRATED_INTENT` | This intent was admitted before the history was migrated; its recorded admission can only be re-evaluated on the legacy source archive. | Re-evaluate the intent on the legacy source archive of the migration. | Nothing changed |
| `NEXT_KEY_NOT_FOUND` | There is no next-key file or reference at the path given. | Bring the next-key file back from offline storage, or pass the right path, then run the command again. | Nothing changed |
| `NO_REKOR_ANCHORS` | The history records no Rekor anchor to check. | Record a Rekor anchor first (irontrellis anchor), then run the command again. | Nothing changed |
| `NO_WITNESS` | No remote witness is configured for this history or bound in it; add one with irontrellis witness add `<url>` --verifier-key `<key>`. | Add a witness with irontrellis witness add `<url>` --verifier-key `<key>`, then run the command again. | Nothing changed |
| `OPERATOR_STORE_NOT_INITIALIZED` | The shared operator-record store was not set up. | An administrator runs, as root: sudo irontrellis operator-store init --shared --group `<group>`, naming a group that exists; irontrellis operator-store status shows what is there now. | Nothing changed |
| `OVERRIDE_HISTORY_MOVED` | The history moved after this override was planned; the requested operation was not done. | Run the command again so the override is planned against the current head. | Nothing changed |
| `OVERRIDE_NEEDS_VERSION_2_3` | This override is recorded in the signed history, which needs version set 2.3; nothing was recorded. | Upgrade the history first (irontrellis upgrade --to 2.4), then run the command again. | Nothing changed |
| `OVERRIDE_REASON_INVALID` | The override reason is not valid; nothing was done. | Pass --reason with one line of up to 200 characters, then run the command again. | Nothing changed |
| `OVERRIDE_REASON_REQUIRED` | This command uses an override and needs a reason; nothing was done. | Read the notice, then pass --reason "`<why>`" (one line, up to 200 characters). | Nothing changed |
| `OWNER_KEYS_MISMATCH` | The history's first owner keys are not the ones you gave: it may be a substitute signed with other keys, so nothing in it is established. | Check that the file is the history you meant, and compare its owner keys with the ones you trust. | Nothing changed |
| `OWNER_KEY_REQUIRED` | This step needs the owner key, and there is none beside the history; nothing was written. | Put the owner key file beside the history (or run on the host that holds it), then run the command again. | Nothing changed |
| `OWNER_WRITE_HEAP_TOO_SMALL` | This process's memory limit is too small for this write; nothing was written. | Run the command with a larger memory limit, as the message says. | Nothing changed |
| `RECEIPT_INVALID` | The anchor target returned a receipt that cannot be recorded. | Check the anchor target's configuration (irontrellis anchor --help), then run the command again. | Nothing changed |
| `RECOVERY_CONFIRMATION_REQUIRED` | Owner recovery needs a confirmation and this is not a terminal; nothing was signed or written. | Read irontrellis owner recover … --dry-run, then pass --yes. | Nothing changed |
| `RECOVERY_DECLINED` | Owner recovery was declined; nothing was signed or written. | Run the command again when you mean to recover. | Nothing changed |
| `REFERENCE_NOT_FOUND` | There is no key reference at the path given. | Write the reference (irontrellis signer ref; for an owner key with --key-id <the id owner status names>) or pass the right path, then run the command again. | Nothing changed |
| `REKOR_ANCHOR_UNVERIFIED` | At least one Rekor anchor's receipt did not verify against the pinned log key (or is in a shape this release cannot check). | Check the pinned Rekor log key; treat the unverified anchors as unproven. | Nothing changed |
| `REPIN_REFUSED` | repin refused to attest the head: the pinned head or an anchor log shows that the file may have been cut back or replaced. Check the file, then run repin --accept-rollback to pin it as it is. | Check the history against your latest copy; to pin it as it is, run irontrellis repin --accept-rollback. | Nothing changed |
| `STORE_BUSY` | Another process holds the writer lock on this history. | Wait for the other writer to finish, then run the command again. | Nothing changed |
| `STORE_CONFLICT` | The history head moved while this command was running; retry. | Run the command again: another writer changed the history while it ran. | Nothing changed |
| `UNKNOWN_COMMAND` | That command does not exist; run irontrellis --help for the list. | Run irontrellis --help for the command list. | Nothing changed |
| `UNSUPPORTED_FORMAT` | This operation needs a format-2 history; migrate the file first (irontrellis migrate). | Migrate the history to format 2 (irontrellis migrate) and run the command against the migrated file. | Nothing changed |
| `UNSUPPORTED_VERSION` | The history or witness uses a version this command does not support. | Use a release of irontrellis that supports this version (irontrellis --version shows this one). | Nothing changed |
| `UPGRADE_CONFIRMATION_REQUIRED` | The upgrade needs a confirmation and this is not a terminal; nothing was written. | Read irontrellis upgrade --to `<set>` --dry-run, then pass --yes. | Nothing changed |
| `UPGRADE_DECLINED` | The upgrade was declined; nothing was written. | Run the command again when you mean to upgrade. | Nothing changed |
| `USAGE` | The command line is not valid; run the command with --help. | Run the command with --help, correct the command line, then run the command again. | Nothing changed |
| `VERIFICATION_FAILED` | The history did not verify; see the report for the failing check. | Read the failure code and any check details. Keep the history and its side files unchanged. docs/reference/operator-monitoring-incidents.md, "Verification failures", has the first response to each code. If the cause stays unclear, stop and report the code. | Nothing changed |
| `WRITTEN_UNATTESTED` | The event IS recorded in the history (do not retry it), but the owner's signer did not attest the new head afterwards: the pin keeps the owner's attestation of an earlier head (verify notes PIN_ATTESTED_EARLIER). Run irontrellis repin once the signer answers. | Do not retry the command: run irontrellis repin once the owner's signer answers. | Recorded |

Codes from the IronTrellis library, as this command explains them:

| Code | Meaning | Next step | Effect |
|---|---|---|---|
| `ANCHOR_LOG_UNREADABLE` | An anchor log of this history exists but cannot be read, so a rollback cannot be ruled out. Repair or restore it (or archive it deliberately), then run the command again. | Repair or restore the anchor log (or archive it deliberately), then run the command again. If you archive it, start a new log with irontrellis anchor; irontrellis verify misses the old entries from then on, and on each run --accept-missing-anchor-entries --reason `<text>` counts them as not checked. | Nothing changed |
| `ATTESTED_HEAD_COMMITMENT_MISMATCH` | An owner-signed reader pin names a canonical time this history does not have at that position: the owner key signed a head this history never had. Treat it as misuse of the key. | Keep the history and its reader pin as evidence and do not edit them. Handle it as misuse of the owner key (the incident playbook in docs/OPERATOR.md). | Nothing changed |
| `ATTESTED_STATE_ROOT_MISMATCH` | An owner-signed attestation (pin or anchor log) names a state root this history does not have at that position: the owner key signed a state this history never reached. Treat it as evidence of key misuse. | Keep the history and its attestations as evidence and do not edit them. Handle it as a compromised owner key (the incident playbook in docs/OPERATOR.md). | Nothing changed |
| `CAPACITY_BATCH_UNSUPPORTED` | This history does not admit batched writes. | Write the events one at a time: this history does not admit batched writes. | Nothing changed |
| `CAPACITY_CONTROL_ONLY` | This write was refused: the declared event budget (maxEvents) has no room for it; nothing was recorded. Revocations, terminations and lifecycle records of declared jobs still fit the event budget, in format 2 every control event. Other limits still apply. Keep this history, and start a new one at a fresh path for new work, with a larger maxEvents (or none) if you need one. | The owner checks irontrellis capacity --json: canDeclareJob says whether a new job fits (it needs 12 free event slots). Keep this history. If no new job fits, start a new history at a fresh path for new work, with a larger capacity if you need one. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed |
| `CAPACITY_EVENT_LIMIT` | The event is larger than this history's per-event bound allows. | Make the call with smaller arguments: one event of this history cannot hold it. | Nothing changed |
| `CAPACITY_EXCEEDED` | The history reached a hard limit (state records or file size) or its declared record capacity; nothing was recorded. | Stop every gateway, hook and agent of this history: it reached a hard limit. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive. | Nothing changed |
| `CAPACITY_EXPECTED_HEAD_REQUIRED` | This write needs the expected head to be named. | Name the expected head for this write, then run it again. | Nothing changed |
| `CAPACITY_INCOMPATIBLE` | This history's capacity profile is not compatible with the requested operation. | Check the capacity settings in the gateway configuration against the history's genesis, then run the command again. | Nothing changed |
| `CAPACITY_RESERVED` | The history's capacity reserve refused this write. | Only control events can be written to this history now. For new work, stop every gateway, hook and agent of this history. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. | Nothing changed |
| `CHALLENGE_PROFILE_READ_ONLY` | This process runs the frozen-r2.3 challenge profile, which only verifies the frozen r2.3 conformance vectors; nothing was recorded. Unset IRONTRELLIS_CHALLENGE_PROFILE (the default is g3) and run the command again. | Unset IRONTRELLIS_CHALLENGE_PROFILE, then run the command again. | Nothing changed |
| `CHECKPOINT_MISMATCH` | The engine refused to sign a checkpoint because the state root recomputed from its records differs from its own (a self-check that must never fire); nothing was recorded. Verify the history and report this. | Verify the history with irontrellis verify and report this to the maintainers: it is a self-check that must never fire. | Nothing changed |
| `CLOCK_AHEAD_OF_READER` | The history's latest event is dated more than five minutes ahead of this computer's clock; enforcement denies until the clock or the history is checked. | Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history. | Nothing changed |
| `CLOCK_INVALID` | The host clock is behind the history's last event; nothing was written. | Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history. | Nothing changed |
| `COMMITTED_WITH_FINDING` | The event IS recorded in the history (do not retry it: a retry writes a duplicate), and a step after it found a problem that must not be ignored, such as rollback or tamper evidence from a witness. Run irontrellis verify and irontrellis witness status, and treat the finding as a security event. | Do not retry: the event is recorded. Run irontrellis verify and irontrellis witness status, and treat the finding as a security event. | Recorded |
| `CONTROL_AUTHORIZATION_INVALID` | A control event is unsigned or mis-signed for this history's owner keys. | Sign the control event with this history's owner keys (and every cosigner its policy needs), then run the command again. | Nothing changed |
| `COUNTERPARTY_SIGNATURE_INVALID` | The counterparty's envelope signature does not verify under its registered key; nothing was recorded. | Check the counterparty's registered key and its envelope, then run the command again. | Nothing changed |
| `DISPOSITION_NOT_RECORDED` | The override's event was written, but its disposition was not recorded with it (a self-check that must never fire). The event stays recorded; record the disposition from the local log with irontrellis dispositions record, and report this. | Record the disposition from the local log with irontrellis dispositions record, and report this to the maintainers. | Recorded |
| `DUTY_WRITER_REQUIRED` | A duty finding needs the two-signature writer (prepare, then attach); the one-signature route is refused. | Use the two-signature writer (prepare, then attach) for a duty finding. | Nothing changed |
| `EFFECT_LIMIT` | This intent already has the maximum number of effect records (64); nothing was recorded. | Open a new intent: this one has its maximum number of effect records. | Nothing changed |
| `FORMAT_READ_ONLY` | This history file is in an older format (or was migrated already) and opens read only; nothing was recorded. Migrate it to format 2 (irontrellis migrate) and run the command against the migrated file. | Migrate the history to format 2 (irontrellis migrate) and run the command against the migrated file. | Nothing changed |
| `HISTORY_CONFLICT` | Another writer changed the history while this command was running; nothing was written. Run the command again. | Run the command again: another writer changed the history, or held its writer lock, while it ran. | Nothing changed |
| `HISTORY_EXISTS` | This destination is unavailable: something is already at that path, or a migration claims it. | Leave it and its companion files untouched: it may be your live history (look with irontrellis --history `<path>` status). Check the exact target path and any migration plan and fence. For an unrelated new history, choose a fresh private directory. | Nothing changed |
| `HISTORY_FILE_LIMIT` | The history file has reached its size limit. | Stop every gateway, hook and agent of this history: it has reached its size limit. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive. | Nothing changed |
| `HISTORY_IDENTITY_MISMATCH` | This file is not the history this handle was configured for: its genesis line hashes to another history id. | Check that the configuration names the history this gateway serves, and that historyId is its id, then run the command again. | Nothing changed |
| `HISTORY_LIMIT` | The history has reached a hard limit of the engine (a Core 0.3 code; this release does not raise it). | Keep this history as a read-only archive: it has reached a hard limit of an older engine. Start a new history at a fresh path. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed |
| `INVALID_HISTORY` | The history file is damaged, out of order or fails a signature or hash check. | Stop writers and keep the history and its side files unchanged. Run irontrellis verify on it and read the failure code. Put nothing in its place before you know what failed: docs/OPERATOR.md, "Incident playbook", has the steps for each case. | Nothing changed |
| `INVALID_INPUT` | An argument is missing, malformed or refers to something the history does not know. | Correct the argument or file the detail names, then run the command again. | Nothing changed |
| `KEY_EXISTS` | The requested key path is occupied: an owner key file is already there, perhaps of another history or of an earlier or interrupted run. It is not adopted silently. Leave it in place and check which history or pending operation uses it. Only for a key you made for this new history: pass --reuse-existing-key to make it the owner key. | Leave the key file in place. Before anything is changed, check which key it is and who holds it: compare its credential with irontrellis owner status of each history that may use it, and look for a pending key change. For a separate new history, use a fresh private directory. | Nothing changed |
| `KEY_MISMATCH` | The selected key does not belong to the requested signing session. Nothing was signed. | Use the key that belongs to this signing session, then run the command again. | Nothing changed |
| `KEY_UNAVAILABLE` | The owner key file for this history is missing or unreadable, so control events cannot be signed. | Make the owner key file (or its signer) available to this user, then run the command again. | Nothing changed |
| `MIGRATION_MARKER_INVALID` | The migration marker beside this history names another file than the one on disk; nothing was recorded. Check which file was migrated before using either. | Check which file was migrated before using either: the migration marker names another file. | Nothing changed |
| `MIGRATION_UNSUPPORTED` | This history cannot be re-recorded under format 2 as it is. | Check the migration's preconditions in docs/OPERATOR.md: this history cannot be re-recorded under format 2 as it is. | Nothing changed |
| `OBSERVATION_DUPLICATE` | This provider event is already recorded with the same digest; nothing was written. The reconciler can advance its checkpoint. | No action is needed: the observation is already recorded. Advance the reconciler's checkpoint. | Nothing changed |
| `OPERATION_CONFLICT` | The same identifier was already recorded with different contents. | Use a new identifier, or repeat the recorded operation with its original contents. | Nothing changed |
| `OUTPUT_LIMIT_EXCEEDED` | The evidence for this permission check is too large to return. The call was refused. | Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6. | Nothing changed |
| `POLICY_EVIDENCE_UNAVAILABLE` | The policy evidence needed for this decision is not available. | Supply the policy evidence this decision needs, then run the command again. | Nothing changed |
| `PROFILE_MISMATCH` | The history was created under another owner, domain or policy than the one selected. | Check that the configuration names the history this gateway serves (owner, domain and policy), then run the command again. | Nothing changed |
| `READ_UNAVAILABLE` | The history, its key file or its pinned head cannot be read. | Check that the history, its key file and its pinned head are present and readable by this user, then run the command again. | Nothing changed |
| `RECEIPT_UNAVAILABLE` | No usable receipt is recorded for that operation yet. | Wait until a receipt is recorded for that operation, then run the command again. | Nothing changed |
| `REFUSAL_NOT_REPRODUCED` | The history's state does not decide this request the way the refusal says (it would be allowed, or refused with another code); nothing was recorded. | Check the request against the history's current state: the recorded refusal does not reproduce. | Nothing changed |
| `ROLLBACK_DETECTED` | The pinned head, an anchor log or a remote witness shows that events were removed or replaced after they were recorded. | Stop writers and preserve the history and its pin. Restore a verified copy that contains the pinned head, and compare it with independent anchor or witness evidence before restarting. | Nothing changed |
| `RUNTIME_NOT_CURRENT` | The session is not current for its agent (fenced, expired or superseded). | Restart the session: it is fenced, expired or superseded. | Nothing changed |
| `SESSION_FENCED` | The runtime session belongs to an earlier control epoch of its agent; it can no longer sign. | Start a new session for the agent's current control epoch. | Nothing changed |
| `SIGNER_FAILED` | The signer did not produce a signature; nothing was written. | Check that the signer (key file, ssh-agent or signing command) is available and answers, then run the command again. | Nothing changed |
| `SNAPSHOT_STALE` | The engine's resume snapshot did not match the signed state root and was rebuilt by a full replay (informational). | No action is needed: the engine rebuilt its resume snapshot from the history. | Nothing changed |
| `TRANSITION_INVALID` | The history's replay rules refuse this event (a replay verdict); nothing was written. | Check the history's current state with irontrellis status: its replay rules refuse this event. | Nothing changed |
| `TRANSITION_REJECTED` | The history's rules refuse this event in the current state; nothing was written. | Check the history's current state with irontrellis status: its rules refuse this event now. | Nothing changed |
| `WITNESS_REJECTED` | A witness refused this history or this request (a missing or wrong registration token, another verifier key, an answer that does not verify, or a statement it does not accept); nothing was recorded for it. Fix the witness policy (irontrellis witness add … --token, or witness remove), then run the command again. | Fix the witness policy (its registration token or verifier key), then run the command again. | Nothing changed |
| `WITNESS_SPLIT_VIEW` | A remote witness showed two versions of its log that it cannot prove consistent (a split view), so it can no longer vouch for this history. Find out why before you do anything else: removing the witness or adding it again is refused too while `<history>`.witness.json records this. | Stop all writers. Leave `<history>`.witness.json in place and find out why the witness showed two versions of its log. While this file records the alarm, witness remove and witness add are refused. If either the history or the witness was restored from a backup, or you're unsure, preserve both logs and contact us privately. Moving the file can hide lost entries, including a revocation. | Nothing changed |
| `WITNESS_STATE_CONFLICT` | The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again. | Stop the other writers of this history (an older IronTrellis release included), check the side file with irontrellis witness status --no-remote --json, and reconcile it with what you intended before acting again. Do not repeat a creation or a change that was recorded. | May have written: check first |
| `WITNESS_UNAVAILABLE` | A remote witness could not be reached, or does not hold the latest head yet. Events already recorded stay recorded; queued head statements wait in `<history>`.witness.json (irontrellis witness sync submits them). | Bring the remote witness back (or wait until it holds the latest head): the operator restores access to it. A command that only reads can then be run again. Any other command may already have written records: the owner should run irontrellis witness status and irontrellis witness sync, and check the original result before deciding whether anything remains to do. | May have written: check first |
| `WITNESS_UNREADABLE` | The remote witness state file or the witness policy file of this history exists but cannot be read, so a rollback cannot be ruled out. Keep it as it is. | Stop writers, keep the file untouched and make a private copy of it before you repair or replace it. For the witness state file, ask for help first: docs/OPERATOR.md, "Ask for help after a refusal". | Nothing changed |
| `WRITE_UNCONFIRMED` | The write did not complete; inspect the history file before retrying. | Inspect the history before retrying: the write may have reached it. | May have written: check first |

To check a Windows helper approval, run `irontrellis doctor <history> --offline` with the affected history.

A key rotation with signed dispositions on Windows that cannot be published is `READ_UNAVAILABLE` with the subreason
`ROTATION_PUBLICATION_BLOCKED`, a token and a stage (`preparation`: before any witness is asked; `publication`: after the
witnesses accepted it). Every surface (the irontrellis command, its --json, the SDK error) carries the token and the stage:

| Token | Stage | Meaning | Next step | Effect |
|---|---|---|---|---|
| `ACL_DIFFERS` | preparation | The history file `<path>` has its own access list, which a key rotation would not keep. | Set the protection on the history's folder (PLATFORMS section 3) and remove the file's own entries, then run the command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `EACCES` | preparation | This key rotation was not started: Windows refused this account the right to replace the history file `<path>` (the file may be marked read-only, or this account lacks Delete in its folder). | Clear the read-only attribute, or give this account Modify on the history's folder, and run the command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `EACCES` | publication | Windows refused this account the right to replace the history file `<path>`. | Clear the read-only attribute, or give this account Modify on the history's folder, and run the command again. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `EBUSY` | preparation | The history file `<path>` cannot be replaced right now: Windows still reported files in its folder in use when the retries ended. | Run the command again. If it stops the same way, exclude the history's folder from the program that holds the file, or close that program or reader, and run the command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `EBUSY` | publication | The history file `<path>` could not be replaced: Windows still reported that file or the prepared copy beside it in use when the retries ended. Another program, such as an antivirus, backup or indexing program or a reader of the history, can keep them open. | Run the command again. If it stops the same way, exclude the history's folder from the program that holds the file, or close that program or reader, and run the command again. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `ENOSYS` | preparation | This key rotation was not started: this version of Windows cannot replace a file that is open. | Run the command on Windows 10 version 1709 or later, or Windows Server 2019 or later. | Nothing was changed, and no key rotation was sent to any witness. |
| `ENOTSUP` | preparation | This key rotation was not started: the disk that holds the history file `<path>` cannot replace a file that is open. | Keep the history on an NTFS disk on this computer, not on a FAT or exFAT disk or a network share, then run the command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `ENOTSUP` | publication | The rotation is accepted by the witnesses, but this disk refused to replace the history file `<path>`. | Do not move, copy or rename the history, its .rotation.pending.json record or the prepared copy beside it: the rotation is sealed to these files where they are. If a security, backup or synchronization program is installed, exclude the history's folder from it and run the command again. If it stops the same way, run irontrellis status on the history and keep its output and the folder for support. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `EPERM` | preparation | This key rotation was not started: Windows PowerShell could not be started, or was not allowed to make the system call that replaces a file that is open. | Allow %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe to run in full language mode for this account (AppLocker, application control, constrained language mode or security software can prevent it), and run the command again. If Node is started with its permission model, allow child processes. | Nothing was changed, and no key rotation was sent to any witness. |
| `EPERM` | publication | The history file `<path>` could not be replaced: Windows PowerShell could no longer be started, or was no longer allowed to make the system call that replaces a file that is open. | Allow %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe to run in full language mode for this account (AppLocker, application control, constrained language mode or security software can prevent it), and run the command again. If Node is started with its permission model, allow child processes. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `HELPER_APPROVAL_UNAVAILABLE` | preparation | This key rotation was not started: the approval that the Windows publication helper needs could not be asked for or was not answered, or the stored approval could not be read as written by an administrator. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. If that reports a problem with the stored approval, it prints the registry key to inspect. | Nothing was changed, and no key rotation was sent to any witness. |
| `HELPER_APPROVAL_UNAVAILABLE` | publication | The history file `<path>` could not be replaced: the approval that the Windows publication helper needs could not be asked for or was not answered, or the stored approval could not be read as written by an administrator. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. If that reports a problem with the stored approval, it prints the registry key to inspect. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `HELPER_NOT_APPROVED` | preparation | This key rotation was not started: publishing it on Windows uses a small Windows PowerShell helper, and no administrator has approved that helper for the history file `<path>` on this computer. This command has no window in which to ask. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. Then run this command again. irontrellis doctor shows the state of the approval. | Nothing was changed, and no key rotation was sent to any witness. |
| `HELPER_NOT_APPROVED` | publication | The history file `<path>` could not be replaced: no administrator has approved the Windows publication helper for it on this computer. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. Then run this command again. irontrellis doctor shows the state of the approval. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `HELPER_PROMPT_DECLINED` | preparation | This key rotation was not started: the Windows approval prompt for `<account>` was declined or closed unanswered at `<time>`. Windows closes an unanswered prompt as a refusal, so IronTrellis cannot tell which. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. Then run this command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `HELPER_PROMPT_DECLINED` | publication | The history file `<path>` could not be replaced: the Windows approval prompt for `<account>` was declined or closed unanswered at `<time>`. Windows closes an unanswered prompt as a refusal, so IronTrellis cannot tell which. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. Then run this command again. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `HELPER_REFUSED` | preparation | This key rotation was not started: the Windows publication helper was refused by `<operator>` (`<account>`) at `<time>`. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. Then run this command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `HELPER_REFUSED` | publication | The history file `<path>` could not be replaced: the Windows publication helper was refused by `<operator>` (`<account>`) at `<time>`. | An administrator must run this command in an elevated terminal on this computer (a terminal opened with Run as administrator): irontrellis windows approve-helper --history `<path>`. Then run this command again. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `ID_NOT_EXACT` | preparation | This key rotation was not started: Windows did not give an exact file id for the history file `<path>`. On this volume the 64-bit id does not match the 128-bit id, or uses a form IronTrellis does not accept, so IronTrellis cannot be sure it acts on the same file. | Keep the history on an NTFS volume and run the command again. ReFS and Dev Drive are not supported (known issue 128). | The history was not changed, and no key rotation was sent to any witness. An approval given at the prompt may already be recorded. |
| `ID_NOT_EXACT` | publication | The history file `<path>` could not be replaced: Windows did not give an exact file id for it. On this volume the 64-bit id does not match the 128-bit id, or uses a form IronTrellis does not accept. | Keep the history on an NTFS volume and run the command again. ReFS and Dev Drive are not supported (known issue 128). | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |
| `OTHER` | publication | The history file `<path>` could not be replaced: the step that replaces it stopped before it finished. | Run the command again. If it stops the same way, run irontrellis status on the history and keep its output for support. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |

When the helper finds Windows PowerShell outside full language mode (`ConstrainedLanguage`, `RestrictedLanguage` or
`NoLanguage`; `<mode>` below), the `EPERM` refusal names the mode and carries it as `languageMode`:

| Token | Stage | Meaning | Next step | Effect |
|---|---|---|---|---|
| `EPERM` (`languageMode`) | preparation | This key rotation was not started: Windows PowerShell runs in `<mode>` mode for this account, not in full language mode, so the publication helper cannot run. AppLocker or application-control script rules put PowerShell in that mode. | An administrator must let %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe run in full language mode for this account (in AppLocker, a script rule that allows this account's PowerShell; or an exception in the application-control policy), then run the command again. | Nothing was changed, and no key rotation was sent to any witness. |
| `EPERM` (`languageMode`) | publication | The history file `<path>` could not be replaced: Windows PowerShell now runs in `<mode>` mode for this account, not in full language mode, so the publication helper cannot run. AppLocker or application-control script rules put PowerShell in that mode. | An administrator must let %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe run in full language mode for this account (in AppLocker, a script rule that allows this account's PowerShell; or an exception in the application-control policy), then run the command again. | Nothing was written to the history file. Its witnesses hold the rotation, so writes to this history are refused until the rotation is published by the next run of this command or the next owner write. |

When an interactive run of the irontrellis command (a terminal on standard input and standard error) cannot write that
line, it adds one more line after the refusal: `note: this refusal could not be recorded for the next operator's briefing
(<cause>).` Nothing else changes: a run without a terminal, `--json` output and every other command print exactly what
they would print without it, and `irontrellis doctor <history> --offline` reports how many refusals could not be recorded.

Flag values that do not parse are usage refusals (`USAGE`) with one of these subreasons, followed by the parser's
closed cause in brackets:

| Subreason | Sentence |
|---|---|
| `KEY_REFERENCE_INVALID` | the signer flags do not make a valid key reference |
| `LOG_KEY_INVALID` | not a Rekor log key this command can use: a PEM public key or a base64 key also needs the log's checkpoint origin (--log-origin), and a note verifier key must name that origin |
| `LOG_KEY_UNREADABLE` | the file cannot be read |
| `PUBLIC_KEY_INVALID` | not a valid public key (an Ed25519 key as 0x + 64 hexadecimal characters, or an OpenSSH ssh-ed25519 line) |
| `SIGNER_COMMAND_INVALID` | not a JSON array of strings |
| `TRUSTED_FILE_UNSAFE` | this file is trusted, so it is read only where no other account can change it: a regular file with no link on its path, owned by you or root, with every folder on its path owned by you or root and writable only by its owner (a sticky folder such as /tmp aside; on Windows: inside your own profile folder); keep it in a folder only you can write |
| `TSA_CHAIN_INVALID` | not a usable time-stamping chain (the leaf must be issued by the root, for time-stamping only) |
| `VAULT_SIGNER_UNAVAILABLE` | the Vault key could not be read (check --vault-addr, --vault-key, the token file and the CA file) |
| `WITNESS_KEY_INVALID` | not a witness verifier key (`<name>`+`<keyID>`+`<key>`) |

`FILE_UNAVAILABLE` (a system file error) and `INTERNAL_ERROR` say *Nothing changed* only on a command that only reads (`authorize`, `dispositions status`, `doctor`, `explain`, `export`, `help`, `owner status`, `show`, `status`, `survives`, `verify`, `witness status`).
On a command that writes they may have stopped after a write, so they say *May have written: check first*, unless a test proves the refusal comes
before any write. A disk error a write gives (`ENOSPC`, `EIO`, `EROFS`, `EDQUOT`, `EFBIG`) says *May have written: check first* on every command.

## irontrellis-mcp-ops and irontrellis-mcp-gateway

*Effect* says what the refusal itself does. If the answer has `mayHaveCommitted: true`, or its `outcome` says that the call may
have been sent or committed, that comes first, for every code: check before you repeat.

The gateway's own codes:

| Code | Meaning | Next step | Effect |
|---|---|---|---|
| `ACCESS_NOT_CURRENT` | The gateway could not confirm that the session's access is current. | Ask the gateway operator to look at the gateway's log, and check whether the earlier request took effect before trying again. | Nothing changed |
| `ADMISSION_MISMATCH` | A record in the record directory does not match the admission the history holds for it. | Keep the history and record directory together. Check that both belong to the same case and compare them with a verified backup. Do not edit the records by hand. | Nothing changed |
| `DELAYED` |  | Wait, then make the call again. | Nothing changed |
| `DISPATCH_NOT_STARTED` |  | For an exactly-once job, check irontrellis_status with inspection permission. If the outcome remains unclear, check with the provider before starting the work another way. | Nothing changed |
| `DISPATCH_STARTED` | A dispatch was started for this call. | Do not send the work again. For an exactly-once job, check irontrellis_status with inspection permission. Resolve any uncertainty with the provider. | Nothing changed |
| `EVIDENCE_INVALID` |  | Run the command again. If it repeats, report it to the maintainers with the command you ran. | Nothing changed |
| `FILE_CHANGED` |  | Make sure nothing else writes to the file while the command runs, then run it again. | Nothing changed |
| `FILE_UNAVAILABLE` |  | Check that the file is present and readable by this user, then run the command again. | Nothing changed |
| `FORMAT_READ_ONLY` |  | Migrate the history to format 2 (irontrellis migrate) and point gateway.json at the migrated file. | Nothing changed |
| `GATEWAY_CONFIGURATION_UNAVAILABLE` |  | Correct gateway.json as the detail says, then start the gateway again. | Nothing changed |
| `GATEWAY_UNAVAILABLE` |  | Read the gateway's standard error (an MCP client keeps it in its log): an upstream program that could not be reached is named there. If it names none, run the command again, and if it repeats, report it to the maintainers with the command you ran. | Nothing changed |
| `HISTORY_CHANGED_DURING_SNAPSHOT` |  | Make sure no gateway, restore, copy, backup or sync tool is writing to the history or the files beside it, then run snapshot again. | Nothing changed |
| `HOST_LOCK_INVALID` |  | Compare the record directory's lease file with your last snapshot; restore it, then run the command again. | Nothing changed |
| `HOST_NOT_OWNED` | This command does not hold the record directory's host lease. | Another process holds this record directory's host lease. Stop it, or run irontrellis-mcp-ops recover-dead-host --storage `<records>` if its host is gone, then run the command again. | Nothing changed |
| `HOST_RECOVERY_INCOMPLETE` | The empty lease file was removed, but the removal could not be confirmed on disk. | Run the command again: if gateway-host.lock.json is no longer there, start the gateway. | May have written: check first |
| `HOST_RECOVERY_UNVERIFIED` |  | Confirm that the old host is stopped, then run recover-dead-host again. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `EXCLUSION_UNPROVEN` |  | Nothing was removed. Stop every gateway and operator command for this storage directory, then have the owner of the storage directory check gateway-host.lock.json before anything else is done with it. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `EXCLUSIVE_ACCESS_NOT_ESTABLISHED` |  | Nothing was removed. Exclusive access to gateway-host.lock.json could not be established: another program may have it open, or access was refused. Close any program that may use this storage directory (a gateway, an operator command, a backup or virus scanner), then run the command again. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `LEASE_CHANGED` |  | Nothing was removed. Something is still using this storage directory: wait for it to finish or stop it, then try again. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `LEASE_NOT_EXAMINED` |  | Nothing was removed. Check that this account can read the storage directory and that no other program holds the file, then try again. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `LEASE_RECORD_INVALID` |  | Nothing was removed. If a newer gateway uses this storage directory, use that version. Otherwise stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `LEASE_UNFINISHED` |  | Nothing was removed. gateway-host.lock.json is empty, and a gateway that is starting leaves it empty for a moment, so it is removed only when you confirm that nothing is running. Stop every gateway and operator command for this storage directory, then run recover-dead-host again with --confirm-all-stopped. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `LEASE_UNREADABLE` |  | Nothing was removed. Stop every gateway and operator command for this storage directory, keep a copy of gateway-host.lock.json, delete it from the storage directory, then start again. | Nothing changed |
| `HOST_RECOVERY_UNVERIFIED` with `PLACE_UNPROVEN` |  | Confirm on the machine, boot and container that wrote it that the recorded holder has stopped. Then stop every gateway and operator command for this storage directory, delete gateway-host.lock.json from it, and start again. | Nothing changed |
| `HOST_ROLLBACK_INCOMPLETE` | The temporary name was removed, but the original name could not be verified. | Stop every gateway and operator command for this storage directory, and have the owner of the storage directory check gateway-host.lock.json and gateway-host.lock.json.guard before starting again. | May have written: check first |
| `HOST_STILL_RUNNING` |  | Stop the gateway that holds the host lease, then run the command again. | Nothing changed |
| `INSPECTION_DENIED` | This inspection is not allowed here. | Run inspect as the owner of the record directory, with this case's history and storage. | Nothing changed |
| `INVALID_ARGUMENTS` | The call's arguments do not match the tool's input schema. | Correct the call's arguments to match the tool's input schema. | Nothing changed |
| `INVALID_CONFIG` | gateway.json is not valid. | Correct gateway.json as the detail says, then run the command again. | Nothing changed |
| `INVALID_INPUT` | An argument or a file this command reads is not valid. | Correct the argument or file the detail names, then run the command again. | Nothing changed |
| `LOGICAL_INDEX_CHECKSUM` | This command's own temporary file (a spilled index page) was changed while it ran. The command stopped. | Make sure nothing else writes to the temporary directory, then run the command again. | Nothing changed |
| `NODE_LITE_MODE_UNSUPPORTED` | Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off. | Remove --lite-mode or use Node 24. | Nothing changed |
| `OPERATION_UNAVAILABLE` | The command stopped on an error it does not name. | This is a defect: report it to the maintainers with the command you ran. | Nothing changed |
| `OUTCOME_UNKNOWN` |  | Resolve the call's outcome with the provider before repeating it. | May have written: check first |
| `OWNER_WRITE_HEAP_TOO_SMALL` |  | Run the command again with the larger heap the detail names. | Nothing changed |
| `PACK_DUPLICATE_OPERATION` |  | Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying. | Nothing changed |
| `PACK_EXISTS` |  | A file this pack would create already exists. Preserve the record directory and compare the packed files with a verified backup. Do not remove the file by hand. | Nothing changed |
| `PACK_FOREIGN_STORAGE` |  | Check that gateway.json names this record directory's storage binding, then run pack again. | Nothing changed |
| `PACK_INVALID` | A file in packed/ is not in the form packing writes. | Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying. | Nothing changed |
| `PACK_ITEM_TOO_LARGE` |  | Leave the call unpacked: one of its files is larger than a packed segment may hold. | Nothing changed |
| `PACK_NAMESPACE_TOO_LARGE` | packed/ holds more files than this history accounts for. | Compare packed/ with your last snapshot and restore it; remove nothing by hand. | Nothing changed |
| `PACK_NAMESPACE_TOO_LARGE` with `HIGH_WATER_MISSING` |  | Put back the history and the record directory that belong together, from the same backup. | Nothing changed |
| `PACK_SEGMENT_FULL` |  | Run pack again: the next segment takes the rest. | Nothing changed |
| `PACK_STALE` |  | Run pack again: a call changed while it was being packed. | Nothing changed |
| `PACK_TAMPERED` | A file in packed/ does not match the record it belongs to. | Preserve the history and packed files as evidence. Compare them with a verified backup and restore the matching files before retrying. | Nothing changed |
| `PACK_TAMPERED` with `PACK_INDEX_MISSING` |  | Preserve the history and packed files as evidence. Restore the missing index from a verified backup. If no backup ever held it, an interrupted pack left the gap: stop the gateway, move the files of that number and of every higher number out of the record directory, keep them (they may hold the only copy of a call), and run irontrellis-mcp-ops pack --config `<gateway.json>`. It packs again only calls whose original record files are intact and names the others under ineligible; a later snapshot does not name them. | Nothing changed |
| `PACK_TAMPERED` with `SEGMENT_MISSING` |  | Preserve the history and packed files as evidence. Restore the missing segment from a verified backup, then take the snapshot again. If no backup holds it, stop the gateway, move the files of that number and of every higher number out of the record directory, keep them (they may hold the only copy of a call), and run irontrellis-mcp-ops pack --config `<gateway.json>`. It packs again only calls whose original record files are intact and names the others under ineligible; a later snapshot does not name them. | Nothing changed |
| `PACK_UNKNOWN_ENTRY` | packed/ holds a file that packing does not write. | Compare packed/ with your last snapshot, move the file the detail names out of packed/, then run the command again. | Nothing changed |
| `PRIVATE_FILE_INVALID` |  | Move the case to a private location. Leave shared system folders such as /tmp unchanged. Use owner-only case directories (0700) and regular files (0600) with one link each. Check the path for links and writable ancestors before retrying. | Nothing changed |
| `PRIVATE_FILE_TOO_LARGE` | A file this command reads is larger than its limit. | Check where the file came from, and restore it from a verified copy. | Nothing changed |
| `PROFILE_MISMATCH` | gateway.json does not match the history it names. | Check that gateway.json names the history this gateway serves (its id, domain and binding), then run the command again. | Nothing changed |
| `READ_UNAVAILABLE` | A file this command reads could not be read. | Check that the files the detail names are present and readable by this user, then run the command again. | Nothing changed |
| `RECORD_CAPACITY` |  | Review the entries the detail names and move them out of the record directory, then run the command again. | Nothing changed |
| `RECORD_NAME_INVALID` | The record directory holds a file whose name the gateway does not write. | Compare the record directory with your last snapshot and move out the file whose name the gateway does not write. | Nothing changed |
| `RELAY_VERSION_REQUIRED` |  | Upgrade the history's version set as docs/OPERATOR.md describes, then run the relay command again. | Nothing changed |
| `RELAY_WRITER_REQUIRED` | The relay needs the history's writer, and this command does not hold it. | Add a connector session to the gateway configuration, or run the relay command against the gateway that holds this history's writer. | Nothing changed |
| `SNAPSHOT_INVALID` | The snapshot directory does not verify. | This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that. | Nothing changed |
| `SNAPSHOT_MISMATCH` | The snapshot does not match its manifest, or a record in it does not match the signed history. | This snapshot is not usable. Keep it as evidence, take a new snapshot of the live case, and verify that. | Nothing changed |
| `SNAPSHOT_TARGET_INVALID` | The snapshot target cannot be used. | Name a new, absent directory inside an owner-only parent with --directory, then run snapshot again. | Nothing changed |
| `SNAPSHOT_TOO_LARGE` | The case holds more entries than a snapshot of this history may. | Pack the record directory (irontrellis-mcp-ops pack --config `<gateway.json>`), then take the snapshot again. | Nothing changed |
| `SNAPSHOT_UNSUPPORTED` | This release cannot snapshot or verify a case in this form. | Take the snapshot with a release that supports this case's format, or migrate the history first. | Nothing changed |
| `SNAPSHOT_UNSUPPORTED` with `CONFIGURATION_REQUIRED` |  | Take the snapshot again with --config `<gateway.json>`. If it was given, check that it is the gateway.json of this history and names its present storage id. | Nothing changed |
| `SNAPSHOT_UNSUPPORTED` with `PACK_RECOVERY_NEEDED` |  | Run irontrellis-mcp-ops pack --config `<gateway.json>`, then take the snapshot again. If pack answers with held, follow the nextStep it gives first. | Nothing changed |
| `STORAGE_UNAVAILABLE` | The record directory cannot be used as it is. | Check that the record directory is an owner-only (0700) directory of this user and that its files are intact, then run the command again. | Nothing changed |
| `TRUST_ROOT_INVALID` | The trust root file is not valid. | Restore the trust root file gateway.json names from a verified copy, then run the command again. | Nothing changed |
| `UNKNOWN_AUTHORITY` |  | Find the authority id with irontrellis handover `<agent>`, which lists the permissions of an agent, then run revoke again. | Nothing changed |
| `USAGE` |  | Run irontrellis-mcp-ops --help and check the command's options. | Nothing changed |
| `WALK_CHANGED` | A file of the case changed while the command read it. | Make sure nothing else writes to the case while the command runs, then run it again. | Nothing changed |
| `WRITE_UNCONFIRMED` |  | Inspect the history before retrying: the write may have reached it. | May have written: check first |
| `WRITTEN_PENDING` |  | Do not retry. Run irontrellis-mcp-ops inspect --config `<gateway.json>` to check the local pin. Check any remote witnesses separately and settle the recorded change before continuing. | Recorded |
| `WRITTEN_UNATTESTED` |  | Do not retry. Run irontrellis repin once the signer answers. | Recorded |

Codes from the IronTrellis library, as the gateway explains them. The last column is what an MCP client of the
gateway is told: it is addressed to the gateway's operator, never a command for the agent to run.

| Code | Meaning | Next step | Effect | MCP client is told |
|---|---|---|---|---|
| `ANCHOR_LOG_UNREADABLE` | the anchor log could not be read | Repair or restore the anchor log (or archive it deliberately), then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `ATTESTED_HEAD_COMMITMENT_MISMATCH` | an owner attestation names a head this history does not have | Keep the history and its reader pin as evidence and do not edit them. Handle it as misuse of the owner key (the incident playbook in docs/OPERATOR.md). | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `ATTESTED_STATE_ROOT_MISMATCH` | an owner attestation names a state root this history does not have | Keep the history and its attestations as evidence and do not edit them. Handle it as a compromised owner key (the incident playbook in docs/OPERATOR.md). | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CAPACITY_BATCH_UNSUPPORTED` | batched writes are not supported for this history | Write the events one at a time: this history does not admit batched writes. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CAPACITY_CONTROL_ONLY` | only control events can be written now | Keep this history: it admits only control events now. Start a new history at a fresh path for new work, with a larger capacity if you need one. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed | Only control calls are accepted now; ask the operator of this gateway to start a new history for new work. |
| `CAPACITY_EVENT_LIMIT` | the event is larger than this history's per-event bound allows | Make the call with smaller arguments: one event of this history cannot hold it. | Nothing changed | Make the call again with smaller arguments. |
| `CAPACITY_EXCEEDED` | a hard capacity limit is reached | Stop every gateway, hook and agent of this history: it reached a hard limit. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CAPACITY_EXPECTED_HEAD_REQUIRED` | this write needs an expected head | Name the expected head for this write, then run it again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CAPACITY_INCOMPATIBLE` | the capacity settings are incompatible with this history | Check the capacity settings in the gateway configuration against the history's genesis, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CAPACITY_RESERVED` | the history's control-event reserve is reached; only control events can be written | Only control events can be written to this history now. For new work, stop every gateway, hook and agent of this history. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. | Nothing changed | Only control calls are accepted now; ask the operator of this gateway to start a new history for new work. |
| `CHALLENGE_PROFILE_READ_ONLY` | the process runs a verify-only profile; nothing is written | Unset IRONTRELLIS_CHALLENGE_PROFILE, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CHECKPOINT_MISMATCH` | a checkpoint disagrees with the history's own state | Verify the history with irontrellis verify and report this to the maintainers: it is a self-check that must never fire. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `CLOCK_AHEAD_OF_READER` | the history's clock is ahead of this reader | Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history. | Nothing changed | Ask the operator of this gateway to check the host clock. |
| `CLOCK_INVALID` | the clock reading was not valid | If this host's clock gives no valid time, correct it. Otherwise check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history. | Nothing changed | Ask the operator of this gateway to check the host clock. |
| `COMMITTED_WITH_FINDING` | the write was committed and a later check found a problem | Do not retry: the event is recorded. Run irontrellis verify and irontrellis witness status, and treat the finding as a security event. | Recorded | Do not repeat the call: it is recorded. Ask the operator of this gateway to check the finding. |
| `CONTROL_AUTHORIZATION_INVALID` | the control authorization is not valid | Sign the control event with this history's owner keys (and every cosigner its policy needs), then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `COUNTERPARTY_SIGNATURE_INVALID` | the counterparty signature does not verify | Check the counterparty's registered key and its envelope, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `DISPOSITION_NOT_RECORDED` | an override's disposition was not recorded | Record the disposition from the local log with irontrellis dispositions record, and report this to the maintainers. | Recorded | Do not repeat the call: it is recorded. Ask the operator of this gateway to record its disposition. |
| `DUTY_WRITER_REQUIRED` | this write needs the duty writer | Use the two-signature writer (prepare, then attach) for a duty finding. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `EFFECT_LIMIT` | the intent has reached its effect limit | Open a new intent: this one has its maximum number of effect records. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `FORMAT_READ_ONLY` | the history's format is read-only for writes | Migrate the history to format 2 (irontrellis migrate) and run the command against the migrated file. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `HISTORY_CONFLICT` | another writer changed the history; retry the call | Run the command again: another writer changed the history while it ran. | Nothing changed | Make the call again. |
| `HISTORY_EXISTS` | a history already exists at the configured location | Leave it and its companion files untouched: it may be your live history (look with irontrellis --history `<path>` status). Check the exact target path and any migration plan and fence. For an unrelated new history, choose a fresh private directory. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `HISTORY_FILE_LIMIT` | the history file has reached its size limit | Stop every gateway, hook and agent of this history: it has reached its size limit. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `HISTORY_IDENTITY_MISMATCH` | the file is not the history this gateway is configured for | Check that the configuration names the history this gateway serves, and that historyId is its id, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `HISTORY_LIMIT` | the history has reached a limit | Keep this history as a read-only archive: it has reached a hard limit of an older engine. Start a new history at a fresh path. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `INVALID_HISTORY` | the history failed verification | Stop writers and keep the history and its side files unchanged. Run irontrellis verify on it and read the failure code. Put nothing in its place before you know what failed: docs/OPERATOR.md, "Incident playbook", has the steps for each case. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `INVALID_INPUT` | the request was not valid | Correct the argument or file the detail names, then run the command again. | Nothing changed | Correct the arguments of the call, then make it again. |
| `KEY_EXISTS` | a key already exists at the configured location | Leave the key file in place. Before anything is changed, check which key it is and who holds it: compare its credential with irontrellis owner status of each history that may use it, and look for a pending key change. For a separate new history, use a fresh private directory. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `KEY_MISMATCH` | the supplied key does not match the required key | Use the key that belongs to this signing session, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `KEY_UNAVAILABLE` | a required key is unavailable | Make the owner key file (or its signer) available to this user, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `MIGRATION_MARKER_INVALID` | the migration marker is not valid | Check which file was migrated before using either: the migration marker names another file. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `MIGRATION_UNSUPPORTED` | this migration is not supported | Check the migration's preconditions in docs/OPERATOR.md: this history cannot be re-recorded under format 2 as it is. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `OBSERVATION_DUPLICATE` | this observation is already recorded | No action is needed: the observation is already recorded. Advance the reconciler's checkpoint. | Nothing changed | Do not repeat the call: it is already recorded. |
| `OPERATION_CONFLICT` | this operation conflicts with one already recorded | Use a new identifier, or repeat the recorded operation with its original contents. | Nothing changed | Repeat the call with its original arguments, or use a new business key. |
| `OUTPUT_LIMIT_EXCEEDED` | The evidence for this permission check is too large to return. The call was refused. | Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6. | Nothing changed | Stop and report this permission check to the operator. |
| `POLICY_EVIDENCE_UNAVAILABLE` | the policy evidence needed for this call is unavailable | Supply the policy evidence this decision needs, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `PROFILE_MISMATCH` | the history does not match the gateway's configured profile | Check that the configuration names the history this gateway serves (owner, domain and policy), then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `READ_UNAVAILABLE` | the history could not be read | Check that the history, its key file and its pinned head are present and readable by this user, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `RECEIPT_UNAVAILABLE` | the receipt is unavailable | Wait until a receipt is recorded for that operation, then run the command again. | Nothing changed | Make the call again later. |
| `REFUSAL_NOT_REPRODUCED` | the recorded refusal could not be reproduced | Check the request against the history's current state: the recorded refusal does not reproduce. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `ROLLBACK_DETECTED` | the history is behind a head already seen (rollback) | Stop writers and preserve the history and its pin. Restore a verified copy that contains the pinned head, and compare it with independent anchor or witness evidence before restarting. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `RUNTIME_NOT_CURRENT` | the runtime admission is not current | Restart the session: it is fenced, expired or superseded. First check irontrellis handover `<agent>` --history `<file>` with the owner and confirm why it ended. | Nothing changed | Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under RUNTIME_NOT_CURRENT. |
| `SESSION_FENCED` | the session is fenced | Start a new session for the agent's current control epoch. | Nothing changed | Start a new session, then make the call again. |
| `SIGNER_FAILED` | the signer did not sign | Check that the signer (key file, ssh-agent or signing command) is available and answers, then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `SNAPSHOT_STALE` | the snapshot was stale and is rebuilt from the history | No action is needed: the engine rebuilt its resume snapshot from the history. | Nothing changed | Make the call again. |
| `TRANSITION_INVALID` | the transition is not valid | Check the history's current state with irontrellis status: its replay rules refuse this event. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `TRANSITION_REJECTED` | the history's rules decline this transition | Check the history's current state with irontrellis status: its rules refuse this event now. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `WITNESS_REJECTED` | a witness rejected the head | Fix the witness policy (its registration token or verifier key), then run the command again. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `WITNESS_SPLIT_VIEW` | the witnesses report different heads (split view) | Stop all writers. Leave `<history>`.witness.json in place and find out why the witness showed two versions of its log. While this file records the alarm, witness remove and witness add are refused. If either the history or the witness was restored from a backup, or you're unsure, preserve both logs and contact us privately. Moving the file can hide lost entries, including a revocation. | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `WITNESS_STATE_CONFLICT` | The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again. | Stop the other writers of this history (an older IronTrellis release included), check the side file with irontrellis witness status --no-remote --json, and reconcile it with what you intended before acting again. Do not repeat a creation or a change that was recorded. | May have written: check first | Ask the operator of this gateway to check the gateway's history and records. |
| `WITNESS_UNAVAILABLE` | a required witness is unavailable | Bring the remote witness back (or wait until it holds the latest head), run irontrellis witness sync, then run the command again. For a refused tool call, check irontrellis witness status --history `<file>` and compare the original job with provider receipts first. | Nothing changed | Ask the operator of this gateway; the steps are in docs/reference/REFUSALS.md under WITNESS_UNAVAILABLE. Do not submit the call again while its outcome is unknown. |
| `WITNESS_UNREADABLE` | the witness state could not be read | Stop writers, keep the file untouched and make a private copy of it before you repair or replace it. For the witness state file, ask for help first: docs/OPERATOR.md, "Ask for help after a refusal". | Nothing changed | Ask the operator of this gateway to check the gateway's history and records. |
| `WRITE_UNCONFIRMED` | the write could not be confirmed | Inspect the history before retrying: the write may have reached it. | May have written: check first | Do not repeat the call until the operator of this gateway has checked the history: the write may have reached it. |

Gateway codes an MCP client may see, and what it is told. These steps are for an answer with status `REFUSED` that doesn't say that
the call may have been sent or committed. If it says so, and always with status `OUTCOME_UNKNOWN`, don't send the work again before
you have checked with the provider. `OUTCOME_UNKNOWN` can also give the reason `UPSTREAM_TIMEOUT`: the server gave no answer within
`timeoutMs`. [Reading a repeat](../../packages/mcp-gateway/docs/RECOVERY.md#reading-a-repeat) lists the reasons.

| Code | MCP client is told |
|---|---|
| `ACCESS_NOT_CURRENT` | Ask the gateway operator to look at the gateway's log, and check whether the earlier request took effect before trying again. |
| `CATALOG_CONFLICT` | Ask the operator of this gateway to resolve the conflicting tool names. |
| `CATALOG_LIMIT` | Tell the operator of this gateway: the server behind it now lists more tools than the gateway can check. Making the call again does not help. |
| `GATEWAY_UNAVAILABLE` | Ask the operator of this gateway to look at the refusal on the gateway's side: its reason is not returned to clients. |
| `HOST_NOT_OWNED` | Ask the operator of this gateway: another process holds its record directory. |
| `INSPECTION_DENIED` | This inspection is not available to this client. |
| `INVALID_ARGUMENTS` | Correct the call's arguments to match the tool's input schema, then make it again. |
| `NOT_A_JOB` | Call it as an ordinary tool: it is not a gateway job. |
| `RESPONSE_LIMIT` | Make a call whose answer is smaller. |
| `STORAGE_UNAVAILABLE` | Ask the operator of this gateway to check its record directory; the remedy says what to restore. |
| `TOOL_CHANGED` | This tool no longer is what the operator of this gateway approved, so it is not called. Tell the operator; listing the tools or making the call again does not help. |
| `UNKNOWN_TOOL` | Call one of the tools the gateway lists. |
| `UNSUPPORTED_RESULT` | Ask the operator of this gateway about the upstream tool's result form. |
| `UPSTREAM_RATE_LIMIT` | Make the call again after the time the refusal names. |
| `UPSTREAM_UNAVAILABLE` | Make the call again later; ask the operator of this gateway if it repeats. |

A system file error is `FILE_UNAVAILABLE`, with the error number as its subreason (one of `ENOENT`, `EACCES`, `EPERM`, `EISDIR`, `ENOTDIR`, `ELOOP`, `EMFILE`, `ENFILE`, `ENOSPC`, `EIO`, `EROFS`, `EBUSY`, else `OTHER`). The refusal names the file's role (the history, gateway.json, the record directory), never its path.

`FILE_UNAVAILABLE` and `OPERATION_UNAVAILABLE` say *Nothing changed* only on `inspect`, `relay-queue`, `verify`. On the commands that write
they say *May have written: check first*, unless a test proves the refusal comes before any write, and a disk error a write gives (`ENOSPC`, `EIO`, `EROFS`, `EDQUOT`, `EFBIG`)
says so on every command. An MCP client is told "Nothing was dispatched." only when the gateway knows that the call's request was not sent. Once it
was sent, the client is told that the call reached the upstream tool and not to repeat it before the operator has checked what it did.

## Checking an earlier MCP job

A refusal can describe only the current request. An earlier attempt may have reached the provider even if the latest request sent nothing.
Keep the original job name and business key. From a session with inspection permission, call `irontrellis_status` for that job.
If inspection is refused or the outcome is unclear, check with the operator and provider before doing the work another way.

## When `gateway.json` and the history don't match

When the gateway starts, `PROFILE_MISMATCH` names the part that doesn't match: the domain, the owner, the history's policy version,
its format (a gateway needs format 2), or that the history was not made for a gateway, and for most of them the next step.
For the last one, use a history from `irontrellis-mcp-gateway create <new-folder>` or `irontrellis init --for gateway`.

## Work-space causes (`WORK_SPACE_UNAVAILABLE` tokens)

A `READ_UNAVAILABLE` refusal with the subreason `WORK_SPACE_UNAVAILABLE` means the command could not make the private temporary
file it keeps part of its working data in, and nothing was written to the case. irontrellis-mcp-ops (`inspect`, `verify`,
`snapshot`) also gives a `token` for the cause, with the cause's own text and next step. The texts below are the Windows ones.
The tokens without a cause of their own share one text; off Windows only those occur, and their next step names `TMPDIR`
instead of `TEMP`.

| Token | Cause | Next step |
|---|---|---|
| `EACCES` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (EACCES). | This account may not be allowed to create files there. Check the permissions of the temporary directory (and of the work folder, if one was given) for this account, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile, and run the command again. A junction or symbolic link on the way to that folder, which this account may not be able to follow, is another possible cause. |
| `EACCOUNT` | This command keeps part of its working data in a private temporary file, in a folder it restricts to the account it runs as. It runs as an identity it cannot restrict a folder to (not a user account, a virtual service account, an application pool identity, LOCAL SERVICE or NETWORK SERVICE), so it stopped before it made the file. | Run the command as a user account, or as a virtual service account (NT SERVICE`\<name>`), an application pool identity, LOCAL SERVICE or NETWORK SERVICE. |
| `EBUSY` | This command keeps part of its working data in a private temporary file. Windows reported that file or its folder busy. The command stopped after retrying, before it wrote any data. | Run the command again. If it stops the same way, an antivirus or indexing program is probably scanning the temporary directory: exclude the directory that TEMP names from that program, or set TEMP (or TMP, if TEMP is not set) to a directory it does not scan. |
| `EDQUOT` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (EDQUOT). | Free space in the temporary directory, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk with room, and run the command again. |
| `EFBIG` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (EFBIG). | Free space in the temporary directory, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk with room, and run the command again. |
| `EIO` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (EIO). | The disk that holds the temporary directory may be failing: set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on another NTFS disk and run the command again. |
| `EMFILE` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (EMFILE). | This process had too many files open. Run the command again. If it stops the same way, report it with the command you ran: this refusal does not include the operating system's error. |
| `ENFILE` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (ENFILE). | This computer had too many files open. Close programs that hold many files open, and run the command again. |
| `ENOFOLLOW` | This command keeps part of its working data in a private temporary file. This folder (the temporary directory, or the folder given for that file) is reached through a junction or link that this account may not be able to follow: Windows does not let a standard user follow some junctions, such as one the same account made, and the command does not make that file through a link. So the command stopped before it made the file. | Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile that is reached without a junction or a symbolic link, and run the command again. If a work folder was given, give one reached that way too. |
| `ENOSPC` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (ENOSPC). | Free space in the temporary directory, or set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk with room, and run the command again. |
| `ENOSYS` | This command keeps part of its working data in a private temporary file, and removes that file's name before it writes any data. This version of Windows cannot remove the name of a file that is open, so no data was written to the file. | Run the command on Windows 10 version 1709 or later, or on Windows Server 2019 or later. |
| `ENOTSUP` | This command keeps part of its working data in a private temporary file, and removes that file's name before it writes any data. The disk that holds the temporary directory could not remove the name, so no data was written to the file. | The temporary directory must be on an NTFS disk on this computer, not on a FAT or exFAT disk or a network share. Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, and run the command again. |
| `EPERM` | This command keeps part of its working data in a private temporary file, in a folder that only you, the system and administrators can open. Windows refused a step on that folder or that file (restricting it, confirming that it is restricted, or removing it), so the command stopped. | Set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on an NTFS disk, one your account fully controls, and run the command again. The command runs icacls.exe and whoami.exe from the Windows System32 folder to restrict its work folder: if Node is started with its permission model, allow child processes. |
| `EROFS` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (EROFS). | The disk that holds the temporary directory is read-only: set TEMP (or TMP, if TEMP is not set) to a directory in your own user profile on a writable NTFS disk and run the command again. |
| `OTHER` | This command keeps part of its working data in a private temporary file. It could not make or grow that file (OTHER). | Check that the temporary directory (TEMP, or TMP if TEMP is not set) exists and that this account can create files in it, and run the command again. A junction or symbolic link on the way to it, which this account may not be able to follow, is one possible cause. If it stops the same way, report it with the command you ran: this refusal does not include the operating system's error. |

## irontrellis-hook

**Read the message as well as the code.** The `HOOK_NO_ANSWER` row below describes a tool check that
returned no usable answer before a write. The same code can appear if the hook could not finish sending
its reply. For example, Cursor may receive an incomplete reply on standard output and `HOOK_NO_ANSWER`
on standard error even when the hook had already decided to refuse the call with `HOOK_TIME_LIMIT`.

If the message says work may still finish, check the history with `irontrellis status --history <file>`
before retrying a tool call. For a session event, check the [session status](operator-integrations-platforms.md#inspect-and-release-session-keys).
A missing reply does not tell you whether a session key was released.

An experimental client that may have sent a request to a version 2 guard can also report
`HOOK_NO_ANSWER` with the following warning.

> Some files may have been written; check the history with irontrellis status.

Check before retrying. Any operator line for this guard case records `possible`. A missing answer alone
does not establish whether the history changed.

Use the ordinary `irontrellis-hook` for host events. This version does not offer the client route.
If your host uses a local C build, switch to the ordinary hook before upgrading.

The hook's own codes:

| Code | Next step | Effect |
|---|---|---|
| `BRIEFING_ACK_BY_AGENT` | Ask the operator to run irontrellis brief --ack themselves: an acknowledgement of a briefing is the operator's own act, not an agent's. | Nothing changed |
| `CONFIG_INVALID` | Check the history and policy in the hook configuration. On macOS or Linux, preview a new installation after changing an approved file. Run irontrellis-hook --help for the install options. | Nothing changed |
| `FILE_UNAVAILABLE` | Check that the files the hook uses (its configuration, the history and its key files) are present and readable by this user, then retry. | May have written: check first |
| `HOOK_ACCOUNT_UNSUPPORTED` | Run the host and hook under the same operating system account. Remove sudo from the hook entry. Review the installation in your own terminal before retrying. | Nothing changed |
| `HOOK_AGENT_UNAPPOINTED` | Ask the owner, who alone decides whether this agent is appointed again. A new session starts only after that. | Nothing changed |
| `HOOK_INPUT_INVALID` | Check that the host sends the expected event and runs the hook installed for this agent. Run irontrellis doctor in your own terminal before retrying the call. | Nothing changed |
| `HOOK_NODE_OTHER_FILE` | Run irontrellis-hook install claude-code --write with the Node.js you use, so the entry names that node.exe and no other program (or pass --command). | Nothing changed |
| `HOOK_NODE_OTHER_PATH` | Run irontrellis-hook install claude-code --write with the Node.js you use, so the entry names that node.exe itself, not another copy (or pass --command). | Nothing changed |
| `HOOK_NO_ANSWER` | Have the operator run irontrellis doctor in their own terminal, then make the call again. | Nothing changed |
| `HOOK_PATH_LINKED` | Use a Node.js and an IronTrellis reached without a junction or symbolic link (run the node in its real folder), then run irontrellis-hook install claude-code --write again (or pass --command). | Nothing changed |
| `HOOK_PATH_OUTSIDE_PROFILE` | Use an IronTrellis installed inside your own profile folder (for example under %APPDATA%\npm), then run irontrellis-hook install claude-code --write again (or pass --command). | Nothing changed |
| `HOOK_PATH_UNC` | Use a Node.js and an IronTrellis installed on a local drive, not on a network share, then run irontrellis-hook install claude-code --write again (or pass --command). | Nothing changed |
| `HOOK_PATH_UNREADABLE` | Check that you can read every folder on the path of the Node.js and the IronTrellis named, then run irontrellis-hook install claude-code --write again (or pass --command). | Nothing changed |
| `HOOK_PATH_UNRESOLVED` | Check that the Node.js and the IronTrellis named exist and that you can read them, then run irontrellis-hook install claude-code --write again (or pass --command). | Nothing changed |
| `HOOK_REFUSED` | Correct what the message names, then run the command again. | Nothing changed |
| `HOOK_STILL_WORKING` | Wait for any earlier work to finish, then make the call again. | Nothing changed |
| `HOOK_TIME_LIMIT` | Wait for the previous check to finish. If timeouts recur, have the operator check the installation, system load and history. If the verified history has a long tail since the last owner signature, the operator can consider signing the current head with irontrellis repin in their own terminal. | Nothing changed |
| `INPUT_TOO_LARGE` | Pass a smaller input, or a regular file instead of a pipe, then run the command again. | Nothing changed |
| `INTERNAL_ERROR` | Run irontrellis verify on the history, then report this to the maintainers with the command or event that failed. | May have written: check first |
| `PRIVATE_FILE_REFUSED` | Leave the file or directory named in the path field in place. Ask the operator to check its path, owner and access rights (a private file must be a regular file in a plain directory) and run irontrellis doctor `<history>` --offline in their own terminal. | Nothing changed |
| `USAGE` | Run irontrellis-hook --help for the commands and their options, then run the command again. | Nothing changed |

Codes from the IronTrellis library, as the hook explains them to you and to the agent:

| Code | Meaning | Next step | Effect |
|---|---|---|---|
| `CAPACITY_CONTROL_ONLY` | The history is full: only control events are admitted. | Keep this history. Start a new history at a fresh path for new work and point the hook at it. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed |
| `COMMITTED_WITH_FINDING` | The event is recorded, and a step after it found a problem that must not be ignored. | Do not retry: run irontrellis verify and irontrellis witness status, and treat the finding as a security event. | Recorded |
| `DISPOSITION_NOT_RECORDED` | The override's event was written, but its disposition was not recorded with it. | Record the disposition from the local log with irontrellis dispositions record, and report this to the maintainers. | Recorded |
| `FORMAT_READ_ONLY` | The history is in an older format and opens read only. | Migrate the history to format 2 (irontrellis migrate) and point the hook at the migrated file. | Nothing changed |
| `HISTORY_CONFLICT` | Another writer changed the history, or held its writer lock, while the hook was running. | Retry the tool call. | Nothing changed |
| `HISTORY_EMPTY` | The history file has no events. | Check that the hook's configuration names the history you meant (irontrellis-hook init creates one), then retry the tool call. | Nothing changed |
| `INVALID_HISTORY` | The history file is damaged, out of order or fails a signature or hash check. | Stop the agent and keep the history and its side files unchanged. Run irontrellis verify on it and read the failure code. Put nothing in its place before you know what failed: docs/OPERATOR.md, "Incident playbook", has the steps for each case. | Nothing changed |
| `INVALID_INPUT` | A hook argument is invalid. | Check the identifiers and times you supplied, then try again. | Nothing changed |
| `KEY_UNAVAILABLE` | A key file the hook signs with is missing or unreadable. | Check the hook's key files (irontrellis-hook init writes them), then retry the tool call. | Nothing changed |
| `READ_UNAVAILABLE` | The history, its key file or its pinned head cannot be read. | Check that the history and its key files are present and readable by this user, then retry the tool call. | Nothing changed |
| `ROLLBACK_DETECTED` | The history shows that events were removed or replaced after they were recorded. | Stop the agent and keep the history and its side files unchanged. An operator settles which copy is the right one: docs/OPERATOR.md, "When a local copy may have been rolled back", has the steps. | Nothing changed |
| `RUNTIME_NOT_CURRENT` | The agent's session is not current (fenced, expired or superseded). | Start a new agent session, then retry the tool call. | Nothing changed |
| `SESSION_FENCED` | The agent's session belongs to an earlier control epoch; it can no longer sign. | Start a new agent session, then retry the tool call. | Nothing changed |
| `STORE_BUSY` | Another process holds the writer lock on the history. | Retry the tool call once the other writer has finished. | Nothing changed |
| `WITNESS_STATE_CONFLICT` | The witness state update or release of its lock could not be confirmed. Check whether the change was recorded before acting again. | Stop the other writers of this history, check the witness state file with irontrellis witness status --no-remote --json, then retry the tool call. | May have written: check first |
| `WITNESS_UNAVAILABLE` | A remote witness could not be reached, or does not hold the latest head yet. | Bring the witness back, run irontrellis witness sync, then retry the tool call. | Nothing changed |
| `WRITE_UNCONFIRMED` | A write the hook made was not confirmed. | Run irontrellis status on the history before retrying. | May have written: check first |
| `WRITTEN_UNATTESTED` | The event is recorded, but the owner's signer did not attest the new head. | Do not retry: run irontrellis repin once the owner's signer answers. | Recorded |

### Why a tool call was denied

When the hook denies a tool call, the reply gives the facts and a code, for example
`IronTrellis · DENY: claude-code may not write files in app (ACTION_NOT_ALLOWED; write-file on repo:/work/app; head 8)`.
It gives no next step, so look the code up here. `irontrellis-hook check` can answer with the same codes. The sentences below
stand only on this page. The denied call changed no permission. The history can hold a record of the refusal:
see [refusal records](../../packages/hooks/README.md#refusal-records).

A hook asks about an action and a resource, never about an amount or a declared intent. The codes about amounts and
intents are listed because the hook passes on what the permission check answers.

| Code | Meaning | Next step |
|---|---|---|
| `ACTION_NOT_ALLOWED` | The agent has a permission, but not for this action. | Read the action and the resource in the message. If the owner wants to allow it, the owner records a permission for exactly those two (irontrellis grant). A run-shell permission covers every shell command, not only this one. |
| `AGENT_INACTIVE` | The history does not hold this agent, or the agent was terminated. | Check that the hook's configuration names the agent and the history you meant. A new session does not bring back a terminated agent: the owner decides whether to set up another one. |
| `AMOUNT_EXCEEDED` | The amount is above what the permission allows for one operation. | Use a smaller amount, or ask the owner for a permission with a higher limit. Changing a budget does not change this limit. |
| `AMOUNT_OVERFLOW` | A running total or count would pass the largest number the history can hold. | Keep this call stopped. The owner checks the permission or budget it counts against, and records a new one if the work should go on. |
| `AMOUNT_REQUIRED` | The permission has an amount limit, and a tool call carries no amount to compare with it. | The owner records a permission for this action without an amount limit, or leaves the call refused. |
| `BUDGET_AMOUNT_EXCEEDED` | The amount is more than a budget has left. | Wait for the budget's next period, if it has one, or ask the owner. irontrellis budget show lists the budgets and what is left of each; it reserves nothing. |
| `BUDGET_COUNT_EXCEEDED` | A budget allows a fixed number of operations, for each period if it has periods, and all of them are used. | The owner runs irontrellis budget show --history `<file>` and irontrellis budget headroom `<id>` --history `<file>`, and checks whether the budget has another period. irontrellis budget show lists the budgets and what is left of each; it reserves nothing. |
| `BUDGET_PERIOD_UNDEFINED` | A budget covers this call, but its first period has not begun. | Wait until the first period begins, or ask the owner. If it should have begun, check this computer's clock. irontrellis budget show lists the budgets and what is left of each; it reserves nothing. |
| `BUDGET_PER_OPERATION_EXCEEDED` | The amount is above what a budget allows for one operation. | Use a smaller amount, or ask the owner to change the budget. irontrellis budget show lists the budgets and what is left of each; it reserves nothing. |
| `BUDGET_SET_TOO_LARGE` | More than 16 active budgets cover this call. | The owner closes or narrows budgets until at most 16 cover it (irontrellis budget close, irontrellis budget update). Closing ends that budget's limit for good while the permissions stay: check what still limits the work first. |
| `CAUSAL_TIME_INVALID` | The newest event in the history is dated after this computer's clock, so the call cannot be decided now. | Check the clocks of the computers that write to this history, or retry shortly. |
| `CLOCK_AHEAD_OF_READER` | The newest event in the history is dated more than five minutes ahead of this computer's clock. | Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history. |
| `CONFIG_CHANGED` | The hook configuration is not the one this session was admitted under, or the session's own record of it cannot be read. | Restore the earlier configuration, or end the session, in your own terminal. If the message names a route record, fix that file or move it aside, or start a new session. |
| `CUMULATIVE_AMOUNT_EXCEEDED` | The amount would take the total used under the permission above its limit. | The owner looks at what was used, then decides whether to record a new permission (irontrellis grant). Changing a budget does not change this limit. |
| `EVIDENCE_DISPUTED` | Two copies of the history disagree about the evidence for this call. | Stop the agent. An operator compares the copies and runs irontrellis verify on each. |
| `EVIDENCE_UNAVAILABLE` | Evidence that the permission check needs is in a version this release cannot read. | Use a release of IronTrellis that supports this history (irontrellis-hook --version shows this one). |
| `EXPIRED` | The permission has ended: its end time has passed. | If the work is still wanted, the owner records a new permission with a new end time (irontrellis grant --expires). |
| `HELPER_NOT_APPROVED` | A key rotation on Windows waits for an administrator to approve the helper that publishes it for this history. | An administrator runs irontrellis windows approve-helper --history `<path>` in an elevated terminal on this computer. |
| `HISTORY_RELATION_UNVERIFIED` | The permission check was asked about another state of the history than the one it holds. | Retry the tool call. If it is refused again, an operator runs irontrellis verify on the history. |
| `INTENT_MISMATCH` | The request differs from the intent that was declared for it. | A hook never sends a declared intent. If a hook reply shows this code, keep the reply and report it to the maintainers. |
| `INTENT_REPLAY` | The declared intent was already used. | A hook never sends a declared intent. If a hook reply shows this code, keep the reply and report it to the maintainers. |
| `INVALID_DELEGATION` | The permissions in the history do not form valid chains back to the owner. | Stop the agent. An operator runs irontrellis verify on the history. |
| `MISSING_INTERSECTION` | The permission counts only together with a second one, and the agent does not hold that second one. | The owner checks which permission the grant requires (irontrellis grant --requires) and decides whether the agent should hold it. |
| `NONCE_ALREADY_ADMITTED` | The one-time value of the request was already used by this agent. | A hook never sends a declared intent. If a hook reply shows this code, keep the reply and report it to the maintainers. |
| `NOT_YET_VALID` | The permission has not started: its start time is still ahead. | Wait for the start time, or ask the owner. If that time should have passed, check this computer's clock. |
| `NO_AUTHORITY` | The agent has no permission that counts: the owner recorded none for it, or an agent the permission came through was terminated. | If the project was prepared without --allow, this is expected. The owner checks irontrellis authorize --actor `<agent>` --action `<action>` --resource `<resource>` --history `<file>` with the same details, then decides whether to record a permission for the action and resource in the message (irontrellis grant). |
| `OUTPUT_LIMIT` | Another name for OUTPUT_LIMIT_EXCEEDED: the evidence for this permission check is too large to list. | Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6. |
| `OUTPUT_LIMIT_EXCEEDED` | The evidence for this permission check is too large to list, as it can be on a large history. The call was refused. | Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6. |
| `PROHIBITED` | A prohibition in the history forbids this action on this resource. It counts before the permissions it covers. | Ask the owner. A prohibition ends when its time is over or when the owner revokes it (irontrellis revoke). |
| `PROTECTED_COMMAND` | The shell command would run an IronTrellis command kept for the operator, or reach the signer that holds the owner key. | No permission changes this. If the step is needed, a person does it in their own terminal, outside the agent's session. |
| `PROTECTED_PATH` | The call touches a file that IronTrellis keeps from the agent: its own state, keys or configuration, or the host's hook settings. A file tool whose path is not text gets this code too. | No permission changes this. If the step is needed, a person does it in their own terminal, outside the agent's session. |
| `PROTECTION_FAILED` | The check for protected files and commands stopped on an error, so the call was refused. | Retry the tool call. If it is refused again, run irontrellis doctor in your own terminal and report the message to the maintainers. |
| `REQUEST_REFUSED` | The name of a refusal record in the history. A briefing shows it when the record holds no code of its own. | Ask the operator to read the record in the history (irontrellis export). |
| `RESOURCE_NOT_ALLOWED` | The action is permitted, but not on this resource. | Compare the resource in the message with the one in the permission. Check first that the agent works in the project you meant. The owner decides whether to record a permission for this resource. |
| `REVOKED` | The owner took back this permission, or one it depends on. | Stop this work and ask the owner. A revoked permission does not come back; only a new one allows the work again. |
| `ROTATION_BATCH_INCOMPLETE` | The history is quarantined: an owner key rotation did not finish, and writes are refused. | Stop the agent. An operator runs irontrellis inspect rotation-batch on the history. |
| `ROTATION_PENDING` | An owner key rotation is prepared and waits for its witnesses. Writes to the history are refused until it is finished or discarded. | An operator runs irontrellis witness sync while the witnesses answer, and checks its result. |
| `SESSION_EXPIRED` | The session was admitted for a limited time, and that time has passed. | The operator checks irontrellis-hook session list, closes the old host session and arranges a new one with the owner. |
| `SESSION_NOT_FOUND` | No admitted session matches this agent session: it was not admitted when it started, it has ended or was released, or the history in use does not hold it. | Start a new agent session. If another session of the same agent may still be open, look with irontrellis-hook session list first. If it happens again, check that the hook uses the history you meant. |
| `STATE_NOT_AUTHORITATIVE` | The permissions in the history are not valid authority, so they decide nothing. | Stop the agent. An operator runs irontrellis verify on the history. |
| `TRANSACTION_COUNT_EXCEEDED` | The permission allows a fixed number of operations, and all of them are used. | The owner looks at what was used, then decides whether to record a new permission (irontrellis grant). Changing a budget does not change this limit. |
| `UNCHECKABLE_INPUT` | IronTrellis could not check all of what the call touches, for example because the input is too long or nested too deeply, or because a file the check needs (a settings file or the owner key inventory) cannot be loaded. | Use a simpler command with plain file paths, or split it into smaller steps. If the message names a settings file or the owner key inventory, a person repairs that first, in their own terminal. |
| `UNMAPPED` | The policy has no rule that fits this tool, and either it refuses such tools or this host event could not ask you. The reply says so in words; the code itself is in the operator records on this computer. | The owner adds a rule for the tool to the hook's policy, or leaves the tool refused. On macOS or Linux, preview a new installation after changing an approved file. |
| `UNSUPPORTED_VERSION` | The permission check does not support the version it was asked in. | Check which release the hook runs (irontrellis-hook --version), and use one that supports this history. |

On Linux and macOS a session start can also answer `STORE_BUSY` before it opens the history, when earlier work of its
session, or the history's writer lock, could still be in use after its wait. It then changes nothing of the history or of
the session's admission, and says which of three things it saw:

| What the start saw | The line |
|---|---|
| A mark of an earlier tool call of the session, which may still be recording | `irontrellis-hook: An earlier tool call of this session may still be recording. [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.` |
| Something it could not judge: a slot, a holder or a lock, or a look it could not finish | `irontrellis-hook: This session start could not verify that earlier work had finished. [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.` |
| The history's writer lock, busy at its last check | `irontrellis-hook: The history's writer lock was busy at the last check. [STORE_BUSY] This start made no history or admission changes. Next: Start the session again.` |

## irontrellis-witness

The command's own codes:

| Code | Next step | Effect |
|---|---|---|
| `CONFIG` | Fix the configuration the message names (irontrellis-witness init writes one), then run the command again. | Nothing changed |
| `DATA` | Check the witness data directory the message names. If a file is damaged or incomplete, keep the service stopped, preserve the directory and run irontrellis-witness check-log on a private copy. If the only problem is one line of checkpoints.jsonl that is not JSON, follow docs/reference/witness-service.md §4.6 on that copy. Otherwise compare the witness identity and the checkpoint roots with the evidence your clients kept, and do not serve or replace files if that evidence is incomplete. Never put an older backup in place: it is a rollback for clients that saw a later checkpoint. | Nothing changed |
| `FILE_UNAVAILABLE` | Check that the files the command names are present and readable by this user, then run the command again. | Nothing changed |
| `INPUT_TOO_LARGE` | Pass a smaller input, or a regular file instead of a pipe, then run the command again. | Nothing changed |
| `INTERNAL` | Check the witness data directory (irontrellis-witness check-log), then report this to the maintainers with the command you ran. | May have written: check first |
| `REFUSED` | Check the input the command names (a verifier key, a key-event bundle), then run the command again. | Nothing changed |
| `USAGE` | Run irontrellis-witness --help for usage. | Nothing changed |

`FILE_UNAVAILABLE` says *Nothing changed* only on the commands that only read (`check-log`, `help`, `verifier-key`). On the commands that
write it says *May have written: check first*, and a disk error a write gives (`ENOSPC`, `EIO`, `EROFS`, `EDQUOT`, `EFBIG`) says so on every command.

The witness service's HTTP refusals (`error.code` in the response body) and the next step each names:

| Code | Next step |
|---|---|
| `EQUIVOCATION` | Treat this as evidence of a fork: stop writers and compare the history with the witness's head (irontrellis witness status). |
| `HISTORY_LIMIT_REACHED` | Ask the witness operator to raise the limit, or use another witness for new histories. |
| `INTERNAL` | Retry later; if it repeats, report it to the witness operator. |
| `INVALID_GENESIS` | Register the history with its own genesis event, then send it again. |
| `INVALID_REQUEST` | Correct the request the message names, then send it again. |
| `INVALID_STATEMENT` | Sign the head statement again with the history's owner key, then submit it. |
| `KEY_EVENT_HEAD_UNKNOWN` | Submit the head statements up to the key event first, then the key event. |
| `KEY_EVENT_INVALID` | Check the key-event bundle against the history (irontrellis owner status), then submit it again. |
| `NOT_FOUND` | Check the request path against the witness protocol (docs/WITNESS.md), then send it again. |
| `NOT_REGISTERED` | Register the history with this witness first (irontrellis witness add), then submit again. |
| `PAYLOAD_TOO_LARGE` | Send a smaller request body. |
| `RATE_LIMITED` | Wait for the time the retry-after header gives, then send the request again. |
| `RECOVERY_SIGNER_FORMAT` | Use the recovery signer only with a format-2 history. |
| `RECOVERY_SUPERSEDE_GAP` | Name the last good head as previousHead in the recovery supersede. |
| `SIGNATURE_INVALID` | Check the signing key: the signature does not verify under the history's owner keys. |
| `STALE_PREVIOUS` | Fetch the witness's latest head for this history and submit the statement that extends it. |
| `SUPERSEDED` | Fetch the witness's latest head for this history: this statement was superseded. |
| `SUPERSEDE_PENDING` | Retry shortly: a supersede is being recorded. |
| `SUPERSEDE_REFUSED` | Check the supersede request against the witness's record for this history. |
| `SUPERSEDE_SIGNER_CHANGED` | Complete the supersede with the key that started it. |
| `UNAUTHORIZED` | Send the right token (Authorization: Bearer `<token>`); the witness operator issues it. |
| `UNSUPPORTED_FORMAT` | Use a history format this witness supports, or a witness release that supports this one. |
| `WITNESS_POLICY_UNKNOWN` | Use a witness policy this witness knows, or a witness release that knows it. |
| `WITNESS_SIGNER_UNQUALIFIED` | Sign with a key the history's owner approval policy qualifies. |

## irontrellis-evidence

| Code | Next step | Effect |
|---|---|---|
| `CAPACITY_CONTROL_ONLY` | Keep this history: it admits only control events now. Start a new history at a fresh path for new work. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed |
| `CAPACITY_EVENT_LIMIT` | Call the tool with smaller arguments: one event of this history cannot hold them. | Nothing changed |
| `CLOCK_INVALID` | Correct this host's clock, then call the tool again. | Nothing changed |
| `CONFIG_UNAVAILABLE` | Fix the configuration file or field the detail names (irontrellis-evidence-setup `<new-directory>` writes a fresh one), then start the server again. | Nothing changed |
| `GATEWAY_CONFIGURATION_UNAVAILABLE` | Fix the configuration the detail names (irontrellis-evidence-setup `<new-directory>` writes a fresh one), then start the server again. | Nothing changed |
| `GATEWAY_UNAVAILABLE` | Call the tool again later; if it repeats, the server's operator checks its log and the history with irontrellis verify. | Nothing changed |
| `HISTORY_CONFLICT` | Call the tool again with the same operationId and arguments. | Nothing changed |
| `HISTORY_FILE_LIMIT` | Stop every gateway, hook and agent of this history: it has reached its size limit. Start a new history with irontrellis init and follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md: compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act. Keep this one as a read-only archive. | Nothing changed |
| `HISTORY_LIMIT` | Keep this history as a read-only archive: it has reached a hard limit. Start a new history at a fresh path. Follow "Moving to a new history" in docs/reference/operator-monitoring-incidents.md before anything acts on the new one. | Nothing changed |
| `INVALID_INPUT` | Correct the tool's arguments, then call it again with a new operationId. | Nothing changed |
| `OPERATION_CONFLICT` | Use a new operationId, or repeat the recorded call with its original arguments. | Nothing changed |
| `POLICY_EVIDENCE_UNAVAILABLE` | Supply the policy evidence this call needs, then call the tool again. | Nothing changed |
| `PROFILE_MISMATCH` | Check that gateway.json names the history this server serves, then restart it. | Nothing changed |
| `READ_UNAVAILABLE` | Check that the server's history and key files are present and readable, then restart it. | Nothing changed |
| `ROLLBACK_DETECTED` | Stop using the server; an operator checks the history with irontrellis verify before restarting it. | Nothing changed |
| `RUNTIME_NOT_CURRENT` | The owner must admit a new session and put its name and key file in gateway.json (session, keyFile); then restart the evidence server and call the tool again. | Nothing changed |
| `SIGNER_FAILED` | Check that the server's signing key is available, then call the tool again with the same operationId. | Nothing changed |
| `USAGE` | Run irontrellis-evidence --config /absolute/private/gateway.json (irontrellis-evidence --help shows the usage). | Nothing changed |
| `WITNESS_UNAVAILABLE` | Check that the server's computer can reach the witness, then call the tool again with the same operationId and arguments. If it is refused again while the witness can be reached, tell the owner of the history: irontrellis witness status shows what the witness answers. | Nothing changed |
| `WRITE_UNCONFIRMED` | Repeat the same operationId and arguments to learn whether the call was recorded. | May have written: check first |

## The Python verifier

The Python verifier (`python -m irontrellis`) keeps its own table, in
`python/src/irontrellis/refusals.py`. Where it shares a code with the irontrellis command, the sentence and the effect
are the same (checked by scripts/refusal-python-parity.test.mjs). The Python verifier only reads: it records no refusal
for a briefing and is outside the operator-record store.

## Subreasons

The closed subreasons a refusal can carry, by code (`errorReason`, `error.context.reason`, or the
bracketed word after the code). The list is generated from the refusal sites that name their subreason
directly. Some sites choose it while the command runs, so a command can print a subreason that is not listed here.

| Code | Subreasons |
|---|---|
| No code: a setting check the irontrellis command reports as `USAGE` with this subreason | `VAULT_ADDRESS_EXTRA`, `VAULT_ADDRESS_INVALID`, `VAULT_ADDRESS_SCHEME`, `VAULT_CA_FILE_INVALID`, `VAULT_FIELD_UNKNOWN`, `VAULT_KEY_INVALID`, `VAULT_KEY_VERSION_INVALID`, `VAULT_MOUNT_INVALID`, `VAULT_NAMESPACE_INVALID`, `VAULT_PLAIN_HTTP`, `VAULT_TIMEOUT_INVALID`, `VAULT_TOKEN_FILE_INVALID`, `VAULT_TOKEN_IN_REFERENCE` |
| `ANCHOR_JOURNAL_MISSING` | `JOURNAL_MISSING` |
| `ANCHOR_LOG_REJECTED` | `NOT_CONNECTED`, `NOT_HTTPS`, `PUBLIC_LOG`, `REDIRECT`, `REKOR_V1_API`, `REMOTE_NOT_ALLOWED`, `TIMEOUT`, `UNREACHABLE` |
| `ANCHOR_LOG_UNREADABLE` | `ANCHOR_LOG_UNREADABLE` |
| `ANCHOR_RECEIPT_INVALID` | `TOO_LARGE` |
| `ATTESTED_HEAD_COMMITMENT_MISMATCH` | `READER_PIN` |
| `ATTESTED_STATE_ROOT_MISMATCH` | `ANCHOR_LOG`, `PIN`, `READER_PIN` |
| `BRIEFING_NOT_ACKNOWLEDGED` | `DAILY_LIMIT`, `HISTORY_UNREADABLE`, `NOTHING_SHOWN`, `STATE_UNREADABLE`, `STORE_NOT_PRIVATE`, `STORE_NOT_WRITABLE`, `STORE_NOT_YOURS`, `WINDOWS_RECORDS_NOT_SET_UP` |
| `COMMITTED_WITH_FINDING` | `ROLLBACK_DETECTED`, `WITNESS_SPLIT_VIEW` |
| `CONTROL_AUTHORIZATION_INVALID` | `ANCHOR_SIGNATURES_REQUIRED`, `ANCHOR_SIGNER_INELIGIBLE`, `BAD_SIGNATURE`, `COMMITMENT_COSIGNERS_REQUIRED`, `DISPOSITION_SIGNATURE_REQUIRED`, `DUPLICATE_SIGNER`, `NEEDS_COSIGNERS`, `NOT_ELIGIBLE`, `PROOF_MISSING`, `REBIND_COSIGNERS_REQUIRED`, `ROTATION_COSIGNERS_REQUIRED`, `UPGRADE_COSIGNERS_REQUIRED`, `WITNESS_COSIGNERS_REQUIRED`, `WITNESS_DISCLOSURE_APPROVAL_REQUIRED` |
| `COSIGN_BASE_MISMATCH` | `LONGER_RECOVERY_COPY` |
| `COSIGN_DIR_UNSAFE` | `MISSING`, `NOT_A_DIRECTORY`, `NOT_OWNER`, `SYMLINK`, `TOO_MANY_FILES`, `WRITABLE_BY_OTHERS` |
| `COSIGN_ENTRY_INVALID` | `TOO_MANY_ENTRIES` |
| `COSIGN_OPERATION_INVALID` | `OPERATION_FORMAT_REQUIRED` |
| `COSIGN_PREPARED_CHANGED` | `CHANGED_AFTER_DISPLAY` |
| `COSIGN_PREPARED_INVALID` | `CHALLENGE_MISMATCH`, `MALFORMED`, `NOT_A_REGULAR_FILE`, `UNCOMPUTABLE` |
| `DISPOSITION_LOG_UNAVAILABLE` | `NO_HARD_LINKS` |
| `FORMAT_READ_ONLY` | `CONTINUITY_0_3`, `FORMAT_1`, `LEGACY`, `MIGRATED`, `RELAY_VERSION_REQUIRED`, `STORAGE_GENERATION_REQUIRED` |
| `HELPER_APPROVAL_FAILED` | `ACCOUNT_UNKNOWN`, `CALLS_UNAVAILABLE`, `INVALID_ARGUMENT`, `NOTHING_TO_REVOKE`, `NOT_ELEVATED`, `OTHER`, `REGISTRY_WRITE_FAILED`, `STORE_NOT_ADMINISTRATORS` |
| `HISTORY_CONFLICT` | `CHANGED_DURING_RUN`, `COMPANION_CHANGED_DURING_RUN` |
| `HOST_RECOVERY_UNVERIFIED` | `EXCLUSION_UNPROVEN`, `EXCLUSIVE_ACCESS_NOT_ESTABLISHED`, `LEASE_CHANGED`, `LEASE_NOT_EXAMINED`, `LEASE_RECORD_INVALID`, `LEASE_UNFINISHED`, `LEASE_UNREADABLE`, `PLACE_UNPROVEN` |
| `INVALID_CONFIG` | `RELAY_ANCHORING_REQUIRED` |
| `INVALID_HISTORY` | `CONTINUITY_DIRECTORY_INVALID`, `DUPLICATE_KEY`, `EVENTS_NOT_DATA`, `EXPORT_NOT_CONVERGED`, `EXPORT_NOT_REPLAYABLE`, `FILE_SHRANK`, `FILE_TOO_LARGE`, `HISTORY_REJECTED`, `LINE_ENDING`, `LINE_TOO_LONG`, `NOT_CANONICAL` |
| `INVALID_INPUT` | `ALREADY_AT_VERSION`, `ALREADY_IN_FORCE`, `AUTHORIZE_RESULT_INVALID`, `CHECKLIST_INVALID`, `COSIGNED_DISPOSITION`, `COSIGN_DEADLINE_INVALID`, `COSIGN_TIMEOUT`, `CREDENTIAL_REUSE`, `DISPOSITIONS_INCOMPLETE`, `DISPOSITIONS_REQUIRED`, `DISPOSITION_ALREADY_RECORDED`, `DUPLICATE_DISPOSITION`, `DUPLICATE_KEY`, `DUPLICATE_PATH`, `EMPTY_DISPOSITIONS`, `INSECURE_HTTP`, `INSPECT_ONLY`, `KEY_ID_USED`, `KEY_REBIND`, `MIXED_PATHS`, `NEXT_KEY_NOT_NEW`, `NOTHING_REVEALED`, `NOT_A_GENESIS_PATH`, `NOT_A_HISTORY_PATH`, `NOT_A_MIGRATE_PATH`, `NOT_IN_FORCE`, `NOT_THE_INTENT_LINE`, `NO_BOUND_WITNESS_SELECTED`, `NO_DISPOSITION_LOG`, `NO_LOSS`, `NO_NEW_COMMITMENT`, `NO_SUCCESSION_IN_PROGRESS`, `OBSERVED_AT_AHEAD`, `OPERATION_ENDED`, `OTHER_TARGET`, `OVERRIDE_NOT_USED`, `POLICY_RESET`, `POLICY_UNSATISFIABLE_AT_CREATION`, `PREPARED_EVENT_CHANGED`, `PUBLIC_KEY_CASE`, `RECOVERY_NEEDS_VERSION_2_3`, `RELAY_STEP_CLOSED`, `SEPARATE_APPEND`, `USE_ADMISSION_RECONCILE`, `USE_WITNESS_METHODS`, `VERSION_SET`, `WITNESS_DISCLOSURE_APPROVAL_REQUIRED`, `WITNESS_LOSS_HEAD_CHANGED`, `WITNESS_LOSS_SELECTION_CHANGED`, `WITNESS_VERIFIER_MISMATCH` |
| `KEY_EXISTS` | `REUSE_MISMATCH` |
| `KEY_UNAVAILABLE` | `BAD_SIGNATURE`, `FIDO_KEY`, `FOREIGN_OWNER`, `KEY_NOT_COMMITTED`, `KEY_NOT_HELD`, `KEY_NOT_IN_AGENT`, `NEXT_KEY_REQUIRED`, `NO_HARD_LINKS`, `OUTSIDE_PROFILE`, `PLANNED_KEY_MISSING`, `PLANNED_NEXT_KEY_MISSING`, `PUBLIC_KEY_MISMATCH`, `PUBLIC_KEY_ONLY`, `REFERENCE_INVALID`, `SYMLINK`, `UNKNOWN_SIGNER`, `UNSAFE_PARENT` |
| `MIGRATION_UNSUPPORTED` | `PLAN_MISMATCH`, `TARGET_DIVERGED`, `UNEXPECTED_AMOUNT_FIELD` |
| `OPERATOR_STORE_NOT_INITIALIZED` | `ALREADY_PRESENT`, `GROUP_NOT_FOUND`, `GROUP_REQUIRED`, `NOT_ON_WINDOWS`, `NOT_ROOT`, `PATH_NOT_SAFE` |
| `OVERRIDE_NEEDS_VERSION_2_3` | `VERSION_SET` |
| `OWNER_WRITE_HEAP_TOO_SMALL` | `OWNER_WRITE_HEAP_TOO_SMALL` |
| `PACK_NAMESPACE_TOO_LARGE` | `HIGH_WATER_MISSING`, `PRUNE_RECEIPTS`, `TEMPORARY`, `TOTAL` |
| `PACK_TAMPERED` | `HIGH_WATER_INVALID`, `PACK_INDEX_MISSING`, `PRUNE_UNAUTHORIZED`, `RECEIPT_MISMATCH`, `RECEIPT_WITHOUT_INDEX`, `RECORD_INVALID`, `SEGMENT_MISSING` |
| `PROFILE_CODEC_UNSUPPORTED` | `UNSUPPORTED_CHAIN_DESTINATION_CODEC` |
| `READ_UNAVAILABLE` | `FACTS_CLOSED`, `FACTS_UNAVAILABLE`, `OWNER_FAILED`, `PROJECTION_UNSUPPORTED`, `ROTATION_BATCH_INCOMPLETE`, `ROTATION_BATCH_UNKNOWN`, `ROTATION_FILE_CHANGED`, `ROTATION_PUBLICATION_BLOCKED`, `ROTATION_RECORD_UNKNOWN`, `SESSION_ACTIVE_BORROW`, `SESSION_PENDING_COMMAND`, `SESSION_RAW_ESCAPE`, `SIGNED_PREFIX_UNAVAILABLE`, `SNAPSHOT_RECORD_MISMATCH`, `WORK_FILE_IO`, `WORK_FILE_MISMATCH`, `WORK_SPACE_UNAVAILABLE` |
| `RECORD_CAPACITY` | `LIVE_ORPHANS`, `OPERATION_FILES` |
| `ROLLBACK_DETECTED` | `ANCHOR_LOG_ROLLBACK`, `BEHIND_PIN`, `PIN_ATTESTATION_INVALID`, `PIN_ATTESTED_NOT_PREFIX`, `PIN_MALFORMED`, `PIN_MISSING`, `PIN_UNATTESTED`, `SIGNED_PREFIX_CHANGED`, `WITNESS_AHEAD`, `WITNESS_FORK` |
| `SIGNER_FAILED` | `ATTESTATION_INVALID`, `BACKEND_ERROR`, `PLAN_COMMITMENT_SIGNATURE_INVALID`, `POSSESSION_NOT_PROVEN`, `SIGNATURE_INVALID` |
| `SNAPSHOT_INVALID` | `BOUND_EXCEEDED`, `CONFIGURATION_INVALID`, `CONFIGURATION_REQUIRED`, `ENTRY_INVALID`, `EVIDENCE_INVALID`, `HEADER_INVALID`, `INDEX_MISSING`, `LINE_INVALID`, `MEMORY_OWNER_UNAVAILABLE`, `PACK_TAMPERED`, `PATH_LISTED_TWICE`, `PATH_OUTSIDE_LAYOUT`, `PROJECTION_UNSUPPORTED`, `REQUEST_MISMATCH`, `SEGMENT_MISSING`, `SLOT_MISMATCH`, `TRAILER_MISMATCH`, `TRAILER_MISSING`, `TRAILING_BYTES`, `UNLISTED_ENTRY` |
| `SNAPSHOT_MISMATCH` | `COMPANION_SET_MISMATCH`, `HISTORY_MANIFEST_MISMATCH`, `PACKED_SET_MISMATCH` |
| `SNAPSHOT_UNSUPPORTED` | `CONFIGURATION_REQUIRED`, `PACK_RECOVERY_NEEDED` |
| `STORAGE_UNAVAILABLE` | `ANCHOR_REPORTS_FULL`, `GENERATION_ANCHOR_INVALID`, `GENERATION_MISMATCH`, `GENERATION_PUBLISHED_ELSEWHERE`, `GENERATION_SCAN_LIMIT`, `GENERATION_UNPUBLISHED`, `GENERATION_UNRECORDED`, `PACK_TAMPERED`, `RECORDS_AHEAD_OF_HISTORY`, `RECORDS_UNVERIFIABLE`, `RECORD_HEAD_MISMATCH`, `STORAGE_ID_MISMATCH` |
| `STORE_BUSY` | `INCOMPLETE_TAIL_LIVE_WRITER`, `WITNESS_LOCK_ADMITTED_LATE`, `WITNESS_LOCK_ENDED`, `WITNESS_LOCK_HELD`, `WITNESS_LOCK_LEFT_WITHOUT_HANDLE`, `WITNESS_LOCK_LEGACY`, `WITNESS_LOCK_LIVE`, `WITNESS_LOCK_MALFORMED`, `WITNESS_LOCK_NOT_REGULAR`, `WITNESS_LOCK_NO_PROOF`, `WITNESS_LOCK_OTHER_PLACE`, `WITNESS_LOCK_RETIRING`, `WITNESS_LOCK_UNPROVEN` |
| `TIMESTAMP_INVALID` | `DER_MALFORMED`, `TOO_LARGE` |
| `TRANSITION_REJECTED` | `AGENT_UNKNOWN`, `ALREADY_RECORDED`, `ALREADY_WITHDRAWN`, `ATTESTATION_EXPIRY`, `ATTESTATION_HORIZON`, `CAPACITY_CONTROL_ONLY`, `CAPACITY_EXCEEDED`, `CAPACITY_RESERVED`, `COMMITMENT_EXISTS`, `CONTROL_AUTHORIZATION_INVALID`, `COUNTERPARTY_SIGNATURE_INVALID`, `DAMAGE_NOT_CONFIRMED`, `DECLARATION_AUTHORIZATION_INVALID`, `EFFECT_AUTHORIZATION_INVALID`, `EFFECT_LIMIT`, `EVENT_DATA_INVALID`, `EVENT_ID_DUPLICATE`, `EVENT_TIME_REGRESSION`, `GENESIS_DUPLICATE`, `GENESIS_REQUIRED`, `HOST_PRECONDITION_REFUSED`, `INVALID_INPUT`, `NAME_ALREADY_USED`, `NO_KEY_CHANGE_SUSPECTED`, `OBSERVATION_AUTHORIZATION_INVALID`, `OBSERVATION_DUPLICATE`, `OWNER_RECONCILE_INELIGIBLE`, `PERMISSION_UNKNOWN`, `PROJECTION_HEAD_MISMATCH`, `RECORD_AUTHORIZATION_INVALID`, `RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES`, `RECOVERY_NOT_CLASSIFIED`, `RECOVERY_NOT_ENABLED`, `REFUSAL_AUTHORIZATION_INVALID`, `REFUSAL_NOT_REPRODUCED`, `RELAY_ADMISSION`, `RELAY_AUTHORIZATION_INVALID`, `RETENTION_INACTIVE`, `SESSION_FENCED`, `SESSION_TIME_HORIZON`, `STATE_ROOT_MISMATCH`, `SUCCESSION_DRY_RUN`, `SUCCESSION_IN_PROGRESS`, `TRANSITION_INVALID`, `UNSUPPORTED_EVENT_SCHEMA`, `UNSUPPORTED_EVENT_TYPE`, `UNSUPPORTED_VERSION` |
| `TRUST_ROOT_INVALID` | `TEST_PROFILE_NOT_ALLOWED`, `TRUSTED_NODE_BARRIER_NOT_ALLOWED`, `UNSUPPORTED_CHAIN_DESTINATION_CODEC` |
| `WITNESS_INVALID_RESPONSE` | `HEAD_REFUSED`, `LATEST_NOTE_MISMATCH`, `REGISTRATION_DENIED` |
| `WITNESS_REJECTED` | `HEAD_REFUSED`, `RECOVERY_SIGNER_UNSUPPORTED`, `RECOVERY_SUPERSEDE_GAP`, `REGISTRATION_REFUSED` |
| `WITNESS_STATE_CONFLICT` | `ALREADY_RELEASED`, `HISTORY_CHANGED`, `OTHER_HISTORY`, `OUTSIDE_CHANGE`, `POLICY_CHANGED`, `RELEASE_FAILED`, `UNDO_DECLINED`, `WITNESS_LOCK_LOST` |
| `WITNESS_UNAVAILABLE` | `NOT_CHECKED`, `ROTATION_ABORTED`, `ROTATION_NEEDS_WITNESSES`, `ROTATION_OUTCOME_UNKNOWN`, `ROTATION_PENDING`, `UNREACHABLE` |
| `WITNESS_UNREADABLE` | `OUTSIDE_PROFILE`, `WITNESS_POLICY_UNREADABLE`, `WITNESS_STATE_UNREADABLE` |
| `WRITE_UNCONFIRMED` | `POST_APPEND_VERIFICATION_FAILED`, `SESSION_PENDING_COMMAND` |

### What each `INVALID_HISTORY` subreason means

Every `INVALID_HISTORY` that Core raises gives one of these as `detail.reason`. The `irontrellis` command (`[SUBREASON]`, and `error.context.reason` with `--json`), the gateway's `snapshot`, `verify` and `inspect` and the ops commands (`errorReason`) show a subreason only when it is one of these. For `HISTORY_REJECTED`, `detail.code` names the rejection (`rejectionCode` on the gateway's `snapshot`, `verify` and `inspect`).

| Subreason | Meaning |
|---|---|
| `INCOMPLETE_RECORD` | The last line of the file is cut off. |
| `LINE_TOO_LONG` | A line is longer than the history's format allows. |
| `LINE_ENDING` | Part of the file has CRLF line endings and part LF. |
| `DUPLICATE_KEY` | A field appears twice in one line. |
| `NOT_CANONICAL` | A line was rewritten by another tool; its content still matches its record hash. |
| `RECORD_INTEGRITY` | A record does not match its record hash: its content was changed. |
| `HASH_CHAIN` | A record does not follow the record before it: records were removed, reordered or replaced. |
| `INVALID_UTF8` | A line is not valid UTF-8 text. |
| `BYTE_ORDER_MARK` | The file starts with a UTF-8 byte order mark, as some editors add. |
| `UNPARSABLE` | A line cannot be read as its format's JSON; parserCode, when given, is the strict parser's code: BOM, LONE_SURROGATE, INVALID_NUMBER, INVALID_JSON or DEPTH_EXCEEDED. |
| `UNKNOWN_FORMAT` | The first record names a history format this release does not know. |
| `UNEXPECTED_VERSION` | A record's version is not the one its file's format uses. |
| `RECORD_SHAPE` | A record does not have exactly the fields version, previousHash, event and recordHash. |
| `STORED_ENCODING` | A record's stored value encoding is invalid or not in its canonical form. |
| `EVENT_NOT_HASHABLE` | A record's event cannot be put in the canonical form its hash is computed over. |
| `WRONG_READER` | A format-2 line reached the reader of an older format (an internal check). |
| `READER_FAILURE` | Reading the history failed with an unexpected error; its text is not shown. |
| `INVALID_ESCAPE` | A string in a line has an invalid escape sequence. |
| `UNPAIRED_SURROGATE` | A string in a line has an unpaired surrogate escape. |
| `CONTROL_CHARACTER` | A string in a line holds an unescaped control character. |
| `UNTERMINATED_STRING` | A string in a line is not closed. |
| `SNAPSHOT_MISMATCH` | A record does not match the snapshot the read resumed from. |
| `FILE_SHRANK` | The history file became shorter while it was read. |
| `CHANGED_DURING_READ` | The history file changed while it was read. |
| `FILE_TOO_LARGE` | The history file is larger than its format's size limit. |
| `STORE_INVARIANT` | A store's saved state is missing a field it must have. |
| `INTERNAL_INVARIANT` | An internal check that callers guarantee failed: this is a bug in IronTrellis, not damage to the history. |
| `EVENTS_NOT_DATA` | The events given are not a non-empty array of plain data. |
| `EXPORT_NOT_REPLAYABLE` | The events of an export view do not replay. |
| `EXPORT_NOT_CONVERGED` | The referenced events of an export view do not rebuild the requested state. |
| `ENCODED_EVENT_LIMIT` | Continuity 0.3 directory history: an encoded event is over its size limit. |
| `ENCODING_INVALID` | Continuity 0.3 directory history: a value is not validly encoded. |
| `FILE_INVALID` | Continuity 0.3 directory history: a file is a link or not a regular file. |
| `FORMAT_INVALID` | Continuity 0.3 directory history: a file is not in the expected format. |
| `HEAD_MISMATCH` | Continuity 0.3 directory history: its head does not match its records. |
| `HISTORY_REJECTED` | Any history whose events do not replay; detail.code names the rejection. |
| `MANIFEST_INVALID` | Continuity 0.3 directory history: its manifest is not valid. |
| `MANIFEST_LIMIT` | Continuity 0.3 directory history: its manifest is over its size limit. |
| `MIGRATION_MARKER_MISMATCH` | Continuity 0.3 directory history: its migration marker does not match the source. |
| `NOT_A_DIRECTORY_HISTORY` | The path is not a Continuity 0.3 directory history. |
| `READ_UNAVAILABLE` | Continuity 0.3 directory history: one of its files cannot be read. |
| `SEGMENT_CORRUPT` | Continuity 0.3 directory history: a segment file is damaged. |
| `SEGMENT_LIMIT` | Continuity 0.3 directory history: a segment file is over its size limit. |
| `SOURCE_PREFIX_MISMATCH` | Continuity 0.3 directory history: its migrated prefix does not match the source. |
| `STORE_NOT_FOUND` | Continuity 0.3 directory history: the directory does not exist. |
| `CONTINUITY_DIRECTORY_INVALID` | Continuity 0.3 directory history: the irontrellis command could not read it or it failed the reference reader's checks. |

For `HISTORY_REJECTED` the next step is: Stop writers. Keep the original and its side files. Verify a private copy on another trusted computer with the same release. If results differ, check the software and signature support. Compare the history ID and latest head with independent records before restoring or restarting. If uncertain, stay stopped and ask the maintainers.

