/** Pure relay decisions and bounded detached data. No storage handles or host callbacks. */
import { captureData, IronTrellisError, requireCondition, time } from "./input.ts";
import { applyRelayRowEffect, type RelayRowEffect, relayDispatchEvidence, relayStorageRecovered, storageGenerationView, type StorageGenerationView } from "./state.ts";
import { sessionExpiredAt } from "./session-auth.ts";
import type { ContentHash, EventType, RelayCompensationKind, RelayPolicyRecord, RelayStateRecord, ReplayState } from "./types.ts";
import type { SharedOperationFacts } from "./execution.ts";

export type RelayRecord = RelayStateRecord & Readonly<{ storageRecovered: boolean; dispatchEvidence: boolean; termsCommitment: ContentHash | null }>;
export type RelayPolicyData = Pick<RelayPolicyRecord, "connectorSessionId" | "operatorSessionId" | "position"> & Readonly<{ operatorUsable: boolean }>;
export type RelayAdmissionData = Readonly<{ intentId: string; admissionEventId: string; position: number; hash: ContentHash; dispatchEvidence: boolean; storageRecovered: boolean | null; termsCommitment: ContentHash | null }>;
export type RelayLogQuery = Readonly<{ now: number; intents?: readonly string[]; eventIds?: readonly string[]; list?: "open" | "recovered"; pageAfter?: number | null; pageSize?: number; overdueAfter?: Readonly<{ expiresAt: number; position: number }> | null }>;
export type RelayRowSummary = Readonly<{ type: EventType; intentId: string; seq: number; kind: "INTENT" | "ANCHORED" | RelayCompensationKind; timestamp: number; reason?: string; expiresAt?: number; commandId?: string }>;
export type RelayLogData = Readonly<{ head: Readonly<{ position: number; hash: ContentHash }>; policy: RelayPolicyData | null; storage: StorageGenerationView | null; relays: readonly RelayRecord[]; admissions: readonly RelayAdmissionData[]; events: readonly Readonly<{ eventId: string; position: number | null; row: RelayRowSummary | null }>[]; overdue: readonly RelayRecord[]; overdueNext: Readonly<{ expiresAt: number; position: number }> | null; overdueCount: number; page: readonly RelayRecord[]; pageNext: number | null; openCount: number; recoveredCount: number }>;
export type RelayCallContext = Readonly<{ admissionEventId: string; storageId: string | undefined; now: number }>;
export type RelayCallDecision = Readonly<{ kind: "WAIT" }> | Readonly<{ kind: "ANCHORED" }> | Readonly<{ kind: "EXPIRE" }> | Readonly<{ kind: "STOP"; code: string }>;
export type RelayAnchorReport = Readonly<{ target: string; reportDigest: ContentHash; statementHead: Readonly<{ hash: ContentHash; position: number }> }>;
export type RelayAnchoredDecision = Readonly<{ kind: "WRITE"; input: Readonly<{ intentId: string; reportDigest: ContentHash; statementHead: Readonly<{ hash: ContentHash; position: number }> }> }> | Readonly<{ kind: "ANCHORED" | "EXPIRE" }> | Readonly<{ kind: "STOP"; code: string }>;
export type RelayWriteClassification = Readonly<{ kind: "COMMITTED"; eventId: string; finding: string }> | Readonly<{ kind: "UNKNOWN"; eventId: string | null }> | Readonly<{ kind: "REFUSED"; code: string }> | Readonly<{ kind: "MOVED" }>;
export type RelayCodeUse = "queue" | "call" | "command" | "write";
export type RelayStorageState = "RECOVERED" | "CURRENT" | "OTHER" | "UNVERIFIED" | "UNKNOWN";
export type RelayQueueInput = Readonly<{ relay?: RelayRecord; admission?: RelayAdmissionData; policy: RelayPolicyData | null; now: number; storageState: RelayStorageState; attemptPresent: boolean | null; sendTrace?: boolean; liveReason?: string | null; liveReasonAt?: number | null }>;
export type RelayQueueRow = Readonly<{ intentId: string; status: RelayStateRecord["status"] | "UNREGISTERED"; held: boolean; reasonCode: string; reason: string; nextStep: string; target: string | null; expiresAt: number | null; remainingMs: number | null; seq: number | null; lastRecordPosition: number | null; lastEventId: string | null; admissionPosition: number; storageId: ContentHash | null; storageState: RelayStorageState; attemptPresent: boolean | null; liveReason: string | null; liveReasonAt: number | null; remedies: readonly Readonly<{ name: string; command: string }>[]; remedyNote: string | null }>;

type CodeText = Readonly<{ message: string; nextStep: string }>;
const codeData: Readonly<Record<RelayCodeUse, Readonly<Record<string, CodeText>>>> = {
  "queue": {
    "WAITING_ANCHOR": {
      "message": "This call waits for the anchoring service to attest its admission. This machine has no record that it was sent.",
      "nextStep": "No action needed. To stop it, cancel. To pause it, hold. To give it more time, reschedule."
    },
    "DEADLINE_PASSED": {
      "message": "This call's anchor did not arrive before the deadline. The call will not be sent from here unless the deadline is moved. That works only until the gateway closes the call for good, at its next start or at the next call of any job; so reschedule before that. This machine has no record that it was sent.",
      "nextStep": "Cancel it, hold it, or reschedule to give it more time. Holding does not extend the deadline."
    },
    "HELD": {
      "message": "An operator put this call on hold. Nothing will be sent while it is held. The deadline is still running. This machine has no record that it was sent.",
      "nextStep": "Release it to let it continue, or cancel it."
    },
    "ANCHORED_NOT_STARTED": {
      "message": "This call has its anchor, and the history records that. This machine has no record that it was sent.",
      "nextStep": "Run the call again to send it once. To stop it instead, cancel or hold."
    },
    "DISPATCH_STARTED": {
      "message": "The call was sent, or sending had begun. It can no longer be cancelled, held or rescheduled.",
      "nextStep": "Run the same call again to see its recorded outcome, or inspect with irontrellis-mcp-ops inspect --config <gateway.json>."
    },
    "ANCHOR_EXPIRED": {
      "message": "The anchor did not arrive in time. The call will not be sent from here. This machine has no record that it was sent.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "CANCELLED": {
      "message": "An operator cancelled this call. It will not be sent from here. This machine has no record that it was sent.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "WAIT_NOT_REGISTERED": {
      "message": "This call was admitted, but the gateway stopped before it recorded the wait for the anchor. This machine has no record that it was sent.",
      "nextStep": "Run the call again. The gateway records the wait and continues."
    },
    "STORAGE_RECOVERED": {
      "message": "The attempt storage was recovered after this call was admitted. This machine can no longer tell whether the call was sent. It will not be sent from here again.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "ATTEMPT_UNKNOWN": {
      "message": "This view cannot see whether the call has been sent, so it does not offer commands.",
      "nextStep": "Run irontrellis-mcp-ops relay-queue --config <gateway.json>."
    },
    "STORAGE_OTHER": {
      "message": "This call's wait is tied to different attempt storage than this configuration uses, or this configuration's storage folder is not the one the call was prepared in, so this view does not offer commands.",
      "nextStep": "Use the configuration of the gateway that took the call: the storage id is the one the row shows, and the folder is the one that gateway uses. If this is that folder and files are missing from it, record that with irontrellis-mcp-ops recover-storage --config <gateway.json> --new."
    },
    "STORAGE_UNVERIFIED": {
      "message": "The attempt storage folder could not be matched to the history, so this view cannot see whether the call was sent and does not offer commands.",
      "nextStep": "Follow the storage step shown at the top of the queue result."
    },
    "RELAY_OPERATOR_UNUSABLE": {
      "message": "The operator session named in the relay policy is not usable now (not admitted, fenced or expired). Operator commands would be refused.",
      "nextStep": "The owner admits or renews that session, or sets a relay policy that names a usable one."
    },
    "STORAGE_RECOVERED_LISTED": {
      "message": "Some calls were waiting when the attempt storage was recovered. They are not in this list, and this machine cannot tell whether they were sent.",
      "nextStep": "List them with irontrellis-mcp-ops relay-queue --config <gateway.json> --recovered."
    },
    "STORAGE_UNAVAILABLE": {
      "message": "The attempt storage folder could not be matched to the history. Until that is put right the gateway sends nothing and this view offers no commands.",
      "nextStep": "Check the directory, storage ID and slot in gateway.json against the operator's record of this case. Run irontrellis-mcp-ops inspect --config <gateway.json> and resolve any storage refusal before running irontrellis-mcp-ops relay-queue --config <gateway.json> again."
    },
    "RELAY_OPERATOR_SIGNER_REQUIRED": {
      "message": "The relay policy names no operator session, so operator commands are switched off. Nothing was signed.",
      "nextStep": "The owner sets a relay policy that names an operator session. No irontrellis command does that: it is the library call setRelayPolicy on the owner handle."
    },
    "RELAY_CHAIN_FULL": {
      "message": "This call has been rescheduled or held too many times. Nothing was written.",
      "nextStep": "Cancel it and start a new operation."
    },
    "OTHER_REFUSAL": {
      "message": "The history refused this write (<code>). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    }
  },
  "call": {
    "STORAGE_UNAVAILABLE": {
      "message": "The history refused this write (STORAGE_UNAVAILABLE). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "RELAY_STATE_CHANGED": {
      "message": "Another writer changed this call's record at the same moment, three times in a row. Nothing was written.",
      "nextStep": "Ask the operator to check the relay queue for this operation, and decide again from what it shows."
    },
    "RELAY_WRITER_REQUIRED": {
      "message": "The gateway has no connector session, which the relay needs to sign its records.",
      "nextStep": "Give the gateway its connector session: \"connector\" in gateway.json, or the option connectorSigner where a program of yours calls createGateway."
    },
    "READ_UNAVAILABLE": {
      "message": "The history refused this write (READ_UNAVAILABLE). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "ACCESS_NOT_CURRENT": {
      "message": "The history refused this write (ACCESS_NOT_CURRENT). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "COMMITTED_WITH_FINDING": {
      "message": "The relay record was written, and a check after the write found a problem. This run dispatched nothing.",
      "nextStep": "Check the finding and ask the operator to check the relay queue for this operation. Resolve the finding before resuming the same call."
    },
    "WRITE_UNCONFIRMED": {
      "message": "The relay write could not be confirmed. Its record may or may not be in the history. This run dispatched nothing.",
      "nextStep": "Verify the history and ask the operator to check the relay queue for this operation before resuming the same call."
    },
    "WAITING_ANCHOR": {
      "message": "This call waits for the anchoring service to attest its admission. This machine has no record that it was sent.",
      "nextStep": "No action needed. To stop it, cancel. To pause it, hold. To give it more time, reschedule."
    },
    "DEADLINE_PASSED": {
      "message": "This call's anchor did not arrive before the deadline. The call will not be sent from here unless the deadline is moved. That works only until the gateway closes the call for good, at its next start or at the next call of any job; so reschedule before that. This machine has no record that it was sent.",
      "nextStep": "Cancel it, hold it, or reschedule to give it more time. Holding does not extend the deadline."
    },
    "HELD": {
      "message": "An operator put this call on hold. Nothing will be sent while it is held. The deadline is still running. This machine has no record that it was sent.",
      "nextStep": "Release it to let it continue, or cancel it."
    },
    "ANCHORED_NOT_STARTED": {
      "message": "This call has its anchor, and the history records that. This machine has no record that it was sent.",
      "nextStep": "Run the call again to send it once. To stop it instead, cancel or hold."
    },
    "DISPATCH_STARTED": {
      "message": "The call was sent, or sending had begun. It can no longer be cancelled, held or rescheduled.",
      "nextStep": "Run the same call again to see its recorded outcome, or inspect with irontrellis-mcp-ops inspect --config <gateway.json>."
    },
    "ANCHOR_EXPIRED": {
      "message": "The anchor did not arrive in time. The call will not be sent from here. This machine has no record that it was sent.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "CANCELLED": {
      "message": "An operator cancelled this call. It will not be sent from here. This machine has no record that it was sent.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "WAIT_NOT_REGISTERED": {
      "message": "This call was admitted, but the gateway stopped before it recorded the wait for the anchor. This machine has no record that it was sent.",
      "nextStep": "Run the call again. The gateway records the wait and continues."
    },
    "STORAGE_RECOVERED": {
      "message": "The attempt storage was recovered after this call was admitted. This machine can no longer tell whether the call was sent. It will not be sent from here again.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "RELAY_CANCELLED": {
      "message": "An operator cancelled this call. It will not be sent from here. This machine has no record that it was sent.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "RELAY_HELD": {
      "message": "An operator put this call on hold. This machine has no record that it was sent.",
      "nextStep": "Ask the operator to release it, then run the call again."
    },
    "RELAY_NOT_ANCHORED": {
      "message": "The history has no record that the anchor arrived for this call, so this run did not send it.",
      "nextStep": "Run the call again, through a gateway that has the relay switched on. If this repeats, ask the operator to check the relay queue for this operation."
    },
    "RELAY_STORAGE_MISMATCH": {
      "message": "This call's wait is tied to different attempt storage than this gateway uses, or this gateway's storage folder is not the one the call was prepared in. This run sent nothing.",
      "nextStep": "Run the call through the gateway that took it: the storage id is the one the queue row shows, and the folder is the one that gateway was using. If this is that folder and files are missing from it, record that with irontrellis-mcp-ops recover-storage --config <gateway.json> --new."
    },
    "ANCHORED_ADMISSION_MISSING": {
      "message": "The history no longer holds the admission this call's anchor record points to. This run sent nothing.",
      "nextStep": "Verify the history (irontrellis verify). Do not rerun the call until the history is explained."
    },
    "REPORT_HEAD_BEFORE_ADMISSION": {
      "message": "The anchor report covers the history only up to a point before this call's admission.",
      "nextStep": "Wait for a later anchor report and run the call again."
    },
    "REPORT_HEAD_MISMATCH": {
      "message": "The anchor report describes a history that is not this one at that point. This run sent nothing.",
      "nextStep": "Verify the history and the anchoring profile. Do not rerun until explained."
    },
    "RELAY_TARGET_MISMATCH": {
      "message": "The anchor report comes from a different anchoring target than the one this call is waiting on.",
      "nextStep": "Check the gateway's anchoring settings against the row's target."
    },
    "OTHER_REFUSAL": {
      "message": "The history refused this write (<code>). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    }
  },
  "command": {
    "READ_UNAVAILABLE": {
      "message": "The history refused this write (READ_UNAVAILABLE). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "OPERATION_UNAVAILABLE": {
      "message": "The history refused this write (OPERATION_UNAVAILABLE). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "RELAY_UNKNOWN_INTENT": {
      "message": "This operation has no recorded wait for an anchor.",
      "nextStep": "Run irontrellis-mcp-ops relay-queue --config <gateway.json> to list what is waiting. If the operation shows as not registered, run the call again first."
    },
    "RELAY_CLOSED": {
      "message": "This wait is already closed (expired or cancelled). Nothing was written.",
      "nextStep": "No action. The queue row shows how it closed."
    },
    "RELAY_NOT_PENDING": {
      "message": "The anchor has already been recorded for this call, so its deadline no longer applies. Nothing was written.",
      "nextStep": "To stop the call before it is sent, cancel or hold it."
    },
    "RELAY_HOLD_STATE": {
      "message": "The call is already in the hold state you asked for. Nothing was written.",
      "nextStep": "Check the row with irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>."
    },
    "RELAY_CHAIN_FULL": {
      "message": "This call has been rescheduled or held too many times. Nothing was written.",
      "nextStep": "Cancel it and start a new operation."
    },
    "RELAY_DEADLINE_INVALID": {
      "message": "The new deadline must be between 1 second and 30 days from now. Nothing was written.",
      "nextStep": "Give --expires-at a time in that range, for example 2026-11-12T09:00:00Z."
    },
    "UNCHANGED": {
      "message": "The call already has the deadline you asked for. Nothing was written.",
      "nextStep": "No action."
    },
    "ALREADY_RECORDED": {
      "message": "This command was already recorded for this call. Nothing was written now.",
      "nextStep": "No action. The row shown is the call as it is now; other records may have followed yours. For a new decision, use a new command id."
    },
    "RELAY_COMMAND_ID_REUSED": {
      "message": "This command id was already used for a different command on this call. Nothing was written.",
      "nextStep": "Use a new command id. To see what the old one recorded, run irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>."
    },
    "RELAY_COMMAND_ID_INVALID": {
      "message": "The command id must be a short identifier (letters, digits and : . _ @ / + -, at most 128 characters). Nothing was written.",
      "nextStep": "Give --command-id a value such as c1 or ops:ticket-1234:hold."
    },
    "STORAGE_RECOVERED": {
      "message": "The attempt storage was recovered after this call was admitted, so it cannot be shown that the call was not sent. Nothing was written.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "RELAY_STORAGE_MISMATCH": {
      "message": "This call's wait is tied to different attempt storage than this configuration uses, or this configuration's storage folder is not the one the call was prepared in. Nothing was written.",
      "nextStep": "Use the configuration of the gateway that took the call: the storage id is the one the queue row shows, and the folder is the one that gateway uses. If this is that folder and files are missing from it, record that with irontrellis-mcp-ops recover-storage --config <gateway.json> --new."
    },
    "STORAGE_UNAVAILABLE": {
      "message": "The attempt storage folder could not be matched to the history, so it cannot be shown that the call was not sent. Nothing was written.",
      "nextStep": "Follow the storage step printed with this answer. For a lost or replaced folder it is irontrellis-mcp-ops recover-storage --config <gateway.json> --new."
    },
    "RELAY_REASON_INVALID": {
      "message": "The reason must be a short identifier (letters, digits and : . _ @ / + -, at most 128 characters). Nothing was written.",
      "nextStep": "Give a reason such as ops:ticket-1234."
    },
    "RELAY_STATE_CHANGED": {
      "message": "Another writer changed this call's record at the same moment, three times in a row. Nothing was written.",
      "nextStep": "Run irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id> and decide again from what it shows."
    },
    "DISPATCH_STARTED": {
      "message": "The call was sent, or sending had begun. Nothing was written.",
      "nextStep": "Run the same call again to see its recorded outcome, or inspect with irontrellis-mcp-ops inspect --config <gateway.json>."
    },
    "RELAY_POLICY_REQUIRED": {
      "message": "The history has no relay policy, so no relay record can be written.",
      "nextStep": "The owner sets one: setRelayPolicy with the connector session and an operator session."
    },
    "RELAY_SIGNER": {
      "message": "The session given is not the one the relay policy names for this kind of record. Nothing was signed.",
      "nextStep": "Use the session the policy names, or have the owner set a new policy."
    },
    "RELAY_OPERATOR_SIGNER_REQUIRED": {
      "message": "The relay policy names no operator session, so operator commands are switched off. Nothing was signed.",
      "nextStep": "The owner sets a relay policy that names an operator session. No irontrellis command does that: it is the library call setRelayPolicy on the owner handle."
    },
    "RELAY_WRITER_REQUIRED": {
      "message": "The gateway has no connector session, which the relay needs to sign its records.",
      "nextStep": "Give the gateway its connector session: \"connector\" in gateway.json, or the option connectorSigner where a program of yours calls createGateway."
    },
    "RELAY_VERSION_REQUIRED": {
      "message": "The relay needs a history at version set 2.4.",
      "nextStep": "Upgrade the history: irontrellis upgrade --to 2.4."
    },
    "RELAY_LEGACY_RECORDS": {
      "message": "The storage folder holds relay files in an unsupported relay format. The gateway will not start with the relay while they are there.",
      "nextStep": "Move the named files out of the storage folder. They are not used."
    },
    "KEY_MISMATCH": {
      "message": "The key file does not hold the key of the operator session given. Nothing was signed.",
      "nextStep": "Give the key file that belongs to that session."
    },
    "RUNTIME_NOT_CURRENT": {
      "message": "The history refused this write (RUNTIME_NOT_CURRENT). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "PROFILE_MISMATCH": {
      "message": "The history refused this write (PROFILE_MISMATCH). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    },
    "COMMITTED_WITH_FINDING": {
      "message": "The record was written (its id is given), and a check after the write found a problem.",
      "nextStep": "Look at the finding, then run irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>. There is no need to repeat the command; a repeat would write nothing."
    },
    "WRITE_UNCONFIRMED": {
      "message": "The write could not be confirmed. The record may or may not be in the history.",
      "nextStep": "Run the same command line again, with the same command id. It is recorded at most once: the answer says whether the first one was written. If others may have acted meanwhile, look first with irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>."
    },
    "OTHER_REFUSAL": {
      "message": "The history refused this write (<code>). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    }
  },
  "write": {
    "RELAY_UNKNOWN_INTENT": {
      "message": "This operation has no recorded wait for an anchor.",
      "nextStep": "Run irontrellis-mcp-ops relay-queue --config <gateway.json> to list what is waiting. If the operation shows as not registered, run the call again first."
    },
    "RELAY_CLOSED": {
      "message": "This wait is already closed (expired or cancelled). Nothing was written.",
      "nextStep": "No action. The queue row shows how it closed."
    },
    "RELAY_NOT_PENDING": {
      "message": "The anchor has already been recorded for this call, so its deadline no longer applies. Nothing was written.",
      "nextStep": "To stop the call before it is sent, cancel or hold it."
    },
    "RELAY_HOLD_STATE": {
      "message": "The call is already in the hold state you asked for. Nothing was written.",
      "nextStep": "Check the row with irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>."
    },
    "RELAY_CHAIN_FULL": {
      "message": "This call has been rescheduled or held too many times. Nothing was written.",
      "nextStep": "Cancel it and start a new operation."
    },
    "RELAY_DEADLINE_INVALID": {
      "message": "The new deadline must be between 1 second and 30 days from now. Nothing was written.",
      "nextStep": "Give --expires-at a time in that range, for example 2026-11-12T09:00:00Z."
    },
    "UNCHANGED": {
      "message": "The call already has the deadline you asked for. Nothing was written.",
      "nextStep": "No action."
    },
    "ALREADY_RECORDED": {
      "message": "This command was already recorded for this call. Nothing was written now.",
      "nextStep": "No action. The row shown is the call as it is now; other records may have followed yours. For a new decision, use a new command id."
    },
    "RELAY_COMMAND_ID_REUSED": {
      "message": "This command id was already used for a different command on this call. Nothing was written.",
      "nextStep": "Use a new command id. To see what the old one recorded, run irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>."
    },
    "RELAY_COMMAND_ID_INVALID": {
      "message": "The command id must be a short identifier (letters, digits and : . _ @ / + -, at most 128 characters). Nothing was written.",
      "nextStep": "Give --command-id a value such as c1 or ops:ticket-1234:hold."
    },
    "STORAGE_RECOVERED": {
      "message": "The attempt storage was recovered after this call was admitted, so it cannot be shown that the call was not sent. Nothing was written.",
      "nextStep": "Check with the service the call goes to. If the work was not done and is still wanted, start it as a new operation."
    },
    "RELAY_STORAGE_MISMATCH": {
      "message": "This call's wait is tied to different attempt storage than this configuration uses, or this configuration's storage folder is not the one the call was prepared in. Nothing was written.",
      "nextStep": "Use the configuration of the gateway that took the call: the storage id is the one the queue row shows, and the folder is the one that gateway uses. If this is that folder and files are missing from it, record that with irontrellis-mcp-ops recover-storage --config <gateway.json> --new."
    },
    "STORAGE_UNAVAILABLE": {
      "message": "The attempt storage folder could not be matched to the history, so it cannot be shown that the call was not sent. Nothing was written.",
      "nextStep": "Follow the storage step printed with this answer. For a lost or replaced folder it is irontrellis-mcp-ops recover-storage --config <gateway.json> --new."
    },
    "RELAY_REASON_INVALID": {
      "message": "The reason must be a short identifier (letters, digits and : . _ @ / + -, at most 128 characters). Nothing was written.",
      "nextStep": "Give a reason such as ops:ticket-1234."
    },
    "RELAY_STATE_CHANGED": {
      "message": "Another writer changed this call's record at the same moment, three times in a row. Nothing was written.",
      "nextStep": "Run irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id> and decide again from what it shows."
    },
    "DISPATCH_STARTED": {
      "message": "The call was sent, or sending had begun. Nothing was written.",
      "nextStep": "Run the same call again to see its recorded outcome, or inspect with irontrellis-mcp-ops inspect --config <gateway.json>."
    },
    "RELAY_POLICY_REQUIRED": {
      "message": "The history has no relay policy, so no relay record can be written.",
      "nextStep": "The owner sets one: setRelayPolicy with the connector session and an operator session."
    },
    "RELAY_SIGNER": {
      "message": "The session given is not the one the relay policy names for this kind of record. Nothing was signed.",
      "nextStep": "Use the session the policy names, or have the owner set a new policy."
    },
    "RELAY_OPERATOR_SIGNER_REQUIRED": {
      "message": "The relay policy names no operator session, so operator commands are switched off. Nothing was signed.",
      "nextStep": "The owner sets a relay policy that names an operator session. No irontrellis command does that: it is the library call setRelayPolicy on the owner handle."
    },
    "RELAY_WRITER_REQUIRED": {
      "message": "The gateway has no connector session, which the relay needs to sign its records.",
      "nextStep": "Give the gateway its connector session: \"connector\" in gateway.json, or the option connectorSigner where a program of yours calls createGateway."
    },
    "RELAY_VERSION_REQUIRED": {
      "message": "The relay needs a history at version set 2.4.",
      "nextStep": "Upgrade the history: irontrellis upgrade --to 2.4."
    },
    "RELAY_LEGACY_RECORDS": {
      "message": "The storage folder holds relay files in an unsupported relay format. The gateway will not start with the relay while they are there.",
      "nextStep": "Move the named files out of the storage folder. They are not used."
    },
    "KEY_MISMATCH": {
      "message": "The key file does not hold the key of the operator session given. Nothing was signed.",
      "nextStep": "Give the key file that belongs to that session."
    },
    "COMMITTED_WITH_FINDING": {
      "message": "The record was written (its id is given), and a check after the write found a problem.",
      "nextStep": "Look at the finding, then run irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>. There is no need to repeat the command; a repeat would write nothing."
    },
    "WRITE_UNCONFIRMED": {
      "message": "The write could not be confirmed. The record may or may not be in the history.",
      "nextStep": "Run the same command line again, with the same command id. It is recorded at most once: the answer says whether the first one was written. If others may have acted meanwhile, look first with irontrellis-mcp-ops relay-queue --config <gateway.json> --operation <id>."
    },
    "OTHER_REFUSAL": {
      "message": "The history refused this write (<code>). Nothing was written.",
      "nextStep": "Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show."
    }
  }
};
export const RELAY_CODES = Object.freeze(Object.fromEntries(Object.entries(codeData).map(([use, table]) => [use, Object.freeze(Object.fromEntries(Object.entries(table).map(([code, value]) => [code, Object.freeze(value)])))]))) as Readonly<Record<RelayCodeUse, Readonly<Record<string, CodeText>>>>;
const NO_RECORD = "This machine has no record that it was sent.", MAYBE_SENT = "It may already have been sent.";
/** After the end of a wait the catalog's own next step already begins at the service. */
const ENDED: ReadonlySet<string> = new Set(["ANCHOR_EXPIRED", "CANCELLED", "RELAY_CANCELLED"]);
/** Names the owner's command only, not its options: an agent may read this, and the command tells the owner what a second send needs. */
const SERVICE_FIRST = "Check with the service the call goes to before anything else. Then the owner can run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <id>.";
/** A relay entry says nothing about an earlier send: it may have been written after the call was sent. Each text that says "no record" has a
 * second form, for a machine that has a trace of a send or can't look. That form never says "no action needed" or "run the call again". */
const maybeSentTexts = Object.freeze(Object.fromEntries((["queue", "call"] as const).map((use) => [use, Object.freeze(Object.fromEntries(Object.entries(RELAY_CODES[use])
  .filter(([, text]) => text.message.includes(NO_RECORD))
  .map(([code, text]) => [code, Object.freeze({ message: text.message.replace(NO_RECORD, MAYBE_SENT), nextStep: ENDED.has(code) ? text.nextStep : SERVICE_FIRST })])))]))) as Readonly<Record<"queue" | "call", Readonly<Record<string, CodeText>>>>;
export function relayCodeMessage(use: RelayCodeUse, code: string, maybeSent = false): CodeText {
  requireCondition(Object.hasOwn(RELAY_CODES, use), "INVALID_INPUT");
  const table = RELAY_CODES[use];
  if (maybeSent && (use === "call" || use === "queue") && Object.hasOwn(maybeSentTexts[use], code)) return maybeSentTexts[use][code]!;
  return (Object.hasOwn(table, code) ? table[code] : undefined) ?? Object.freeze({ message: `The history refused this write (${code}). Nothing was written.`, nextStep: table.OTHER_REFUSAL!.nextStep });
}
const reasonCodes: Readonly<Record<string, string>> = Object.freeze({ VERSION_SET: "RELAY_VERSION_REQUIRED", RELAY_ADMISSION: "ANCHORED_ADMISSION_MISSING", RELAY_CHAIN: "RELAY_UNKNOWN_INTENT", RELAY_HOLD: "RELAY_HOLD_STATE", RELAY_DEADLINE: "RELAY_DEADLINE_INVALID", RELAY_DISPATCHED: "DISPATCH_STARTED", RELAY_STORAGE: "STORAGE_UNAVAILABLE", RELAY_STORAGE_RECOVERED: "STORAGE_RECOVERED", PRECONDITION_REQUIRED: "INVALID_INPUT", COMMAND_ID_REQUIRED: "INVALID_INPUT", RELAY_STORAGE_REQUIRED: "INVALID_INPUT", RELAY_COMMAND_ID_REUSED: "RELAY_COMMAND_ID_REUSED", RELAY_POLICY_REQUIRED: "RELAY_POLICY_REQUIRED", RELAY_SIGNER: "RELAY_SIGNER", RELAY_CHAIN_EXISTS: "RELAY_CHAIN_EXISTS", RELAY_CLOSED: "RELAY_CLOSED", RELAY_NOT_PENDING: "RELAY_NOT_PENDING", RELAY_CHAIN_FULL: "RELAY_CHAIN_FULL", RELAY_STORAGE_MISMATCH: "RELAY_STORAGE_MISMATCH" });
export function classifyRelayWrite(error: unknown): RelayWriteClassification {
  if (!(error instanceof IronTrellisError)) return { kind: "UNKNOWN", eventId: null };
  const detail = error.detail !== null && typeof error.detail === "object" ? error.detail as Readonly<Record<string, unknown>> : {};
  if (error.code === "COMMITTED_WITH_FINDING" && typeof detail.eventId === "string") {
    const finding = detail.finding !== null && typeof detail.finding === "object" ? detail.finding as Readonly<Record<string, unknown>> : {};
    return { kind: "COMMITTED", eventId: detail.eventId, finding: typeof finding.code === "string" ? finding.code : "COMMITTED_WITH_FINDING" };
  }
  if (error.mayHaveCommitted) return { kind: "UNKNOWN", eventId: typeof detail.eventId === "string" ? detail.eventId : null };
  if (error.code === "HISTORY_CONFLICT") return { kind: "MOVED" };
  if (error.code === "TRANSITION_REJECTED" && detail.reason === "HOST_PRECONDITION_REFUSED") return { kind: "REFUSED", code: typeof detail.hostCode === "string" ? detail.hostCode : "DISPATCH_STARTED" };
  const reason = typeof detail.reason === "string" ? detail.reason : undefined;
  return { kind: "REFUSED", code: reason !== undefined && Object.hasOwn(reasonCodes, reason) ? reasonCodes[reason]! : error.code };
}
const queryId = (v: unknown): string => { requireCondition(typeof v === "string" && v.length > 0 && Buffer.byteLength(v, "utf8") <= 256 && !/[\u0000-\u001f\u007f]/.test(v)); return v; };
const dataRecord = (v: unknown): Readonly<Record<string, unknown>> => { requireCondition(v !== null && typeof v === "object" && !Array.isArray(v)); return v as Readonly<Record<string, unknown>>; };
const termsOf = (s: ReplayState, intent: string): ContentHash | null => s.intentDeclarations.get(intent)?.data.termsCommitment ?? null;
export function relayRecordOf(state: ReplayState, intent: string): RelayRecord | undefined {
    const raw = state.relays.get(intent); if (raw === undefined) return undefined;
    const generation = state.storageGenerations.get(raw.storageId);
    const recovered = relayStorageRecovered(raw, generation === undefined ? undefined : { storageId: String(generation.storageId), retired: generation.retired === true, recoveryHeadPosition: Number(generation.recoveryHeadPosition) });
    return Object.freeze({ ...raw, storageRecovered: recovered, dispatchEvidence: relayDispatchEvidence(state, intent), termsCommitment: termsOf(state, intent) });
}
/** Signed policy fields only: no clock, cached usability or authorization. */
export function relayPolicyOf(state: ReplayState): Readonly<Pick<RelayPolicyRecord, "connectorSessionId" | "operatorSessionId" | "position">> | null {
  const policy = state.relayPolicy;
  return policy === undefined ? null : Object.freeze({ connectorSessionId: policy.connectorSessionId,
    operatorSessionId: policy.operatorSessionId, position: policy.position });
}
export function relayLogDataOf(state: ReplayState, query: RelayLogQuery, storageBinding?: Readonly<{ slot: string; id?: string }>): RelayLogData {
  const q = dataRecord(captureData(query, 131_072, 2048, 8));
  requireCondition(Object.keys(q).every(k => ["now", "intents", "eventIds", "list", "pageAfter", "pageSize", "overdueAfter"].includes(k)));
  const now = time(q.now), list = q.list ?? "open"; requireCondition(list === "open" || list === "recovered");
  const names = (v: unknown): readonly string[] => { if (v === undefined) return []; requireCondition(Array.isArray(v) && v.length <= 64); return v.map(queryId); };
  const intents = [...new Set(names(q.intents))], eventIds = names(q.eventIds);
  const after = q.pageAfter == null ? -1 : time(q.pageAfter), pageSize = q.pageSize === undefined ? 256 : time(q.pageSize);
  requireCondition(pageSize >= 1 && pageSize <= 256);
  const overdueAfter = q.overdueAfter == null ? undefined : dataRecord(q.overdueAfter);
  if (overdueAfter !== undefined) { requireCondition(Object.keys(overdueAfter).length === 2 && Object.hasOwn(overdueAfter, "expiresAt") && Object.hasOwn(overdueAfter, "position")); time(overdueAfter.expiresAt); time(overdueAfter.position); }
  const ownStorage = storageBinding === undefined ? null : storageGenerationView(state, { slot: storageBinding.slot, id: storageBinding.id });
  const relays = intents.flatMap(id => { const r = relayRecordOf(state, id); return r === undefined ? [] : [r]; });
  const admissions: RelayAdmissionData[] = intents.flatMap(intentId => { const a = state.intentAdmissions.get(intentId); if (a === undefined) return [];
    const g = ownStorage?.record;
    return [{ intentId, admissionEventId: a.admissionEventId, position: a.admissionHead.position, hash: a.admissionHead.hash, dispatchEvidence: relayDispatchEvidence(state, intentId), storageRecovered: g == null ? null : g.retired || g.recoveryHeadPosition >= a.admissionHead.position, termsCommitment: termsOf(state, intentId) }]; });
  const policy = relayPolicyOf(state), operator = policy?.operatorSessionId == null ? undefined : state.runtimeSessions.get(policy.operatorSessionId);
  const operatorAgent = operator === undefined ? undefined : state.agents.get(operator.agentId);
  const policyData: RelayPolicyData | null = policy === null ? null : { ...policy, operatorUsable: operator !== undefined && operatorAgent !== undefined && !operatorAgent.terminated && operatorAgent.currentControlEpoch === operator.controlEpoch && !sessionExpiredAt(state, operator, now) };
  const events = eventIds.map(eventId => { let p = state.eventPositionsById.get(eventId); if (p === undefined && state.eventPositionsById.size < state.events.length) { const found = state.events.findIndex(e => e.id === eventId); if (found >= 0) p = found; }
    const event = p === undefined ? undefined : state.events[p], d = event?.data;
    let row: RelayRowSummary | null = null;
    if (event !== undefined && d !== undefined && ["RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "RELAY_COMPENSATION_RECORDED"].includes(event.type)) {
      row = { type: event.type, intentId: String(d.intentId), seq: event.type === "RELAY_INTENT_RECORDED" ? 0 : Number(d.seq), kind: event.type === "RELAY_INTENT_RECORDED" ? "INTENT" : d.kind as RelayRowSummary["kind"], timestamp: event.timestamp,
        ...(typeof d.reason === "string" ? { reason: d.reason } : {}), ...(typeof d.expiresAt === "number" ? { expiresAt: d.expiresAt } : {}), ...(typeof d.commandId === "string" ? { commandId: d.commandId } : {}) };
    }
    return { eventId, position: p ?? null, row }; });
  const records = (ids: ReadonlySet<string>) => [...ids].flatMap(id => { const r = relayRecordOf(state, id); return r === undefined || r.dispatchEvidence ? [] : [r]; });
  const open = records(state.relayOpen), recovered = records(state.relayRecovered);
  const overdueAll = open.filter(r => r.status === "PENDING" && r.expiresAt <= now);
  const overdueCandidates = overdueAll.filter(r => (storageBinding?.id === undefined || r.storageId === storageBinding.id) && (overdueAfter === undefined || r.expiresAt > Number(overdueAfter.expiresAt) || r.expiresAt === overdueAfter.expiresAt && r.intentPosition > Number(overdueAfter.position))).sort((a,b) => a.expiresAt - b.expiresAt || a.intentPosition - b.intentPosition);
  const overdue = overdueCandidates.slice(0,64), lastOverdue = overdue.at(-1);
  const candidates = (list === "open" ? open : recovered).filter(r => r.intentPosition > after).sort((a,b) => a.intentPosition - b.intentPosition);
  const page = candidates.slice(0,pageSize);
  for (;;) {
    const answer: RelayLogData = { head: { position: state.head.position, hash: state.head.hash }, policy: policyData, storage: ownStorage, relays, admissions, events, overdue, overdueNext: overdueCandidates.length > overdue.length && lastOverdue !== undefined ? { expiresAt: lastOverdue.expiresAt, position: lastOverdue.intentPosition } : null, overdueCount: overdueAll.length, page, pageNext: candidates.length > page.length ? page.at(-1)?.intentPosition ?? null : null, openCount: open.length, recoveredCount: recovered.length };
    try { return captureData(answer, 1_048_576, 65_536, 24) as RelayLogData; }
    catch (error) { if (!(error instanceof IronTrellisError) || error.code !== "INVALID_INPUT" || page.length <= 1) throw error; page.pop(); }
  }
}

export type RelayOperationFacts = SharedOperationFacts & Readonly<{ relay?: RelayRecord }>;
const stopped = (code: string): RelayCallDecision => ({ kind: "STOP", code });
export function relayCallDecision(facts: RelayOperationFacts, context: RelayCallContext): RelayCallDecision {
  const r = facts.relay;
  if (r === undefined || facts.admission?.admissionEventId !== context.admissionEventId || r.admissionEventId !== context.admissionEventId) return stopped("ANCHORED_ADMISSION_MISSING");
  if (r.status === "CANCELLED") return stopped("RELAY_CANCELLED");
  if (r.status === "EXPIRED") return stopped("ANCHOR_EXPIRED");
  if (r.storageId !== context.storageId) return stopped("RELAY_STORAGE_MISMATCH");
  if (r.storageRecovered || relayStorageRecovered(r, facts.storageGeneration?.record)) return stopped("STORAGE_RECOVERED");
  if (r.held) return stopped("RELAY_HELD");
  if (r.status === "ANCHORED") return { kind: "ANCHORED" };
  return { kind: context.now >= r.expiresAt ? "EXPIRE" : "WAIT" };
}
export function relayAnchoredProposal(facts: RelayOperationFacts, context: RelayCallContext, report: RelayAnchorReport): RelayAnchoredDecision {
  const decision = relayCallDecision(facts, context);
  if (decision.kind !== "WAIT") return decision;
  const r = facts.relay!;
  if (report.target !== r.target) return { kind: "STOP", code: "RELAY_TARGET_MISMATCH" };
  if (report.statementHead.position < r.anchoredPosition) return { kind: "STOP", code: "REPORT_HEAD_BEFORE_ADMISSION" };
  const hash = facts.anchorHashes.find(h => h.position === report.statementHead.position)?.hash ??
    (facts.admission?.admissionHead.position === report.statementHead.position ? facts.admissionPrefixHash : undefined);
  if (hash !== report.statementHead.hash) return { kind: "STOP", code: "REPORT_HEAD_MISMATCH" };
  if (facts.admission?.admissionEventId !== r.admissionEventId || facts.admissionPrefixHash !== r.anchoredHash) return { kind: "STOP", code: "ANCHORED_ADMISSION_MISSING" };
  return { kind: "WRITE", input: { intentId: r.intentId, reportDigest: report.reportDigest, statementHead: report.statementHead } };
}
export function confirmRelay(facts: RelayOperationFacts, relayEnabled: boolean): string | undefined {
  const r = facts.relay;
  if (r === undefined) return relayEnabled ? "RELAY_NOT_ANCHORED" : undefined;
  if (r.status === "CANCELLED") return "RELAY_CANCELLED";
  if (r.status === "EXPIRED") return "ANCHOR_EXPIRED";
  if (r.status !== "ANCHORED") return "RELAY_NOT_ANCHORED";
  if (r.held) return "RELAY_HELD";
  if (facts.admission?.admissionEventId !== r.admissionEventId || facts.admissionPrefixHash !== r.anchoredHash) return "ANCHORED_ADMISSION_MISSING";
  const generation = facts.storageGeneration?.record;
  if (generation == null || generation.storageId !== r.storageId) return "RELAY_STORAGE_MISMATCH";
  return relayStorageRecovered(r, generation) ? "STORAGE_RECOVERED" : undefined;
}
/** Apply a known compensation row to an observed relay without rereading after its append. */
export function relayApplyRowEffect(relay: RelayRecord, row: RelayRowSummary, placement: Readonly<{ eventId: string; position: number }>): RelayRecord {
  requireCondition(row.type === "RELAY_COMPENSATION_RECORDED" && row.intentId === relay.intentId, "INVALID_INPUT");
  const base = { ...placement, seq: row.seq };
  let effect: RelayRowEffect;
  switch (row.kind) {
    case "HELD": case "RELEASED": effect = { ...base, kind: row.kind }; break;
    case "RESCHEDULED": requireCondition(typeof row.expiresAt === "number"); effect = { ...base, kind: row.kind, expiresAt: row.expiresAt }; break;
    case "EXPIRED": case "CANCELLED": requireCondition(typeof row.reason === "string"); effect = { ...base, kind: row.kind, reason: row.reason }; break;
    default: throw new IronTrellisError("INVALID_INPUT");
  }
  return Object.freeze({ ...applyRelayRowEffect(relay, effect), storageRecovered: relay.storageRecovered, dispatchEvidence: relay.dispatchEvidence, termsCommitment: relay.termsCommitment });
}
export function relayQueueRow(input: RelayQueueInput): RelayQueueRow | undefined {
  const { relay: r, admission: a, policy } = input, now = time(input.now);
  if (r === undefined && (a === undefined || a.dispatchEvidence || a.storageRecovered !== false || input.storageState !== "CURRENT" || input.attemptPresent !== false)) return undefined;
  const storageState: RelayStorageState = r?.storageRecovered === true ? "RECOVERED" : input.storageState;
  const attempt = storageState === "CURRENT" ? input.attemptPresent : null;
  let reasonCode: string, names: string[] = [];
  if (r === undefined) reasonCode = "WAIT_NOT_REGISTERED";
  else if (r.status === "CANCELLED") reasonCode = "CANCELLED";
  else if (r.status === "EXPIRED") reasonCode = "ANCHOR_EXPIRED";
  else if (r.dispatchEvidence || storageState === "CURRENT" && attempt === true) reasonCode = "DISPATCH_STARTED";
  else if (storageState === "RECOVERED") reasonCode = "STORAGE_RECOVERED";
  else if (r.held) { reasonCode = "HELD"; names = ["release", "cancel", ...(r.status === "PENDING" ? ["reschedule"] : [])]; }
  else if (r.status === "ANCHORED") { reasonCode = "ANCHORED_NOT_STARTED"; names = ["cancel", "hold"]; }
  else if (now >= r.expiresAt) { reasonCode = "DEADLINE_PASSED"; names = ["cancel", "hold", "reschedule"]; }
  else { reasonCode = "WAITING_ANCHOR"; names = ["cancel", "hold", "reschedule"]; }
  let remedyNote: string | null = null;
  if (names.length > 0) {
    if (storageState === "UNKNOWN") remedyNote = "ATTEMPT_UNKNOWN";
    else if (storageState === "OTHER") remedyNote = "STORAGE_OTHER";
    else if (storageState === "UNVERIFIED" || attempt === null) remedyNote = "STORAGE_UNVERIFIED";
    else if (policy?.operatorSessionId == null) remedyNote = "RELAY_OPERATOR_SIGNER_REQUIRED";
    else if (!policy.operatorUsable) remedyNote = "RELAY_OPERATOR_UNUSABLE";
    else if (r !== undefined && r.seq >= 250) { names = names.filter(name => name === "cancel"); remedyNote = "RELAY_CHAIN_FULL"; }
    if (remedyNote !== null && remedyNote !== "RELAY_CHAIN_FULL") names = [];
  }
  const intentId = r?.intentId ?? a!.intentId;
  const remedies = names.map(name => ({ name, command: `irontrellis-mcp-ops relay-${name} --config <gateway.json> --operation ${intentId} --command-id <new-id> ${name === "reschedule" ? "--expires-at <time>" : "--reason <identifier>"} --operator-session <session> --operator-key <file>` }));
  // "No record" is said only by a view that looked here and found neither an attempt nor another trace of a send, in the folder or in the history.
  const text = relayCodeMessage("queue", reasonCode, r?.dispatchEvidence === true || !(storageState === "CURRENT" && attempt === false && input.sendTrace === false));
  return captureData({ intentId, status: r?.status ?? "UNREGISTERED", held: r?.held ?? false, reasonCode, reason: text.message, nextStep: text.nextStep,
    target: r?.target ?? null, expiresAt: r?.expiresAt ?? null, remainingMs: r?.status === "PENDING" ? Math.max(0, r.expiresAt - now) : null,
    seq: r?.seq ?? null, lastRecordPosition: r?.lastPosition ?? null, lastEventId: r?.lastEventId ?? null, admissionPosition: r?.anchoredPosition ?? a!.position,
    storageId: r?.storageId ?? null, storageState, attemptPresent: attempt, liveReason: input.liveReason ?? null, liveReasonAt: input.liveReasonAt ?? null, remedies, remedyNote }, 65_536, 2048, 8) as RelayQueueRow;
}
