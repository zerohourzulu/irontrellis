/**
 * What each code of a hook reply means and what the person does next, for docs/reference/REFUSALS.md only
 * (scripts/generate-refusals.mjs reads the table; no hook event loads this module, and no reply prints these sentences).
 * It covers HOOK_REPLY_CODES (failure-text.ts) except the codes that already have a row in HOOK_REFUSAL_TABLES, and three
 * more a hook or irontrellis-hook check can answer: SESSION_EXPIRED (hook.ts sessionStatus), and AGENT_INACTIVE and
 * INVALID_DELEGATION (Core authority.ts stage). scripts/generate-refusals.test.mjs refuses a code without a row.
 */
export type ReplyRow = Readonly<{ sentence: string; nextStep: string }>;
const row = (sentence: string, nextStep: string): ReplyRow => Object.freeze({ sentence, nextStep });
const OWN_TERMINAL = "No permission changes this. If the step is needed, a person does it in their own terminal, outside the agent's session.";
const NO_INTENT = "A hook never sends a declared intent. If a hook reply shows this code, keep the reply and report it to the maintainers.";
const BUDGETS = "irontrellis budget show lists the budgets and what is left of each; it reserves nothing.";
const LIMIT_USED = "The owner looks at what was used, then decides whether to record a new permission (irontrellis grant). Changing a budget does not change this limit.";
const TOO_LARGE = "Keep this call stopped. For other work, use a narrower permission or ask the owner for a separate agent with only the grants it needs. See docs/SECURITY.md §6.";

export const HOOK_REPLY_ROWS: Readonly<Record<string, ReplyRow>> = Object.freeze({
  // The protective rules (protect.ts protection, hook.ts answer): decided before the history is read.
  PROTECTED_PATH: row("The call touches a file that IronTrellis keeps from the agent: its own state, keys or configuration, or the host's hook settings. A file tool whose path is not text gets this code too.", OWN_TERMINAL),
  PROTECTED_COMMAND: row("The shell command would run an IronTrellis command kept for the operator, or reach the signer that holds the owner key.", OWN_TERMINAL),
  UNCHECKABLE_INPUT: row("IronTrellis could not check all of what the call touches, for example because the input is too long or nested too deeply, or because a file the check needs (a settings file or the owner key inventory) cannot be loaded.", "Use a simpler command with plain file paths, or split it into smaller steps. If the message names a settings file or the owner key inventory, a person repairs that first, in their own terminal."),
  PROTECTION_FAILED: row("The check for protected files and commands stopped on an error, so the call was refused.", "Retry the tool call. If it is refused again, run irontrellis doctor in your own terminal and report the message to the maintainers."),
  // The session and the configuration it was admitted under (hook.ts sessionStatus, answer).
  SESSION_NOT_FOUND: row("No admitted session matches this agent session: it was not admitted when it started, it has ended or was released, or the history in use does not hold it.", "Start a new agent session. If another session of the same agent may still be open, look with irontrellis-hook session list first. If it happens again, check that the hook uses the history you meant."),
  SESSION_EXPIRED: row("The session was admitted for a limited time, and that time has passed.", "The operator checks irontrellis-hook session list, closes the old host session and arranges a new one with the owner."),
  CONFIG_CHANGED: row("The hook configuration is not the one this session was admitted under, or the session's own record of it cannot be read.", "Restore the earlier configuration, or end the session, in your own terminal. If the message names a route record, fix that file or move it aside, or start a new session."),
  UNMAPPED: row("The policy has no rule that fits this tool, and either it refuses such tools or this host event could not ask you. The reply says so in words; the code itself is in the operator records on this computer.", "The owner adds a rule for the tool to the hook's policy, or leaves the tool refused. On macOS or Linux, preview a new installation after changing an approved file."),
  // The history and its clock (hook.ts decideTool, unsettled; Core authority.ts stage, witness-session.ts, rotation-pending.ts).
  CLOCK_AHEAD_OF_READER: row("The newest event in the history is dated more than five minutes ahead of this computer's clock.", "Check the host clock against an independent source. If it is correct, the recorded date cannot be changed. Stop external work and wait for that date or reconcile unfinished work before starting a new history."),
  CAUSAL_TIME_INVALID: row("The newest event in the history is dated after this computer's clock, so the call cannot be decided now.", "Check the clocks of the computers that write to this history, or retry shortly."),
  STATE_NOT_AUTHORITATIVE: row("The permissions in the history are not valid authority, so they decide nothing.", "Stop the agent. An operator runs irontrellis verify on the history."),
  HISTORY_RELATION_UNVERIFIED: row("The permission check was asked about another state of the history than the one it holds.", "Retry the tool call. If it is refused again, an operator runs irontrellis verify on the history."),
  ROTATION_PENDING: row("An owner key rotation is prepared and waits for its witnesses. Writes to the history are refused until it is finished or discarded.", "An operator runs irontrellis witness sync while the witnesses answer, and checks its result."),
  ROTATION_BATCH_INCOMPLETE: row("The history is quarantined: an owner key rotation did not finish, and writes are refused.", "Stop the agent. An operator runs irontrellis inspect rotation-batch on the history."),
  HELPER_NOT_APPROVED: row("A key rotation on Windows waits for an administrator to approve the helper that publishes it for this history.", "An administrator runs irontrellis windows approve-helper --history <path> in an elevated terminal on this computer."),
  UNSUPPORTED_VERSION: row("The permission check does not support the version it was asked in.", "Check which release the hook runs (irontrellis-hook --version), and use one that supports this history."),
  REQUEST_REFUSED: row("The name of a refusal record in the history. A briefing shows it when the record holds no code of its own.", "Ask the operator to read the record in the history (irontrellis export)."),
  // The permissions (Core authority.ts stage and evaluateCandidate). The reply names the permission as "CODE at <id>".
  NO_AUTHORITY: row("The agent has no permission that counts: the owner recorded none for it, or an agent the permission came through was terminated.", "If the project was prepared without --allow, this is expected. The owner checks irontrellis authorize --actor <agent> --action <action> --resource <resource> --history <file> with the same details, then decides whether to record a permission for the action and resource in the message (irontrellis grant)."),
  ACTION_NOT_ALLOWED: row("The agent has a permission, but not for this action.", "Read the action and the resource in the message. If the owner wants to allow it, the owner records a permission for exactly those two (irontrellis grant). A run-shell permission covers every shell command, not only this one."),
  RESOURCE_NOT_ALLOWED: row("The action is permitted, but not on this resource.", "Compare the resource in the message with the one in the permission. Check first that the agent works in the project you meant. The owner decides whether to record a permission for this resource."),
  EXPIRED: row("The permission has ended: its end time has passed.", "If the work is still wanted, the owner records a new permission with a new end time (irontrellis grant --expires)."),
  NOT_YET_VALID: row("The permission has not started: its start time is still ahead.", "Wait for the start time, or ask the owner. If that time should have passed, check this computer's clock."),
  REVOKED: row("The owner took back this permission, or one it depends on.", "Stop this work and ask the owner. A revoked permission does not come back; only a new one allows the work again."),
  PROHIBITED: row("A prohibition in the history forbids this action on this resource. It counts before the permissions it covers.", "Ask the owner. A prohibition ends when its time is over or when the owner revokes it (irontrellis revoke)."),
  MISSING_INTERSECTION: row("The permission counts only together with a second one, and the agent does not hold that second one.", "The owner checks which permission the grant requires (irontrellis grant --requires) and decides whether the agent should hold it."),
  AGENT_INACTIVE: row("The history does not hold this agent, or the agent was terminated.", "Check that the hook's configuration names the agent and the history you meant. A new session does not bring back a terminated agent: the owner decides whether to set up another one."),
  INVALID_DELEGATION: row("The permissions in the history do not form valid chains back to the owner.", "Stop the agent. An operator runs irontrellis verify on the history."),
  // Amounts and budgets (Core authority.ts evaluateCandidate, budgets.ts budgetCheckAfterAllow).
  AMOUNT_REQUIRED: row("The permission has an amount limit, and a tool call carries no amount to compare with it.", "The owner records a permission for this action without an amount limit, or leaves the call refused."),
  AMOUNT_EXCEEDED: row("The amount is above what the permission allows for one operation.", "Use a smaller amount, or ask the owner for a permission with a higher limit. Changing a budget does not change this limit."),
  CUMULATIVE_AMOUNT_EXCEEDED: row("The amount would take the total used under the permission above its limit.", LIMIT_USED),
  TRANSACTION_COUNT_EXCEEDED: row("The permission allows a fixed number of operations, and all of them are used.", LIMIT_USED),
  AMOUNT_OVERFLOW: row("A running total or count would pass the largest number the history can hold.", "Keep this call stopped. The owner checks the permission or budget it counts against, and records a new one if the work should go on."),
  BUDGET_PER_OPERATION_EXCEEDED: row("The amount is above what a budget allows for one operation.", "Use a smaller amount, or ask the owner to change the budget. " + BUDGETS),
  BUDGET_COUNT_EXCEEDED: row("A budget allows a fixed number of operations, for each period if it has periods, and all of them are used.", "The owner runs irontrellis budget show --history <file> and irontrellis budget headroom <id> --history <file>, and checks whether the budget has another period. " + BUDGETS),
  BUDGET_AMOUNT_EXCEEDED: row("The amount is more than a budget has left.", "Wait for the budget's next period, if it has one, or ask the owner. " + BUDGETS),
  BUDGET_PERIOD_UNDEFINED: row("A budget covers this call, but its first period has not begun.", "Wait until the first period begins, or ask the owner. If it should have begun, check this computer's clock. " + BUDGETS),
  BUDGET_SET_TOO_LARGE: row("More than 16 active budgets cover this call.", "The owner closes or narrows budgets until at most 16 cover it (irontrellis budget close, irontrellis budget update). Closing ends that budget's limit for good while the permissions stay: check what still limits the work first."),
  // The size and the source of the evidence (Core authority-evidence.ts boundedResult; queries.ts).
  OUTPUT_LIMIT_EXCEEDED: row("The evidence for this permission check is too large to list, as it can be on a large history. The call was refused.", TOO_LARGE),
  OUTPUT_LIMIT: row("Another name for OUTPUT_LIMIT_EXCEEDED: the evidence for this permission check is too large to list.", TOO_LARGE),
  EVIDENCE_UNAVAILABLE: row("Evidence that the permission check needs is in a version this release cannot read.", "Use a release of IronTrellis that supports this history (irontrellis-hook --version shows this one)."),
  EVIDENCE_DISPUTED: row("Two copies of the history disagree about the evidence for this call.", "Stop the agent. An operator compares the copies and runs irontrellis verify on each."),
  // A declared intent (Core authority.ts stage, admission.ts): never part of a hook's question.
  INTENT_MISMATCH: row("The request differs from the intent that was declared for it.", NO_INTENT),
  INTENT_REPLAY: row("The declared intent was already used.", NO_INTENT),
  NONCE_ALREADY_ADMITTED: row("The one-time value of the request was already used by this agent.", NO_INTENT),
});
