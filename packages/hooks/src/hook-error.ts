/** f22 step 5 (G9): the hook's own refusal class, in a module of its own (no imports), so every hook module can raise it. */
/** A refusal the hook itself raises (a command line, setup or install refusal); its message is the hook's own text. */
export class HookError extends Error {
  readonly code: string;
  constructor(message: string, code = "HOOK_REFUSED") {
    super(message);
    this.name = "HookError";
    this.code = code;
  }
}

/** Only the local operator record uses this detail. Keep the host's single message and code. */
type AccountInputReason = "INPUT_UNREADABLE" | "INPUT_NOT_UTF8" | "INPUT_NOT_JSON" | "INPUT_NOT_OBJECT"
  | "MISSING_SESSION_ID" | "INVALID_EVENT";

export class AccountInputError extends HookError {
  readonly operatorReason: AccountInputReason;
  constructor(reason: AccountInputReason) {
    super("The hook input could not be read.", "HOOK_INPUT_INVALID");
    this.operatorReason = reason;
  }
}
