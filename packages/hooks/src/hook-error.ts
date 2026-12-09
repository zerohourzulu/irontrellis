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
