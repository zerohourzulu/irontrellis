/** The one error class of the command line, in a file of its own so that every module can use it without a circle of imports. */
import type { CliCodeArg } from "./cli-codes.ts";

/** A command-level failure with a stable code; the message is the plain sentence, `context` the machine-readable detail. */
export class CliError extends Error {
  readonly code: string;
  readonly context: unknown;
  /** f22 step 6 (MR-194): a closed literal (CliCode) or a computedCliCode() site the scan lists. */
  constructor(code: CliCodeArg, message?: string, context?: unknown) {
    super(message ?? code);
    this.name = "CliError";
    this.code = code;
    this.context = context;
  }
}
