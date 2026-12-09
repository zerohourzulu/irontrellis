/** Errors raised inside the engine. `code` is stable and machine-readable; the message is for humans. */
export class EngineError extends Error {
  readonly code: string;
  readonly detail: unknown;
  declare readonly historySize?: Readonly<{bytes: number; limit: number}>;
  constructor(code: string, message?: string, detail?: unknown) {
    super(message ?? code);
    this.name = "EngineError";
    this.code = code;
    this.detail = detail;
  }
}

/** Keep the format check's measured counts for the gateway without changing the ordinary refusal's public detail. */
export function historySizeLimitError(bytes: number, limit: number): EngineError {
  const error = new EngineError("INVALID_HISTORY", "history file exceeds the format's size limit", { reason: "FILE_TOO_LARGE" });
  return Object.defineProperty(error, "historySize", {value: Object.freeze({bytes, limit})});
}
