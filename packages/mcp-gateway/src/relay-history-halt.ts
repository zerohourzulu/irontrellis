import { publicError } from "./gateway-public-error.ts";

/** History-level HALT (§10), distinct from a refused relay write. Keep Core's
 * existing bounded public rendering: its raw message may contain private paths. */
export function relayHistoryHalt(error: unknown, code: string): Readonly<{ reason: string; message: string; nextStep: string }> {
  const rendered = publicError(error, "NOT_DISPATCHED"); // only its fixed detail is read here
  const coreMessage = Object.hasOwn(rendered, "detail") && typeof rendered.detail === "string" ? rendered.detail : "the history could not be read";
  const nextStep = code === "ROLLBACK_DETECTED"
    ? "Verify the history and its pinned head (irontrellis verify). Accept a rollback only if you know why events are missing."
    : code === "INVALID_HISTORY"
      ? "Verify the history. Restore it from a snapshot if it is damaged."
      : "Run irontrellis verify and follow what it reports.";
  return Object.freeze({ reason: coreMessage, message: `The history cannot be used: ${coreMessage}. Nothing was written or sent.`, nextStep });
}
