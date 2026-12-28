/**
 * irontrellis-mcp-gateway's output step for a start-up failure: the catch of cli.ts (moved in f22 step 1, LAYER-DESIGN-02
 * §8.2) so a test can run an error through the same code the command runs. cli.ts calls it from its top-level catch, then
 * closes the gateway, releases the lease and sets exit code 2 as before.
 *
 * f22 step 3 (G12, §4; MR-173, MR-175): keys added, none renamed. reason stays GATEWAY_CONFIGURATION_UNAVAILABLE; code is the
 * refusal's closed code (FILE_UNAVAILABLE for a file error, G6; OPERATION_UNAVAILABLE for an error without one);
 * configurationReason stays INVALID_CONFIG's reason; errorReason (the innermost subreason, §6) and nextStep are added; the
 * detail is completeRefusal's (never Core's message or a system text) with the effect sentence. HOST_ALREADY_OWNED keeps its
 * bounded projection verbatim (Astra-Sec 132044Z).
 */
import type { Writable } from "node:stream";
import { GatewayError, codeOf, explained, fieldsOf } from "./data.ts";
import { candidateOutcomeWords, hostOwnedProjection, withCandidateOutcomeOf } from "./operations-lease.ts";
import { completeRefusal, refusalEffect } from "./refusal-complete.ts";
import { recordGatewayStartRefusal, statedEffect } from "./operator-refusals.ts";

export type GatewayStartRefusalContext = Readonly<{ usage: string; stderr: Writable; command?: "start" | "setup" | "create" | "renew";
  /** What the command knows about its own effect (create, which removes the folder it began). */
  effect?: "none" | "possible"; outcome?: string }>;

/**
 * The lease's start error as cli.ts throws it (moved here so a test runs the same step): HOST_ALREADY_OWNED as it is; any other
 * error explained as the storage directory's, as before. T19 (1.0.0-rc.3.2): the explained form keeps what a failed write or fsync
 * of the start's own candidate did with it (operations.ts candidateOutcomeWords).
 */
export function leaseStartError(error: unknown): unknown {
  if (hostOwnedProjection(error) !== undefined) return error;
  try { explained("the storage directory (storage):", () => { throw error; }); } catch (wrapped) { return withCandidateOutcomeOf(wrapped, error); }
  return error;
}

/** The table's step for this code is an owner command (witness sync). Whoever starts a gateway need not have the owner key, and a start needs none. */
const WITNESS_START_STEP = "Check that this computer can reach the witness, then start the gateway again. If it is refused again while the witness can be reached, give this line to the owner of the history: irontrellis witness status shows what the witness answers.";
/** Write the start-up refusal for `error` as the command does: the usage text for USAGE, then one JSON line. */
export function writeGatewayStartRefusal(error: unknown, context: GatewayStartRefusalContext): void {
  const code = codeOf(error);
  if (code === "USAGE") context.stderr.write(context.usage);
  const owned = hostOwnedProjection(error);
  if (owned !== undefined) {
    // Fixed literals and validated holder members only: no path, nonce, record text or exception text (Astra-Sec 132044Z).
    context.stderr.write(JSON.stringify({ status: "REFUSED", reason: "GATEWAY_CONFIGURATION_UNAVAILABLE", code: "HOST_ALREADY_OWNED", message: owned.message, nextStep: owned.nextStep, ...(owned.holder === undefined ? {} : { holder: owned.holder }), ...(owned.leftover === undefined ? {} : { leftover: owned.leftover }) }) + "\n");
    // f25 P2: one operator-record line, after the refusal is written (never instead of it; it never throws).
    recordGatewayStartRefusal(context.command ?? "start", { code: "HOST_ALREADY_OWNED", effect: "none" });
    return;
  }
  const completeContext = { operation: context.command ?? "start", ...(context.effect === undefined ? {} : { effect: context.effect }), ...(context.outcome === undefined ? {} : { outcome: context.outcome }),
    ...(code === "USAGE" ? { nextStep: "Run irontrellis-mcp-gateway --help and check the command line." } : code === "WITNESS_UNAVAILABLE" && (context.command ?? "start") === "start" ? { nextStep: WITNESS_START_STEP } : {}) };
  const done = completeRefusal(error, completeContext);
  // T19 (1.0.0-rc.3.2, Astra 20261213T232641Z): the same refusal (its code, subreason and effect unchanged), and after its detail the
  // fixed words for what the failed start did with its own candidate.
  const candidate = candidateOutcomeWords(error);
  const configurationReason = error instanceof GatewayError && code === "INVALID_CONFIG" && error.reason !== undefined ? error.reason : undefined;
  context.stderr.write(JSON.stringify({ status: "REFUSED", reason: "GATEWAY_CONFIGURATION_UNAVAILABLE", code: done.reason,
    ...(configurationReason !== undefined ? { configurationReason } : {}),
    ...(done.errorReason === undefined ? {} : { errorReason: done.errorReason }), detail: candidate === undefined ? done.detail : `${done.detail} ${candidate}`, ...fieldsOf(error), nextStep: done.nextStep }) + "\n");
  // f25 P2: the refusal's own code, its innermost closed subreason (the configuration's reason first, as the refusal leads
  // with it) and its effect, after the line above is written.
  recordGatewayStartRefusal(context.command ?? "start", { code: done.reason, errorReason: configurationReason ?? done.errorReason, effect: statedEffect(done.detail, refusalEffect(error, completeContext)) });
}
