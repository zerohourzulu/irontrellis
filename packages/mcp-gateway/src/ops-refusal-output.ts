/**
 * The irontrellis-mcp-ops command's output step for a failure: the catch of ops-main.ts (moved in f22 step 1, LAYER-DESIGN-02
 * §8.2) so a test can run an error through the same code the command runs. ops-main.ts calls it from its top-level catch;
 * nothing else does. It writes the refusal and sets the exit code (always 2).
 *
 * f22 step 3 (§1 route A, §4; MR-173, MR-175): the snapshot, verify and inspect mappings are kept as they are; every other
 * refusal (and theirs without a row) is completeRefusal's: status, reason, detail, plus errorReason and nextStep (keys added,
 * none renamed), with the effect sentence in the detail. The relay commands keep their stdout form, and gain errorReason; a
 * relay refusal that may have written, or did, never says "Nothing was written." (MR-182).
 */
import type { Writable } from "node:stream";
import { primaryCleanupFailure } from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
import { relayCodeMessage } from "@ramex-labs/irontrellis/adapter";
import { GatewayError, codeOf, describeError, fieldsOf } from "./data.ts";
import { completedSnapshotDiagnostic, publicRefusalDiagnostic, replayClosePrimary, type SnapshotPublicDiagnostic } from "./snapshot-public-error.ts";
import { writeSnapshotOutput } from "./snapshot-output.ts";
import { refusalShape } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { completeRefusal, refusalEffect, type RefusalInputs } from "./refusal-complete.ts";
import { OPS_EFFECT_WORDS } from "./refusal-rows.ts";
import { hostOwnedProjection } from "./operations-lease.ts";
import { ownerStepsOf } from "./maybe-sent.ts";
import { recordOpsRefusal, statedEffect } from "./operator-refusals.ts";

export type OpsRefusalContext = Readonly<{
  /** The command word (process.argv[2] in the command). */
  command: string | undefined;
  /** The command's usage text, written before a USAGE refusal. */
  usage: string;
  /** The safe diagnostic a snapshot attempt already made, when it made one. */
  snapshotDiagnostic: SnapshotPublicDiagnostic | undefined;
  /** True once a snapshot completed (a failure after it is the completed form). */
  snapshotCompleted: boolean;
  stdout: Writable;
  stderr: Writable;
  /** Sets the exit code, at the same points as the command's catch did (before the snapshot write is awaited). */
  setExitCode: (code: number) => void;
  /** f22 G6: the command's named inputs, so a file error names the file's role (never its path). */
  inputs?: RefusalInputs;
}>;

/**
 * MR-513 (Astra 20261210T093011Z finding 2): a refusal at start, before the command has read or written anything. The same
 * output as writeOpsRefusal (a relay command's stdout form, otherwise completeRefusal's on stderr) and exit code 2, but NO
 * operator record: nothing of the command ran, and the recorder itself writes. Used only by the start module.
 */
export function writeOpsStartRefusal(error: GatewayError, context: Pick<OpsRefusalContext, "command" | "stdout" | "stderr" | "setExitCode">): void {
  const operation = context.command ?? "", ctx = { operation };
  const done = completeRefusal(error, ctx);
  if (operation.startsWith("relay-")) {
    context.stdout.write(JSON.stringify({ status: "REFUSED", reason: done.reason, ...(done.errorReason === undefined ? {} : { errorReason: done.errorReason }),
      written: false, relay: null, message: done.detail, nextStep: done.nextStep }) + "\n");
  } else {
    context.stderr.write(JSON.stringify({ status: "REFUSED", ...done }) + "\n");
  }
  context.setExitCode(2);
}

/** Write the public refusal for `error` as the command does, and set its exit code (2). */
export async function writeOpsRefusal(thrown: unknown, context: OpsRefusalContext): Promise<void> {
  let error = thrown;
  // MR-221 L2: a command that takes the host lease (pack, snapshot, recover-storage, reconcile-fenced, …) refuses
  // HOST_ALREADY_OWNED with the same bounded projection as the gateway's start: its next step, and the holder and leftover
  // file when known (fixed literals and bounded fields only; never a path, nonce or record text).
  // Read only from the product's own GatewayError, and never let the check itself throw (a thrown value may be a Proxy).
  let owned: ReturnType<typeof hostOwnedProjection>;
  try { owned = error instanceof GatewayError ? hostOwnedProjection(error) : undefined; } catch { owned = undefined; }
  if (owned !== undefined) {
    const done = completeRefusal(error, { operation: context.command ?? "", ...(context.inputs === undefined ? {} : { inputs: context.inputs }), nextStep: owned.nextStep });
    context.stderr.write(JSON.stringify({ status: "REFUSED", ...done, ...(owned.holder === undefined ? {} : { holder: owned.holder }), ...(owned.leftover === undefined ? {} : { leftover: owned.leftover }) }) + "\n");
    context.setExitCode(2);
    // f25 P2: one operator-record line, after the refusal is written (never instead of it; it never throws).
    recordOpsRefusal(context.command ?? "", { code: done.reason, errorReason: done.errorReason, effect: statedEffect(done.detail, refusalEffect(error, { operation: context.command ?? "", nextStep: owned.nextStep })) }, context.inputs?.historyFile);
    return;
  }
  const snapshotView = context.snapshotDiagnostic ?? (context.snapshotCompleted ? completedSnapshotDiagnostic(error) : undefined);
  if (snapshotView !== undefined) {
    // The operation already made a safe diagnostic. Never inspect the untouched
    // thrown value with the legacy generic formatter (it may be a Proxy).
    context.setExitCode(2);
    // MR-185: a path the refusal names is its own field (fieldsOf), after the detail.
    const snapshotText = JSON.stringify({ status: "REFUSED", ...snapshotView, ...fieldsOf(thrown) });
    try { await writeSnapshotOutput(context.stderr, snapshotText + "\n"); }
    catch { /* The refusal remains primary; a broken stderr has no safe JSON fallback. */ }
    // f25 P2: the phase's own sentence states the effect (MR-175).
    recordOpsRefusal(context.command ?? "", { code: snapshotView.reason, errorReason: snapshotView.errorReason, effect: statedEffect(snapshotText, "none") }, context.inputs?.historyFile);
    return;
  }
  // r19 A4: Core's replay+close aggregates report their first error, as the mapping does.
  error = replayClosePrimary(primaryCleanupFailure(error));
  const operation = context.command ?? "";
  const code = codeOf(error) ?? (error instanceof Error ? error.message : "");
  const storageExplanation = error instanceof GatewayError && error.reason === "GENERATION_PUBLISHED_ELSEWHERE" ? {
    message: "This storage generation is already published to another attempt directory.",
    nextStep: "Use that directory if it is there. Stop every gateway and check the directory and its mount (irontrellis-mcp-ops inspect --config <gateway.json>). Only if it is the right one, and with no undo: irontrellis-mcp-ops recover-storage --config <gateway.json> --new. Earlier calls can then become outcome unknown; keep the records. Guide: OPERATIONS.md, \"Recover attempt storage\".",
  } : undefined;
  const ctx = { operation, ...(context.inputs === undefined ? {} : { inputs: context.inputs }) };
  if (operation.startsWith("relay-")) {
    const done = completeRefusal(error, ctx);
    const effect = refusalEffect(error, ctx);
    const text = code === "USAGE" ? { message: describeError(error), nextStep: "Run irontrellis-mcp-ops --help and check the command's options." }
      : storageExplanation ?? relayCodeMessage("command", done.reason);
    // MR-182 / MR-175: a relay refusal whose write was recorded, or may have been, never says "Nothing was written.": its
    // sentence says so, and written says so (true, or "UNKNOWN" as the relay's own WRITE_UNCONFIRMED result does).
    // The relay table's sentences say "The history refused this write ... Nothing was written.": for a write that was recorded
    // or may have been, the site's own text and the effect sentence are the message instead.
    const words = OPS_EFFECT_WORDS[operation];
    const message = effect !== "none" ? done.detail
      : refusalShape.statesEffect(text.message, "none") ? text.message : `${text.message.replace(/[.]?$/, ".")} ${words?.none ?? "Nothing was written."}`;
    context.stdout.write(JSON.stringify({ status: "REFUSED", reason: done.reason, ...(done.errorReason === undefined ? {} : { errorReason: done.errorReason }),
      written: effect === "recorded" ? true : effect === "possible" ? "UNKNOWN" : false, relay: null, message, nextStep: text.nextStep ?? done.nextStep }) + "\n");
    context.setExitCode(2);
    recordOpsRefusal(operation, { code: done.reason, errorReason: done.errorReason, effect }, context.inputs?.historyFile);
    return;
  }
  if (code === "USAGE") context.stderr.write(context.usage);
  // FIX-PUBLIC-REFUSALS-01: verify and inspect render SPEC §10's refusals through the same mapping as snapshot.
  const known = operation === "verify" || operation === "inspect" ? publicRefusalDiagnostic(error, operation) : undefined;
  let shown: Parameters<typeof recordOpsRefusal>[1];
  if (known) {
    const knownText = JSON.stringify({status: "REFUSED", ...known, ...fieldsOf(error)});
    context.stderr.write(knownText + "\n");
    shown = { code: known.reason, errorReason: known.errorReason, effect: statedEffect(knownText, "none") };
  } else {
    const completeContext = storageExplanation === undefined ? ctx : { ...ctx, nextStep: storageExplanation.nextStep };
    const done = completeRefusal(error, completeContext);
    context.stderr.write(JSON.stringify({ status: "REFUSED", ...done, ...fieldsOf(error), ...(storageExplanation === undefined ? {} : { message: storageExplanation.message }), ...ownerStepsOf(error) }) + "\n");
    // The detail ends with the effect sentence the operator reads (MR-175); the row's effect stands only if it has none.
    shown = { code: done.reason, errorReason: done.errorReason, effect: statedEffect(done.detail, refusalEffect(error, completeContext)) };
  }
  context.setExitCode(2);
  // f25 P2: one operator-record line per refusal, where it is sent, after its bytes and exit code are final.
  recordOpsRefusal(operation, shown, context.inputs?.historyFile);
}
