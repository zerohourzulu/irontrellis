import { randomBytes } from "node:crypto";
import { openLocalOwner } from "@ramex-labs/irontrellis";
import { GatewayError, check, exact, id, privateDirectory, same } from "./data.ts";
import { ensureStorageBinding, readGatewayConfig, requireAttemptConfig, requireConfiguredHistory } from "./config.ts";
import { STORAGE_REMEDIES, assertStoragePublicationEnvironment, publishStorageGeneration, refuseVersionSetEarly, requireStorageGeneration, requireVersionSet } from "./storage-generation.ts";
import { RECOVER_STORAGE } from "#test-seams";
import { openCaseHistory } from "./operations-case.ts";
import { ownSeam } from "./operations-seam.ts";
import { refuseOpsHeap } from "./operations-heap.ts";
import { acquireHostLease } from "./operations-lease.ts";

/** Nothing in a restored case can show what came after the copy, so every answer that lets the gateway start again says it. */
const RESTORED_COPY = "If this case was restored from a copy: jobs made after this copy was taken are unknown here and can be sent again. Before you start the gateway, check every job since then with the provider, and enter missing revocations. Used budget cannot be entered again: if usage is missing, stay stopped.";
/**
 * Owner action after setting up or restoring the configured attempt directory (version set 2.4, design 02 §2.5).
 * 1. The storage id and slot are made durable in gateway.json first, if absent (acceptance condition 1).
 * 2. With no flag and a generation already recorded for the configured id: republish exactly that generation's pair
 *    from the history, under the writer lock, with no new event (the fix for GENERATION_UNPUBLISHED and a torn pair).
 * 3. Otherwise (the first recovery, or `--new`): sign STORAGE_GENERATION_ADVANCED outside the lock; under the lock with
 *    no await, revalidate the head, check the configuration and publication environment, append, and publish the pair.
 *    A publication failure after the append is COMMITTED with GENERATION_UNPUBLISHED, never a clean refusal.
 * `rebind` (owner choice) moves the slot from its active id to the configured one; that old id never returns.
 */
export async function recoverAttemptStorage(configFile: string, options: Readonly<{ new?: boolean; rebind?: boolean }> = {}) {
  const flags = exact(options, [], ["new", "rebind"]) as Readonly<{ new?: boolean; rebind?: boolean }>;
  check((flags.new === undefined || typeof flags.new === "boolean") && (flags.rebind === undefined || typeof flags.rebind === "boolean"));
  const first = readGatewayConfig(configFile);
  requireAttemptConfig(first, false);
  // RECOVER-STORAGE-ORDER (RSO-1): the version set first, the cheap way, before the heap check, the lease and the open.
  refuseVersionSetEarly(first.historyFile);
  refuseOpsHeap(first.historyFile, "irontrellis-mcp-ops recover-storage");
  // Astra-Sec 20261110T061611Z: the host lease first, before the history is read or gateway.json is touched, so two
  // recoveries never decide from the same state; everything below, including the no-flag / --new decision, runs under it.
  const storage = privateDirectory(first.storage), lease = acquireHostLease(storage);
  try {
    const reader = openCaseHistory(first.historyFile);
    try {
    if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
    lease.assertOwned();
    // Identity and version set before anything is written: a refused recovery leaves gateway.json as it was.
    const checked = reader.state(), principal = checked.events[1];
    check(principal?.type === "PRINCIPAL_CREATED", "PROFILE_MISMATCH", "the history does not begin with its owner");
    requireConfiguredHistory(first, checked.eventHistoryHashes[0], checked.genesis.domain);
    requireVersionSet(checked);
    const binding = ensureStorageBinding(configFile), storageId = binding.id!;
    const config = readGatewayConfig(configFile), historyId = config.historyId!;
    check(config.historyFile === first.historyFile && config.storage === first.storage && historyId === first.historyId, "PROFILE_MISMATCH", "gateway.json changed its history or storage during the recovery");
    // The state the decision rests on, read under the lease after the binding is durable.
    const state = reader.state();
    const latest = state.storageGenerations.get(storageId) as Readonly<{ slot: string; generationId: string; eventPosition: number; recoveryHeadPosition: number; retired: boolean }> | undefined;
    const active = (state.storageSlots.get(binding.slot) as Readonly<{ storageId: string }> | undefined)?.storageId;
    const decidedHead = state.head;
    { const seam = ownSeam(RECOVER_STORAGE, "afterRead"); if (seam !== undefined) await seam(); }
    lease.assertOwned();
      if (latest !== undefined && flags.new !== true) {
        check(flags.rebind !== true, "INVALID_INPUT", "--rebind records a new generation: use it with --new");
        return reader.withExclusiveWriter(() => {
          lease.assertOwned();
          const now = reader.state(), record = now.storageGenerations.get(storageId) as typeof latest;
          check(record !== undefined && record.slot === binding.slot && !record.retired &&
            (now.storageSlots.get(binding.slot) as Readonly<{ storageId: string }> | undefined)?.storageId === storageId,
          "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
          // Republish only a generation that was never published (GENERATION_UNPUBLISHED). Lost or replaced storage after
          // publication (GENERATION_MISMATCH) needs a new boundary: `--new`, so earlier admissions stay unknown.
          let current: ReturnType<typeof requireStorageGeneration> | undefined;
          try { current = requireStorageGeneration(config.historyFile, storage, binding, now); }
          catch (error) { if ((error as GatewayError | null)?.reason !== "GENERATION_UNPUBLISHED") throw error; }
          if (current !== undefined) {
            return Object.freeze({ status: "STORAGE_CURRENT", storageId, generationId: current.generationId, eventPosition: current.eventPosition,
              recoveryHeadPosition: current.recoveryHeadPosition, historyChanged: false, notice: "The attempt directory already shows the generation the history records; nothing was written." });
          }
          publishStorageGeneration(config.historyFile, storage, historyId, { storageId, slot: binding.slot, generationId: record.generationId, eventPosition: record.eventPosition });
          const generation = requireStorageGeneration(config.historyFile, storage, binding, now);
          return Object.freeze({ status: "STORAGE_REPUBLISHED", storageId, generationId: generation.generationId, eventPosition: generation.eventPosition,
            recoveryHeadPosition: generation.recoveryHeadPosition, historyChanged: false,
            notice: `The attempt directory again shows the generation the history records; no event was written. ${RESTORED_COPY}` });
        });
      }
      // A slot bound to another id moves only by an explicit owner rebind; an id the slot has left never comes back.
      if (active !== undefined && active !== storageId) check(flags.rebind === true, "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
      else check(flags.rebind !== true, "INVALID_INPUT", "--rebind needs the slot to be bound to another storage id");
      const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
      const owner = openLocalOwner({ historyFile: config.historyFile, domain: state.genesis.domain, owner: principal.data.principalId as string,
        controller: typeof recordedController === "string" ? recordedController : principal.data.principalId as string, now: Date.now, format: state.format });
      try {
        const generationId = `0x${randomBytes(32).toString("hex")}`;
        let preconditionFailure: GatewayError | undefined;
        const written = await owner.advanceStorageGeneration({ slot: binding.slot, storageId, generationId, reason: "storage-recovery",
          ...(active !== undefined && active !== storageId ? { rebind: { previousStorageId: active } } : {}) }, {
          expectedHead: decidedHead,
          lockedPrecondition() {
            try {
              lease.assertOwned();
              const now = readGatewayConfig(configFile);
              check(now.storageId === storageId && (now.storageSlot ?? "attempts") === binding.slot && now.historyId === historyId,
                "STORAGE_UNAVAILABLE", STORAGE_REMEDIES.STORAGE_ID_MISMATCH, "STORAGE_ID_MISMATCH");
              assertStoragePublicationEnvironment(config.historyFile);
            } catch (error) {
              // The owner wraps host refusals; retain our own precise pre-append cause for the operator.
              if (error instanceof GatewayError) preconditionFailure = error;
              throw error;
            }
          },
          lockedAfterAppend(head) {
            publishStorageGeneration(config.historyFile, storage, historyId, { storageId, slot: binding.slot, generationId, eventPosition: head.position });
          },
        }).catch((error: unknown) => { throw preconditionFailure ?? error; });
        const findings = { ...(written.attestation === undefined ? {} : { attestation: written.attestation }), ...(written.witness === undefined ? {} : { witness: written.witness }),
          ...(written.checkpoint === undefined ? {} : { checkpoint: written.checkpoint }) };
        if (written.afterAppend !== undefined) {
          return Object.freeze({ status: "COMMITTED", reason: "GENERATION_UNPUBLISHED", committed: true, eventId: written.eventId, storageId, generationId,
            eventPosition: written.head.position, notice: `${STORAGE_REMEDIES.GENERATION_UNPUBLISHED} ${RESTORED_COPY}`, ...findings });
        }
        return Object.freeze({ status: "STORAGE_RECOVERED", eventId: written.eventId, storageId, generationId, eventPosition: written.head.position,
          recoveryHeadPosition: written.head.position - 1, historyChanged: true, ...findings,
          notice: `Operations this history shows as admitted have unknown outcomes and require reconciliation; they will not be dispatched again. ${RESTORED_COPY}` });
      } finally { owner.close(); }
    } finally { reader.close(); }
  } finally { lease.release(); }
}
