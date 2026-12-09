/** One-store owner for signed relay operator commands. Not a runtime writer surface. */
import { types } from "node:util";
import { suiteFor } from "./crypto/suites.ts";
import { captureData, contentHash, identifier, IronTrellisError, record, requireCondition, time } from "./input.ts";
import { captureSharedOptions } from "./shared-options.ts";
import { sharedLifecycle } from "./shared-lifecycle.ts";
import { withCompleteValidation, withValidationBoundary } from "./h2-boundaries.ts";
import { assertEnforceable, currentState, translate, type Config } from "./owner.ts";
import { guardedSigner, type LocalExecutionOptions } from "./execution.ts";
import { enablePooledPrefixChecks, type HistoryStore } from "./store.ts";
import { renewWitnessRead } from "./witness-renewal.ts";
import { relayLogDataOf, type RelayLogData, type RelayLogQuery } from "./outbox-relay.ts";
import { relayWrites, type RelayCompensationInput, type RelayRowWriteResult } from "./session-writes.ts";
import { captureRecordReadSelector, projectRecordReadFacts, recordReadSelectorFor, type RecordReadFacts, type RecordReadSelector, type RelayHostFacts } from "./record-read-facts.ts";
import type { ContentHash, U53 } from "./types.ts";

export type RelayOperatorOptions = Pick<LocalExecutionOptions,
  "historyFile" | "domain" | "owner" | "controller" | "session" | "signHash" | "now" | "historyId"> & Readonly<{
  credential?: string;
  storageBinding: Readonly<{ slot: string; id: ContentHash }>;
}>;
export type RelayOperatorHost = Readonly<{ dispatchNotStarted: (intentId: string, facts: RelayHostFacts) => boolean }>;
export type RelayOperatorInput = Exclude<RelayCompensationInput, Readonly<{ kind: "EXPIRED" }>>;
export type RelayOperatorRecordResult = RelayRowWriteResult & Readonly<{ alreadyRecorded: boolean; position?: U53; seq?: U53 }>;
export type RelayOperator = Readonly<{
  view(query: RelayLogQuery): RelayLogData;
  recordReadFacts(selector: RecordReadSelector): RecordReadFacts;
  record(input: RelayOperatorInput, selector?: RecordReadSelector): Promise<RelayOperatorRecordResult>;
  close(): Promise<void>;
}>;

/** Root's constructor opens the store; this helper owns its entire lifetime thereafter. */
export async function relayOperatorForStore(options: RelayOperatorOptions, host: RelayOperatorHost, config: Config, store: HistoryStore): Promise<RelayOperator> {
  const captured = captureSharedOptions(options), capturedHost = captureSharedOptions(host);
  requireCondition(capturedHost !== null && typeof capturedHost === "object" && Object.keys(capturedHost).length === 1 &&
    typeof capturedHost.dispatchNotStarted === "function", "INVALID_INPUT");
  const dispatchNotStarted = capturedHost.dispatchNotStarted;
  requireCondition(typeof captured.signHash === "function", "INVALID_INPUT");
  const sessionId = identifier(captured.session), bindingInput = record(captured.storageBinding, ["slot", "id"]);
  const storageBinding = Object.freeze({ slot: identifier(bindingInput.slot), id: contentHash(bindingInput.id) });
  enablePooledPrefixChecks(store);
  const witness = store.witnessStatus();
  if (witness !== undefined && (witness.checkRequired || witness.policy.requireOnOpen)) await store.checkWitnesses();
  const session = withValidationBoundary(store, "INIT", () => {
    assertEnforceable(store, config);
    const state = currentState(store, config), selected = state.runtimeSessions.get(sessionId);
    // Expired/fenced admitted sessions may inspect an already-recorded command.
    requireCondition(selected !== undefined && selected.controllerId === config.controller, "RUNTIME_NOT_CURRENT");
    if (captured.credential !== undefined) {
      const suite = suiteFor(selected.credentialScheme);
      requireCondition(suite.isCredential(captured.credential) &&
        suite.normalizeCredential(captured.credential) === suite.normalizeCredential(selected.credentialAddressKey), "KEY_MISMATCH");
    }
    return selected;
  });
  const pendingWrites = new Set<Promise<unknown>>();
  const ownPending = <T>(pending: Promise<T>): Promise<T> => {
    pendingWrites.add(pending);
    void pending.then(() => pendingWrites.delete(pending), () => pendingWrites.delete(pending));
    return pending;
  };
  const lifecycle = sharedLifecycle(async () => {
    try {
      while (pendingWrites.size > 0) await Promise.allSettled([...pendingWrites]);
      await store.flush();
    } finally { store.close(); }
  }, () => new IronTrellisError("READ_UNAVAILABLE"));
  let inspecting = false, queue: Promise<unknown> = Promise.resolve();
  const outsideInspection = (): void => requireCondition(!inspecting, "READ_UNAVAILABLE");
  const guarded = guardedSigner(captured.signHash, session);
  const sign: typeof guarded = async (hash) => {
    const signature = await guarded(hash);
    const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal;
    return signature;
  };
  const writes = relayWrites(store, config, sessionId, session, sign, ownPending, storageBinding);
  const wrappedHost = (intentId: string, facts: RelayHostFacts): void => {
    let result: unknown;
    inspecting = true;
    try { result = dispatchNotStarted(intentId, facts); }
    catch { throw new IronTrellisError("TRANSITION_REJECTED", false, "the storage inspection could not establish dispatch absence",
      { reason: "HOST_PRECONDITION_REFUSED", hostCode: "STORAGE_UNAVAILABLE" }); }
    finally { inspecting = false; }
    if (types.isPromise(result)) {
      void Promise.prototype.then.call(result, undefined, () => {});
      throw new IronTrellisError("INVALID_INPUT", false, "the relay host callback must return an exact synchronous boolean");
    }
    if (result === false) throw new IronTrellisError("TRANSITION_REJECTED", false, "dispatch has already started",
      { reason: "HOST_PRECONDITION_REFUSED", hostCode: "DISPATCH_STARTED" });
    requireCondition(result === true, "INVALID_INPUT");
  };
  const detached = <T>(data: T): T => captureData(data, 1_048_576, 65_536, 24) as T;
  return Object.freeze({
    view(query) {
      outsideInspection();
      return lifecycle.runSync(() => withValidationBoundary(store, "QUERY", () =>
        detached(relayLogDataOf(currentState(store, config), query, storageBinding))));
    },
    recordReadFacts(selector) {
      outsideInspection();
      return lifecycle.runSync(() => {
        const capturedSelector = captureRecordReadSelector(selector);
        return withValidationBoundary(store, "QUERY", () =>
          projectRecordReadFacts(currentState(store, config), config.historyId, storageBinding, capturedSelector));
      });
    },
    record(input, selector) {
      outsideInspection();
      return lifecycle.run(() => {
        const r = record(input, ["intentId", "kind", "commandId", "reason"], ["expiresAt"]);
        const common = { intentId: identifier(r.intentId), commandId: identifier(r.commandId), reason: identifier(r.reason) };
        let normalized: RelayOperatorInput;
        if (r.kind === "RESCHEDULED") normalized = { ...common, kind: "RESCHEDULED", expiresAt: time(r.expiresAt) };
        else {
          requireCondition(r.kind === "CANCELLED" || r.kind === "HELD" || r.kind === "RELEASED", "INVALID_INPUT");
          requireCondition(!Object.hasOwn(r, "expiresAt"), "INVALID_INPUT");
          normalized = { ...common, kind: r.kind };
        }
        // This trusted context is separate from the closed command's wire data
        // and is immutable before queueing, witness renewal or SIGN can yield.
        const capturedSelector = recordReadSelectorFor(common.intentId, selector);
        const pending = queue.then(() => withCompleteValidation(store, async () => {
          try {
            const renewal = renewWitnessRead(store); if (renewal !== undefined) await renewal;
          } catch (error) { translate(error, "READ_UNAVAILABLE"); }
          const result = await writes.compensation(normalized, wrappedHost, capturedSelector);
          return detached(Object.freeze({ ...result, alreadyRecorded: result.alreadyRecorded === true }));
        }));
        queue = pending.then(() => undefined, () => undefined);
        return ownPending(pending);
      });
    },
    close() { outsideInspection(); return lifecycle.close(); },
  });
}
