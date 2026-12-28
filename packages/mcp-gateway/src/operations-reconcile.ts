import { lstatSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { inspectAdmittedIntentState, currentAdmittedDenial, visibleAdmissionLapses, openLocalOwner, DurableAdmissionCoordinator, approvedAdapterProfileForPolicy, REMOTE_SERVICE_REPORT_ADAPTER_ID, type TransactionAdapter, type ReplayState } from "@ramex-labs/irontrellis";
import { GatewayError, algorithmFor, check, codeOf, exact, privateDirectory, same } from "./data.ts";
import { clearRecordedStopping, clearAmbiguousStop, ensureBoundStopping, readAnyStop, stoppingExists, type StoppingRecord } from "./stopping-files.ts";
import { barrierRecordPresent, dispatchRequestLost, replyPresent } from "./dispatch-files.ts";
import { hasHistoryDispatchEvidence } from "./dispatch-evidence.ts";
import { openRecordLookup } from "./record-lookup.ts";
import { PERMIT_VALID_MS, createRecoveryPermit, readRecoveryPermit, recoveryPermitPresent, usedRecoveryPermitPresent, clearClosedRecoveryPermit } from "./recovery-permit.ts";
import { readGatewayConfig, loadWitnessedGatewayConfig, requireAttemptConfig, requireConfiguredHistory, storageBindingOf } from "./config.ts";
import { ATTEMPT_PRESENT_NOTICE, operationIdentity } from "./gateway.ts";
import { predatesStorageRecovery, refuseVersionSetEarly, requireStorageGeneration, type StorageBinding } from "./storage-generation.ts";
import { RECONCILE_STORAGE } from "#test-seams";
import { judgeSent, MAYBE_SENT_DETAIL, OWNER_STATEMENT_NOTICE, PERMIT_USED_NOTICE, RESULT_RECORDED_NOTICE, ownerSteps, withOwnerSteps } from "./maybe-sent.ts";
import { openCaseHistory } from "./operations-case.ts";
import { ownSeam } from "./operations-seam.ts";
import { refuseOpsHeap } from "./operations-heap.ts";
import { acquireHostLease } from "./operations-lease.ts";

/** Owner-only host action. The history lock also protects each local dispatch-start check. */
/**
 * The attempt-storage binding in reconcileFencedAdmission is checked at two sites before a recovery permit can be written
 * (and the storage's renewal temps swept): "early", before any lock or write, and "permit", under the history lock right
 * before the permit. A test may replace the check at one site, through the live `#test-seams` RECONCILE_STORAGE, to show
 * the other still refuses on its own. TEST-SEAMS-01: published, the seams are inert (frozen, empty) and nothing can replace it.
 */
const boundStorageGeneration = (site: "early" | "permit", historyFile: string, storage: string, binding: StorageBinding, state: ReplayState, historyId?: string) =>
  (ownSeam(RECONCILE_STORAGE, "storageGeneration") ?? ((_site, ...args) => requireStorageGeneration(...args)))(site, historyFile, storage, binding, state, historyId);

const ADMITTED_ELSEWHERE = 'the history holds no admission of this operation under the "session" in gateway.json';
export type ReconcileFencedRequest = Readonly<{ configFile: string; operationId: string;
  /** The owner looked at the provider, and permits one more send although the call may already have been sent. */
  allowPossibleSecondSend?: boolean;
  /** The owner looked at the provider, and it shows no such call: the job may be closed as not sent on that word. */
  providerShowsNoCall?: boolean }>;
/** `beforeOwnerAct`: called right before a permit is written, and before a job is closed on the owner's word; when it throws, there is
 * no permit and no closure. The command writes the operator's line there. */
export async function reconcileFencedAdmission(request: ReconcileFencedRequest, beforeOwnerAct?: (historyFile: string, act: "permit" | "close") => void) {
  const input = exact(request, ["configFile", "operationId"], ["allowPossibleSecondSend", "providerShowsNoCall"]) as ReconcileFencedRequest;
  check(typeof input.configFile === "string" && typeof input.operationId === "string" && [undefined, true, false].includes(input.allowPossibleSecondSend) && [undefined, true, false].includes(input.providerShowsNoCall) && !(input.allowPossibleSecondSend === true && input.providerShowsNoCall === true));
  const config = readGatewayConfig(input.configFile);
  requireAttemptConfig(config, true);
  check(config.operations?.some((job) => operationIdentity(config.domain, job.businessKey) === input.operationId), "PROFILE_MISMATCH", "no operation in gateway.json has this operation id");
  const r = { historyFile: config.historyFile, storage: config.storage, operationId: input.operationId, binding: storageBindingOf(config) };
  const businessKey = config.operations!.find((job) => operationIdentity(config.domain, job.businessKey) === input.operationId)!.businessKey;
  /** What the gateway's run and status count too: a reply, an effect or any outcome, also one that isn't final. A closure is none of these. */
  const resultRecorded = (state: ReplayState): boolean => !state.admissionLapses.has(r.operationId) && hasHistoryDispatchEvidence(state, r.operationId);
  /** Core's own closure checks let an outcome pass that isn't final, so each closure is preceded by this one. */
  const requireNoResult = (state: ReplayState): void => check(!resultRecorded(state), "DISPATCH_STARTED", RESULT_RECORDED_NOTICE);
  const sent = (state: ReplayState) => judgeSent({ attempt: present(r.operationId), evidence: resultRecorded(state) });
  const maybeSent = (state: ReplayState): boolean => sent(state) === "MAYBE";
  /** Beside a permit, when a barrier record or a relay entry shows that the job was once under live anchoring and its kept request is gone. */
  let unusedWithAnchoring = "";
  let lineAsked = false, noLine: unknown;
  const lineBeforeClosure = (): void => {
    if (input.providerShowsNoCall !== true || lineAsked) return;
    try { beforeOwnerAct?.(r.historyFile, "close"); lineAsked = true; } catch (error) { noLine = error; throw error; }
  };
  const needsWord = (kind: "permit" | "close"): GatewayError => withOwnerSteps(new GatewayError("OUTCOME_UNKNOWN", false, MAYBE_SENT_DETAIL), ownerSteps(kind, input.configFile, r.operationId, businessKey));
  // RSO-2: the version set first, the cheap way, before the heap check and the open (the refusal of boundStorageGeneration).
  refuseVersionSetEarly(r.historyFile);
  refuseOpsHeap(r.historyFile, "irontrellis-mcp-ops reconcile-fenced");
  privateDirectory(r.storage);
  const reader = openCaseHistory(r.historyFile);
  // B3 §9.4: every "attempt present" check here also counts a packed entry; the listing is bounded by this history.
  // Opened at its first use, after the history and profile checks below (a mismatched configuration refuses as itself).
  let opened: ReturnType<typeof openRecordLookup> | undefined;
  const lookup = { attemptPresent: (op: string) => records().attemptPresent(op), hasEntry: (op: string) => records().hasEntry(op), release: () => opened?.release() };
  const records = () => (opened ??= openRecordLookup({ storage: r.storage, historyId: config.historyId!, lease: false, allowance: () => reader.state().intentAdmissions.size, state: () => reader.state(), slot: storageBindingOf(config).slot }));
  const present = (operationId: string): boolean => lookup.attemptPresent(operationId);
  try {
    if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
    const state = reader.state(), principal = state.events[1];
    check(principal?.type === "PRINCIPAL_CREATED", "PROFILE_MISMATCH", "the history does not begin with its owner");
    requireConfiguredHistory(config, state.eventHistoryHashes[0], state.genesis.domain);
    boundStorageGeneration("early", r.historyFile, r.storage, r.binding, state, config.historyId!);
    const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
    const owner = openLocalOwner({ historyFile: r.historyFile, domain: state.genesis.domain, owner: principal.data.principalId as string,
      controller: typeof recordedController === "string" ? recordedController : principal.data.principalId as string, now: Date.now, format: state.format });
    try {
      const cleanup = (): "REMOVED" | "ABSENT" | "PENDING" => {
        try {
          return reader.withExclusiveWriter(() => {
            const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId), closure = latest.admissionLapses.get(r.operationId);
            check(admission !== undefined && closure !== undefined, "ADMISSION_MISMATCH");
            // A packed call's marker and permit are members of its record: nothing loose is cleaned (B3 AT-063).
            if (lookup.hasEntry(r.operationId)) return "ABSENT" as const;
            const permitRemoved = clearClosedRecoveryPermit(r.storage, r.operationId, latest.eventHistoryHashes[0]!, admission.admissionEventId, admission.admissionHead, present);
            if (!stoppingExists(r.storage, r.operationId)) return permitRemoved ? "REMOVED" as const : "ABSENT" as const;
            const marker = readAnyStop(r.storage, r.operationId);
            check(marker.historyId === latest.eventHistoryHashes[0] && marker.admissionEventId === admission.admissionEventId &&
              marker.admissionHead.hash === admission.admissionHead.hash && marker.admissionHead.position === admission.admissionHead.position &&
              marker.admissionHead.canonicalTime === admission.admissionHead.canonicalTime, "ADMISSION_MISMATCH");
            if (marker.version === "irontrellis-mcp-ambiguous/1") clearAmbiguousStop(r.storage, marker, present);
            else clearRecordedStopping(r.storage, marker, present);
            return "REMOVED" as const;
          });
        } catch { return "PENDING"; }
      };
      const existing = state.admissionLapses.get(r.operationId);
      if (existing !== undefined) {
        try { await owner.flush(); } catch (error) {
          throw new GatewayError("WRITTEN_PENDING", true, `A closure is recorded as ${existing.eventId}, but settlement failed (${codeOf(error) ?? "UNAVAILABLE"}); retain the stop and inspect the history.`);
        }
        return Object.freeze({ status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: r.operationId, eventId: existing.eventId,
          head: reader.state().head, externalOutcome: "NOT_PROVEN", markerCleanup: cleanup() });
      }
      // An attempt may already have reached the provider, and the history may already record a result of the call: never newly close such a
      // job as undispatched, and give no permit for it. First, so that no option, stop, permit or key file leads past it.
      reader.withExclusiveWriter(() => {
        check(!present(r.operationId) && !replyPresent(r.storage, r.operationId), "DISPATCH_STARTED", ATTEMPT_PRESENT_NOTICE);
        requireNoResult(reader.state());
      });
      // Recovery is serialized with dispatch. An indeterminate check retains the
      // marker; only an established ALLOW can remove it without a closure.
      const allowsNow = (state: ReplayState): boolean => {
        try {
          const now = Date.now(), current = inspectAdmittedIntentState(state, r.operationId, now), lapses = visibleAdmissionLapses(state, r.operationId, now);
          return current.status === "ADMITTED" && current.currentControl && lapses !== undefined && lapses.length === 0 && currentAdmittedDenial(state, r.operationId, now) === null;
        } catch { return false; }
      };
      const ambiguity = reader.withExclusiveWriter(() => {
        // First, also beside a stop: once a permit was used, neither option may lead to a second one or to a closure.
        if (usedRecoveryPermitPresent(r.storage, r.operationId)) return "PERMIT_USED" as const;
        const hasStop = stoppingExists(r.storage, r.operationId);
        let marker;
        if (!hasStop && !recoveryPermitPresent(r.storage, r.operationId)) {
          // No stop and no permit: the gateway answered RECOVERY_PERMIT_REQUIRED, or the job only waits. The same checks as below. A
          // gateway that finds a barrier record asks for the permit also when the relay shows that nothing went out yet.
          const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId);
          if (admission === undefined || !allowsNow(latest) || sent(latest) === "SENT") return "NONE" as const;
          if (input.allowPossibleSecondSend !== true) return "ASK" as const;
          marker = { version: "NONE" as const, historyId: latest.eventHistoryHashes[0]!, admissionEventId: admission.admissionEventId, admissionHead: admission.admissionHead };
        } else if (hasStop) {
          marker = readAnyStop(r.storage, r.operationId);
          if (marker.version !== "irontrellis-mcp-ambiguous/1") return "NONE" as const;
        } else {
          try { marker = readRecoveryPermit(r.storage, r.operationId); } catch { return "PERMIT_UNKNOWN" as const; }
        }
        const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId);
        check(admission !== undefined && marker.historyId === latest.eventHistoryHashes[0] && marker.admissionEventId === admission.admissionEventId &&
          same(marker.admissionHead, admission.admissionHead), "ADMISSION_MISMATCH");
        const generation = boundStorageGeneration("permit", r.historyFile, r.storage, r.binding, latest, marker.historyId);
        check(!predatesStorageRecovery(generation, marker.admissionHead.position), "OUTCOME_UNKNOWN");
        if (marker.version === "irontrellis-mcp-recovery-permit/1") check(marker.generation === generation.generationId, "OUTCOME_UNKNOWN");
        check(!present(r.operationId), "DISPATCH_STARTED", ATTEMPT_PRESENT_NOTICE);
        requireNoResult(latest);
        let allowed = false, checkedAt = 0;
        try {
          const now = Date.now(), current = inspectAdmittedIntentState(latest, r.operationId, now);
          checkedAt = now;
          const lapses = visibleAdmissionLapses(latest, r.operationId, now);
          if (lapses !== undefined && lapses.length > 0) return "LAPSE" as const;
          allowed = current.status === "ADMITTED" && current.currentControl && lapses !== undefined && currentAdmittedDenial(latest, r.operationId, now) === null;
        } catch { return "UNCERTAIN" as const; }
        if (!allowed) return "UNCERTAIN" as const;
        if (input.allowPossibleSecondSend !== true && maybeSent(latest)) return "NEEDS_WORD" as const;
        if ((barrierRecordPresent(r.storage, r.operationId) || latest.relays.has(r.operationId)) &&
            dispatchRequestLost(r.storage, r.operationId, latest.intentDeclarations.get(r.operationId)?.data.termsCommitment, algorithmFor(config.domain)))
          unusedWithAnchoring = " This job was under live anchoring. A gateway that anchors won't use this permit while the kept request is missing.";
        // Durable permit first: a crash at either step leaves the stop in
        // place or a permit whose binding can be checked before dispatch.
        beforeOwnerAct?.(r.historyFile, "permit");
        createRecoveryPermit(r.storage, { version: "irontrellis-mcp-recovery-permit/1", operationId: r.operationId,
          historyId: marker.historyId, admissionEventId: marker.admissionEventId, admissionHead: marker.admissionHead,
          approvedHead: latest.head, generation: generation.generationId, expiresAt: checkedAt + PERMIT_VALID_MS }, checkedAt, present);
        if (marker.version === "irontrellis-mcp-ambiguous/1") { clearAmbiguousStop(r.storage, marker, present); return "CLEARED" as const; }
        return marker.version === "NONE" ? "ISSUED" as const : "RENEWED" as const;
      });
      if (ambiguity === "NEEDS_WORD") throw needsWord("permit");
      if (ambiguity === "ISSUED") return Object.freeze({ status: "RECOVERY_PERMIT_ISSUED", operationId: r.operationId,
        dispatchPerformed: false, notice: "The next run of this job may send it once, within 15 minutes. If the history changes before that, the permit no longer fits, and this command is needed again." + unusedWithAnchoring });
      if (ambiguity === "LAPSE" && input.providerShowsNoCall !== true && maybeSent(reader.state())) throw needsWord("close");
      if (ambiguity === "CLEARED") return Object.freeze({ status: "AMBIGUOUS_STOP_CLEARED", operationId: r.operationId,
        dispatchPerformed: false, notice: "Current authority and accounting allow the admission; it may be dispatched normally." + unusedWithAnchoring });
      if (ambiguity === "UNCERTAIN") return Object.freeze({ status: "AMBIGUOUS_STOP_RETAINED", operationId: r.operationId,
        dispatchPerformed: false, notice: "Current authority or accounting is not established as allowed; the admission remains open and no dispatch was started." });
      if (ambiguity === "RENEWED") return Object.freeze({ status: "RECOVERY_PERMIT_RENEWED", operationId: r.operationId,
        dispatchPerformed: false, notice: "The next run of this job may send it once, within 15 minutes. This permit replaces the unused one that was there. If the history changes before that, the permit no longer fits, and this command is needed again." + unusedWithAnchoring });
      if (ambiguity === "PERMIT_USED") return Object.freeze({ status: "OUTCOME_UNKNOWN", operationId: r.operationId, businessKey,
        externalOutcome: "NOT_PROVEN", notice: PERMIT_USED_NOTICE });
      if (ambiguity === "PERMIT_UNKNOWN") return Object.freeze({ status: "OUTCOME_UNKNOWN", operationId: r.operationId,
        externalOutcome: "NOT_PROVEN", notice: "The recovery permit is used or unreadable; review the local attempt and external outcome before further action." });
      if (ambiguity === "LAPSE") {
        // Prefer the original session's lifecycle signature when it remains
        // available. The adapter is deliberately incapable of dispatch.
        try {
          const latest = reader.state(), admission = latest.intentAdmissions.get(r.operationId), session = latest.runtimeSessions.get(config.session);
          check(admission !== undefined && session !== undefined && admission.runtimeSessionId === config.session, "PROFILE_MISMATCH", ADMITTED_ELSEWHERE);
          const loaded = await loadWitnessedGatewayConfig(input.configFile), signer = loaded.options.local.signHash;
          const adapter: TransactionAdapter = { adapterProfile: approvedAdapterProfileForPolicy(latest.genesis.adapterPolicyHash, REMOTE_SERVICE_REPORT_ADAPTER_ID),
            async submit() { throw new Error("reconciliation cannot dispatch"); }, reconcile() { throw new Error("reconciliation cannot dispatch"); } };
          const coordinator = new DurableAdmissionCoordinator(reader, adapter, { authoritativeNow: Date.now,
            recordSigner: { binding: { runtimeSessionId: config.session, credentialKeyId: session.credentialKeyId, controlEpoch: session.controlEpoch }, signHash: signer },
            durableStopCleanup: true,
            recordVisibleStop(record) {
              requireNoResult(reader.state());
              const generation = requireStorageGeneration(r.historyFile, r.storage, r.binding, reader.state(), record.historyId);
              check(!predatesStorageRecovery(generation, record.admissionHead.position), "OUTCOME_UNKNOWN");
              ensureBoundStopping(r.storage, { version: "irontrellis-mcp-stopping/2", operationId: r.operationId,
                historyId: record.historyId, admissionEventId: record.admissionEventId, admissionHead: record.admissionHead, lapses: record.lapses }, present);
            },
            clearRecordedStop(record) {
              const marker = readAnyStop(r.storage, r.operationId);
              check(marker.historyId === record.historyId && marker.admissionEventId === record.admissionEventId && same(marker.admissionHead, record.admissionHead), "ADMISSION_MISMATCH");
              if (marker.version === "irontrellis-mcp-ambiguous/1") clearAmbiguousStop(r.storage, marker, present); else clearRecordedStopping(r.storage, marker, present);
            } });
          lineBeforeClosure();
          await coordinator.stopIfVisibleLapse(r.operationId, admission.admissionEventId, admission.admissionHead);
          const closure = reader.state().admissionLapses.get(r.operationId);
          if (closure !== undefined) {
            try { await reader.flush(); } catch (error) { throw new GatewayError("WRITTEN_PENDING", true, `A session closure was recorded as ${closure.eventId}, but settlement failed (${codeOf(error) ?? "UNAVAILABLE"}).`); }
            return Object.freeze({ status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: r.operationId, eventId: closure.eventId,
              head: reader.state().head, externalOutcome: "NOT_PROVEN", markerCleanup: cleanup() });
          }
        } catch (error) {
          if ((error as { mayHaveCommitted?: unknown } | null)?.mayHaveCommitted === true || (noLine !== undefined && error === noLine)) throw error;
          // The owner path below still enforces credential absence and all
          // original no-dispatch checks if the session cannot close it.
        }
      }
      let result: Awaited<ReturnType<typeof owner.reconcileFencedAdmission>>, closeNeedsWord = false;
      try {
        const guard = ({ historyId, admissionHead, candidate }: Parameters<Parameters<typeof owner.reconcileFencedAdmission>[1]>[0]) => {
          requireNoResult(reader.state());
          // A restored empty directory cannot establish that the old dispatch
          // never started. Do not record a no-dispatch closure on that basis.
          const generation = requireStorageGeneration(r.historyFile, r.storage, r.binding, reader.state(), historyId);
          check(!predatesStorageRecovery(generation, admissionHead.position), "OUTCOME_UNKNOWN",
            "Attempt storage was recovered after this admission; reconcile its external outcome without asserting no dispatch.");
          // The missing file alone never signs "not dispatched". Asked before the stop is written, so nothing is changed.
          closeNeedsWord = input.providerShowsNoCall !== true && maybeSent(reader.state());
          check(!closeNeedsWord, "OUTCOME_UNKNOWN");
          const reference = candidate.evidenceReference as { eventId?: unknown } | undefined;
          check(typeof reference?.eventId === "string" && Array.isArray(candidate.lapses), "ADMISSION_MISMATCH");
          lineBeforeClosure();
          ensureBoundStopping(r.storage, { version: "irontrellis-mcp-stopping/2", operationId: r.operationId, historyId,
            admissionEventId: reference.eventId, admissionHead, lapses: candidate.lapses as StoppingRecord["lapses"] }, present);
        };
        try { result = await owner.reconcileFencedAdmission(r.operationId, guard); }
        catch (error) {
          if (codeOf(error) !== "TRANSITION_REJECTED" || (error as { detail?: { reason?: unknown } }).detail?.reason !== "OWNER_RECONCILE_INELIGIBLE") throw error;
          const lease = acquireHostLease(r.storage);
          try {
            result = await owner.reconcileFencedAdmission(r.operationId, (binding) => {
              lease.assertOwned();
              const admission = reader.state().intentAdmissions.get(r.operationId);
              check(admission !== undefined && admission.runtimeSessionId === config.session, "PROFILE_MISMATCH", ADMITTED_ELSEWHERE);
              const keyPath = resolve(config.keyFile), parent = dirname(keyPath);
              check(realpathSync(parent) === parent, "KEY_UNAVAILABLE");
              let missing = false;
              try { lstatSync(keyPath); } catch (keyError) { if (codeOf(keyError) === "ENOENT") missing = true; else throw keyError; }
              check(missing, "KEY_UNAVAILABLE");
              guard(binding);
            }, "CREDENTIAL_ABSENT");
          } finally { lease.release(); }
        }
      } catch (error) {
        // An append may have succeeded before its acknowledgment or post-write work failed.
        let closure: Readonly<Record<string, unknown>> | undefined;
        try { closure = reader.state().admissionLapses.get(r.operationId); }
        catch { throw new GatewayError("WRITE_UNCONFIRMED", true, "The history could not be inspected after reconciliation failed; retain the stop and determine whether a closure was recorded."); }
        if (closure !== undefined) throw new GatewayError("WRITTEN_PENDING", true, `A closure is recorded as ${closure.eventId}; inspect its history and settle its pin or witnesses before another action.`);
        if ((error as { mayHaveCommitted?: unknown } | null)?.mayHaveCommitted === true)
          throw new GatewayError("WRITE_UNCONFIRMED", true, "The closure append may have reached storage; retain the stop and inspect the history before retrying.");
        if (closeNeedsWord) throw needsWord("close");
        if (noLine !== undefined) throw noLine;
        // A session that is still current cannot be closed; what the owner can do instead stands beside the unchanged refusal.
        if (ambiguity === "ASK" && error !== null && typeof error === "object") withOwnerSteps(error, ownerSteps("permit", input.configFile, r.operationId, businessKey));
        throw error;
      }
      try { await owner.flush(); } catch (error) {
        throw new GatewayError("WRITTEN_PENDING", true, `The closure was appended as ${result.eventId}, but post-write attestation or witness settlement failed (${codeOf(error) ?? "UNAVAILABLE"}); retain the stop and inspect the history.`);
      }
      return Object.freeze({ status: "NOT_DISPATCHED_AUTHORITY_LAPSED", operationId: r.operationId, eventId: result.eventId,
        head: result.head, externalOutcome: "NOT_PROVEN", markerCleanup: cleanup(), ...(input.providerShowsNoCall === true ? { notice: OWNER_STATEMENT_NOTICE } : {}) });
    } finally { owner.close(); }
  } finally { lookup.release(); reader.close(); }
}
