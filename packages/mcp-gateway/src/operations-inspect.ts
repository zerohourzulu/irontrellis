import { takeExperimentalOrdinaryStoreMemoryReport } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { rememberExperimentalInspectMemory } from "./experimental-inspect-memory.ts";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { capacityOf, inspectDutyPolicyState, type ContentHash, type ReplayState } from "@ramex-labs/irontrellis";
import { check, explained, id, privateDirectory, same } from "./data.ts";
import { openRecordLookup } from "./record-lookup.ts";
import { assertHeldDirectory, openRoot, closeHeld } from "./anchored-walk.ts";
import { readGatewayConfig, storageBindingOf } from "./config.ts";
import { inspectStorageGeneration } from "./storage-generation.ts";
import { inspectHeldRecordDirectory } from "./inspect-record-directory.ts";
import { throwWithCleanup } from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
import { type CaseLocation, type CaseDiagnostic, RECORD_LIMIT, historyLimit, readCaseHistory } from "./operations-case.ts";
import { LOCK_FILE } from "./operations-lease.ts";

/** Counts of the case's attempt duties by their duty view (no ids, no content). */
function dutySummary(state: ReplayState): CaseDiagnostic["duties"] {
  const byView: Record<string, number> = {};
  let withPolicy = 0, outstanding = 0;
  for (const dutyId of state.attemptDuties.keys()) {
    const view = inspectDutyPolicyState(state, dutyId);
    const key = view === null ? "NO_POLICY" : String(view.dutyDisposition);
    byView[key] = (byView[key] ?? 0) + 1;
    if (view !== null) withPolicy += 1;
    if (view === null ? String(state.attemptDuties.get(dutyId)!.record.status) === "OPEN" : view.outstanding) outstanding += 1;
  }
  return Object.freeze({ total: state.attemptDuties.size, withPolicy, outstanding, byView: Object.freeze(byView) });
}
/** Counts only: no identities, arguments, reports, paths or credentials in the returned summary. */
export function inspectCase(location:CaseLocation & Readonly<{ configFile?: string }>): CaseDiagnostic {
  return executeInspectCase(location,false);
}
/** Private actual ordinary CLI handoff; native legacy API remains unchanged. */
export function inspectCaseWithExperimentalMemory(location:CaseLocation & Readonly<{ configFile?: string }>): CaseDiagnostic {
  return executeInspectCase(location,true);
}
function executeInspectCase({ historyFile, storage, configFile }: CaseLocation & Readonly<{ configFile?: string }>,collectMemory:boolean): CaseDiagnostic {
  const directory = privateDirectory(storage), root = openRoot(directory);
  let outerFailed=false,outerFailure:unknown;
  try {
    const config = configFile === undefined ? undefined : explained("gateway.json:", () => readGatewayConfig(configFile));
    if (config !== undefined) {
      check(resolve(config.historyFile) === resolve(historyFile) && typeof config.storage === "string" && resolve(config.storage) === directory,
        "INVALID_INPUT", "inspect --config must name the same history and storage as the inspected case");
    }
    // Temporary ORDINARY Core backing: genuine full replay, never a manufactured completed-facts object.
    const opened = readCaseHistory(historyFile);
    let failed=false,failure:unknown;
    try {
      const { state, remoteWitnessCheck } = opened, verification = opened.store.verify();
      if (config?.historyId !== undefined) check(config.historyId === state.eventHistoryHashes[0], "PROFILE_MISMATCH", "the configuration names another history");
      const binding = config === undefined ? undefined : storageBindingOf(config);
      if (binding !== undefined) inspectStorageGeneration(historyFile, directory, binding, state);
      const walked = inspectHeldRecordDirectory(root), stoppingFiles = walked.stoppingFiles;
      const admissions = state.intentAdmissions.size, lookup = openRecordLookup({ storage: directory,
        historyId: state.eventHistoryHashes[0] as ContentHash, lease: false, allowance: () => admissions, state: () => state,
        ...(binding === undefined ? {} : { slot: binding.slot }) });
      let packed;
      try { packed = Object.freeze({ ...lookup.counts(), admissions }); } finally { lookup.release(); }
      assertHeldDirectory(root);
      const capacity = capacityOf(state), rollback = verification.pinnedHeadStatus === "ROLLBACK";
      const result:CaseDiagnostic=Object.freeze({
        profile: capacity.profile, format: state.format, eventCount: capacity.eventCount, maxEvents: capacity.maxEvents, mode: capacity.mode, canDeclareJob: capacity.canDeclareJob,
        declaredJobs: capacity.declaredJobs, remainingCoreEvents: capacity.remainingPhysicalEvents, capacity, observedHeadHash: state.head.hash,
        chain: verification.chain, pinnedHeadStatus: verification.pinnedHeadStatus, rollback,
        recordFiles: walked.recordFiles, recordBytes: walked.recordBytes, stoppingFiles, packed, leasePresent: existsSync(join(directory, LOCK_FILE)),
        warnings: [...(capacity.mode === "CONTROL_ONLY" ? ["CAPACITY_CONTROL_ONLY"] : []), ...(rollback ? ["ROLLBACK_DETECTED"] : []), ...(remoteWitnessCheck === "SKIPPED" ? ["REMOTE_WITNESS_NOT_CHECKED"] : []), ...(stoppingFiles > 0 ? ["LOCAL_STOPPING_FILES_PRESENT"] : [])],
        ...(stoppingFiles > 0 ? { stoppingNotice: "Local stop files need owner review; an external outcome is not established. Run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id> for the affected operation." } : {}),
        limits: { recordEntries: null, recordBytes: RECORD_LIMIT, historyBytes: historyLimit(state.format) },
        duties: dutySummary(state), inspectionScope: config === undefined ? "GLOBAL" : "SLOT", pointInTimeOnly: true, restoreAuthorization: false,
      });
      if(collectMemory&&(state.format==='continuity-event/0.2'||state.format==='irontrellis-event/1'))
        rememberExperimentalInspectMemory(result,takeExperimentalOrdinaryStoreMemoryReport(opened.store,state.head));
      return result;
    }catch(error){failed=true;failure=error;throw error;}
    finally{
      try{opened.store.close();}catch(cleanup){
        if(collectMemory&&failed)throwWithCleanup(failure,[cleanup],'EXPERIMENTAL_INSPECT_AND_STORE_CLOSE_FAILED');
        throw cleanup;
      }
    }
  }catch(error){outerFailed=true;outerFailure=error;throw error;}
  finally{
    try{closeHeld(root);}catch(cleanup){
      if(collectMemory&&outerFailed)throwWithCleanup(outerFailure,[cleanup],'EXPERIMENTAL_INSPECT_AND_ROOT_CLOSE_FAILED');
      throw cleanup;
    }
  }
}
