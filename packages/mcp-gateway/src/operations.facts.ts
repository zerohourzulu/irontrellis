import { inspectCommandListEntries, inspectReplayInputs } from "./command-replay-inputs.ts";
export { captureInspectCommandListEntries, captureInspectCommandReplayInputs } from "./command-replay-inputs.ts";
import {HISTORY_FILE_LIMITS} from '@ramex-labs/irontrellis';
import {rememberExperimentalInspectMemory} from './experimental-inspect-memory.ts';
import type {ExperimentalOrdinaryMemoryReport} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {captureOfflineStorageBindingOption} from './offline-storage-binding.ts';
import {withCommandBufferAccounting} from './command-buffer-accounting.ts';
import {captureInspectPageTableBytes,captureInspectWalkEntries} from './inspect-record-directory.ts';
import {rememberCompletedCommandRss} from './command-memory-report.ts';
/** Private direct-backed inspect integration; ordinary inspectCase stays the explicit oracle/fallback. */
import { throwWithCleanup } from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
import { existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { inspectCaseWithExperimentalMemory } from "./operations-inspect.ts";
import { type CaseDiagnostic, type CaseLocation } from "./operations-case.ts";
import { readGatewayConfig, storageBindingOf } from './config.ts';
import { check, explained, privateDirectory } from './data.ts';
import { openRoot, assertHeldDirectory, closeHeldChecked } from './anchored-walk.ts';
import { captureInspectMemoryInputs, openCommonInspectHistoryFacts, type InspectFactsOptions } from './inspect-history-facts.ts';

export function inspectCaseWithFacts(options:CaseLocation & Readonly<{configFile?:string}> & InspectFactsOptions):CaseDiagnostic{
 const result=withCommandBufferAccounting(()=>executeInspectCaseWithFacts(options));rememberCompletedCommandRss(result);return result;
}
function executeInspectCaseWithFacts({ historyFile, storage, configFile, ...ownerOptions }:
  CaseLocation & Readonly<{ configFile?: string }> & InspectFactsOptions): CaseDiagnostic {
  const directory = privateDirectory(storage), root = openRoot(directory);
  let outerFailed = false, outerFailure: unknown;
  try {
    const config = configFile === undefined ? undefined : explained('gateway.json:', () => readGatewayConfig(configFile));
    if (config !== undefined) check(resolve(config.historyFile) === resolve(historyFile) &&
      typeof config.storage === 'string' && resolve(config.storage) === directory, 'INVALID_INPUT',
      'inspect --config must name the same history and storage as the inspected case');
    const capturedBinding = config === undefined ? undefined : captureOfflineStorageBindingOption({storageBinding:storageBindingOf(config)});
    const facts = openCommonInspectHistoryFacts(historyFile, {...ownerOptions,...(config?.historyId===undefined?{}:{historyId:config.historyId}),...(capturedBinding===undefined?{}:{storageBinding:capturedBinding})});
    let failed = false, failure: unknown;
    try {
      const binding = config === undefined ? undefined : storageBindingOf(config);
      if (binding !== undefined) facts.checkBinding(directory, binding);
      const walked = facts.recordDirectory(root), packed = facts.packedCounts(root, binding);
      const capacity = facts.capacity(), duties = facts.dutySummary(), stoppingFiles = walked.stoppingFiles;
      assertHeldDirectory(root);
      const result: CaseDiagnostic = Object.freeze({
        profile: capacity.profile, format: facts.identity.format, eventCount: capacity.eventCount, maxEvents: capacity.maxEvents,
        mode: capacity.mode, canDeclareJob: capacity.canDeclareJob, declaredJobs: capacity.declaredJobs,
        remainingCoreEvents: capacity.remainingPhysicalEvents, capacity, observedHeadHash: facts.identity.head.hash,
        chain: facts.judgement.chain, pinnedHeadStatus: facts.judgement.pinnedHeadStatus, rollback: false,
        recordFiles: walked.recordFiles, recordBytes: walked.recordBytes, stoppingFiles, packed,
        leasePresent: existsSync(join(directory, 'gateway-host.lock.json')),
        warnings: [...(capacity.mode === 'CONTROL_ONLY' ? ['CAPACITY_CONTROL_ONLY'] : []), ...(facts.remoteWitnessCheck === 'SKIPPED' ? ['REMOTE_WITNESS_NOT_CHECKED'] : []), ...(stoppingFiles > 0 ? ['LOCAL_STOPPING_FILES_PRESENT'] : [])],
        ...(stoppingFiles > 0 ? { stoppingNotice: 'Local stop files need owner review; an external outcome is not established. Run irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id> for the affected operation.' } : {}),
        limits: { recordEntries: null, recordBytes: 131072, historyBytes: Object.hasOwn(HISTORY_FILE_LIMITS,facts.identity.format)?HISTORY_FILE_LIMITS[facts.identity.format as keyof typeof HISTORY_FILE_LIMITS]:Math.max(...Object.values(HISTORY_FILE_LIMITS)) }, duties,
        inspectionScope: config === undefined ? 'GLOBAL' : 'SLOT', pointInTimeOnly: true, restoreAuthorization: false,
      });
      captureInspectPageTableBytes(walked); // refuses when the walk was not measured
      inspectCommandListEntries.set(result,captureInspectWalkEntries(walked));
      if(facts.memoryMode==='FORMAT2')inspectReplayInputs.set(result,captureInspectMemoryInputs(facts));
      else rememberExperimentalInspectMemory(result,facts.memory() as ExperimentalOrdinaryMemoryReport);
      return result;
    } catch (error) { failed = true; failure = error; throw error; }
    finally {
      try { facts.close(); } catch (error) {
        if (!failed) throw error;
        throwWithCleanup(failure, [error], 'INSPECT_AND_CLOSE_FAILED');
      }
    }
  } catch (error) { outerFailed = true; outerFailure = error; throw error; }
  finally {
    try { closeHeldChecked(root); } catch (error) {
      if (outerFailed) throwWithCleanup(outerFailure, [error], 'INSPECT_AND_ROOT_CLOSE_FAILED');
      throw error;
    }
  }
}
