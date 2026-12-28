import {storageCensusFromFacts,type CensusCollection,type CensusTree} from './storage-census.ts';
import {holdUntilWrapped,openGatewayCoreFacts,requirePublishableOwner,rethrowHistoryReadError} from './held-core-facts.ts';
import {inspectStorageGenerationView} from './storage-generation.ts';
import {openPreparedFactsReplay} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {createHistoryFactsQueries} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {capturePositions,capturePositionPage} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {connectCommandBuffers,borrowCommandText} from './command-buffer-accounting.ts';
import {OwnerMemoryLedger} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {withNativeOwner} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {captureOfflineStorageBindingOption,type HistoryFactsStorageBinding} from './offline-storage-binding.ts';
import {captureAdmittedCallsInput} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {summarizeDutiesInReads} from "./inspect-duty-summary.ts";
import { throwWithCleanup } from '@ramex-labs/irontrellis/internal-memory/cleanup-error';
/** Private engineering owner. No raw State/store/fd or caller-supplied completion token escapes. */
import { closeSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { capacityOf, storageGenerationView, historyVersionSetOf, isIdentifier, type ContentHash, type ReplayState } from '@ramex-labs/irontrellis';
import { EngineError } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { captureData } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { types } from 'node:util';
import { parseInspectPin, judgeInspectReplay } from "@ramex-labs/irontrellis/internal-memory/gateway";
import type { AnchorTarget, AnchorEntrySequence } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { openInspectAnchorBacking, type InspectAnchorSnapshot } from './inspect-anchor-stream.ts';
import { snapshotBorrowedAnchors } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { openOfflineFactsWitnessSession, type WitnessSession } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { parseInspectWitnessState, parseInspectWitnessReadSource, inspectMinimumPolicyPath, inspectMinimumPolicyMetadata, parseInspectMinimumPolicy, inspectMinimumPolicyReadFailure, type MinimumWitnessPolicy } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { captureRecordReadSelector, projectRecordReadFacts, type RecordReadSelector } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { openCombinedReplaySession, type CombinedReplaySession } from "@ramex-labs/irontrellis/internal-memory/gateway";
import { codeOf } from './data.ts';
import { openRoot, openPolicyParent, openPolicyFile, openChildFile, readHeldUtf8, readHeldUtf8WithIdentity, inspectStat, confirmFile, assertHeldDirectory, closeHeldChecked, type HeldDirectory, type OpenedFile } from './anchored-walk.ts';
import { inspectStorageGeneration, type StorageBinding } from './storage-generation.ts';
import { inspectPackedCounts } from './record-lookup.ts';
import { inspectHeldRecordDirectory, type InspectPageMemoryScope } from './inspect-record-directory.ts';
import type { HistoryFactsIdentity, CompanionByteIdentity, InspectPackedFacts, InspectRecordReadBatch, InspectRecordReadRow, PositionBatch } from './inspect-facts-types.ts';
import { snapshotInspectWitness } from './inspect-witness-snapshot.ts';
import type { WorkHooks } from '@ramex-labs/irontrellis/internal-memory/work-file';

// Keep the cycle with packed readers so only these factories can register a live owner in the private collections.
const FACT_OWNERS = new WeakSet<object>(), CLOSED_FACT_OWNERS = new WeakSet<object>();
const FACT_GUARDS = new WeakMap<object, () => void>();
type StateRead = <T>(operation: (state: ReplayState) => T) => T;
type MemoryInputs=ReturnType<CombinedReplaySession['memoryInputs']>;
const FACT_MEMORY_READS=new WeakMap<object,()=>MemoryInputs>();
/** Private detached evidence only; not a public memory/1 report. Capture before close. */
export function captureInspectMemoryInputs(owner:unknown):MemoryInputs{
  requireLiveInspectFacts(owner);const capture=FACT_MEMORY_READS.get(owner as object);
  if(capture===undefined)throw new EngineError('READ_UNAVAILABLE','FACTS_UNAVAILABLE',{reason:'FACTS_UNAVAILABLE'});
  return capture();
}
const FACT_STATE_READS = new WeakMap<object, StateRead>();
/** Source factory provenance, not structural shape or a caller completion flag. */
export function requireLiveInspectFacts(value: unknown): asserts value is InspectPackedFacts {
  if (typeof value !== 'object' || value === null || !FACT_OWNERS.has(value))
    throw new EngineError('READ_UNAVAILABLE', 'FACTS_UNAVAILABLE', { reason: 'FACTS_UNAVAILABLE' });
  if (CLOSED_FACT_OWNERS.has(value)) throw new EngineError('READ_UNAVAILABLE', 'FACTS_CLOSED', { reason: 'FACTS_CLOSED' });
  FACT_GUARDS.get(value)!();
}

/** Private synchronous consumer port. Genuine factory identity and current guards
 * are required; no raw State property, completion flag, or public package export.
 * Only detached projections may return from the callback, never State/references.
 */
export function withInspectReplayState<T>(owner: unknown, operation: (state: ReplayState) => T): T {
  requireLiveInspectFacts(owner);
  const read = FACT_STATE_READS.get(owner as object);
  if (read === undefined) throw new EngineError('READ_UNAVAILABLE', 'FACTS_UNAVAILABLE', { reason: 'FACTS_UNAVAILABLE' });
  return read(operation);
}

const unsupported = (field: string): never => { throw new EngineError('READ_UNAVAILABLE', 'PROJECTION_UNSUPPORTED', { reason: 'PROJECTION_UNSUPPORTED', field }); };
const closedError = (): never => { throw new EngineError('READ_UNAVAILABLE', 'FACTS_CLOSED', { reason: 'FACTS_CLOSED' }); };
type DirectOptions = NonNullable<Parameters<typeof openCombinedReplaySession>[1]>;
export type InspectFactsOptions = Readonly<{ historyId?: string; storageBinding?: HistoryFactsStorageBinding; workParent: string; bodyBudgetBytes?: number; entityCacheBudgetBytes?: number; eventCacheEntries?: number; workFault?: NonNullable<DirectOptions['storeOptions']>['fault']; metadataHooks?: WorkHooks; companionHooks?: WorkHooks; anchorNameHooks?: WorkHooks; witnessHooks?: WorkHooks }>;

export function openInspectHistoryFacts(historyPath: string, options: InspectFactsOptions, borrowedParent?: HeldDirectory) {
  return openHistoryFacts(historyPath, options, borrowedParent, false);
}
/** Private offline verifier entry: mirrors witness:false, never opens a witness session. */
export function openOfflineSnapshotHistoryFacts(historyPath: string, options: InspectFactsOptions, borrowedParent?: HeldDirectory) {
  return openHistoryFacts(historyPath, options, borrowedParent, true);
}
// MR-147 (f20 item 4): the library route's ledger is built before the native-owner wrapper, as Core's openHeldHistoryFacts
// builds its default ledger, so this open (and its close, below) charge native operands to it as the command route does.
// Until the owner adopts it (where it used to be built) a failure closes it here, the open error staying primary.
function openHistoryFacts(historyPath: string, options: InspectFactsOptions, borrowedParent: HeldDirectory | undefined, offline: boolean) {
  const memoryLedger=new OwnerMemoryLedger({stage3A:true}),adoption={adopted:false};
  try { return withNativeOwner(memoryLedger, () => openHistoryFactsOwned(historyPath, options, borrowedParent, offline, memoryLedger, adoption)); }
  catch (error) { if (adoption.adopted) throw error; const more: unknown[] = []; try { memoryLedger.close(); } catch (e) { more.push(e); } return throwWithCleanup(error, more, 'FACTS_AND_CLOSE_FAILED'); }
}
function openHistoryFactsOwned(historyPath: string, options: InspectFactsOptions, borrowedParent: HeldDirectory | undefined, offline: boolean, memoryLedger: OwnerMemoryLedger, adoption: {adopted: boolean}) {
  const storageBinding=captureOfflineStorageBindingOption(options);
  const path = resolve(historyPath), name = basename(path);
  if (borrowedParent !== undefined) {
    assertHeldDirectory(borrowedParent);
    if (resolve(borrowedParent.path) !== dirname(path)) throw new EngineError('INVALID_INPUT', 'held history parent does not match history path');
  }
  const held = borrowedParent ?? openRoot(dirname(path));
  adoption.adopted = true;
  let disconnectCommandBuffers=()=>{};
  const companionTextReleases:Array<()=>void>=[];
  const releaseCompanionText=()=>{while(companionTextReleases.length)companionTextReleases.pop()!();};
  const files: OpenedFile[] = [], absent: string[] = [];
  const companionIdentities:Partial<Record<'pin'|'anchors'|'witness'|'migrated',CompanionByteIdentity>>=Object.create(null);
  let direct: CombinedReplaySession | undefined;
  let anchorSnapshot: InspectAnchorSnapshot | undefined;
  let anchorBacking: ReturnType<typeof openInspectAnchorBacking> | undefined;
  let witnessSnapshot: ReturnType<typeof snapshotInspectWitness> | undefined;
  let closed = false, resourcesClosed = false;
  let state: ReplayState | undefined;
  let session: ReturnType<typeof openOfflineFactsWitnessSession> | undefined, minimumDoc: MinimumWitnessPolicy | undefined;
  const policyParents: HeldDirectory[] = [];
  let remoteWitnessCheck: "NOT_REQUIRED" | "SKIPPED" = "NOT_REQUIRED";
  const cleanup = (): unknown[] => {
    if (resourcesClosed) return [];
    resourcesClosed = true;
    const errors: unknown[] = [];
    try { disconnectCommandBuffers(); } catch(error) { errors.push(error); }
    try {releaseCompanionText();}catch(error){errors.push(error);}
    try { session?.close(); } catch (error) { errors.push(error); }
    try { direct?.close(); } catch (error) { errors.push(error); }
    try { anchorSnapshot?.close(); } catch (error) { errors.push(error); }
    anchorSnapshot = undefined;
    try { anchorBacking?.close(); } catch (error) { errors.push(error); }
    anchorBacking = undefined;
    try { witnessSnapshot?.close(); } catch (error) { errors.push(error); }
    witnessSnapshot = undefined;
    for (const file of files) try { closeSync(file.fd); } catch (error) { errors.push(error); }
    for (const parent of policyParents) try { closeHeldChecked(parent); } catch (error) { errors.push(error); }
    policyParents.length = 0; session = undefined; minimumDoc = undefined;
    if (borrowedParent === undefined) try { closeHeldChecked(held); } catch (error) { errors.push(error); }
    state = undefined; direct = undefined; files.length = 0; absent.length = 0;
    try{memoryLedger.close();}catch(error){errors.push(error);}
    return errors;
  };
  // State exists here only during a genuine synchronous session-owned read.
  const read = <T>(operation: () => T): T => {
    if (closed) return closedError();
    if (direct === undefined) return operation();
    return direct.withRead(current => {
      const previous = state; state = current;
      try { return operation(); } finally { state = previous; }
    });
  };
  const rethrow = (error: unknown, more: unknown[]): never => throwWithCleanup(error, more, 'FACTS_AND_CLOSE_FAILED');
  const optional = (leaf: string, cap: number, kind:'pin'|'migrated'): string | undefined => {
    try { inspectStat(held, leaf); } catch (error) {
      if (codeOf(error) === 'ENOENT') { absent.push(leaf); return undefined; }
      throw error;
    }
    const file = openChildFile(held, leaf, cap); files.push(file);
    const observed=readHeldUtf8WithIdentity(file);companionTextReleases.push(borrowCommandText(observed.text));companionIdentities[kind]=observed.identity;return observed.text;
  };
  const stable = (): void => {
    for (const file of files) confirmFile(file);
    for (const leaf of absent) {
      try { inspectStat(held, leaf); } catch (error) { if (codeOf(error) === 'ENOENT') continue; throw error; }
      throw new EngineError('HISTORY_CONFLICT', 'history companion changed during run', { reason: 'CHANGED_DURING_RUN' });
    }
    assertHeldDirectory(held);
  };
  try {
    disconnectCommandBuffers=connectCommandBuffers(memoryLedger);
    // Companion snapshots precede the replay; semantic pin/anchor/migration failures follow Core replay order.
    const pinText = optional(`${name}.head`, 131072,'pin');
    try { inspectStat(held, `${name}.anchors`); }
    catch (error) { if (codeOf(error) === 'ENOENT') absent.push(`${name}.anchors`); else throw error; }
    if (!absent.includes(`${name}.anchors`)) {
      const file = openChildFile(held, `${name}.anchors`, 64 * 1024 * 1024); files.push(file);
      // MR-148 (f20): the anchors are read through Core's own reader, as the commands read them (snapshotBorrowedAnchors /
      // streamBorrowedCompanion), not through the gateway's held-file stream: on a stage-3A ledger that stream's chunk shares
      // a backing the ledger already shows and the open refused OWNER_LEDGER_SHARED_BACKING.
      anchorSnapshot = snapshotBorrowedAnchors({ fd: file.fd, size: file.size }, `${path}.anchors`, options.workParent, options.companionHooks,memoryLedger);
      companionIdentities.anchors=anchorSnapshot.identity();
    }
    const migratedText = optional(`${name}.migrated`, 131072,'migrated');
    if (!offline) {
    try { inspectStat(held, `${name}.witness.json`); }
    catch (error) { if (codeOf(error) === 'ENOENT') absent.push(`${name}.witness.json`); else throw error; }
    if (!absent.includes(`${name}.witness.json`)) {
      const file = openChildFile(held, `${name}.witness.json`, 1024 * 1024); files.push(file);
      witnessSnapshot = snapshotInspectWitness(file, `${path}.witness.json`, options.workParent, options.witnessHooks,memoryLedger);
      companionIdentities.witness=witnessSnapshot.identity();
    }
    }
    let pin: ReturnType<typeof parseInspectPin>, pinFailure: EngineError | undefined;
    try { pin = parseInspectPin(pinText, `${path}.head`); }
    catch (error) { if (!(error instanceof EngineError && error.code === 'ROLLBACK_DETECTED')) throw error; pinFailure = error; }
    let anchorEntries: AnchorEntrySequence | undefined, anchorFailure: unknown;
    if (anchorSnapshot !== undefined) try { anchorEntries = anchorSnapshot.validate(); }
    catch (error) { if (error instanceof EngineError && error.code === 'ANCHOR_LOG_UNREADABLE') anchorFailure = error; else throw error; }
    const log: AnchorTarget = Object.freeze({ kind: 'local', name: 'local-head-file', location: `${path}.anchors`,
      async submit() { return unsupported('anchorWrite'); }, entries() { if (anchorFailure !== undefined) throw anchorFailure; return anchorEntries; } });
    function* plannedRoots(): Generator<number> {
      const at = pin?.attestation?.head?.position;
      if (typeof at === 'number' && Number.isSafeInteger(at) && at >= 0) yield at;
      for (const entry of anchorEntries ?? []) yield entry.attestation.head.position;
    }
    const history = openChildFile(held, name, Number.MAX_SAFE_INTEGER); files.push(history);
    const replay = (() => { try { return openPreparedFactsReplay(history.fd, { memoryLedger, plannedRoots: plannedRoots(), storeOptions: { tempParent: options.workParent,
      ...(options.bodyBudgetBytes === undefined ? {} : { bodyBudgetBytes: options.bodyBudgetBytes }),
      ...(options.entityCacheBudgetBytes === undefined ? {} : { entityCacheBudgetBytes: options.entityCacheBudgetBytes }),
      ...(options.eventCacheEntries === undefined ? {} : { eventCacheEntries: options.eventCacheEntries }),
      ...(options.workFault === undefined ? {} : { fault: options.workFault }) } }, {label:path,pin,pinFailure,logs:[log],migrationText:()=>migratedText,backing:()=>{anchorBacking=openInspectAnchorBacking(options.workParent,options.anchorNameHooks,memoryLedger);return anchorBacking.backing;}});
    } catch (error) {
      // Core has already checked final LF, line-zero length, decoding and format.
      // Only translate its exact cap refusal; never let a size precheck outrank those errors.
      rethrowHistoryReadError(error);
    } })();
    if (replay.kind !== 'FORMAT2') {
      const disposition = replay.scan.disposition; const errors = cleanup(); closed = true;
      if (errors.length !== 0) rethrow(errors[0], errors.slice(1));
      return Object.freeze({ kind: 'ORDINARY_HANDOFF' as const, disposition });
    }
    direct = replay.session;
    const judgement=replay.judgement;
    releaseCompanionText();
    const readMinimum = (): MinimumWitnessPolicy | undefined => {
      const policyPath = inspectMinimumPolicyPath();
      if (policyPath === undefined) return undefined;
      try {
        const parent = openPolicyParent(policyPath); policyParents.push(parent);
        const file = openPolicyFile(parent, basename(policyPath)); files.push(file);
        inspectMinimumPolicyMetadata(policyPath, file.stats);
        const policyText=readHeldUtf8(file),releasePolicyText=borrowCommandText(policyText);
        try {minimumDoc = parseInspectMinimumPolicy(policyText, policyPath);}
        finally {releasePolicyText();}
        return minimumDoc;
      } catch (error) {
        if (error instanceof EngineError) throw error;
        return inspectMinimumPolicyReadFailure(policyPath, error);
      }
    };
    if (!offline) read(() => {session = openOfflineFactsWitnessSession(Object.freeze({ path, inspect: true, validateLikeWriter: true,
      state: () => { if (closed) return closedError(); stable(); return state; }, signer: () => undefined,
      async locked() { return unsupported('witnessWrite'); }, async completePending() { return unsupported('witnessWrite'); },
      readWitnessState: () => { stable(); return witnessSnapshot === undefined ? parseInspectWitnessState(undefined, `${path}.witness.json`) : witnessSnapshot.readReadOnlyEvidence(); },
      readInspectWitnessSource: () => { stable(); return witnessSnapshot === undefined ? parseInspectWitnessReadSource(undefined, `${path}.witness.json`) : witnessSnapshot.readSource(); },
      readMinimumPolicy: readMinimum,
    }));
    // Core fixed private read-session factory; preserve composed owner read frame.

    session.opened();
    session.guardRead(state);remoteWitnessCheck=session.remoteWitnessCheck();
    stable();});
    const pass = read(() => Object.freeze({ historyId: direct!.eventMetadata(0).recordHash as ContentHash,
      head: Object.freeze({ ...state!.head }), bytes: direct!.scan.size, sha256: direct!.scan.digest, events: direct!.scan.lineCount, admissions: state!.intentAdmissions.size, format: state!.format }));
    // This point is reachable only after full format-2 replay and unchanged companion/witness judgments.
    const completedIdentity=read(()=>{
      const captured=captureData({...pass,versionSet:historyVersionSetOf(state!),domain:state!.genesis.domain,
        companions:companionIdentities,pinnedHeadStatus:judgement.pinnedHeadStatus,remoteWitnessCheck,loadedBy:'FULL_REPLAY'})as HistoryFactsIdentity;
      // Own construction: inherited companion setters never run, absent names never resolve through caller prototypes.
      return Object.freeze(Object.assign(Object.create(null),captured,{companions:Object.freeze(Object.assign(Object.create(null),captured.companions))}))as HistoryFactsIdentity;
    });
    const batches = new WeakSet<object>();
    const guard = (): void => read(() => {
      if (closed) closedError(); stable();
      if (!offline) session!.guardRead(state);
    });
    const fullIdentity=():HistoryFactsIdentity=>{guard();return completedIdentity;};
    const currentState = (): ReplayState => { guard(); if (state === undefined) return closedError(); return state; };
    const queries=createHistoryFactsQueries(direct,guard,stable,{historyId:pass.historyId,head:pass.head,bytes:pass.bytes,sha256:pass.sha256},storageBinding,memoryLedger);
    const {capacity,dutySummary,admittedCalls,recordReads}=queries;
    /** Exactly the data binding captured at construction; never infer the active id as the caller's id. */
    const boundStorage=()=>{
      guard();return storageBinding===undefined?null:read(()=>storageGenerationView(state!,storageBinding));
    };
    const storage = (slot: string) => {
      guard();if (!isIdentifier(slot)) throw new EngineError('INVALID_INPUT', 'storage takes an identifier slot');
      return read(()=>{const current=currentState(),selected=current.storageSlots.get(slot) as Readonly<{storageId?:string}>|undefined;return storageGenerationView(current,{slot,id:selected?.storageId});});
    };
    const projectPositions = (captured: readonly number[]): PositionBatch => {
      const rows = read(() => {
        const current = currentState();
        return Object.freeze(captured.map(position => {
          const hash = position >= pass.events ? null : current.eventHistoryHashes[position];
          if (hash !== null && (typeof hash !== 'string' || !/^0x[0-9a-f]{64}$/.test(hash)))
            throw new EngineError('READ_UNAVAILABLE', 'FACTS_UNAVAILABLE', { reason: 'FACTS_UNAVAILABLE' });
          return Object.freeze({ position, hash });
        }));
      });
      stable();
      // Preserve the private position wrapper consumed by checkAgreement; only its out-of-range sentinel becomes null.
      const batch = Object.freeze({ pass, rows }); batches.add(batch); return batch;
    };
    const positions = (requested: readonly number[]): PositionBatch => {
      guard();return projectPositions(capturePositions(requested));
    };
    const positionsPage = (requested: readonly number[]): PositionBatch => {
      guard();return projectPositions(capturePositionPage(requested));
    };
    const checkBinding = (storage: string, binding: StorageBinding): void => { read(()=>inspectStorageGeneration(path, storage, binding, currentState())); };
    // Only the genuine replay factory can supply this private own-data ledger port.
    const memoryPort = Object.getOwnPropertyDescriptor(direct, 'withMemoryProvider');
    if (memoryPort !== undefined && (!Object.hasOwn(memoryPort, 'value') || typeof memoryPort.value !== 'function')) return unsupported('memoryProvider');
    const recordDirectory = (root: HeldDirectory) => {
      guard();
      const scope: InspectPageMemoryScope | undefined = memoryPort === undefined ? undefined :
        (provider, operation) => Reflect.apply(memoryPort.value, direct, [provider, operation, 'commandTables']);
      const walked = inspectHeldRecordDirectory(root, scope);
      guard();
      return walked;
    };
    const packedCounts = (root: HeldDirectory, binding?: StorageBinding) => {
      guard();
      return Object.freeze({ ...inspectPackedCounts(root, owner, binding?.slot, { memoryLedger, tempParent: options.workParent, ...(options.metadataHooks === undefined ? {} : { hooks: options.metadataHooks }) }), admissions: pass.admissions });
    };
    const close = (): void => {
      if (closed) return;
      let failure: unknown, failed = false;
      try { stable(); } catch (error) { failure = error; failed = true; }
      closed = true; CLOSED_FACT_OWNERS.add(owner); FACT_STATE_READS.delete(owner); const errors = withNativeOwner(memoryLedger, cleanup);
      if (failed) rethrow(failure, errors);
      if (errors.length !== 0) rethrow(errors[0], errors.slice(1));
    };
    const owner = Object.freeze({ kind: 'DIRECT' as const, identity: pass, fullIdentity, judgement, remoteWitnessCheck: remoteWitnessCheck as 'NOT_REQUIRED' | 'SKIPPED', capacity, dutySummary, admittedCalls, recordReads,
      issued: (batch: unknown): boolean => { if (closed) return closedError(); return typeof batch === 'object' && batch !== null && (batches.has(batch)||queries.issued(batch)); }, storage, boundStorage, positions, positionsPage, checkBinding, recordDirectory, packedCounts, close });
    FACT_STATE_READS.set(owner, operation => read(() => operation(currentState())));
    FACT_MEMORY_READS.set(owner,()=>{guard();return direct!.memoryInputs();});
    FACT_OWNERS.add(owner); FACT_GUARDS.set(owner, guard);
    return owner;
  } catch (error) { closed = true; return rethrow(error, cleanup()); }
}

/** Migration bridge: genuine Core facts, never a State callback. */
export function openCommonInspectHistoryFacts(historyPath:string,options:InspectFactsOptions,borrowedParent?:HeldDirectory,borrowedHistory?:import('./anchored-walk.ts').OpenedFile,offline=false,borrowedCompanions?:ReadonlyMap<string,import('./anchored-walk.ts').OpenedFile>){
 const acquired=openGatewayCoreFacts(historyPath,options,offline,borrowedParent,borrowedHistory,borrowedCompanions);
 // 3A-R07 (blind 6): the acquisition stays a local cleanup duty until the wrapper below exists.
 return holdUntilWrapped(acquired,()=>{const core=acquired.facts;
 const binding=captureOfflineStorageBindingOption(options),batches=new WeakSet<object>();let closed=false;
 const guard=()=>{if(closed)return closedError();acquired.guard();};
 const identity=core.identity() as HistoryFactsIdentity;
 const storage=(slot:string)=>{guard();if(!binding||binding.slot!==slot)throw new EngineError('INVALID_INPUT','storage slot must match captured facts binding');const view=core.storage();if(view===null)return unsupported('storage');return view;};
 const project=(values:readonly number[])=>{guard();const batch=Object.freeze({pass:identity,rows:core.positions(values) as PositionBatch['rows']});batches.add(batch);return batch;};
 const owner=Object.freeze({kind:'DIRECT' as const,companionFile(suffix:string){guard();return acquired.companionFile(suffix);},memoryMode:core.kind,memory(){guard();return core.memory();},identity,fullIdentity(){guard();return identity;},judgement:Object.freeze({chain:'OK' as const,pinnedHeadStatus:identity.pinnedHeadStatus}),remoteWitnessCheck:identity.remoteWitnessCheck,
  capacity(){guard();return core.capacity();},dutySummary(){guard();return core.dutySummary();},admittedCalls(input:unknown){guard();return core.admittedCalls(input);},recordReads(input:unknown){guard();return core.recordReads(input);},
  issued(batch:unknown){guard();return typeof batch==='object'&&batch!==null&&(batches.has(batch)||core.issued(batch));},storage,boundStorage(){guard();return core.storage();},positions(values:readonly number[]){return project(capturePositions(values));},positionsPage(values:readonly number[]){return project(capturePositionPage(values));},
  checkBinding(directory:string,requested:StorageBinding){guard();if(requested.slot!==binding?.slot||requested.id!==binding?.id)throw new EngineError('INVALID_INPUT','binding differs from captured facts');const view=core.storage();if(!view)return unsupported('storage');inspectStorageGenerationView(historyPath,directory,requested,view,position=>{let after:string|null=null;do{const page:import("@ramex-labs/irontrellis/internal-memory/gateway").AdmittedCallsPage=core.admittedCalls({after,limit:4096});if(page.rows.some(row=>row.admissionPosition>=position))return true;after=page.next;}while(after!==null);return false;});},
  census(tree:CensusTree,skip:readonly string[],collect:CensusCollection){guard();const result=storageCensusFromFacts(tree,core,acquired.ledger,skip,collect);guard();return result;},
  recordDirectory(root:HeldDirectory){guard();const result=inspectHeldRecordDirectory(root,(provider,operation)=>acquired.ledger.withProvider(provider,operation,'commandTables'));guard();return result;},
  packedCounts(root:HeldDirectory,requested?:StorageBinding){guard();return Object.freeze({...inspectPackedCounts(root,owner,requested?.slot,{memoryLedger:acquired.ledger,tempParent:options.workParent,...(options.metadataHooks===undefined?{}:{hooks:options.metadataHooks})}),admissions:identity.admissions});},
  // the owner's terminal close, which snapshot (before its trailer), full verify and inspect (before they return) all
  // run: once everything closed, a ledger that closed FAILED refuses here, so no command publishes over a failed owner.
  close(){if(closed)return;closed=true;CLOSED_FACT_OWNERS.add(owner);acquired.close();requirePublishableOwner(acquired.ledger);}
 });
 FACT_OWNERS.add(owner);FACT_GUARDS.set(owner,guard);if(core.kind==='FORMAT2')FACT_MEMORY_READS.set(owner,()=>{guard();return core.memoryInputs();});return owner;
 });
}
