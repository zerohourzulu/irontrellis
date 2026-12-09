import {openCommonInspectHistoryFacts,type InspectFactsOptions} from './inspect-history-facts.ts';
import type {OpenedFile} from './anchored-walk.ts';
import {takeExperimentalOrdinaryStoreMemoryReport} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {assembleExperimentalOrdinaryCommandMemory,type ExperimentalOrdinaryMemoryReport} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {join,basename} from 'node:path';
import type {HeldDirectory} from './anchored-walk.ts';
import {openOfflineSnapshotHistoryFacts,withInspectReplayState,captureInspectMemoryInputs} from './inspect-history-facts.ts';
import {openInspectScratch} from './inspect-owned.ts';
/** Private synchronous ownership for this verifier's fresh, unpooled Store.
 * No caller-supplied Store/State/runtime, async lease, or public release flag.
 */
import {openHistoryStore, type HistoryStore} from '@ramex-labs/irontrellis';
import type {ReplayState} from '@ramex-labs/irontrellis';
import {entityRuntime} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {throwWithCleanup} from '@ramex-labs/irontrellis/internal-memory/cleanup-error';

export function withVerificationCleanup<T>(operation: () => T, closes: readonly (() => void)[]): T {
  let value: T | undefined, failed = false, primary: unknown;
  try { value = operation(); } catch (error) { failed = true; primary = error; }
  const errors: unknown[] = [];
  for (const close of closes) try { close(); } catch (error) { errors.push(error); }
  if (failed) throwWithCleanup(primary, errors, 'SNAPSHOT_VERIFY_AND_CLOSE_FAILED');
  if (errors.length !== 0) throwWithCleanup(errors[0], errors.slice(1), 'SNAPSHOT_VERIFY_CLOSE_FAILED');
  return value as T;
}

/** Only the two source-bound verifier callbacks use this borrow. They return
 * detached scalar reports, never State, Store, runtime, iterators or functions.
 */
const ordinaryReports=new WeakMap<object,ExperimentalOrdinaryMemoryReport>();
export function verifiedOrdinaryMemory(result:object){return ordinaryReports.get(result);}
/** Private report from the real ordinary Store, sampled after successful cleanup. */
export function captureVerifiedOrdinaryMemoryReport(result:unknown):ExperimentalOrdinaryMemoryReport{
 if(typeof result!=='object'||result===null)throw Error('VERIFY_ORDINARY_MEMORY_UNAVAILABLE');
 const report=ordinaryReports.get(result);if(report===undefined)throw Error('VERIFY_ORDINARY_MEMORY_UNAVAILABLE');return report;
}
const completedReplayInputs=new WeakMap<object,ReturnType<typeof captureInspectMemoryInputs>>();
/** Detached counters registered only after successful verifier-owner cleanup. */
export function captureVerifiedReplayInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw Error('VERIFY_REPLAY_INPUT_UNAVAILABLE');
 const inputs=completedReplayInputs.get(result);if(inputs===undefined)throw Error('VERIFY_REPLAY_INPUT_UNAVAILABLE');return inputs;
}
export function withOwnedSnapshotHistory<T>(historyPath: string, operation: (read: <U>(body: (state: ReplayState) => U) => U, store: Pick<HistoryStore, 'verify'> | Readonly<{verify:()=>Extract<ReturnType<typeof openOfflineSnapshotHistoryFacts>,{kind:'DIRECT'}>['judgement']}>) => T, borrowedParent?:HeldDirectory): T {
  let scratch:ReturnType<typeof openInspectScratch>|undefined, facts:ReturnType<typeof openOfflineSnapshotHistoryFacts>|undefined;
  let store: HistoryStore | undefined, runtime: ReturnType<typeof entityRuntime>;
  let inputs:ReturnType<typeof captureInspectMemoryInputs>|undefined;
  let ordinaryReport:ExperimentalOrdinaryMemoryReport|undefined;
  const completed=withVerificationCleanup(() => {
    scratch=openInspectScratch();
    facts=openOfflineSnapshotHistoryFacts(borrowedParent===undefined?historyPath:join(borrowedParent.path,basename(historyPath)),{workParent:scratch.path},borrowedParent);
    if(facts.kind==='DIRECT') {
      const owner=facts;
      const read=<U>(body:(state:ReplayState)=>U):U=>withInspectReplayState(owner,body);
      // Detached judgement; calling fullIdentity rechecks held identities and lifetime.
      const verify=()=>{owner.fullIdentity();return owner.judgement;};
      const result=operation(read,{verify});
      inputs=captureInspectMemoryInputs(owner);
      return result;
    }
    // Fresh default constructor: no pool, hooks, cache, signer or async witness.
    const owned = openHistoryStore(historyPath, {witness: false}); store = owned;
    const state = owned.state(); runtime = entityRuntime(state);
    const read = <U>(body: (state: ReplayState) => U): U =>
      runtime === undefined ? body(state) : runtime.read(() => body(state));
    // Store.verify owns its own read. Only its subsequent State projections
    // borrow a frame; never nest a raw runtime.read around Store.verify.
    const result=operation(read, owned);
    ordinaryReport=takeExperimentalOrdinaryStoreMemoryReport(owned,state.head);
    return result;
  }, [
    () => { const owned = store; store = undefined; owned?.close(); },
    () => { const owned = runtime; runtime = undefined; if (owned !== undefined && !owned.closed) owned.close(); },
    () => {const owned=facts;facts=undefined;if(owned?.kind==='DIRECT')owned.close();},
    () => {const owned=scratch;scratch=undefined;owned?.close();},
  ]);
  if(inputs!==undefined&&typeof completed==='object'&&completed!==null)completedReplayInputs.set(completed,inputs);
  if(ordinaryReport!==undefined&&typeof completed==='object'&&completed!==null)ordinaryReports.set(completed,assembleExperimentalOrdinaryCommandMemory(ordinaryReport));
  return completed;
}

/** Offline common owner: callbacks receive facts only; all owned scratch closes before return. */
export function withOwnedSnapshotFacts<T>(historyPath:string,operation:(facts:ReturnType<typeof openCommonInspectHistoryFacts>)=>T,options:Omit<InspectFactsOptions,'workParent'>={},parent?:HeldDirectory,history?:OpenedFile,companions?:ReadonlyMap<string,OpenedFile>):T{
 let scratch:ReturnType<typeof openInspectScratch>|undefined,facts:ReturnType<typeof openCommonInspectHistoryFacts>|undefined;
 let inputs:ReturnType<typeof captureInspectMemoryInputs>|undefined,ordinary:ExperimentalOrdinaryMemoryReport|undefined;
 const result=withVerificationCleanup(()=>{
  scratch=openInspectScratch();facts=openCommonInspectHistoryFacts(historyPath,{...options,workParent:scratch.path},parent,history,true,companions);
  const value=operation(facts);
  if(facts.memoryMode==='FORMAT2')inputs=captureInspectMemoryInputs(facts);
  else {const r=facts.memory();ordinary=Object.freeze({version:r.version,mode:'ORDINARY',events:r.events,admissions:r.admissions,historyBytes:r.historyBytes,maxRss:r.maxRss});}
  return value;
 },[()=>{const owned=facts;facts=undefined;owned?.close();},()=>{const owned=scratch;scratch=undefined;owned?.close();}]);
 if(typeof result==='object'&&result!==null){if(inputs)completedReplayInputs.set(result,inputs);if(ordinary)ordinaryReports.set(result,assembleExperimentalOrdinaryCommandMemory(ordinary));}
 return result;
}
