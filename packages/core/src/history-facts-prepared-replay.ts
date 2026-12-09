/** Private acquisition bridge. Always replays the held descriptor; accepts no completion token.
 * Inputs come only from Core or Gateway's captured companion acquisition. Not an adapter export. */
import {openCombinedReplaySession} from './combined-replay-session.ts';
import {HELD_EVENT_SOURCE,type CombinedReplayOptions} from './replay-held-combined-owner.ts';
import {judgeInspectReplay,parseInspectPin} from './store.ts';
import type {AnchorTarget,InspectAnchorBacking} from './anchor.ts';
import {EngineError} from './errors.ts';
import type {ContentHash} from './types.ts';
import {throwWithCleanup} from './mem-internal/cleanup-error.ts';
export function openPreparedFactsReplay(fd:number,options:CombinedReplayOptions,companions:Readonly<{
 label:string;historyId?:ContentHash;pin:ReturnType<typeof parseInspectPin>;pinFailure:EngineError|undefined;
 logs:readonly AnchorTarget[]|(()=>readonly AnchorTarget[]);migrationText:()=>string|undefined;backing:()=>InspectAnchorBacking;
}>){
 // MEM-01 3C (C2): the facts owners are the held event backing's eligible route (read-only, the descriptor held for the
 // owner's life), on a stage-3A ledger only (the three commands' ledger, and since MR-145 the library facts owners' default
 // ledger); every other opener of a combined session keeps the spool.
 const replay=openCombinedReplaySession(fd,{...options,[HELD_EVENT_SOURCE]:true});
 if(replay.kind!=='FORMAT2')return replay;
 try{
  const observed=replay.session.eventMetadata(0).recordHash;
  if(companions.historyId!==undefined&&observed!==companions.historyId)throw new EngineError('HISTORY_IDENTITY_MISMATCH','the configured history id does not match',{expected:companions.historyId,observed});
  const backing=companions.backing(),migration=companions.migrationText();
  const judge=()=>replay.session.withRead(state=>judgeInspectReplay(companions.label,state as never,
   position=>replay.session.eventMetadata(position).recordHash as ContentHash,
   companions.pin,companions.pinFailure,companions.logs,migration,backing));
  const judgement=options.memoryLedger?options.memoryLedger.withScratch(migration??'',[],judge,'buffers'):judge();
  return Object.freeze({kind:'FORMAT2' as const,session:replay.session,judgement});
 }catch(error){const cleanup:unknown[]=[];try{replay.session.close();}catch(e){cleanup.push(e);}return throwWithCleanup(error,cleanup,'FACTS_JUDGEMENT_AND_CLOSE_FAILED');}
}
