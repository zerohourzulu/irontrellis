/** Private integration view, never a public memory/1 qualification claim. */
import {captureSnapshotReplayInputs} from './operations.ts';
import {captureInspectCommandReplayInputs,captureInspectCommandListEntries} from './operations.facts.ts';
import {captureVerifiedReplayInputs} from './snapshot-verification-owner.ts';
import {captureCommandBufferInputs} from './command-buffer-accounting.ts';
import {captureCompletedCommandRss,finishCommandMemoryReport} from './command-memory-report.ts';
import {GatewayError} from './data.ts';
import {oldGenerationGrowth,youngGenerationBound} from './young-generation.ts';
export function captureCommandMemoryCoverage(command:'snapshot'|'verify'|'inspect',result:unknown){
 const fail=():never=>{throw new GatewayError('READ_UNAVAILABLE',false,'command memory coverage unavailable');};
 if(!['snapshot','verify','inspect'].includes(command))return fail();
 const replay=command==='snapshot'?captureSnapshotReplayInputs(result):command==='verify'?captureVerifiedReplayInputs(result):captureInspectCommandReplayInputs(result);
 const scope=captureCommandBufferInputs(result),rss=captureCompletedCommandRss(result);
 if(scope.coreOwners!==1)return fail();
 const values:Record<string,number>={...replay.values};
 for(const name of ['tables','bodiesInMemory','buffers','staging','commandTables'] as const)values[name]=scope.classifiedPeaks[name];
 const missing:string[]=[];
 if(command==='inspect')values.commandListEntries=captureInspectCommandListEntries(result);
 // The verify replay and scope lookups above authenticated the result from either manifest reader.
 else if(command==='verify')values.commandListEntries=(result as {readonly files:number}).files;
 else if(scope.listedPaths!==undefined)values.commandListEntries=scope.listedPaths;
 else return fail();
 for(const value of Object.values(values))if(!Number.isSafeInteger(value)||value<0||Object.is(value,-0))return fail();
 if(!Number.isSafeInteger(rss)||rss<0||rss%1024!==0)return fail();
 const preview=missing.length===0?finishCommandMemoryReport(command,'BOUNDED',values,()=>rss/1024):undefined;
 return Object.freeze({complete:false as const,publicationEligible:false as const,command,
  values:Object.freeze({...values,maxRss:rss}),missing:Object.freeze(missing),
  unclassifiedBytes:scope.classifiedPeaks.unclassified,
  youngGenerationBound:youngGenerationBound(),
  oldGenerationGrowth:oldGenerationGrowth(),
  coverageOutstanding:Object.freeze(['Registered allocation coverage is not yet complete','Command collection coverage is not yet qualified','Same-head MEM acceptance has not run']),
  ...(preview===undefined?{}:{preview})});
}
