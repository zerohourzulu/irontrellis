export {finishCommandMemoryReport} from "@ramex-labs/irontrellis/internal-memory/gateway";
/** Internal report assembly. Caller captures counters before cleanup and calls this
 * only after facts close. This module does not certify measurement coverage. */
import {captureData} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {EngineError} from "@ramex-labs/irontrellis/internal-memory/gateway";
const ordinary = ['events','admissions','historyBytes'] as const;
const bounded = [...ordinary,'stateRecords','migratedPrefixEvents','indexEntries','plannedPositions','largestBody',
 'tables','bodiesInMemory','buffers','staging','commandTables','eventCacheLineBytes','hydratedBodyBytes','pinnedBodyBytesPeak',
 'residentPopulationBodyBytes','commandListEntries','workFileLiveBytes','workFileAppendedBytes','workFileLength','workFileCompactions'] as const;
const unsupported = ():never => {throw new EngineError('READ_UNAVAILABLE','PROJECTION_UNSUPPORTED',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});};
const safe = (n:unknown):number => typeof n==='number' && Number.isSafeInteger(n) && n>=0 && !Object.is(n,-0) ? n : unsupported();
const add = (a:number,b:number) => safe(a+b);
const mul = (a:number,b:number) => safe(a*b);
const completedRss=new WeakMap<object,number>();
/** Internal caller invokes only after its mandatory cleanup has returned successfully. */
export function rememberCompletedCommandRss(result:object):void{
 let bytes:number;try{bytes=mul(safe(process.resourceUsage().maxRSS),1024);}catch{return unsupported();}
 completedRss.set(result,bytes);
}
export function captureCompletedCommandRss(result:unknown):number{
 if(typeof result!=='object'||result===null)return unsupported();
 const bytes=completedRss.get(result);return bytes===undefined?unsupported():bytes;
}
