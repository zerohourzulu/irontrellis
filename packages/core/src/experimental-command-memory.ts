/** PRIVATE ordinary command experiment. Not public HistoryFacts.memory() or
 * a resolution of the frozen pre-close/late-sample contract ambiguity. */
import{EngineError}from'./errors.ts';
import{record,captureData}from'./input.ts';
export type ExperimentalOrdinaryMemoryReport=Readonly<{version:'irontrellis-memory/1';mode:'ORDINARY';events:number;admissions:number;historyBytes:number;maxRss:number}>;
export const experimentalMemoryUnavailable=()=>new EngineError('READ_UNAVAILABLE','experimental ordinary command memory unavailable',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
function nonnegative(n:unknown):n is number{return typeof n==='number'&&Number.isSafeInteger(n)&&n>=0&&!Object.is(n,-0);}
// The global process, not an import of node:process: importing that module reads process.stdin, which switches a
// piped standard input to non-blocking mode for every later synchronous read in the host process.
function sample():number{
 const d=Object.getOwnPropertyDescriptor(process.resourceUsage(),'maxRSS');
 if(d===undefined||!Object.hasOwn(d,'value')||!nonnegative(d.value))throw experimentalMemoryUnavailable();
 const bytes=d.value*1024;if(!Number.isSafeInteger(bytes))throw experimentalMemoryUnavailable();return bytes;
}
function counts(input:unknown):Readonly<{events:number;admissions:number;historyBytes:number}>{
 let r:Record<string,unknown>;try{r=record(input,['events','admissions','historyBytes']);}catch{throw experimentalMemoryUnavailable();}
 if(!nonnegative(r.events)||!nonnegative(r.admissions)||!nonnegative(r.historyBytes))throw experimentalMemoryUnavailable();
 return Object.freeze({events:r.events,admissions:r.admissions,historyBytes:r.historyBytes});
}
/** Scalar data only; the Store's private factory binding supplies its actual pass counts. */
export function takeExperimentalOrdinaryReport(input:unknown):ExperimentalOrdinaryMemoryReport{
 const values=counts(input),maxRss=sample();
 return captureData({version:'irontrellis-memory/1',mode:'ORDINARY',...values,maxRss},4096,64,2)as ExperimentalOrdinaryMemoryReport;
}
export function assembleExperimentalOrdinaryCommandMemory(input:unknown):ExperimentalOrdinaryMemoryReport{
 let r:Record<string,unknown>;try{r=record(input,['version','mode','events','admissions','historyBytes','maxRss']);}catch{throw experimentalMemoryUnavailable();}
 if(r.version!=='irontrellis-memory/1'||r.mode!=='ORDINARY'||!nonnegative(r.maxRss))throw experimentalMemoryUnavailable();
 const values=counts({events:r.events,admissions:r.admissions,historyBytes:r.historyBytes});
 const maxRss=sample(); // after command-owned cleanup, immediately before final assembly
 return captureData({version:'irontrellis-memory/1',mode:'ORDINARY',...values,maxRss},4096,64,2)as ExperimentalOrdinaryMemoryReport;
}
