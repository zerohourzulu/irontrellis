/** Shared counts-only report assembly. Does not certify allocation coverage or qualification. */
import {captureData} from './input.ts';
import {EngineError} from './errors.ts';
const ordinary = ['events','admissions','historyBytes'] as const;
const bounded = [...ordinary,'stateRecords','migratedPrefixEvents','indexEntries','plannedPositions','largestBody',
 'tables','bodiesInMemory','buffers','staging','commandTables','eventCacheLineBytes','hydratedBodyBytes','pinnedBodyBytesPeak',
 'residentPopulationBodyBytes','commandListEntries','workFileLiveBytes','workFileAppendedBytes','workFileLength','workFileCompactions'] as const;
export type CommandMemoryReport=Readonly<{version:'irontrellis-memory/1';mode:'ORDINARY'|'BOUNDED';events:number;admissions:number;historyBytes:number;maxRss:number}&Partial<Record<typeof bounded[number]|'deterministicBound',number>>>;
const unsupported = ():never => {throw new EngineError('READ_UNAVAILABLE','PROJECTION_UNSUPPORTED',{reason:'PROJECTION_UNSUPPORTED',field:'memory'});};
const safe = (n:unknown):number => typeof n==='number' && Number.isSafeInteger(n) && n>=0 && !Object.is(n,-0) ? n : unsupported();
const add = (a:number,b:number) => safe(a+b);
const mul = (a:number,b:number) => safe(a*b);
export function finishCommandMemoryReport(command:'verify'|'inspect'|'snapshot',mode:'ORDINARY'|'BOUNDED',input:unknown,
 readMaxRssKiB:()=>number=()=>process.resourceUsage().maxRSS):CommandMemoryReport {
 if(!['verify','inspect','snapshot'].includes(command)||!['ORDINARY','BOUNDED'].includes(mode))return unsupported();
 let captured:unknown;
 try{captured=captureData(input,4096,64,2);}catch{return unsupported();}
 if(captured===null||typeof captured!=='object'||Array.isArray(captured))return unsupported();
 const row=captured as Record<string,unknown>, keys=mode==='BOUNDED'?bounded:ordinary;
 if(Object.keys(row).length!==keys.length||keys.some(k=>!Object.hasOwn(row,k)))return unsupported();
 const values:Record<string,number>={};for(const key of keys)values[key]=safe(row[key]);
 if(mode==='BOUNDED'){
  const n=values.events!,r=values.stateRecords!,m=values.migratedPrefixEvents!;
  if(r<n||m>n||values.workFileLiveBytes!>values.workFileLength!||values.workFileLength!>values.workFileAppendedBytes!)return unsupported();
  let d=98*1024*1024;
  for(const [factor,count] of [[140,n],[32,m],[176,r-n],[32,values.indexEntries!],[88,values.plannedPositions!],[3,values.largestBody!]])d=add(d,mul(factor!,count!));
  if(command==='inspect')d=add(d,2*1024*1024);
  if(command==='snapshot')d=add(d,mul(96,values.admissions!));
  values.deterministicBound=d;
 }
 // Last observation before construction; process peak only, never parent's wait4.
 let maxRss:number;try{maxRss=mul(safe(readMaxRssKiB()),1024);}catch{return unsupported();}
 try{return captureData({version:'irontrellis-memory/1',mode,...values,maxRss},4096,64,2) as CommandMemoryReport;}catch{return unsupported();}
}
