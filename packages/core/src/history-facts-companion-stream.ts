import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
/** Internal synchronous borrowed-descriptor reader. Consumer is Core code, not public input. */
import {fstatSync,readSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {EngineError} from './errors.ts';
import {dedicatedBuffer} from './staging-buffer.ts';
const fields=['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs']as const;
export function streamBorrowedCompanion(file:Readonly<{fd:number;size:number}>,consume:(chunk:Buffer)=>void,chunkBytes=8192,memoryLedger?:OwnerMemoryLedger,source?:'anchors'):Readonly<{bytes:number;sha256:string}>{
 if(!Number.isSafeInteger(file.fd)||file.fd<0||!Number.isSafeInteger(file.size)||file.size<0||file.size>67108864||!Number.isSafeInteger(chunkBytes)||chunkBytes<1||chunkBytes>1048576)throw new EngineError('INVALID_INPUT');
 const changed=()=>new EngineError('HISTORY_CONFLICT','history companion changed during run',{reason:'COMPANION_CHANGED_DURING_RUN',...(source===undefined?{}:{source})});
 const before=fstatSync(file.fd,{bigint:true});
 if(!before.isFile()||before.size!==BigInt(file.size))throw changed();
 const buffer=dedicatedBuffer(chunkBytes),hash=createHash('sha256');let offset=0;
 const read=()=>{
 while(offset<file.size){
  const n=readSync(file.fd,buffer,0,Math.min(chunkBytes,file.size-offset),offset);
  if(n<=0)throw changed();const chunk=buffer.subarray(0,n);hash.update(chunk);consume(chunk);offset+=n;
 }
 if(readSync(file.fd,buffer,0,1,offset)!==0)throw changed();
 const after=fstatSync(file.fd,{bigint:true});if(!fields.every(k=>before[k]===after[k]))throw changed();
 return Object.freeze({bytes:offset,sha256:hash.digest('hex')});
 };return memoryLedger?memoryLedger.withScratch('',[buffer],read,'buffers'):read();
}
