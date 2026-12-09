import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
import {dedicatedBuffer} from './staging-buffer.ts';
/** Own the configured process policy only. History and companion descriptors remain caller-owned. */
import {openSync,closeSync,fstatSync,statSync,readSync,constants} from 'node:fs';
import {EngineError} from './errors.ts';
import {inspectMinimumPolicyPath,inspectMinimumPolicyMetadata,parseInspectMinimumPolicy,inspectMinimumPolicyReadFailure} from './witness-state.ts';
const fields=['dev','ino','size','mode','uid','gid','nlink','mtimeNs','ctimeNs']as const;
const changed=()=>{throw new EngineError('HISTORY_CONFLICT','minimum witness policy changed during facts lifetime',{reason:'COMPANION_CHANGED_DURING_RUN'});};
export function openFactsMinimumPolicy(ledger?:OwnerMemoryLedger){
 const path=inspectMinimumPolicyPath();let fd:number|undefined,closed=false;
 try{
  if(path===undefined)return Object.freeze({descriptor:undefined,document:undefined,guard(){if(closed)throw new EngineError('READ_UNAVAILABLE','FACTS_CLOSED',{reason:'FACTS_CLOSED'});if(inspectMinimumPolicyPath()!==path)changed();},close(){closed=true;}});
  fd=openSync(path,constants.O_RDONLY|(constants.O_NONBLOCK??0));const descriptor=fd;
  const before=fstatSync(fd,{bigint:true});inspectMinimumPolicyMetadata(path,before);
  const guard=()=>{if(closed)throw new EngineError('READ_UNAVAILABLE','FACTS_CLOSED',{reason:'FACTS_CLOSED'});if(inspectMinimumPolicyPath()!==path)changed();const held=fstatSync(descriptor,{bigint:true}),named=statSync(path,{bigint:true});if(!fields.every(k=>before[k]===held[k]&&before[k]===named[k]))changed();};
  const bytes=dedicatedBuffer(Number(before.size)),endByte=dedicatedBuffer(1);
  const readDocument=()=>{let at=0;while(at<bytes.length){const n=readSync(fd!,bytes,at,bytes.length-at,at);if(n<=0)changed();at+=n;}
   if(readSync(fd!,endByte,0,1,at)!==0)changed();guard();
   const text=bytes.toString('utf8');const parse=()=>parseInspectMinimumPolicy(text,path);
   const document=ledger?ledger.withScratch(text,[bytes,endByte],parse,'buffers'):parse();guard();return document;};
  const document=ledger?ledger.withScratch('',[bytes,endByte],readDocument,'buffers'):readDocument();
  return Object.freeze({descriptor:Object.freeze({fd:descriptor,path}),document,guard,close(){if(closed)return;closed=true;closeSync(descriptor);}});
 }catch(error){if(fd!==undefined)try{closeSync(fd);}catch(cleanup){throw new AggregateError([error,cleanup],'POLICY_AND_CLOSE_FAILED');}if(error instanceof EngineError)throw error;if(path!==undefined)return inspectMinimumPolicyReadFailure(path,error);throw error;}
}
