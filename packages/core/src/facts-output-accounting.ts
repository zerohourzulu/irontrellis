/** Counts detached own-data output without retaining it or invoking serialization hooks. */
import {types} from 'node:util';
import {quotedUtf8Bytes} from './representation-byte-count.ts';
import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';
export function observeFactsOutput<T>(ledger:OwnerMemoryLedger|undefined,value:T,records:number):T{
 if(ledger===undefined)return value;
 const ancestors=new Set<object>();let nodes=0;
 const fail=():never=>{throw Error('FACTS_OUTPUT_ACCOUNTING_INVALID');};
 const add=(a:number,b:number)=>{const n=a+b;if(!Number.isSafeInteger(n)||n<0)return fail();return n;};
 const size=(v:unknown,depth:number):number=>{
  if(++nodes>524288||depth>32)return fail();
  if(v===null)return 4;if(typeof v==='string')return quotedUtf8Bytes(v);
  if(typeof v==='boolean')return v?4:5;
  if(typeof v==='number'){if(!Number.isFinite(v))return fail();return JSON.stringify(v).length;}
  if(typeof v!=='object'||types.isProxy(v)||ancestors.has(v))return fail();
  const array=Array.isArray(v),proto=Object.getPrototypeOf(v);
  if(array?proto!==Array.prototype:proto!==Object.prototype&&proto!==null)return fail();
  ancestors.add(v);
  try{
   const descriptors=Object.getOwnPropertyDescriptors(v);let bytes=2,count=0;
   if(array){
    const length=descriptors.length;if(length===undefined||!Object.hasOwn(length,'value')||!Number.isSafeInteger(length.value)||length.value<0||length.value>524288)return fail();
    if(Reflect.ownKeys(descriptors).length!==length.value+1)return fail();
    for(let i=0;i<length.value;i++){const d=descriptors[String(i)];if(d===undefined||!Object.hasOwn(d,'value')||!d.enumerable)return fail();bytes=add(bytes,size(d.value,depth+1)+(count++?1:0));}
   }else{
    for(const key of Reflect.ownKeys(descriptors)){if(typeof key!=='string')return fail();const d=descriptors[key]!;if(!Object.hasOwn(d,'value')||!d.enumerable)return fail();bytes=add(bytes,quotedUtf8Bytes(key)+1+size(d.value,depth+1)+(count++?1:0));}
   }
   return bytes;
  }finally{ancestors.delete(v);}
 };
 ledger.observeHistoricalOutput(records,size(value,0));ledger.sample();return value;
}
