import {types} from 'node:util';
/** Byte count of the private ledger's JSON representation, without a whole-output string.
 * Traversal holds the ancestor set and native property-key lists, not encoded bodies.
 */
const add=(a:number,b:number)=>{const n=a+b;if(!Number.isSafeInteger(n)||n<0)throw Error('OWNER_LEDGER_COUNT');return n;};
export function quotedUtf8Bytes(text:string):number{
 let bytes=2;for(let i=0;i<text.length;i++){const c=text.charCodeAt(i);
  if(c===34||c===92||(c===8||c===9||c===10||c===12||c===13))bytes=add(bytes,2);
  else if(c<32)bytes=add(bytes,6);
  else if(c<128)bytes=add(bytes,1);
  else if(c<2048)bytes=add(bytes,2);
  else if(c>=0xd800&&c<=0xdbff){const next=text.charCodeAt(i+1);if(next>=0xdc00&&next<=0xdfff){bytes=add(bytes,4);i++;}else bytes=add(bytes,6);}
  else bytes=add(bytes,c>=0xdc00&&c<=0xdfff?6:3);
 }return bytes;
}
export function representationByteCount(input:unknown):number|undefined{
 const ancestors=new Set<object>();
 const visit=(value:unknown,key:string):number|undefined=>{
  if((value!==null&&(typeof value==='object'||typeof value==='function'))||typeof value==='bigint'){
   const method=(value as {toJSON?:unknown}).toJSON;if(typeof method==='function')value=method.call(value,key);
  }
  if(types.isBigIntObject(value))throw new TypeError('Do not know how to serialize a BigInt');
  if(typeof value==='bigint')return add(3+quotedUtf8Bytes('$continuity.bigint'),quotedUtf8Bytes(value.toString()));
  if(value===null)return 4;
  if(value instanceof Number)value=Number(value);else if(value instanceof String)value=String(value);else if(value instanceof Boolean)value=Boolean.prototype.valueOf.call(value);
  if(typeof value==='string')return quotedUtf8Bytes(value);
  if(typeof value==='number')return JSON.stringify(value).length;
  if(typeof value==='boolean')return value?4:5;
  if(typeof value!=='object'||value===null)return undefined;
  if(ancestors.has(value))throw new TypeError('Converting circular structure to JSON');ancestors.add(value);
  try{
   let bytes=2,count=0;
   if(Array.isArray(value)){const length=value.length;for(let i=0;i<length;i++){const n=visit(value[i],String(i))??4;bytes=add(bytes,n+(count++?1:0));}}
   else for(const name of Object.keys(value)){const n=visit((value as Record<string,unknown>)[name],name);if(n!==undefined){bytes=add(bytes,quotedUtf8Bytes(name)+1+n+(count++?1:0));}}
   return bytes;
  }finally{ancestors.delete(value);}
 };
 return visit(input,'');
}
