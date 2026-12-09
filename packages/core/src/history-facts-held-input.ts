/** Private capture for the descriptor-based HistoryFacts factory. No I/O and no public export yet. */
import {types} from 'node:util';
import {dedicatedArray} from './staging-buffer.ts';
import {EngineError} from './errors.ts';
import {isIdentifier} from './canonical.ts';
import type {ContentHash} from './types.ts';

export type CapturedHistoryFactsInput = Readonly<{
 history: Readonly<{fd:number;size:number}>;
 companions: Readonly<{
  pin?:Readonly<{bytes:Uint8Array;label:string}>;
  anchors?:Readonly<{fd:number;size:number;label:string}>;
  witness?:Readonly<{bytes:Uint8Array;label:string}>;
  migrated?:Readonly<{bytes:Uint8Array;label:string}>;
 }>;
 witness:'OFFLINE'|false;
 historyId?:ContentHash;
 storageBinding?:Readonly<{slot:string;id?:ContentHash}>;
}>;
const invalid=():never=>{throw new EngineError('INVALID_INPUT','invalid held history facts input');};
const typedArrayPrototype=Object.getPrototypeOf(Uint8Array.prototype);
const lengthGetter=Object.getOwnPropertyDescriptor(typedArrayPrototype,'length')!.get!;
const bufferGetter=Object.getOwnPropertyDescriptor(typedArrayPrototype,'buffer')!.get!;
const copyBytes=Uint8Array.prototype.set;
function ownBag(value:unknown,allowed:readonly string[],required:readonly string[]):Record<string,unknown>{
 if(value===null||typeof value!=='object'||types.isProxy(value))return invalid();
 const proto=Object.getPrototypeOf(value);if(proto!==Object.prototype&&proto!==null)return invalid();
 const out:Record<string,unknown>=Object.create(null);
 for(const key of Reflect.ownKeys(value)){
  if(typeof key!=='string'||!allowed.includes(key))return invalid();
  const d=Object.getOwnPropertyDescriptor(value,key)!;
  if(!Object.hasOwn(d,'value')||d.enumerable!==true)return invalid();
  Object.defineProperty(out,key,{value:d.value,enumerable:true});
 }
 for(const key of required)if(!Object.hasOwn(out,key))return invalid();
 return out;
}
function integer(value:unknown):number{
 if(typeof value!=='number'||!Number.isSafeInteger(value)||value<0||Object.is(value,-0))return invalid();return value;
}
function label(value:unknown):string{if(typeof value!=='string')return invalid();return value;}
function held(value:unknown,withLabel:boolean,cap=Number.MAX_SAFE_INTEGER){
 const d=ownBag(value,withLabel?['fd','size','label']:['fd','size'],withLabel?['fd','size','label']:['fd','size']);
 const fd=integer(d.fd),size=integer(d.size);if(fd>2147483647||size>cap)return invalid();
 return Object.freeze({fd,size,...(withLabel?{label:label(d.label)}:{})});
}
function bytes(value:unknown,cap:number):Readonly<{bytes:Uint8Array;label:string}>{
 const d=ownBag(value,['bytes','label'],['bytes','label']);const source=d.bytes;
 if(types.isProxy(source)||!types.isUint8Array(source))return invalid();
 const buffer=Reflect.apply(bufferGetter,source,[]);if(types.isSharedArrayBuffer(buffer))return invalid();
 const length=Reflect.apply(lengthGetter,source,[])as number;if(length>cap)return invalid();
 const copy=dedicatedArray(Uint8Array,length);
 try{Reflect.apply(copyBytes,copy,[source]);}catch{return invalid();}
 return Object.freeze({bytes:copy,label:label(d.label)});
}
/** Copies supplied bytes; scalar descriptors remain borrowed. Never opens or closes any descriptor. */
export function captureHistoryFactsHeldInput(value:unknown):CapturedHistoryFactsInput{
 const d=ownBag(value,['history','companions','witness','historyId','storageBinding'],['history','companions','witness']);
 if(d.witness!=='OFFLINE'&&d.witness!==false)return invalid();
 const history=held(d.history,false);
 const c=ownBag(d.companions,['pin','anchors','witness','migrated'],[]);
 const companions:Record<string,unknown>=Object.create(null);
 for(const name of ['pin','witness','migrated']as const)if(Object.hasOwn(c,name))
  Object.defineProperty(companions,name,{value:bytes(c[name],name==='witness'?1048576:131072),enumerable:true});
 if(Object.hasOwn(c,'anchors'))Object.defineProperty(companions,'anchors',{value:held(c.anchors,true,67108864),enumerable:true});
 let historyId:ContentHash|undefined;
 if(Object.hasOwn(d,'historyId')){if(typeof d.historyId!=='string'||!/^0x[0-9a-f]{64}$/.test(d.historyId))return invalid();historyId=d.historyId as ContentHash;}
 let storageBinding:Readonly<{slot:string;id?:ContentHash}>|undefined;
 if(Object.hasOwn(d,'storageBinding')){
  const b=ownBag(d.storageBinding,['slot','id'],['slot']);if(!isIdentifier(b.slot))return invalid();
  if(Object.hasOwn(b,'id')&&(typeof b.id!=='string'||!/^0x[0-9a-f]{64}$/.test(b.id)))return invalid();
  storageBinding=Object.freeze({slot:b.slot as string,...(Object.hasOwn(b,'id')?{id:b.id as ContentHash}:{})});
 }
 return Object.freeze({history,companions:Object.freeze(companions),witness:d.witness,
  ...(historyId===undefined?{}:{historyId}),...(storageBinding===undefined?{}:{storageBinding})})as CapturedHistoryFactsInput;
}
