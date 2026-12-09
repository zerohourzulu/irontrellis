/** Captured constructor binding only; naming a storage id is not storage publication or issuer authorization. */
import{types}from 'node:util';
import {identifier,contentHash,IronTrellisError} from "@ramex-labs/irontrellis/internal-memory/gateway";
import type{ContentHash} from "@ramex-labs/irontrellis/internal-memory/gateway";
export type HistoryFactsStorageBinding=Readonly<{slot:string;id?:ContentHash|undefined}>;
export type CapturedHistoryStorageBinding=Readonly<{slot:string;id:ContentHash|undefined}>;
const invalid=():never=>{throw new IronTrellisError('INVALID_INPUT');};
/** Private engineering options may contain trusted I/O hooks; only this data member is captured here, before I/O. */
export function captureOfflineStorageBindingOption(options:unknown):CapturedHistoryStorageBinding|undefined{
 if(options===null||typeof options!=='object'||types.isProxy(options)||Array.isArray(options))return invalid();
 const proto=Object.getPrototypeOf(options);if(proto!==Object.prototype&&proto!==null)return invalid();
 const option=Object.getOwnPropertyDescriptor(options,'storageBinding');
 if(option===undefined)return undefined;
 if(!Object.hasOwn(option,'value')||option.enumerable!==true)return invalid();
 const input:unknown=option.value;if(input===undefined)return undefined;
 if(input===null||typeof input!=='object'||types.isProxy(input)||Array.isArray(input))return invalid();
 const inputProto=Object.getPrototypeOf(input);if(inputProto!==Object.prototype&&inputProto!==null)return invalid();
 const keys=Reflect.ownKeys(input);if(keys.some(k=>k!=='slot'&&k!=='id'))return invalid();
 const slot=Object.getOwnPropertyDescriptor(input,'slot'),id=Object.getOwnPropertyDescriptor(input,'id');
 if(slot===undefined||!Object.hasOwn(slot,'value')||slot.enumerable!==true)return invalid();
 if(id!==undefined&&(!Object.hasOwn(id,'value')||id.enumerable!==true))return invalid();
 return Object.freeze(Object.assign(Object.create(null),{slot:identifier(slot.value),id:id===undefined||id.value===undefined?undefined:contentHash(id.value)}))as CapturedHistoryStorageBinding;
}
