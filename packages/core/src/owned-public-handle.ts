/** Exclusive unpooled API ownership, not State/Facts or Store admission. */
import {sharedLifecycle} from "./shared-lifecycle.ts";
import {IronTrellisError} from "./input.ts";
import {entityRuntime} from "./entity-runtime.ts";
import type {ReplayState} from "./types.ts";
import type {HistoryStore} from "./store.ts";
import {throwWithCleanup} from "./mem-internal/cleanup-error.ts";
type Runtime=NonNullable<ReturnType<typeof entityRuntime>>;
type Resource=Pick<HistoryStore,"flush"|"close">&Partial<Pick<HistoryStore,"state">>;
type Captured={runtimes:Set<Runtime>;current:Runtime|undefined};
const exclusive=new WeakMap<object,Captured>();
/** Only owner.currentState on a newly owned private Store calls this; pooled/shared/raw Store borrows are untouched. */
export function captureOwnedHandleState(store:object,state:ReplayState):void{
 const group=exclusive.get(store);if(group===undefined)return;const runtime=entityRuntime(state);group.current=runtime;if(runtime!==undefined)group.runtimes.add(runtime);
}
function releaseCaptured(store:object,all:boolean):unknown[]{
 const group=exclusive.get(store),errors:unknown[]=[];if(group===undefined)return errors;
 for(const runtime of group.runtimes)if(all||runtime!==group.current){group.runtimes.delete(runtime);if(!runtime.closed)try{runtime.close();}catch(error){errors.push(error);}}
 if(all){group.current=undefined;exclusive.delete(store);}return errors;
}
export function closeFailedOwnedConstruction(store:Pick<Resource,"close">,primary:unknown):never{
 const errors:unknown[]=[];try{store.close();}catch(error){errors.push(error);}errors.push(...releaseCaptured(store,true));throwWithCleanup(primary,errors,"PUBLIC_HANDLE_CONSTRUCTION_AND_CLOSE_FAILED");
}
export function ownedPublicHandle(store:Resource){
 if(exclusive.has(store))throw Error("OWNED_STORE_ALREADY_BOUND");exclusive.set(store,{runtimes:new Set(),current:undefined});
 const pending=new Set<Promise<unknown>>(),deferred:unknown[]=[];let active=0;
 const lifecycle=sharedLifecycle(async()=>{
  const errors:unknown[]=[...deferred];deferred.length=0;
  while(pending.size>0)for(const result of await Promise.allSettled([...pending]))if(result.status==="rejected")errors.push(result.reason);
  errors.push(...deferred);deferred.length=0;
  try{await store.flush();}catch(error){errors.push(error);}
  // Capture the final private image after flush; this adds no externally retained State or cursor.
  try{if(store.state!==undefined)captureOwnedHandleState(store,store.state());}catch(error){errors.push(error);}
  try{store.close();}catch(error){errors.push(error);}errors.push(...releaseCaptured(store,true));
  if(errors.length>0)throwWithCleanup(errors[0],errors.slice(1),"PUBLIC_HANDLE_DRAIN_AND_CLOSE_FAILED");
 },()=>new IronTrellisError("READ_UNAVAILABLE"));
 const quiet=()=>active===0&&pending.size===0?releaseCaptured(store,false):[];
 const backgroundQuiet=()=>{const errors=quiet();if(errors.length){deferred.push(...errors);void lifecycle.close().catch(()=>{});}};
 const ownPending=<T>(attempt:Promise<T>):Promise<T>=>{pending.add(attempt);void attempt.then(()=>{pending.delete(attempt);backgroundQuiet();},()=>{pending.delete(attempt);backgroundQuiet();});return attempt;};
 const finish=(failed:boolean,primary:unknown)=>{active--;const errors=quiet();if(errors.length){deferred.push(...errors);void lifecycle.close().catch(()=>{});if(failed)throwWithCleanup(primary,errors,"PUBLIC_OPERATION_AND_RETIRED_CLOSE_FAILED");throwWithCleanup(errors[0],errors.slice(1),"PUBLIC_RETIRED_CLOSE_FAILED");}if(failed)throw primary;};
 return Object.freeze({ownPending,close:lifecycle.close,
  bind<T extends object>(handle:T,sync:readonly (keyof T)[]):T&Readonly<{close():Promise<void>}>{
   const result:Record<string,unknown>={};for(const key of Object.keys(handle)){
    const method=(handle as Record<string,unknown>)[key];
    if(typeof method!=="function"){if(key!=="profile"||typeof method!=="string")throw Error("OWNED_HANDLE_VALUE_UNSUPPORTED");result[key]=method;continue;}
    result[key]=sync.includes(key as keyof T)?(...args:unknown[])=>lifecycle.runSync(()=>{active++;let failed=false,primary:unknown,value:unknown;try{value=Reflect.apply(method,handle,args);}catch(error){failed=true;primary=error;}finish(failed,primary);return value;}):(...args:unknown[])=>lifecycle.run(async()=>{active++;let failed=false,primary:unknown,value:unknown;try{value=await Reflect.apply(method,handle,args);}catch(error){failed=true;primary=error;}finish(failed,primary);return value;});
   }result.close=lifecycle.close;return Object.freeze(result) as T&Readonly<{close():Promise<void>}>;
  },
 });
}
