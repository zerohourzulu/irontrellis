/** Receipt-created replay owners only, never caller/custom replay State admission. */
import {replay as defaultReplay} from "./replay.ts";
import {entityRuntime} from "./entity-runtime.ts";
import type {ReplayFn} from "./admission.ts";
import type {ReplayState} from "./types.ts";
import {throwWithCleanup} from "./mem-internal/cleanup-error.ts";
/** Exact pinned default factory creates fresh State. Custom callbacks, including wrappers around it, stay borrowed. */
export function receiptReplayScope(factory:ReplayFn,borrowed:readonly ReplayState[]=[]){
 const owned=new Set<NonNullable<ReturnType<typeof entityRuntime>>>();let closed=false;
 const replay:ReplayFn=events=>{if(closed)throw Error("RECEIPT_REPLAY_SCOPE_CLOSED");const result=factory(events);if(factory===defaultReplay&&result.status==="ACCEPTED"&&!borrowed.includes(result.state)){const runtime=entityRuntime(result.state);if(runtime!==undefined)owned.add(runtime);}return result;};
 const finish=(failed:boolean,primary:unknown)=>{closed=true;const errors:unknown[]=[];for(const runtime of [...owned].reverse()){owned.delete(runtime);if(!runtime.closed)try{runtime.close();}catch(error){errors.push(error);}}
  if(failed)throwWithCleanup(primary,errors,"RECEIPT_REPLAY_AND_CLOSE_FAILED");if(errors.length)throwWithCleanup(errors[0],errors.slice(1),"RECEIPT_REPLAY_CLOSE_FAILED");};
 return Object.freeze({replay,
  run<T>(operation:(replay:ReplayFn)=>T):T{let failed=false,primary:unknown,value:T|undefined;try{value=operation(replay);}catch(error){failed=true;primary=error;}finish(failed,primary);return value as T;},
  async runAsync<T>(operation:(replay:ReplayFn)=>PromiseLike<T>|T):Promise<T>{let failed=false,primary:unknown,value:T|undefined;try{value=await operation(replay);}catch(error){failed=true;primary=error;}finish(failed,primary);return value as T;},
 });
}
