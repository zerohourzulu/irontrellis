/** Private live-store ownership only. Not State/Facts authentication or a public release/permission flag. */
import {entityRuntime} from "./entity-runtime.ts";
import type {MutableReplayState} from "./state.ts";
type Runtime=NonNullable<ReturnType<typeof entityRuntime>>;
type Entry={runtime:Runtime;borrowed:boolean;readers:number;retired:boolean;closeAttempted:boolean};
const noop=()=>{};
export class StoreRuntimeOwnership {
  readonly #entries=new WeakMap<MutableReplayState,Entry>();
  own(state:MutableReplayState|undefined,borrowed=false):void{
    if(state===undefined)return;const runtime=entityRuntime(state);if(runtime===undefined)return;
    const old=this.#entries.get(state);if(old!==undefined){old.borrowed ||=borrowed;return;}
    this.#entries.set(state,{runtime,borrowed,readers:0,retired:false,closeAttempted:false});
  }
  borrow(state:MutableReplayState|undefined):void{this.own(state,true);}
  #dispose(entry:Entry){if(entry.retired&&!entry.borrowed&&entry.readers===0&&!entry.closeAttempted){entry.closeAttempted=true;entry.runtime.close();}}
  retire(state:MutableReplayState|undefined):void{if(state===undefined)return;const entry=this.#entries.get(state);if(entry===undefined)return;entry.retired=true;this.#dispose(entry);}
  lease(state:MutableReplayState|undefined):()=>void{
    if(state===undefined)return noop;const entry=this.#entries.get(state);if(entry===undefined)return noop;
    if(!Number.isSafeInteger(entry.readers+1))throw new Error("STORE_READER_RANGE");entry.readers++;let released=false;
    return()=>{if(released)return;released=true;entry.readers--;this.#dispose(entry);};
  }
}
/** Preserve the operation's original failure and a secondary disposal failure, including thrown undefined. */
export function releaseStoreReader<T>(operation:()=>T,release:()=>void):T{
  let result:T|undefined,failed=false,primary:unknown;
  try{result=operation();}catch(error){failed=true;primary=error;}
  try{release();}catch(error){primary=failed?new AggregateError([primary,error],"STORE_OPERATION_AND_CLOSE_FAILED"):error;failed=true;}
  if(failed)throw primary;return result as T;
}
