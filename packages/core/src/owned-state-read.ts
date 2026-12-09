/** Private synchronous consumer scope; no State/Facts or authority admission. */
import {entityRuntime} from "./entity-runtime-registry.ts";
import {IronTrellisError} from "./input.ts";
import {EngineError} from "./errors.ts";
import type {ReplayState} from "./types.ts";
const expected=(error:unknown)=>error instanceof IronTrellisError&&error.code!=="READ_UNAVAILABLE"||error instanceof EngineError&&error.code.startsWith("CAPACITY_");
/** Only source-selected synchronous projections belong here, never signer/append/await.
 * Recognized input/policy refusals leave a valid owner reusable; unknown/backing failures remain terminal.
 */
export function withOwnedStateRead<T>(state:ReplayState,operation:()=>T,semantic?:(error:unknown)=>boolean):T{
 const runtime=entityRuntime(state);if(runtime===undefined)return operation();runtime.assertReadableMetadata();if(runtime.eventOpen)return operation();
 let failed=false,primary:unknown,result:T|undefined;
 try{runtime.read(()=>{try{result=operation();}catch(error){if(!expected(error)&&semantic?.(error)!==true)throw error;failed=true;primary=error;}});}
 catch(secondary){if(failed)throw new AggregateError([primary,secondary],"OWNED_READ_REFUSAL_AND_COMMIT_FAILED");throw secondary;}
 if(failed)throw primary;return result as T;
}
