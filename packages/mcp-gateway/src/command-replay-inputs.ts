import type { captureInspectMemoryInputs } from "./inspect-history-facts.ts";
import { GatewayError } from "./data.ts";

export const snapshotReplayInputs=new WeakMap<object,ReturnType<typeof captureInspectMemoryInputs>>();
/** Detached bounded replay counters captured before source cleanup; still incomplete. */
export function captureSnapshotReplayInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot replay input unavailable');
 const inputs=snapshotReplayInputs.get(result);if(inputs===undefined)throw new GatewayError('READ_UNAVAILABLE',false,'snapshot replay input unavailable');return inputs;
}

// MEM §9.6: direct inspect walks one buffer page and disk-backed packed metadata,
// without a population-sized command list. Ordinary fallback is not registered.
export const inspectCommandListEntries=new WeakMap<object,number>();
export function captureInspectCommandListEntries(result:unknown):number{
 if(typeof result!=='object'||result===null)throw Error('INSPECT_COMMAND_LIST_ENTRIES_UNAVAILABLE');
 const count=inspectCommandListEntries.get(result);if(count===undefined)throw Error('INSPECT_COMMAND_LIST_ENTRIES_UNAVAILABLE');return count;
}
export const inspectReplayInputs=new WeakMap<object,ReturnType<typeof captureInspectMemoryInputs>>();
/** Detached scalar inputs survive successful cleanup; no live facts handle escapes. */
export function captureInspectCommandReplayInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw Error('INSPECT_REPLAY_INPUT_UNAVAILABLE');
 const inputs=inspectReplayInputs.get(result);if(inputs===undefined)throw Error('INSPECT_REPLAY_INPUT_UNAVAILABLE');return inputs;
}

export const completedReplayInputs=new WeakMap<object,ReturnType<typeof captureInspectMemoryInputs>>();
/** Detached counters registered only after successful verifier-owner cleanup. */
export function captureVerifiedReplayInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw Error('VERIFY_REPLAY_INPUT_UNAVAILABLE');
 const inputs=completedReplayInputs.get(result);if(inputs===undefined)throw Error('VERIFY_REPLAY_INPUT_UNAVAILABLE');return inputs;
}
