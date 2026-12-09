import type {OwnerMemoryLedger} from './owner-memory-ledger.ts';

let current:OwnerMemoryLedger|undefined;

/** The bounded replay calls shared synchronous codecs that have no owner in their public API. */
export function withNativeOwner<T>(owner:OwnerMemoryLedger|undefined,run:()=>T):T {
  const previous=current;
  current=owner?.stage3A?owner:undefined;
  try{return run();}finally{current=previous;}
}

export function currentNativeOwner(): OwnerMemoryLedger | undefined { return current; }

export function withNativeBuffers<T>(views:readonly ArrayBufferView[],run:()=>T):T {
  return current===undefined?run():current.withScratch('',views,run,'buffers');
}
