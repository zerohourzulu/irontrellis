import {MEMORY_PHASE} from '#test-seams';
const scopeProbe = () => Object.getOwnPropertyDescriptor(MEMORY_PHASE,'scope')?.value as typeof MEMORY_PHASE.scope;
const ownerEndProbe = () => Object.getOwnPropertyDescriptor(MEMORY_PHASE,'ownerEnd')?.value as typeof MEMORY_PHASE.ownerEnd;
import type {OwnerMemoryLedger} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {BackingVersion,allocationOriginReader,dedicatedBuffer} from "@ramex-labs/irontrellis/internal-memory/gateway";
import {throwWithCleanup} from "@ramex-labs/irontrellis/internal-memory/cleanup-error";
/** Private command scope. Charge the union of borrowed stores and command-owned read buffers. */
const emptyPeaks=()=>({tables:0,bodiesInMemory:0,buffers:0,staging:0,commandTables:0,unclassified:0});
type Peaks=ReturnType<typeof emptyPeaks>;
/** 3A-R06 (PSEUDOCODE-06 A1 borrow, connect, scope.close; S3-03). refs: borrowed stores (per-store reference counts).
 * ownedReadBuffers: all pool allocations. readBuffers: just the idle ones, in reuse order.
 * grants: whole stores borrowed and still live (a subview may be borrowed only while its whole is). movers: one per
 * connected ledger, bumping that connection's issued counter whenever the borrowed buffer set changes. */
type Scope={probe?:ReturnType<NonNullable<typeof MEMORY_PHASE.scope>>|undefined;listedPaths?:number;corePeaks:Peaks;coreOwners:number;refs:Map<ArrayBufferLike,number>;grants:Map<ArrayBufferLike,number>;wholeViews:Map<ArrayBufferLike,{readonly buffer:ArrayBufferLike}>;observers:Set<()=>void>;movers:Set<()=>void>;current:number;peak:number;text:number;combinedPeak:number;closed:boolean;readBuffers:Buffer[];ownedReadBuffers:Map<ArrayBufferLike,Buffer>};
let active:Scope|undefined;
const results=new WeakMap<object,Readonly<{complete:false;listedPaths?:number;scope:'SCOPED_COMMAND_BUFFERS';peakBytes:number;bufferAndTextPeakBytes:number;classifiedPeaks:Readonly<Peaks>;coreOwners:number}>>();
/** 3A-R05/R06: the allocation-origin record of the test build (undefined in production, where nothing is checked). */
const originOf=allocationOriginReader();
const wholeView=(v:{readonly buffer:ArrayBufferLike}):boolean=>ArrayBuffer.isView(v)&&v.byteOffset===0&&v.byteLength===v.buffer.byteLength;
/** Every listener in its own try; errors in order. */
const each=(listeners:ReadonlySet<()=>void>,errors:unknown[])=>{for(const listener of listeners)try{listener();}catch(error){errors.push(error);}};

function recordBackingBytes(scope:Scope, current:number):void {
 scope.current=current;
 scope.peak=Math.max(scope.peak,current);
 scope.combinedPeak=Math.max(scope.combinedPeak,current+scope.text);
}
/** Pooled buffers already live until scope close. Keep their count slots at zero
 * between files so a long manifest walk doesn't repeatedly replace Map backing
 * tables. Zero grants authorize no subview and zero references are never reported. */
function* borrowedStores(scope: Scope): Generator<ArrayBufferLike> {
 for (const store of scope.refs.keys()) if (scope.refs.get(store) !== 0) yield store;
}
function hasLiveCounts(counts: Map<ArrayBufferLike, number>): boolean {
 for (const count of counts.values()) if (count !== 0) return true;
 return false;
}
/** 3A-R06: the input is consumed once (the packed verifier passes a one-shot generator) into this borrow's distinct stores
 * and their whole/subview shape; every view is validated in this same batch (a whole or bare store needs its recorded
 * origin; a subview needs its whole in this batch or a live grant of this scope: OWNER_LEDGER_SHARED_BACKING otherwise);
 * then refs, grants and bytes are committed together, the connections' counters move if the buffer set changed, and the
 * observers sample. If a notification throws, this borrow is undone (counters moved, observers told) and any error of the
 * undo is attached to the primary in order. A release drops these refs and grants, moves the counters on a last removal
 * and notifies. */
export function borrowCommandBuffers(buffers:Iterable<{readonly buffer:ArrayBufferLike}>):()=>void{
 const scope=active;if(scope===undefined)return ()=>{};
 const views:{readonly buffer:ArrayBufferLike}[]=[];for(const value of buffers)views.push(value);
 const backing=new Set<ArrayBufferLike>(),wholes=new Set<ArrayBufferLike>();for(const v of views){backing.add(v.buffer);if(wholeView(v))wholes.add(v.buffer);}
 // 3A item 4 (PSEUDOCODE-06 A1): a whole view needs its recorded origin; a bare record, like a subview, refers to a live
 // checked borrow: its whole in this batch or a live grant of this scope (a bare record alone supplies no grant).
 if(originOf!==undefined)for(const v of views){const store=v.buffer;if(ArrayBuffer.isView(v)&&wholeView(v)?!originOf(store):!wholes.has(store)&&!scope.grants.get(store))throw Error('OWNER_LEDGER_SHARED_BACKING');}
 const shownWhole=new Map<ArrayBufferLike,{readonly buffer:ArrayBufferLike}>();for(const v of views)if(wholeView(v)&&!shownWhole.has(v.buffer))shownWhole.set(v.buffer,v);
 let current=scope.current,changed=false;
 for(const buffer of backing)if(!scope.refs.get(buffer)){
  if(!scope.ownedReadBuffers.has(buffer))current+=buffer.byteLength;
  changed=true;
 }
 for(const buffer of wholes)if(!scope.grants.get(buffer))changed=true;
 if(!Number.isSafeInteger(current+scope.text))throw Error('COMMAND_BUFFER_COUNT');
 for(const buffer of backing)scope.refs.set(buffer,(scope.refs.get(buffer)??0)+1);for(const buffer of wholes){scope.grants.set(buffer,(scope.grants.get(buffer)??0)+1);if(!scope.wholeViews.has(buffer))scope.wholeViews.set(buffer,shownWhole.get(buffer)!);}
 recordBackingBytes(scope,current);
 const drop=():boolean=>{
  let removed=false;
  for(const buffer of backing){
   const refs=scope.refs.get(buffer)!;
   if(refs===1){
    if(scope.ownedReadBuffers.has(buffer))scope.refs.set(buffer,0);
    else {scope.refs.delete(buffer);scope.current-=buffer.byteLength;}
    removed=true;
   }else scope.refs.set(buffer,refs-1);
  }
  for(const buffer of wholes){const n=scope.grants.get(buffer)!;if(n===1){
    if(scope.ownedReadBuffers.has(buffer))scope.grants.set(buffer,0);
    else {scope.grants.delete(buffer);scope.wholeViews.delete(buffer);}
    removed=true;
   }else scope.grants.set(buffer,n-1);}
  return removed;
 };
 // 3A item 8 (review 3A-01 finding 8; A1b; common custody): a release drops its refs and grants, then gives every mover and
 // every observer its own attempt, in order; the first error is primary and later ones are attached in execution order.
 let released=false;const release=()=>{if(released)return;released=true;if(scope.closed)throw Error('COMMAND_BUFFER_SCOPE_CLOSED');const errors:unknown[]=[];if(drop())each(scope.movers,errors);each(scope.observers,errors);scope.probe?.change();if(errors.length!==0)throwWithCleanup(errors[0],errors.slice(1),'COMMAND_BUFFER_RELEASE_FAILED');};
 try{scope.probe?.change();if(changed)for(const mover of scope.movers)mover();for(const observer of scope.observers)observer();}
 catch(error){released=true;const cleanup:unknown[]=[];if(drop())each(scope.movers,cleanup);each(scope.observers,cleanup);throwWithCleanup(error,cleanup,'COMMAND_BUFFER_BORROW_FAILED');}
 return release;
}
/** 3B H1 (RSS-GAP-01; 3B notes 02 item (2)): the command's held-file read buffers, all of one size (the held walk's 1 MiB
 * block), reused across the files of one command instead of a fresh zeroed buffer per file. A buffer is lent to one reader
 * at a time: a reader that starts while another holds a buffer (nested, or two generators interleaved) gets another one, so
 * a different file's read never overwrites a chunk while its own reader is active. A chunk is valid only until its reader's
 * next read or until that reader completes (slice-A review Low 3): after release the buffer is lent to the command's next
 * reader and overwritten by that file's bytes, so a caller that needs a chunk longer must copy it. Outside a command scope,
 * or for another size, nothing is lent and the caller allocates its own, as before. The reader exposes only
 * subarray(0, bytesRead) and borrows the buffer for the scope's accounting exactly as it borrowed its own. Release returns
 * the buffer; in the test build (allocation origins recorded) it is first filled with 0xA5, so a chunk kept past its
 * reader's end reads poison until the next reader overwrites it. The buffers live as long as the scope. */
export function lendCommandReadBuffer(bytes:number):Readonly<{buffer:Buffer;release:()=>void}>|undefined{
 const scope=active;if(scope===undefined||scope.closed)return undefined;
 if(scope.readBuffers.length!==0&&scope.readBuffers[0]!.length!==bytes)return undefined;
 const buffer=scope.readBuffers.pop()??allocateReadBuffer(scope,bytes);let returned=false;
 return Object.freeze({buffer,release:()=>{if(returned)return;returned=true;if(originOf!==undefined)buffer.fill(0xa5);if(!scope.closed){scope.readBuffers.push(buffer);scope.probe?.change();}}});
}
/** The scope owns this store from allocation through close, across any number of reader grants. */
function allocateReadBuffer(scope:Scope, bytes:number):Buffer {
 const buffer=dedicatedBuffer(bytes);
 const current=scope.current+buffer.buffer.byteLength;
 if(!Number.isSafeInteger(current+scope.text))throw Error('COMMAND_BUFFER_COUNT');
 scope.ownedReadBuffers.set(buffer.buffer,buffer);
 recordBackingBytes(scope,current);
 try{
  for(const mover of scope.movers)mover();
  for(const observer of scope.observers)observer();
 }catch(error){
  scope.ownedReadBuffers.delete(buffer.buffer);
  scope.current-=buffer.buffer.byteLength;
  const cleanup:unknown[]=[];
  each(scope.movers,cleanup);
  each(scope.observers,cleanup);
  throwWithCleanup(error,cleanup,'COMMAND_BUFFER_BORROW_FAILED');
 }
 return buffer;
}
/** UTF-16 upper bound, separate from measured backing bytes. */
export function borrowCommandText(text:string):()=>void{
 const scope=active;if(scope===undefined)return ()=>{};const bytes=text.length*2;
 if(!Number.isSafeInteger(scope.text+bytes+scope.current))throw Error('COMMAND_BUFFER_COUNT');
 scope.text+=bytes;scope.combinedPeak=Math.max(scope.combinedPeak,scope.current+scope.text);
 const notify=()=>{for(const observer of scope.observers)observer();};
 // 3A item 8: as for buffers, a text release notifies every observer in its own attempt.
 let released=false;const release=()=>{if(released)return;released=true;if(scope.closed)throw Error('COMMAND_BUFFER_SCOPE_CLOSED');scope.text-=bytes;const errors:unknown[]=[];each(scope.observers,errors);scope.probe?.change();if(errors.length!==0)throwWithCleanup(errors[0],errors.slice(1),'COMMAND_BUFFER_RELEASE_FAILED');};
 // 3A-R06: as for buffers, a failed notification undoes the borrow and keeps the errors of the undo, attached in order.
 try{scope.probe?.change();notify();}catch(error){released=true;scope.text-=bytes;const cleanup:unknown[]=[];each(scope.observers,cleanup);throwWithCleanup(error,cleanup,'COMMAND_BUFFER_BORROW_FAILED');}return release;
}
/** 3A-R06 scope.close: visibility goes first (closed), the active movers bump before any later sample, then movers, refs,
 * grants and observers are dropped. Each step is attempted; the operation's error stays primary.
 * With 'awaited', the operation returns a generator of synchronous steps that yields while it waits (a promise that the
 * driver awaits before resuming it). The scope is the active one only while a step runs: it is entered just before each
 * step and the prior scope is restored right after, so no wait leaves it active and another command running between two
 * steps neither sees it nor is seen by it. */
export function withCommandBufferAccounting<T>(operation:()=>T):T;
export function withCommandBufferAccounting<T>(operation:()=>Generator<Promise<void>,T,void>,awaited:'awaited'):Promise<T>;
export function withCommandBufferAccounting<T>(operation:()=>T|Generator<Promise<void>,T,void>,awaited?:'awaited'):T|Promise<T>{
 if(awaited==='awaited')return awaitedCommandScope(operation as ()=>Generator<Promise<void>,T,void>);
 const prior=active,scope=openScope();active=scope;
 let result:T|undefined,failed=false,primary:unknown;
 try{result=operation() as T;completeScope(scope,result);}catch(error){failed=true;primary=error;}
 return closeScope(scope,failed,primary,result as T,()=>{active=prior;});
}
// The scope owns probe (undefined unless the memory-phase observer is set), so an inherited Object.prototype.probe is never
// read as the observer (w2 observer finding: r2-review-w2, r7-review-f1; left to the integration).
const openScope=():Scope=>{
 const scope:Scope={probe:undefined,corePeaks:emptyPeaks(),coreOwners:0,refs:new Map(),grants:new Map(),wholeViews:new Map(),observers:new Set(),movers:new Set(),current:0,peak:0,text:0,combinedPeak:0,closed:false,readBuffers:[],ownedReadBuffers:new Map()};
 const observe=scopeProbe();
 if(observe)scope.probe=observe(()=>({borrowed:borrowedStores(scope),reserve:scope.readBuffers,text:scope.text}));
 return scope;
};
/** The operation completed: nothing may still be borrowed or connected; record the scope's figures against its result. */
function completeScope(scope:Scope,result:unknown):void{
 scope.probe?.end();
 if(hasLiveCounts(scope.refs)||hasLiveCounts(scope.grants)||scope.text!==0||scope.observers.size!==0||scope.movers.size!==0)throw Error('COMMAND_BUFFER_SCOPE_LEAK');
 if (typeof result === 'object' && result !== null) results.set(result, Object.freeze({
   complete: false, scope: 'SCOPED_COMMAND_BUFFERS', peakBytes: scope.peak, bufferAndTextPeakBytes: scope.combinedPeak,
   coreOwners: scope.coreOwners, classifiedPeaks: Object.freeze({...scope.corePeaks, buffers: Math.max(scope.corePeaks.buffers, scope.combinedPeak)}),
   ...(scope.listedPaths === undefined ? {} : {listedPaths: scope.listedPaths}),
 }));
}
function closeScope<T>(scope:Scope,failed:boolean,primary:unknown,result:T,restore:()=>void):T{
 const cleanup:unknown[]=[];
 try{scope.closed=true;each(scope.movers,cleanup);}finally{scope.movers.clear();scope.refs.clear();scope.grants.clear();scope.wholeViews.clear();scope.observers.clear();scope.readBuffers.length=0;scope.ownedReadBuffers.clear();scope.current=0;restore();}
 if(failed)throwWithCleanup(primary,cleanup,'COMMAND_BUFFER_SCOPE_FAILED');
 if(cleanup.length!==0)throwWithCleanup(cleanup[0],cleanup.slice(1),'COMMAND_BUFFER_SCOPE_FAILED');
 return result;
}
async function awaitedCommandScope<T>(operation:()=>Generator<Promise<void>,T,void>):Promise<T>{
 const scope=openScope();
 const within=<U>(step:()=>U):U=>{const prior=active;active=scope;try{return step();}finally{active=prior;}};
 let result:T|undefined,failed=false,primary:unknown;
 try{
  const steps=within(operation);
  let resume:()=>IteratorResult<Promise<void>,T>=()=>steps.next();
  for(;;){
   const step=within(resume);
   if(step.done===true){result=step.value;break;}
   try{await step.value;resume=()=>steps.next();}catch(error){resume=()=>steps.throw(error);}
  }
  within(()=>completeScope(scope,result));
 }catch(error){failed=true;primary=error;}
 return closeScope(scope,failed,primary,result as T,()=>{});
}
export function captureCommandBufferInputs(result:unknown){
 if(typeof result!=='object'||result===null)throw Error('COMMAND_BUFFER_INPUT_UNAVAILABLE');const row=results.get(result);if(row===undefined)throw Error('COMMAND_BUFFER_INPUT_UNAVAILABLE');return row;
}


/** One genuine synchronous command scope, detached before the replay owner closes. 3A-R06 (A1 connect): the provider is
 * registered with an issued counter (counted, and still dynamic for stable frames) and the text bound; then the mover and
 * the observer are attached and the ledger observes at once. A disconnect or a failed connect detaches the mover and the
 * observer, empties this connection and moves its counter; a borrow that outlives the connection ignores the removed
 * mover. */
export function connectCommandBuffers(ledger:OwnerMemoryLedger):()=>void {
 const scope=active;if(scope===undefined)return ()=>{};let connected=true;const issued=new BackingVersion();
 const mover=()=>{issued.bump();},observe=()=>{ledger.sample();};
 const detach=()=>{connected=false;scope.movers.delete(mover);scope.observers.delete(observe);issued.bump();};
 // 3A item 8 (review 3A-01 finding 8): the connection is under cleanup from its first registration: a failed text-bound
 // registration or first observation detaches it (its provider then shows nothing) and keeps its error primary.
 try{
 // 3A item 7 (review 3A-01 finding 7, ruling D7): only a stage-3A ledger gets the counted provider; any other ledger gets
 // the provider registered exactly as before 3A (registerDynamic, walked at every capture).
 const stage3A=ledger.stage3A;
 const stores=function*(){
  if(!connected||scope.closed)return;
  // A still-borrowed subview must retain its reader's whole grant to pass the stage-3A check.
  for(const buffer of borrowedStores(scope))yield stage3A && scope.grants.get(buffer) ? scope.wholeViews.get(buffer)! : {buffer};
  for(const [buffer,whole] of scope.ownedReadBuffers)if(!scope.refs.get(buffer))yield stage3A?whole:{buffer};
 };
 if(stage3A)ledger.registerCounted('gatewayCommandBuffers',stores,()=>issued.value,'buffers',true);
 else ledger.registerDynamic('gatewayCommandBuffers',stores,'buffers');
 ledger.registerTextBound('gatewayCommandText',()=>connected&&!scope.closed?scope.text:0,'buffers');
 scope.movers.add(mover);scope.observers.add(observe);
 observe();}catch(error){const cleanup:unknown[]=[];try{detach();}catch(e){cleanup.push(e);}throwWithCleanup(error,cleanup,'COMMAND_BUFFER_CONNECT_FAILED');}
 return ()=>{
  if(!connected)return;
  let failed=false,primary:unknown;
  try{ownerEndProbe()?.(ledger);const sample=ledger.classifiedAllocationSamples().bufferAndTextPeaks;for(const key of Object.keys(scope.corePeaks)as (keyof Peaks)[])scope.corePeaks[key]=Math.max(scope.corePeaks[key],sample[key]);scope.coreOwners++;}catch(error){failed=true;primary=error;}
  const cleanup:unknown[]=[];try{detach();}catch(e){cleanup.push(e);}
  if(failed)throwWithCleanup(primary,cleanup,'COMMAND_BUFFER_DISCONNECT_FAILED');if(cleanup.length!==0)throwWithCleanup(cleanup[0],cleanup.slice(1),'COMMAND_BUFFER_DISCONNECT_FAILED');
 };
}

/** The snapshot uses one census table per command. Input is its genuine measured allocation. */
export function recordSnapshotCensusTable(bytes:number):void{
 if(!Number.isSafeInteger(bytes)||bytes<0||Object.is(bytes,-0))throw Error('COMMAND_TABLE_COUNT');
 if(active!==undefined)active.corePeaks.commandTables=Math.max(active.corePeaks.commandTables,bytes);
}

/** Snapshot creation reports the number of paths in its record census. */
export function recordCommandListEntries(listedPaths: number): void {
  if (active !== undefined) active.listedPaths = listedPaths;
}
