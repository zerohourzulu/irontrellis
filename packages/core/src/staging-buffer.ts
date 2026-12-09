/** MEM-01 3A-R05 part 1 (PSEUDOCODE-06 A1 allocate/stage; Coordinator ruling Q1, 18 Nov 2026). Every buffer shown to an
 * owner ledger (a scratch scope, a provider, a gateway borrow) is a dedicated store of exact capacity, never a view of
 * Node's shared allocation pool (Buffer.from of a string or of a small buffer, a small Buffer.allocUnsafe, Buffer.concat,
 * a small readFileSync), and every byte of it is written before use. test/ledger-3a-dedicated.test.mjs scans for pooled
 * feeders. */
import type { Hash } from 'node:crypto';
import {ALLOCATION_ORIGINS} from '#test-seams';
import {ownSeam} from './seam-read.ts';
import type {OwnerMemoryLedger,SlotLine} from './owner-memory-ledger.ts';
/** 3A-R05 part 2: the test build records each dedicated store here (by backing identity); production records nothing. */
const recordOrigin=ownSeam(ALLOCATION_ORIGINS,'add');
const dedicated=<T extends {readonly buffer:ArrayBufferLike}>(view:T):T=>{recordOrigin?.(view.buffer);return view;};
type StagingEncoding='utf8'|'base64';
/** A dedicated exact copy: Buffer.allocUnsafeSlow (never the pool, no zero fill), then every byte overwritten. A string
 * that does not encode to exactly its computed length is refused (STAGING_BUFFER_WRITE), never left partly unwritten. */
export function stagingBuffer(value:string|Uint8Array,encoding:StagingEncoding='utf8'):Buffer {
 if(typeof value!=='string'){const out=Buffer.allocUnsafeSlow(value.byteLength);out.set(value);return dedicated(out);}
 const length=Buffer.byteLength(value,encoding),out=Buffer.allocUnsafeSlow(length);
 if(out.write(value,0,length,encoding)!==length)throw Error('STAGING_BUFFER_WRITE');
 return dedicated(out);
}
/** Copy a registered input to an independent result. Charge the destination before copying. */
export function copyLedgerBytes(source:Uint8Array,ledger?:OwnerMemoryLedger):Buffer {
 if(!ledger?.stage3A)return stagingBuffer(source);
 const copy=dedicatedBuffer(source.length);
 return ledger.withScratch('',[copy],()=>{copy.set(source);return copy;},'buffers');
}
/** Node returns a freshly allocated backing for Hash.digest(). Verify the whole
 * buffer at this allocation site before exposing it to an owner ledger. */
export function dedicatedDigest(hash: Hash): Buffer {
 return dedicatedHashResult(hash.digest());
}
export function dedicatedHashResult(value:Buffer):Buffer {
 if (value.byteOffset !== 0 || value.byteLength !== value.buffer.byteLength) throw Error('STAGING_DIGEST_BACKING');
 return dedicated(value);
}
/** v8 serialization normally returns a whole, fresh store. Keep an exact copy
 * when a runtime returns a subview, including a view into its shared pool. */
export function serializedBuffer(value:Buffer):Buffer {
 if(value.byteOffset===0&&value.byteLength===value.buffer.byteLength)return dedicated(value);
 const out=dedicatedBuffer(value.length);
 for(let i=0;i<value.length;i++)out[i]=value[i]!;
 return out;
}
/** A dedicated, zero-filled store of exact capacity (Buffer.alloc never takes the pool): read targets and tables. */
export function dedicatedBuffer(bytes:number):Buffer{return dedicated(Buffer.alloc(bytes));}
/** TextEncoder allocates a new Uint8Array and exact backing for each string. */
const utf8Encoder = new TextEncoder();
export function dedicatedUtf8(text: string): Uint8Array { return dedicated(utf8Encoder.encode(text)); }
/** A dedicated exact copy as a plain Uint8Array, where the caller's value is a Uint8Array and not a Buffer. */
export function dedicatedBytes(value:Uint8Array):Uint8Array{const out=new Uint8Array(value.byteLength);out.set(value);return dedicated(out);}
/** A dedicated, zero-filled typed array of exact length (provider tables). */
export function dedicatedArray<T extends {readonly buffer:ArrayBufferLike}>(make:new(length:number)=>T,length:number):T{return dedicated(new make(length));}
/** 3B S3a: the owner-ledger call the moved scratch sites use (OwnerMemoryLedger.withScratchSlots). */
type SlotSource=string|Uint8Array|number;
type SlotLedger=Readonly<{withScratchSlots<T>(text:string,sources:readonly SlotSource[],line:SlotLine,operation:(views:readonly Buffer[])=>T,then?:(views:readonly Buffer[])=>T):T}>;
/** 3B S3a (3B note 01 §2.3-§2.4): a scratch site with an owner ledger copies its sources into slots of that ledger's
 * pool, shown by one scope (withScratchSlots); without a ledger each source gets a dedicated exact copy (a number: a
 * zero-filled store of that length), as before. Either way operation must not return or keep a view.
 * with then, operation and then run one after the other over the same views (with a ledger: two
 * sequential scopes, the text counted in the first); the result is then's. */
export function withSlots<T>(ledger:SlotLedger|undefined,text:string,sources:readonly SlotSource[],line:SlotLine,operation:(views:readonly Buffer[])=>T,then?:(views:readonly Buffer[])=>T):T{
 if(ledger!==undefined)return ledger.withScratchSlots(text,sources,line,operation,then);
 const views=sources.map(source=>typeof source==='number'?dedicatedBuffer(source):stagingBuffer(source));
 const result=operation(views);return then===undefined?result:then(views);
}
/** 3A-R06: the gateway's borrow check reads the same origin record (the test build only; undefined in production). */
export function allocationOriginReader():((store:ArrayBufferLike)=>boolean)|undefined{const has=ownSeam(ALLOCATION_ORIGINS,'has');return has===undefined?undefined:(store:ArrayBufferLike)=>has(store);}
/** The whole store a view lives in, as a view. A value decoded from a dedicated store (v8 deserialize returns views
 * into its input) is shown as that store: the ledger counts stores, and the check reads the store's own recorded origin. */
export function storeOf(view:{readonly buffer:ArrayBufferLike}):Uint8Array{return new Uint8Array(view.buffer);}
/** A buffer returned by a native reader (readFileSync): kept when it is its own whole store and too large for the pool
 * (the pool only serves requests below Buffer.poolSize/2), else copied into dedicated storage. */
export function dedicatedRead(value:Buffer):Buffer{return value.byteOffset===0&&value.byteLength===value.buffer.byteLength&&value.byteLength>=(Buffer.poolSize>>>1)?dedicated(value):stagingBuffer(value);}
