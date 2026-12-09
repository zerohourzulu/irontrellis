// Test support (MEM-01 3B commit 8, F1 model tests of the resident tier): the fcab393 source of packages/core/src/staging-buffer.ts, vendored
// unchanged except that imports outside this folder point at the current src. It is the head class the resident-tier
// model tests run against. Do not edit; regenerate with git show fcab393:packages/core/src/staging-buffer.ts.
/** MEM-01 3A-R05 part 1 (PSEUDOCODE-06 A1 allocate/stage; Coordinator ruling Q1, 18 Nov 2026). Every buffer shown to an
 * owner ledger (a scratch scope, a provider, a gateway borrow) is a dedicated store of exact capacity, never a view of
 * Node's shared allocation pool (Buffer.from of a string or of a small buffer, a small Buffer.allocUnsafe, Buffer.concat,
 * a small readFileSync), and every byte of it is written before use. test/ledger-3a-dedicated.test.mjs scans for pooled
 * feeders. */
import {ALLOCATION_ORIGINS} from '#test-seams';
import {ownSeam} from '../../../src/seam-read.ts';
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
/** A dedicated, zero-filled store of exact capacity (Buffer.alloc never takes the pool): read targets and tables. */
export function dedicatedBuffer(bytes:number):Buffer{return dedicated(Buffer.alloc(bytes));}
/** A dedicated exact copy as a plain Uint8Array, where the caller's value is a Uint8Array and not a Buffer. */
export function dedicatedBytes(value:Uint8Array):Uint8Array{const out=new Uint8Array(value.byteLength);out.set(value);return dedicated(out);}
/** A dedicated, zero-filled typed array of exact length (provider tables). */
export function dedicatedArray<T extends {readonly buffer:ArrayBufferLike}>(make:new(length:number)=>T,length:number):T{return dedicated(new make(length));}
/** 3A-R06: the gateway's borrow check reads the same origin record (the test build only; undefined in production). */
export function allocationOriginReader():((store:ArrayBufferLike)=>boolean)|undefined{const has=ownSeam(ALLOCATION_ORIGINS,'has');return has===undefined?undefined:(store:ArrayBufferLike)=>has(store);}
/** The whole store a view lives in, as a view. A value decoded from a dedicated store (v8 deserialize returns views
 * into its input) is shown as that store: the ledger counts stores, and the check reads the store's own recorded origin. */
export function storeOf(view:{readonly buffer:ArrayBufferLike}):Uint8Array{return new Uint8Array(view.buffer);}
/** A buffer returned by a native reader (readFileSync): kept when it is its own whole store and too large for the pool
 * (the pool only serves requests below Buffer.poolSize/2), else copied into dedicated storage. */
export function dedicatedRead(value:Buffer):Buffer{return value.byteOffset===0&&value.byteLength===value.buffer.byteLength&&value.byteLength>=(Buffer.poolSize>>>1)?dedicated(value):stagingBuffer(value);}