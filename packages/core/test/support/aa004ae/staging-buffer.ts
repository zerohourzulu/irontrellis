// Test support (3A fix M12, blind review 3A-01 finding 12): the aa004ae source of packages/core/src/staging-buffer.ts, vendored unchanged
// except that imports outside this folder point at the current src (types, errors, cleanup, backing-version). It is the
// independent oracle the pending-map model test runs against. Do not edit; regenerate with git show aa004ae:<path>.
/** Dedicated allocation: staged record bytes must not share Node's read-buffer pool. */
export function stagingBuffer(value:string|Uint8Array):Buffer {
 const out=Buffer.alloc(typeof value==='string'?Buffer.byteLength(value,'utf8'):value.byteLength);
 if(typeof value==='string')out.write(value,0,out.length,'utf8');else out.set(value);
 return out;
}