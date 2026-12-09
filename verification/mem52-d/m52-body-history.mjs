// Observe the disposition of each large non-event body as the real replay stores it.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
const target=new URL('../../packages/core/src/s1/compact-record-store.ts',import.meta.url).href;
let largeWrites=0,memoryWrites=0,maxBody=0;
globalThis.mem52BodyWrite=(size,disk)=>{
  if(size>2**20){largeWrites++;if(!disk)memoryWrites++;maxBody=Math.max(maxBody,size);}
};
registerHooks({load(u,c,next){
  const r=next(u,c);if(u!==target)return r;
  const needle='const stored = this.#store(payload, bodyLength), id = existing ?? this.#allocate();',s=String(r.source);
  assert.equal(s.split(needle).length,2);return {...r,source:s.replace(needle,needle+'globalThis.mem52BodyWrite(bodyLength,stored.disk);')};
}});
try{await import('./m52-core.mjs');}
finally{console.log(JSON.stringify({largeWrites,memoryWrites,maxBody}));}
assert.ok(maxBody>=1.9*2**20 && maxBody<=2.1*2**20);
assert.equal(memoryWrites,0);assert.ok(largeWrites>0);
