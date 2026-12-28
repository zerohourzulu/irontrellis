// MEM-01 3B commit 15 (3B-IMPL-NOTE-01 R16, single-pass hashing): a stage-3A owner's default-hash SelectorIndex hashes a
// key with one crypto.hash call (8 bytes kept); option-off (16 bytes) and supplied hashes keep the createHash path (D7).
// Builder (Claude), 21 Nov 2026. Rows:
//  (a) ANEW       the stage-3A default hash equals createHash('sha256').update(key).digest().subarray(0,8) over keys of 0, 1,
//                 55, 56, 63, 64, 65 and 4,096 bytes and subarrays at non-zero offsets, and the SHA-256 standard vectors
//                 (empty, "abc", the 56-byte two-block message); each result is its own 8-byte Buffer.
//  (b) SINGLE     inserts, finds and deletes on a stage-3A default-hash instance make no createHash call (node:crypto's
//                 createHash counted through syncBuiltinESMExports) and one crypto.hash call per operation.
//  (c) D7         option-off (16 bytes), a stage-3A owner with hashBytes 16, and a supplied hash keep createHash (count > 0, no
//                 crypto.hash from the index) and give the parent's 16-byte prefixes.
//  (d) EQUAL      a seeded sequence of inserts, finds and deletes gives the same find results, page fill and page bytes as an
//                 instance using the parent's default hash (createHash, 8 bytes) supplied explicitly; the digest is printed so a
//                 run on the parent can be compared.
// Red on the parent (00e8cea0): (b) counts one createHash call per operation.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {SelectorIndex} from '../src/selector-index.ts';
import {setLedgerSeamsForTests} from '#test-seams';

const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
const SEED=20261121; // fixed: the sequences are deterministic, not a seeded model test
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const parentHash=bytes=>key=>createHash('sha256').update(key).digest().subarray(0,bytes);
const bytesOf=(n,fill=0)=>{const b=Buffer.alloc(n);for(let i=0;i<n;i++)b[i]=(i*31+fill)&0xff;return b;};

/** Counts node:crypto createHash and hash calls made from selector-index.ts (and in total) while fn runs. */
const counting=fn=>{
  const cjs=createRequire(import.meta.url)('node:crypto'),realCreate=cjs.createHash,realHash=cjs.hash;
  const n={createHash:0,createHashFromIndex:0,hash:0,hashFromIndex:0};
  const fromIndex=()=>/selector-index\.ts/.test(new Error().stack??'');
  cjs.createHash=function(){n.createHash++;if(fromIndex())n.createHashFromIndex++;return realCreate.apply(this,arguments);};
  cjs.hash=function(){n.hash++;if(fromIndex())n.hashFromIndex++;return realHash.apply(this,arguments);};
  syncBuiltinESMExports();
  try{fn();}finally{cjs.createHash=realCreate;cjs.hash=realHash;syncBuiltinESMExports();}
  return n;
};
/** A full comparator over a key list (no hashing of its own). */
const comparator=keys=>(row,key)=>Buffer.compare(keys[row],key);
const ops=(x,count,seed)=>{
  const random=rng(seed),keys=[],live=new Map(),log=[],full=comparator(keys);let calls=0;
  for(let i=0;i<count;i++){
    const k=Buffer.from('selector:'+Math.floor(random()*Math.max(8,count/2))),r=random(),id=k.toString();calls++;
    if(r<0.55){if(live.has(id)){log.push(['find',x.find(k,full)]);continue;}const row=keys.length;keys.push(k);x.insert(k,row,full);live.set(id,row);log.push(['insert',row]);}
    else if(r<0.75){log.push(['delete',x.delete(k,full)]);live.delete(id);}
    else log.push(['find',x.find(k,full)]);
  }
  return {log,live,keys,calls};
};
const pageBytes=x=>Buffer.concat([...x.privateMemoryBuffers()].map(b=>Buffer.from(b.buffer,b.byteOffset,b.byteLength)));

test('(a) ANEW: the stage-3A default hash equals createHash().digest().subarray(0,8) and the SHA-256 standard vectors',()=>{
  const x=new SelectorIndex(undefined,new OwnerMemoryLedger({stage3A:true}));
  assert.equal(x.hashBytes,8,'a stage-3A default-hash instance keeps 8 bytes');
  const big=bytesOf(8192,5),keys=[];
  for(const n of [0,1,55,56,63,64,65,4096])keys.push(['length '+n,bytesOf(n,n)]);
  for(const [at,n] of [[1,0],[3,1],[7,55],[13,56],[17,63],[100,64],[4095,65],[1,4096],[4000,4096]])keys.push(['subarray at '+at+' length '+n,big.subarray(at,at+n)]);
  for(const [label,key] of keys){
    const h=x.selectorHash(key);
    assert.ok(Buffer.isBuffer(h),label+': a Buffer');assert.equal(h.length,8,label+': 8 bytes');
    assert.deepEqual(h,parentHash(8)(key),label+': equals the createHash prefix');
    assert.notEqual(h.buffer,key.buffer,label+': does not share memory with the key');
  }
  const a=x.selectorHash(Buffer.from('a')),b=x.selectorHash(Buffer.from('b'));
  assert.notEqual(a.buffer,b.buffer,'two results do not share memory (a later call cannot change an earlier result)');
  assert.equal(a.toString('hex'),parentHash(8)(Buffer.from('a')).toString('hex'),'the first result is intact after a second call');
  const vectors=[['',      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
                 ['abc',   'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
                 ['abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq','248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1']];
  for(const [text,hex] of vectors)assert.equal(x.selectorHash(Buffer.from(text)).toString('hex'),hex.slice(0,16),'SHA-256 vector '+JSON.stringify(text));
});

test('(b) SINGLE: inserts, finds and deletes on a stage-3A default-hash instance make no createHash call',ctx=>{
  const x=new SelectorIndex(undefined,new OwnerMemoryLedger({stage3A:true}));assert.equal(x.hashBytes,8);
  let run;const n=counting(()=>{run=ops(x,3000,SEED);});
  ctx.diagnostic('R16 SINGLE counts '+JSON.stringify({...n,operations:run.calls,pages:x.pageCount}));
  assert.ok(x.pageCount>2,'the sequence redistributes pages');
  assert.equal(n.createHashFromIndex,0,'no createHash call from the selector index ('+n.createHashFromIndex+' for '+run.calls+' operations)');
  assert.equal(n.createHash,0,'no createHash call at all during the operations');
  assert.equal(n.hashFromIndex,run.calls,'one crypto.hash call per operation');
});

test('(c) D7: option-off, hashBytes 16 and supplied hashes keep the createHash path and the parent\'s bytes',ctx=>{
  const on=new OwnerMemoryLedger({stage3A:true}),off=new OwnerMemoryLedger();
  const cases=[['option-off default (16 bytes)',()=>new SelectorIndex(undefined,off),16,true],
               ['stage-3A owner, hashBytes 16',()=>new SelectorIndex(undefined,on,undefined,16),16,true],
               ['supplied hash on a stage-3A owner',()=>new SelectorIndex(parentHash(16),on),16,false],
               ['supplied 8-byte hash on a stage-3A owner',()=>new SelectorIndex(parentHash(8),on,undefined,8),8,false]];
  for(const [label,make,width,defaultHash] of cases){
    const x=make();assert.equal(x.hashBytes,width,label+': width');
    let run;const n=counting(()=>{run=ops(x,1500,SEED+width);});
    ctx.diagnostic('R16 D7 '+label+' '+JSON.stringify({...n,operations:run.calls}));
    assert.ok(n.createHash>=run.calls,label+': createHash is still used ('+n.createHash+' for '+run.calls+' operations)');
    if(defaultHash)assert.equal(n.createHashFromIndex,run.calls,label+': one createHash call from the index per operation');
    assert.equal(n.hashFromIndex,0,label+': no crypto.hash call from the index');
    for(const k of [Buffer.alloc(0),Buffer.from('abc'),bytesOf(65,1),bytesOf(4096,2).subarray(9,700)])assert.deepEqual(x.selectorHash(k),parentHash(width)(k),label+': the parent\'s prefix');
  }
});

test('(d) EQUAL: the same operations give the same find results, page fill and page bytes as the parent\'s default hash',ctx=>{
  const on=new OwnerMemoryLedger({stage3A:true});
  for(const count of [400,6000]){
    const head=new SelectorIndex(undefined,on),parent=new SelectorIndex(parentHash(8),on,undefined,8);
    assert.deepEqual([head.hashBytes,head.entryBytes,head.pageCapacity],[parent.hashBytes,parent.entryBytes,parent.pageCapacity]);
    const a=ops(head,count,SEED+count),b=ops(parent,count,SEED+count);
    assert.deepEqual(a.log,b.log,count+': the same operation results');
    assert.equal(head.size,parent.size);assert.deepEqual(head.pageFill(),parent.pageFill(),count+': the same page fill');
    for(const [id,row] of a.live){const k=Buffer.from(id);assert.equal(head.find(k,comparator(a.keys)),row);assert.equal(parent.find(k,comparator(b.keys)),row);}
    const pa=pageBytes(head),pb=pageBytes(parent);assert.ok(pa.length>0);assert.ok(pa.equals(pb),count+': the same page bytes');
    assert.deepEqual(head.metrics(),parent.metrics());
    const digest=createHash('sha256').update(JSON.stringify(a.log)).update(pa).digest('hex');
    ctx.diagnostic('R16 EQUAL '+count+' operations: pages '+head.pageCount+', fill '+head.pageFill().join(',')+', digest '+digest);
  }
});
