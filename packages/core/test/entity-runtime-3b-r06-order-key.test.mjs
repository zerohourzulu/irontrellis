// MEM-01 3B commit 7 (3B-IMPL-NOTE-01 row 3B-R06; PSEUDOCODE-06 B4; Coordinator rulings 07 (D41 yes; Fable F3) and 09 (Q5);
// TESTS-06 B11). On a stage-3A ledger the logical index orders its rows by a salted key: the namespace's tag (three bytes
// of SHA-256 over a random 16-byte salt and the namespace's JSON text), then the first-set sequence (five bytes, saturated at
// 2^40 - 1). The salt is drawn from the CSPRNG per index and never output; LEDGER.orderKeySalt (test seam, inert when
// published) lets a test see it or fix it. Option-off ledgers keep the head encoding (ruling D7). Builder (Claude), 20 Nov
// 2026. Rows:
//  LITERAL     with the salt fixed, the stage-3A order lists rows by (tag, sequence), the tags computed here from the salt;
//              option-off by (JSON name, sequence); keys() and size() agree. One salt is drawn per stage-3A index (16
//              bytes; two indexes differ), none on option-off.
//  COLLISION   four namespaces forced into one tag (names found offline for the fixed salt; the tags are checked here):
//              keys(n) authenticates exactly the rows of that tag's run (the colliding namespaces' rows included, each
//              compared in full and skipped) and no other row; a namespace alone in its tag reads its own rows only; an
//              enumeration restarted by a delete and re-add stays within twice the run. The yielded keys equal option-off.
//  B11         a seeded differential (seed printed; IRONTRELLIS_TEST_R06_SEED repeats it) of sets, deletes, re-adds,
//              discards and enumerations under mutation, over ASCII, empty, non-BMP, tied 24-byte prefixes, 4,095/4,096/
//              4,097-unit names and the colliding names, with sequences from 0, just below 2^40 - 1 (crossing saturation)
//              and above it: keys() and size() equal option-off after every event, for the fixed and a drawn salt; the
//              stage-3A index reads fewer packets.
//  BLIND-2     the D41 trace, named in the integrity matrix ("transient private byte restored before reload and seal"):
//              a second member of a long namespace is inserted while the first member's packet on disk is changed.
//              Option-off (the head encoding) compares with that packet and refuses LOGICAL_INDEX_CHECKSUM; stage-3A orders
//              the two in memory, reads no packet, and after the byte is restored enumerates both and seals (SEALED). Left
//              changed (persistent), stage-3A refuses LOGICAL_INDEX_CHECKSUM at the first read and the CLOSE seal refuses
//              WORK_FILE_MISMATCH: NOT_SEALED.
//  NO-LEAK     the drawn salt (hex, base64, base64url, raw bytes) is in no error (message, stack, cause, detail), no
//              inspection of the index or runtime, no metrics, ledger census or report.
//  PRODUCT     without the test condition (#test-seams resolved to src/seams-inert.ts) and with Object.prototype
//              .orderKeySalt set: the seam is never called; the salt is the one node:crypto's randomFillSync gave (stubbed
//              here to a known pattern), so the order follows that salt's tags.
// Red on 9f621705 (the parent): the stage-3A index there uses the head encoding and draws no salt.
// Contrast mutants (receipts): hash-only equality (a tag match taken as the namespace) makes COLLISION and B11 red; a
// truncated sequence (no full comparison at saturation) makes B11 red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {spawnSync} from 'node:child_process';
import { spawnSyncBounded } from './support/bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {setLedgerSeamsForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'order-key-'))));fs.chmodSync(d,0o700);return d;};
const DENSE=process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1';
const restoreSeams=()=>setLedgerSeamsForTests(DENSE?{denseAudit:true}:undefined);
const SALT=Buffer.from(Array.from({length:16},(_,i)=>0xa0+i));
const tagOf=(salt,name)=>createHash('sha256').update(salt).update(JSON.stringify(name)).digest().subarray(0,3);
/** Four names whose tags collide under SALT (found offline; checked in COLLISION). */
const COLLIDE=['ns:collide:68941','ns:collide:116814','ns:collide:226444','ns:collide:338959'];
const SATURATED=2**40-1;
/** A runtime whose logical index is made while the seam is set (it is read once, when a stage-3A index is made). */
function runtime(stage3A,{salt,seen}={}){
  // MEM-01 3B commit 8: a resident arena below one page keeps every row on the physical path (the packets on disk these rows
  // read, count and change) with the salted key; the resident tier has its own rows (entity-runtime-3b-r08-resident*).
  setLedgerSeamsForTests({...(DENSE?{denseAudit:true}:{}),residentRowBytes:1,orderKeySalt:drawn=>{seen?.push(Buffer.from(drawn));return salt;}});
  try{const l=new OwnerMemoryLedger({stage3A}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp(),keepMemoryLedgerOpen:true});return {l,rt:entityRuntime(state),ix:entityRuntime(state).index};}
  finally{restoreSeams();}
}
const done=o=>{o.rt.close();o.l.close();};
const event=(ix,ops)=>{ix.begin();for(const [op,name,key] of ops)op==='set'?ix.set(name,key):ix.delete(name,key);ix.commit();};
/** Every authenticated packet read of the index, by row (read() is the one checked reader keys() and the comparators use);
 * raw(row) reads without counting. */
function counting(ix){const rows=[],raw=ix.read.bind(ix);ix.read=row=>{rows.push(row);return raw(row);};return {rows,raw};}
const listed=ix=>[...ix.order.rows()].map(row=>{const [name,key,sequence]=ix.read(row);return [name,key,sequence];});
const cmpBytes=(a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b));
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};

test('LITERAL: with the salt fixed, the stage-3A order is (tag, sequence) with the tags computed from the salt; option-off keeps (JSON name, sequence); one 16-byte salt drawn per stage-3A index',()=>{
  const names=['alpha','beta','gamma','delta','epsilon','zeta','eta','theta','\u{1F600}smile','actor:a-long-shared-namespace-prefix:1','actor:a-long-shared-namespace-prefix:2',''];
  const byTag=[...names].sort((a,b)=>cmpBytes(tagOf(SALT,a),tagOf(SALT,b))),byJson=[...names].sort((a,b)=>cmpBytes(Buffer.from(JSON.stringify(a)),Buffer.from(JSON.stringify(b))));
  assert.equal(new Set(names.map(n=>tagOf(SALT,n).toString('hex'))).size,names.length,'precondition: no tag ties among these names');
  assert.notDeepEqual(byTag,byJson,'precondition: the tag order differs from the JSON order for these names');
  const seenOn=[],seenOff=[],on=runtime(true,{salt:SALT,seen:seenOn}),off=runtime(false,{salt:SALT,seen:seenOff});
  for(const o of [on,off])for(let round=0;round<3;round++)event(o.ix,names.map(n=>['set',n,'k'+round]));
  const expect=order=>order.flatMap(n=>[0,1,2].map(r=>[n,'k'+r,names.indexOf(n)+names.length*r]));
  assert.deepEqual(listed(on.ix),expect(byTag),'stage-3A: rows by (tag under the fixed salt, sequence)');
  assert.deepEqual(listed(off.ix),expect(byJson),'option-off: rows by (JSON name, sequence), as at head');
  for(const n of names){assert.deepEqual([...on.ix.keys(n)],['k0','k1','k2'],n);assert.deepEqual([...off.ix.keys(n)],['k0','k1','k2'],n);assert.equal(on.ix.size(n),3);}
  assert.equal(seenOn.length,1,'one salt drawn for the stage-3A index');assert.equal(seenOn[0].length,16);assert.equal(seenOff.length,0,'none on option-off (D7)');
  const a=[],b=[],x=runtime(true,{seen:a}),y=runtime(true,{seen:b});
  assert.ok(a.length===1&&b.length===1&&a[0].length===16&&!a[0].equals(b[0])&&!a[0].equals(Buffer.alloc(16)),'two indexes draw two different salts');
  for(const o of [on,off,x,y])done(o);
});

test('COLLISION: keys() under a forced tag collision authenticates exactly the rows of the tag run (namespaces compared in full, collisions skipped) and no other row; restarts stay within twice the run',()=>{
  const tags=COLLIDE.map(n=>tagOf(SALT,n).toString('hex'));assert.equal(new Set(tags).size,1,'precondition: the four names collide under the fixed salt: '+tags);
  const others=Array.from({length:20},(_,i)=>'other:'+i);assert.ok(others.every(n=>tagOf(SALT,n).toString('hex')!==tags[0]),'precondition: the other namespaces do not share the tag');
  const on=runtime(true,{salt:SALT}),off=runtime(false);
  for(const o of [on,off])for(let r=0;r<10;r++)event(o.ix,[...(r<5?COLLIDE.map(n=>['set',n,'m'+r]):[]),...others.map(n=>['set',n,'m'+r])]);
  const {rows:reads,raw}=counting(on.ix),run=new Set();
  for(const n of COLLIDE){
    reads.length=0;const before=on.ix.file.reads,got=[...on.ix.keys(n)],physical=on.ix.file.reads-before,count=reads.length,names=reads.map(row=>raw(row)[0]);
    assert.deepEqual(got,['m0','m1','m2','m3','m4'],n);assert.deepEqual(got,[...off.ix.keys(n)],n+': equal to option-off');
    assert.equal(count,COLLIDE.length*5,n+': exactly the rows of the tag run were authenticated (the bound: the run, 20 rows)');
    assert.equal(physical,count,n+': one packet read per authenticated row');
    assert.deepEqual([...new Set(names)].sort(),[...COLLIDE].sort(),n+': only namespaces of that tag were read');
    for(const row of reads.slice(0,count))run.add(row);
  }
  assert.equal(run.size,20,'the same 20 rows each time');
  for(const n of ['other:3','other:17']){
    reads.length=0;const before=on.ix.file.reads,got=[...on.ix.keys(n)],physical=on.ix.file.reads-before;
    assert.deepEqual(got,Array.from({length:10},(_,i)=>'m'+i),n);
    assert.deepEqual({authenticated:reads.length,physical},{authenticated:10,physical:10},n+': a namespace alone in its tag reads its own 10 rows only (the end of the tag is found in memory)');
  }
  // a delete and re-add during the enumeration restarts it; the restart resumes after the last yielded sequence.
  const mutate=o=>{o.ix.begin();const out=[];for(const k of o.ix.keys(COLLIDE[1])){out.push(k);if(out.length===2){o.ix.delete(COLLIDE[1],'m0');o.ix.set(COLLIDE[1],'m0');}}o.ix.discard();return out;};
  reads.length=0;const a=mutate(on),restartReads=reads.length;
  assert.deepEqual(a,mutate(off),'the restarted enumeration equals option-off');assert.deepEqual(a,['m0','m1','m2','m3','m4','m0']);
  assert.ok(restartReads<=2*20,'a restart re-reads at most the run once more: '+restartReads);
  done(on);done(off);
});

/** A small deterministic generator (mulberry32). */
const rng=seed=>()=>{seed|=0;seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};
const POOL=['a','b','','\u{1F600}','\u{10437}x','\u{FFFF}','ascii-key',
  'x'.repeat(23)+'A','x'.repeat(23)+'B','x'.repeat(24)+'1','x'.repeat(24)+'2',
  'n'.repeat(4095),'n'.repeat(4096),'n'.repeat(4097),...COLLIDE];
test('B11: seeded differential against option-off: sets, deletes, re-adds, discards and enumerations under mutation, sequences from 0, just below and above 2^40 - 1, fixed and drawn salts',ctx=>{
  const seed=Number(process.env.IRONTRELLIS_TEST_R06_SEED??Math.floor(Math.random()*2**31));
  ctx.diagnostic('R06 model seed '+seed);
  const reads=[];
  for(const [start,events] of [[0,160],[SATURATED-40,120],[SATURATED+7,80]]){
    const random=rng(seed+start%1000),pick=a=>a[Math.floor(random()*a.length)];
    const runs=[runtime(true,{salt:SALT}),runtime(true),runtime(false)];
    for(const o of runs)o.ix.sequence=start;
    const keyPool=['k0','k1','k2','k3','k4','k5'];
    for(let e=0;e<events;e++){
      const ops=[];for(let i=1+Math.floor(random()*4);i>0;i--)ops.push([random()<0.7?'set':'delete',pick(POOL),pick(keyPool)]);
      const enumerate=random()<0.25?pick(POOL):undefined,discard=random()<0.15;
      const outs=runs.map(o=>{const ix=o.ix;ix.begin();for(const [op,name,key] of ops)op==='set'?ix.set(name,key):ix.delete(name,key);
        let seen;if(enumerate!==undefined){seen=[];for(const k of ix.keys(enumerate)){seen.push(k);if(seen.length===1){ix.delete(enumerate,k);ix.set(enumerate,k);}}}
        if(discard)ix.discard();else ix.commit();
        return {seen,lists:POOL.map(n=>[[...ix.keys(n)],ix.size(n)])};});
      assert.deepEqual(outs[0],outs[2],'fixed salt against option-off, seed '+seed+' start '+start+' event '+e+': '+JSON.stringify(ops).slice(0,300));
      assert.deepEqual(outs[1],outs[2],'drawn salt against option-off, seed '+seed+' start '+start+' event '+e+': '+JSON.stringify(ops).slice(0,300));
    }
    reads.push([start,runs[0].ix.file.reads,runs[2].ix.file.reads]);
    for(const o of runs)done(o);
  }
  ctx.diagnostic('packet reads [start, stage-3A fixed salt, option-off]: '+JSON.stringify(reads));
  assert.ok(reads[0][1]<reads[0][2],'the stage-3A index reads fewer packets (a distinct in-memory order needs no read): '+JSON.stringify(reads[0]));
});

/** The descriptor of the key file, captured from the write that carries text. */
function captureFd(text){
  const require=createRequire(import.meta.url),cjs=require('node:fs'),real=cjs.writeSync;let fd;
  cjs.writeSync=function(f,buf,off,len){if(fd===undefined&&ArrayBuffer.isView(buf)&&typeof off==='number'&&typeof len==='number'&&Buffer.from(buf.buffer,buf.byteOffset+off,len).toString('utf8')===text)fd=f;return real.apply(this,arguments);};
  syncBuiltinESMExports();
  return {fd:()=>fd,restore(){cjs.writeSync=real;syncBuiltinESMExports();}};
}
const flip=(fd,at)=>{const b=Buffer.alloc(1);fs.readSync(fd,b,0,1,at);b[0]^=0x20;fs.writeSync(fd,b,0,1,at);};
const WF=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}];
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
test('BLIND-2 (D41; integrity matrix: transient private byte restored before reload and seal): inserting a second member of a long namespace while the first member\'s packet is changed: option-off refuses LOGICAL_INDEX_CHECKSUM, stage-3A reads no packet, enumerates both after the restore and seals; persistent: CHECKSUM at the read and WORK_FILE_MISMATCH at CLOSE',()=>{
  const NS='actor:blind-two:a-long-namespace-name';
  const trace=(stage3A,restore)=>{
    const o=runtime(stage3A),{l,rt,ix}=o;l.latchSealEligibility();
    const text=JSON.stringify([NS,'k1',0]),cap=captureFd(text);
    try{event(ix,[['set',NS,'k1']]);}finally{cap.restore();}
    const fd=cap.fd();assert.notEqual(fd,undefined,'the key file descriptor');assert.deepEqual({offset:ix.rows.get(0).offset,bytes:ix.rows.get(0).bytes},{offset:0,bytes:Buffer.byteLength(text)});
    if(stage3A)l.sealPoint('OPEN',()=>rt.workFiles());
    flip(fd,3);
    const before=ix.file.reads,insert=thrown(()=>event(ix,[['set',NS,'k2']])),insertReads=ix.file.reads-before;
    if(restore)flip(fd,3);
    let listedKeys,listError;try{listedKeys=[...ix.keys(NS)];}catch(e){listError=e;}
    const close=stage3A?thrown(()=>l.sealPoint('CLOSE',()=>rt.workFiles())):undefined;
    thrown(()=>rt.close());thrown(()=>l.close());
    return {insert:insert?.message,insertReads,listedKeys,listError:listError?.message,close:code(close),seal:l.sealOutcome().seal};
  };
  const head=trace(false,true);
  assert.equal(head.insert,'LOGICAL_INDEX_CHECKSUM','option-off (the head order encoding): the insertion compares with the changed packet');
  const transient=trace(true,true);
  assert.deepEqual(transient,{insert:undefined,insertReads:0,listedKeys:['k1','k2'],listError:undefined,close:undefined,seal:'SEALED'},'stage-3A: ordered in memory, no packet read; restored before reload and seal');
  const persistent=trace(true,false);
  assert.deepEqual(persistent,{insert:undefined,insertReads:0,listedKeys:undefined,listError:'LOGICAL_INDEX_CHECKSUM',close:WF,seal:'NOT_SEALED'},'stage-3A, persistent: refused at the first checked read and by the CLOSE seal');
});

const forms=salt=>[salt.toString('hex'),salt.toString('hex').toUpperCase(),salt.toString('base64'),salt.toString('base64url'),salt.toString('base64').replace(/=+$/,'')];
function leaks(salt,texts){const found=[];for(const t of texts){const s=String(t);for(const f of forms(salt))if(s.includes(f))found.push(f);if(Buffer.from(s,'latin1').includes(salt)||Buffer.from(s,'utf8').includes(salt))found.push('raw');}return found;}
test('NO-LEAK: the drawn salt is in no error, inspection, metric, census or ledger report',()=>{
  const seen=[],o=runtime(true,{seen}),{l,rt,ix}=o;
  for(let r=0;r<4;r++)event(ix,[['set','actor:no-leak','k'+r],['set','other','k'+r]]);
  const texts=[];
  const collect=e=>{if(e===undefined)return;texts.push(e.message,e.stack,util.inspect(e,{depth:20,showHidden:true}),JSON.stringify({...e}),JSON.stringify(e.detail??null));if(e.cause)collect(e.cause);for(const x of e.errors??[])collect(x);for(const x of e.cleanupErrors??[])collect(x);};
  collect(thrown(()=>ix.set('x','y')));
  collect(thrown(()=>{ix.begin();ix.begin();}));ix.discard();
  // a refused checked read (the bytes a packet read returns are changed), then the enumeration's error
  const file=ix.file,read=file.read;file.read=function(...a){const b=Buffer.from(read.apply(file,a));b[2]^=1;return b;};
  collect(thrown(()=>[...ix.keys('actor:no-leak')]));delete file.read;
  texts.push(util.inspect(ix,{depth:4,showHidden:true}),util.inspect(rt,{depth:2,showHidden:true}),JSON.stringify(ix.metrics()),JSON.stringify(rt.metrics()));
  for(const fn of [()=>l.sealCensus(),()=>l.workFileInputs(),()=>l.settleCensus(),()=>l.sampleArithmeticCensus(),()=>l.slabCensus(),()=>l.classifiedBacking(),()=>l.snapshot()]){try{texts.push(util.inspect(fn(),{depth:8}));}catch(e){collect(e);}}
  done(o);
  assert.equal(seen.length,1,'not vacuous: the salt the index drew');
  assert.ok(texts.length>15,'not vacuous: '+texts.length+' texts');
  assert.ok(texts.some(t=>String(t).includes('LOGICAL_INDEX_CHECKSUM')),'not vacuous: the refused read is among them');
  assert.deepEqual(leaks(seen[0],texts),[],'no form of the salt in any text');
});

test('PRODUCT: without the test condition the seam is inert (an Object.prototype orderKeySalt is never called) and the salt is the one node:crypto randomFillSync gives',()=>{
  const P=Buffer.from(Array.from({length:16},(_,i)=>0x11*(i%15+1))),S2=Buffer.alloc(16,0x42);
  const names=['alpha','beta','gamma','delta','epsilon','zeta','eta','theta','iota','kappa'];
  const order=f=>[...names].sort((a,b)=>cmpBytes(f(a),f(b)));
  const byP=order(n=>tagOf(P,n)),byS2=order(n=>tagOf(S2,n)),byJson=order(n=>Buffer.from(JSON.stringify(n)));
  assert.ok(JSON.stringify(byP)!==JSON.stringify(byS2)&&JSON.stringify(byP)!==JSON.stringify(byJson),'precondition: three different orders');
  const u=n=>new URL(n,import.meta.url).href;
  const child=`import {registerHooks,createRequire,syncBuiltinESMExports} from 'node:module';
let served=0,seam=0,draws=0;
registerHooks({resolve(specifier,context,next){if(specifier==='#test-seams'){served++;return {url:${JSON.stringify(u('../src/seams-inert.ts'))},shortCircuit:true};}return next(specifier,context);}});
Object.defineProperty(Object.prototype,'orderKeySalt',{value:()=>{seam++;return new Uint8Array(16).fill(0x42);},configurable:true,writable:true});
const require=createRequire(import.meta.url),crypto=require('node:crypto'),real=crypto.randomFillSync;
crypto.randomFillSync=function(buf,...rest){if(buf instanceof Uint8Array&&buf.byteLength===16&&rest.length===0){draws++;buf.set(${JSON.stringify([...P])});return buf;}return real.call(this,buf,...rest);};syncBuiltinESMExports();
const seams=await import(${JSON.stringify(u('../src/seams-inert.ts'))});
const {OwnerMemoryLedger}=await import(${JSON.stringify(u('../src/owner-memory-ledger.ts'))}),{createOrdinaryReplayState}=await import(${JSON.stringify(u('../src/state.ts'))}),{FORMAT2}=await import(${JSON.stringify(u('../src/s1/foundation.ts'))}),{installEntityRuntime,entityRuntime}=await import(${JSON.stringify(u('../src/entity-runtime.ts'))});
let added;try{Object.defineProperty(seams.LEDGER,'orderKeySalt',{value:()=>undefined});added='ADDED';}catch(e){added=e.name;}
const l=new OwnerMemoryLedger({stage3A:true}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:process.argv[1]});
const ix=entityRuntime(state).index,names=${JSON.stringify(names)};
ix.begin();for(const n of names)ix.set(n,'k');ix.commit();
const order=[...ix.order.rows()].map(r=>ix.read(r)[0]);entityRuntime(state).close();
console.log(JSON.stringify({served:served>0,condition:(process.env.NODE_OPTIONS??'')!=='',seamsLive:seams.SEAMS_LIVE,ledgerFrozenEmpty:Object.isFrozen(seams.LEDGER)&&Reflect.ownKeys(seams.LEDGER).length===0&&Object.getPrototypeOf(seams.LEDGER)===null,added,seam,draws,order}));`;
  const r=spawnSyncBounded(process.execPath,['--experimental-strip-types','--no-warnings','--input-type=module','-e',child,temp()],{encoding:'utf8',timeout:60_000,env:{...process.env,NODE_OPTIONS:''}});
  assert.equal(r.status,0,r.stdout+r.stderr);
  const got=JSON.parse(r.stdout.trim().split('\n').pop());
  assert.deepEqual(got,{served:true,condition:false,seamsLive:false,ledgerFrozenEmpty:true,added:'TypeError',seam:0,draws:1,order:byP},'product build: the CSPRNG salt orders the rows; the seam is unreachable');
});
