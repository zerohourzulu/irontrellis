// MEM-01 3B commit 2 (S7-Q1, 3B-R13; RULINGS-07 §1 Blind-1), Builder's coding agent, 19 Nov 2026. The blind design review
// (REVIEW-06-BLIND finding 1): "The metadata reader gets both a frame and its expected checksum from the same file ... Bind
// each frame to its file and offset with an authenticator rooted in owner memory, and verify it before using the value.
// Keep the whole-file sweep for dead bytes. Test a substituted, internally consistent frame with an otherwise clean sweep
// and require refusal at the read." The refusal is the work file's existing one (DESIGN-06 failure matrix: READ_UNAVAILABLE
// / WORK_FILE_MISMATCH, a RecordStoreError).
// Each attack writes through the work file's own descriptor (taken from the WorkFile hooks) between the append and the read:
//  - SUBST: the frame is replaced by a frame of equal length for the same key with another value, its header checksum
//    recomputed (internally consistent: the file's own check accepts it).
//  - TRUNC: the frame is replaced by a shorter consistent frame (the same key, a prefix of its value; length field and
//    checksum recomputed); the old frame's tail is left behind as dead bytes.
//  - MOVED: an older, genuine frame of the same key is copied over the newer one (equal length; a replay of real bytes at
//    another offset).
// After the refused read the original bytes are put back and reads succeed again. 3B commit 4: on a stage-3A ledger the
// real QUERY-phase seal sweep then runs over the restored file (it passes; contrast rows below leave the substitute in place
// and the sweep refuses); without a ledger and on an option-off ledger (no seal registry, D7) the restored file is compared
// byte for byte with what was appended. Each row runs without a ledger, on an option-off ledger and on a stage-3A ledger.
//  - MAP: the authenticator table holds one 40-byte row per frame (segments of 32, 64, ... rows), and the ledger counts
//    its segments as tables on both ledger kinds.
//  - GOLD: an honest run (three tables, string and number keys, replacements, values with buffers and over 2,048 bytes, a
//    sequence set) gives the work file's bytes, stats(), entries and sequence values pinned at 92a155a (D42 byte-exact).
// S7Q1_PRINT_GOLD=1 prints the GOLD values instead of asserting them.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {serialize,deserialize} from 'node:v8';
import {InspectMetadataWork,InspectSequenceSet} from '../src/inspect-metadata-work.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {tracked} from './support/tmp.mjs';

const HEADER=44;
const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'s7q1-'))));fs.chmodSync(d,0o700);return d;};
const sha=(...parts)=>{const h=createHash('sha256');for(const p of parts)h.update(p);return h.digest('hex');};
const LEDGERS={'no ledger':()=>undefined,'option-off':()=>new OwnerMemoryLedger(),'stage-3A':()=>new OwnerMemoryLedger({stage3A:true})};
const PRINT=process.env.S7Q1_PRINT_GOLD==='1';

/** A work instance whose descriptor the test can write through (the attacker's view of the private file). */
function open(make){
  const l=make();let fd;const appends=[];
  const w=new InspectMetadataWork(temp(),{wrote:(f,offset,n)=>{fd=f;appends.push([offset,n]);}},l);
  return {w,l,appends,fd:()=>fd};
}
const fileBytes=fd=>{const n=fs.fstatSync(fd).size,b=Buffer.alloc(n);if(n)fs.readSync(fd,b,0,n,0);return b;};
function frameAt(fd,offset){
  const header=Buffer.alloc(HEADER);fs.readSync(fd,header,0,HEADER,offset);
  const length=header.readUInt32LE(0),payload=Buffer.alloc(length);fs.readSync(fd,payload,0,length,offset+HEADER);
  const [key,first,value]=deserialize(payload);
  return {bytes:Buffer.concat([header,payload]),previousPlus:header.readDoubleLE(4),key,first,value};
}
/** A frame in the file's format whose header checksum is correct for its own bytes. */
function consistentFrame(previousPlus,key,first,value){
  const payload=serialize([key,first,value]),header=Buffer.alloc(HEADER);
  header.writeUInt32LE(payload.length,0);header.writeDoubleLE(previousPlus,4);
  createHash('sha256').update(header.subarray(0,12)).update(payload).digest().copy(header,12);
  const frame=Buffer.concat([header,payload]);
  assert.equal(sha(frame.subarray(0,12),frame.subarray(HEADER)),frame.subarray(12,HEADER).toString('hex'),'the substitute is internally consistent');
  return frame;
}
const write=(fd,bytes,offset)=>assert.equal(fs.writeSync(fd,bytes,0,bytes.length,offset),bytes.length);
/** The read must refuse with the work file's mismatch; the message names what an unchecked read returned instead. */
function refuses(read,what){
  let got,error;try{got=read();}catch(e){error=e;}
  assert.ok(error!==undefined,what+': the read must refuse; it returned '+JSON.stringify(got));
  assert.deepEqual([error.name,error.code,{...error.detail}],['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}],what+': '+error);
}
/** After the bytes are put back, reads succeed. On a stage-3A ledger the file then gets the real seal sweep: the
 * QUERY phase that runs when the query's metadata work ends (3B commit 4) passes over the restored file, which closes
 * sealed. Option-off and ledger-less work has no seal registry (it is a stage-3A feature, D7): there the restored
 * bytes are compared with what was appended instead, and the close runs no phase. */
function cleanSweep(c,honest,check,what){
  check();
  if(c.l?.stage3A){
    const before=c.l.sealCensus();
    c.w.close();
    const after=c.l.sealCensus();
    assert.deepEqual({query:after.phases.QUERY-before.phases.QUERY,sealed:after.closedSealed-before.closedSealed,unverified:after.closedUnverified-before.closedUnverified},{query:1,sealed:1,unverified:0},what+': the QUERY sweep of the restored file passes and it closes sealed');
    return;
  }
  assert.deepEqual(fileBytes(c.fd()),honest,what+': with the original bytes back, the file is byte-identical to the appended frames');
  if(c.l)assert.deepEqual({...c.l.sealCensus()},{tracked:false},what+': no seal registry on this ledger');
}
/** Contrast for the stage-3A rows: the substitute left in place, the QUERY sweep at the end of the query refuses. */
function sweepRefuses(c,what){
  const e=(()=>{try{c.w.close();}catch(error){return error;}return undefined;})();
  assert.deepEqual(e===undefined?undefined:[e.name,e.code,{...e.detail}],['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_MISMATCH'}],what+': the QUERY sweep refuses the substituted file');
  const census=c.l.sealCensus();assert.deepEqual({query:census.phases.QUERY,unverified:census.closedUnverified},{query:0,unverified:1});
}
function finish(c){c.w.close();if(c.l){c.l.sample();c.l.close();}}

for(const [name,make] of Object.entries(LEDGERS)){
  test('S7-Q1 SUBST, '+name+': a consistent frame of equal length substituted between append and read refuses at the read (WORK_FILE_MISMATCH); a later sweep is clean',()=>{
    const c=open(make),t=c.w.table('alpha');
    t.set('k','aaaa');t.set(7,{n:1});t.set('other',Buffer.from([1,2,3]));
    const fd=c.fd(),honest=fileBytes(fd),f=frameAt(fd,0);
    assert.equal(f.value,'aaaa');assert.ok(f.key.endsWith('\0sk'));
    const substitute=consistentFrame(f.previousPlus,f.key,f.first,'bbbb');
    assert.equal(substitute.length,f.bytes.length,'equal length: nothing else in the file moves');
    write(fd,substitute,0);
    refuses(()=>t.get('k'),'get');
    refuses(()=>t.has('k'),'has');
    refuses(()=>[...t.entries()],'entries');
    write(fd,f.bytes,0);
    cleanSweep(c,honest,()=>{assert.equal(t.get('k'),'aaaa');assert.deepEqual([...t.entries()].map(([k])=>k),['k',7,'other']);},'SUBST');
    finish(c);
  });
  test('S7-Q1 TRUNC, '+name+': a shorter consistent frame (the value cut, length and checksum recomputed) refuses at the read; a later sweep is clean',()=>{
    const c=open(make),t=c.w.table('alpha');
    t.set('k','abcdefgh');t.set('z',5);
    const fd=c.fd(),honest=fileBytes(fd),f=frameAt(fd,0);
    const truncated=consistentFrame(f.previousPlus,f.key,f.first,'abcd');
    assert.ok(truncated.length<f.bytes.length,'the frame is shorter');
    write(fd,truncated,0);
    refuses(()=>t.get('k'),'get');
    write(fd,f.bytes,0);
    cleanSweep(c,honest,()=>{assert.equal(t.get('k'),'abcdefgh');assert.equal(t.get('z'),5);},'TRUNC');
    finish(c);
  });
  test('S7-Q1 MOVED, '+name+': a genuine older frame copied to the newer frame\'s offset refuses at the read; a later sweep is clean',()=>{
    const c=open(make),t=c.w.table('alpha');
    t.set('k','v1');t.set('k','v2');
    const fd=c.fd(),honest=fileBytes(fd);
    assert.equal(c.appends.length,2);const [[a,lengthA],[b,lengthB]]=c.appends;
    assert.equal(lengthA,lengthB,'equal lengths');
    const older=frameAt(fd,a),newer=frameAt(fd,b);
    assert.deepEqual([older.value,newer.value],['v1','v2']);
    write(fd,older.bytes,b);
    refuses(()=>t.get('k'),'get');
    write(fd,newer.bytes,b);
    cleanSweep(c,honest,()=>{assert.equal(t.get('k'),'v2');assert.deepEqual([...t.entries()],[['k','v2']]);},'MOVED');
    finish(c);
  });
  test('S7-Q1 MAP, '+name+': one 40-byte authenticator row per frame in segments of 32, 64, ... rows; the ledger counts the segments as tables',()=>{
    const c=open(make),t=c.w.table('alpha');
    const tables=()=>c.l.classifiedAllocationSamples().peaks.tables;
    assert.deepEqual({...c.w.authenticators()},{rows:0,segments:0,bytes:0},'nothing is allocated before the first frame');
    if(c.l){c.l.sample();assert.equal(tables(),4096*8,'before any frame: the bucket heads only');}
    for(let i=0;i<32;i++)t.set(i,i);
    assert.deepEqual({...c.w.authenticators()},{rows:32,segments:1,bytes:32*40});
    t.set(32,32);
    assert.deepEqual({...c.w.authenticators()},{rows:33,segments:2,bytes:(32+64)*40},'the second segment is twice the first');
    if(c.l){c.l.sample();assert.equal(tables(),4096*8+(32+64)*40,'the ledger counts the heads and both segments as tables');}
    assert.deepEqual([...c.w.privateMemoryBuffers()].map(b=>b.length),[4096*8,32*40,64*40]);
    // Past the doublings (32 << 9 = 16,384 rows per segment from the tenth): 40,000 frames, every one found by its offset.
    for(let i=33;i<40000;i++)t.set(i,i);
    const sizes=[...c.w.privateMemoryBuffers()].slice(1).map(b=>b.length/40);
    assert.deepEqual(sizes,[32,64,128,256,512,1024,2048,4096,8192,16384,16384],'doubling to 16,384 rows, then 16,384 each');
    assert.deepEqual({...c.w.authenticators()},{rows:40000,segments:11,bytes:sizes.reduce((a,b)=>a+b,0)*40});
    if(c.l){c.l.sample();assert.equal(tables(),4096*8+sizes.reduce((a,b)=>a+b,0)*40);}
    for(let i=0;i<40000;i+=1+(i%97))assert.equal(t.get(i),i);
    assert.equal(t.get(39999),39999);
    finish(c);
    assert.deepEqual([...c.w.privateMemoryBuffers()],[],'closed: nothing is shown');
  });
}

// 3B commit 4 contrast for the flipped rows (stage-3A only): the same three attacks, the substitute left in place; the
// QUERY sweep refuses at the end of the query.
test('S7-Q1 SUBST, stage-3A, substitute left in place: the QUERY seal sweep refuses (WF)',()=>{
  const c=open(LEDGERS['stage-3A']),t=c.w.table('alpha');t.set('k','aaaa');t.set(7,{n:1});
  const fd=c.fd(),f=frameAt(fd,0);write(fd,consistentFrame(f.previousPlus,f.key,f.first,'bbbb'),0);
  sweepRefuses(c,'SUBST');finish(c);
});
test('S7-Q1 TRUNC, stage-3A, substitute left in place: the QUERY seal sweep refuses (WF)',()=>{
  const c=open(LEDGERS['stage-3A']),t=c.w.table('alpha');t.set('k','abcdefgh');t.set('z',5);
  const fd=c.fd(),f=frameAt(fd,0);write(fd,consistentFrame(f.previousPlus,f.key,f.first,'abcd'),0);
  sweepRefuses(c,'TRUNC');finish(c);
});
test('S7-Q1 MOVED, stage-3A, substitute left in place: the QUERY seal sweep refuses (WF)',()=>{
  const c=open(LEDGERS['stage-3A']),t=c.w.table('alpha');t.set('k','v1');t.set('k','v2');
  const fd=c.fd(),[[a],[b]]=c.appends;write(fd,frameAt(fd,a).bytes,b);
  sweepRefuses(c,'MOVED');finish(c);
});

// GOLD, pinned at 92a155a (S7Q1_PRINT_GOLD=1): the work file's bytes, stats(), entries and the sequence values.
const GOLD={run:{file:"1e89ca528d49460286660baa404377d75d189d7e81ad34d44f0886644e96493e",
  stats:"{\"bucketBytes\":32768,\"maximumFrameBytes\":2549,\"frames\":701,\"fileBytes\":194805,\"dependencyLiveBytes\":194805,\"incompleteTailBytes\":0,\"compactions\":0}",
  outputs:"2d4467e99d314b84e812a0f132585d2947f1a6502e56dd8e721b191a2517ce02"}};
function rng(seed){let s=seed>>>0;return()=>{s=(Math.imul(s,1664525)+1013904223)>>>0;return s/4294967296;};}
for(const [name,make] of Object.entries(LEDGERS)){
  test('S7-Q1 GOLD, '+name+': an honest run gives the work file bytes and outputs pinned at 92a155a (D42 byte-exact)',()=>{
    const c=open(make),r=rng(31),tables=['alpha','beta','gamma'].map(s=>c.w.table(s)),refs=tables.map(()=>new Map()),seq=new InspectSequenceSet(c.w),seqRef=new Set();
    for(let i=0;i<600;i++){const k=Math.floor(r()*3),key=r()<0.5?Math.floor(r()*90):'k'+Math.floor(r()*90);
      if(r()<0.6){const value={i,s:'v'.repeat(r()<0.1?2500:Math.floor(r()*200)),b:Buffer.from([i&255,1,2])};tables[k].set(key,value);refs[k].set(key,value);}
      else assert.deepEqual(tables[k].get(key),refs[k].get(key));
      if(i%7===0){const n=1+Math.floor(r()*99999);seq.add(n);seqRef.add(n);}}
    const view=tables.map((t,i)=>{const got=[...t.entries()];assert.deepEqual(got,[...refs[i].entries()]);return got;});
    const values=[...seq.values()];assert.deepEqual(values,[...seqRef].sort((a,b)=>a-b));
    const got={file:sha(fileBytes(c.fd())),stats:JSON.stringify(c.w.stats()),outputs:sha(JSON.stringify(view),JSON.stringify(values))};
    finish(c);
    if(PRINT){console.log('GOLD '+JSON.stringify([name,got]));return;}
    assert.deepEqual(got,GOLD.run,name);
  });
}
