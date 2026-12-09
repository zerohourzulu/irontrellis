// MEM-01 3B commit 16 (3B-IMPL-NOTE-01 row 3B-R17: a seeded model test per trusted-memory structure, the seed in the
// receipt; RULINGS-07 F1). Builder (Claude), 20 Nov 2026. The known-root memo (KnownRootMemo: a position's root in a
// private packet file, found through an order index of 8-byte position keys) had one fixed-seed sequence in
// ledger-3b-slab-sites (400 positions, 1,200 steps, GOLD bytes pinned). This row draws a new program every run:
//  MODEL  a random program (seed printed; IRONTRELLIS_TEST_ROOT_MEMO_SEED replays one) on a stage-3A ledger, an option-off
//         ledger and no ledger, against a Map: 20,000 steps over 6,000 positions (sparse, dense runs and a few near
//         2^53): set (new, the same root again, a replacement), get of present, absent and invalid positions; every answer
//         equal to the Map's after every step; the known positions, writes and replacements equal the model's counts; at
//         the end every position reads back; the ledgers audit clean and close.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {KnownRootMemo} from '../src/known-root-memo.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
if(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1')setLedgerSeamsForTests({denseAudit:true});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'known-root-memo-3b-r17-'))));fs.chmodSync(d,0o700);return d;};
const outcome=fn=>{try{return {value:fn()};}catch(e){return {error:e?.detail?.reason??e?.message??String(e)};}};
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
const SEED=Number(process.env.IRONTRELLIS_TEST_ROOT_MEMO_SEED??Math.floor(Math.random()*2**31));

test('MODEL: the known-root memo on stage-3A, option-off and no ledger against a Map: 20,000 steps over 6,000 positions; every answer equal after every step; counts equal',ctx=>{
  ctx.diagnostic('root memo model seed '+SEED);
  const r=rng(SEED),positions=[];
  for(let i=0;i<6000;i++)positions.push(i<3000?i:i<5990?3000+Math.floor(r()*1e9):Number.MAX_SAFE_INTEGER-(i-5990));
  const roots=Array.from({length:64},(_,i)=>'0x'+createHash('sha256').update(SEED+':'+i).digest('hex'));
  const ledgers=[new OwnerMemoryLedger({stage3A:true}),new OwnerMemoryLedger(),undefined];
  const memos=ledgers.map(l=>new KnownRootMemo(temp(),l)),model=new Map();
  let writes=0,replacements=0;
  for(let i=0;i<20000;i++){
    const p=r(),position=r()<0.02?[-1,1.5,2**53][Math.floor(r()*3)]:positions[Math.floor(r()*positions.length)];
    if(p<0.55&&Number.isSafeInteger(position)&&position>=0){
      const root=roots[Math.floor(r()*roots.length)],old=model.get(position);
      if(old!==root){writes++;if(old!==undefined)replacements++;}model.set(position,root);
      for(const [k,m] of memos.entries())assert.deepEqual(outcome(()=>m.set(position,root)),{value:undefined},'seed '+SEED+' step '+i+' memo '+k+' set '+position);
    }else{
      for(const [k,m] of memos.entries())assert.deepEqual(outcome(()=>m.get(position)),{value:model.get(position)},'seed '+SEED+' step '+i+' memo '+k+' get '+position);
    }
    if(i%500===499)for(const [k,m] of memos.entries()){const x=m.metrics();
      assert.deepEqual([x.knownPositions,x.writes,x.replacements],[model.size,writes,replacements],'seed '+SEED+' step '+i+' memo '+k+': counts');}
  }
  for(const [k,m] of memos.entries())for(const [position,root] of model)assert.equal(m.get(position),root,'seed '+SEED+' memo '+k+' final '+position);
  ctx.diagnostic('positions '+model.size+' writes '+writes+' replacements '+replacements+' file bytes '+memos[0].metrics().fileBytes);
  assert.ok(model.size>2000&&replacements>0,'many positions, replacements');
  for(const l of ledgers)l?.audit();
  for(const m of memos)m.close();for(const l of ledgers)l?.close();
});
