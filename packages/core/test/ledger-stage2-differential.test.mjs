// MEM-01 Stage 2: T-LED-02 scripted differential (helpers in test/support/ledger-differential.mjs). The baseline ledger
// class (012699c) and the candidate run the same seeded sequences; zero differences pass, with each step on and off.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import {runSequence} from './support/ledger-differential.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
const N=Number(process.env.IRONTRELLIS_TEST_TLED02_SEQUENCES??'10000');
test('T-LED-02: scripted differential, all steps on ('+N+' sequences of up to 200 steps)',()=>{for(let s=1;s<=N;s++)runSequence(s,1+(s*7919)%200);});
for(const [label,steps] of [['2A off',{a:false}],['2B off',{b:false}],['2C off',{c:false}],['all off',{a:false,b:false,c:false}]])
  test('T-LED-02 with '+label+' (1,000 sequences)',()=>{for(let s=1;s<=1000;s++)runSequence(100000+s,1+(s*7919)%200,{stepsCandidate:steps});});
test('T-LED-02 under the dense audit (1,000 sequences)',()=>{setLedgerSeamsForTests({denseAudit:true});try{for(let s=1;s<=1000;s++)runSequence(200000+s,1+(s*7919)%200);}finally{setLedgerSeamsForTests(undefined);}});
