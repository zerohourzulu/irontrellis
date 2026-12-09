// Test support (MEM-01 3B commit 6, ROUTE rows): one held combined replay in a fresh process, as the T-LED-03/04 child,
// on a ledger with or without the stage-3A option, its samples answered by the scope totals or by the baseline body
// (steps.a off). Prints {log, census}. Args: totals|baseline on|off budget|"" history tmp
import fs from 'node:fs';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {outcome,observe} from './ledger-differential.mjs';
import {replayHeldWithCombinedOwner} from '../../src/replay-held-combined-owner.ts';
import {setLedgerSeamsForTests} from '#test-seams';
const [body,option,budget,file,tmp]=process.argv.slice(2);
const log=[];
class Observed extends OwnerMemoryLedger{commit(){const r=outcome(()=>super.commit());log.push(['commit',r,observe(this)]);if(r.err)throw new Error(r.err.message);}
  close(){const r=outcome(()=>super.close());log.push(['close',r,observe(this)]);if(r.err)throw new Error(r.err.message);}}
if(body==='baseline')setLedgerSeamsForTests({...(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:{}),steps:{a:false}});
const L=new Observed(option==='on'?{stage3A:true}:{});
if(body==='baseline')setLedgerSeamsForTests(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:undefined);
const fd=fs.openSync(file,'r');
try{const replay=replayHeldWithCombinedOwner(fd,{memoryLedger:L,plannedRoots:[0],storeOptions:{tempParent:tmp,...(budget===''?{}:{bodyBudgetBytes:Number(budget)})}});
  log.push(['construction',observe(L)]);replay.withRead(()=>log.push(['read-frame',observe(L)]));
  log.push(['memoryInputs',outcome(()=>replay.memoryInputs())]);replay.recordView?.close();log.push(['after-close',observe(L)]);}
finally{fs.closeSync(fd);}
process.stdout.write(JSON.stringify({log,census:L.sampleArithmeticCensus()}));
