// Test support (MEM-01 Stage 2, T-LED-03/04): one whole combined replay in a fresh process, so the Node Buffer pool
// starts in the same state for the baseline and the candidate (small Buffers share pool ArrayBuffers, and the
// ledger counts ArrayBuffers). Prints the observation log as JSON. Args: baseline|candidate dense|sparse budget|"" history tmp
import fs from 'node:fs';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {Baseline,outcome,observe} from './ledger-differential.mjs';
import {replayHeldWithCombinedOwner} from '../../src/replay-held-combined-owner.ts';
const [which,mode,budget,file,tmp]=process.argv.slice(2),dense=mode==='dense',Base=which==='baseline'?Baseline:OwnerMemoryLedger;
const log=[];
class Observed extends Base{commit(){const r=outcome(()=>super.commit());if(dense)log.push(['commit',r,observe(this)]);if(r.err)throw new Error(r.err.message);}
  refuse(){const r=outcome(()=>super.refuse());if(dense)log.push(['refuse',r,observe(this)]);if(r.err)throw new Error(r.err.message);}
  close(){const r=outcome(()=>super.close());log.push(['close',r,observe(this)]);if(r.err)throw new Error(r.err.message);}}
const L=new Observed(),fd=fs.openSync(file,'r');
try{const replay=replayHeldWithCombinedOwner(fd,{memoryLedger:L,plannedRoots:[0],storeOptions:{tempParent:tmp,...(budget===''?{}:{bodyBudgetBytes:Number(budget)})}});
  log.push(['construction',observe(L)]);replay.withRead(()=>log.push(['read-frame',observe(L)]));
  log.push(['memoryInputs',outcome(()=>replay.memoryInputs())]);replay.recordView?.close();log.push(['after-close',observe(L)]);}
finally{fs.closeSync(fd);}
process.stdout.write(JSON.stringify(log));
