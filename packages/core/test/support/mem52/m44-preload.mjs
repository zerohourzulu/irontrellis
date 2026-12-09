// Attach to a separately owned, paged-all Group A or refusal authorization run.
// One trace per child even when a worker launches multiple test processes.
import fs from 'node:fs';
import path from 'node:path';
import {installObserver} from './observer.mjs';
import {LEDGER} from '../seams-live.mjs';
const directory=process.env.MEM52_TRACE_DIRECTORY;
if(!directory)throw Error('set MEM52_TRACE_DIRECTORY to the private receipt directory');
const trace=fs.openSync(path.join(directory,`memory-${process.pid}.jsonl`),'wx',0o600);
const ids=new WeakMap();
let owners=0,commits=0;
const obs=installObserver({emit(row,owner){
  if(!ids.has(owner))ids.set(owner,++owners);
  if(row.phase==='commit')commits++;
  fs.writeSync(trace,JSON.stringify({owner:ids.get(owner),...row})+'\n');
}});
if(LEDGER.pass!==undefined)throw Error('held pass callback is already installed');
LEDGER.pass=(owner,counts)=>obs.boundary(owner,'pass-complete',counts());
process.on('exit',()=>{
  const violations=obs.failures();
  fs.writeSync(trace,JSON.stringify({owners,commits,violations})+'\n');
  fs.closeSync(trace);
  if(Object.keys(violations).some(k=>k!=='arrayBuffers') && !process.exitCode)process.exitCode=1;
  delete LEDGER.pass;obs.clear();
});
