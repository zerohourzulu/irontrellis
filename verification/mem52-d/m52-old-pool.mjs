// Exercise the oracle's normal file-store replay. The hook only counts real allocations.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {registerHooks} from 'node:module';
import {pathToFileURL} from 'node:url';

const [tree,fixture]=process.argv.slice(2).map(p=>path.resolve(p));
const oracle=execFileSync('git',['-C',tree,'rev-parse','HEAD'],{encoding:'utf8'}).trim();
assert.equal(oracle,'04aa0cbb764f7a236baad47828fb44349332bdca');
const file=name=>pathToFileURL(path.join(tree,'packages/core',name)).href;
let peak=0;
globalThis.mem52OldPool=n=>{peak=Math.max(n,peak);};
registerHooks({load(url,context,next){
  const loaded=next(url,context);
  if(url!==file('src/crypto/parallel-verify.ts'))return loaded;
  const source=String(loaded.source), site='this.#batches.push(batch);';
  assert.equal(source.split(site).length,2);
  return {...loaded,source:source.replace(site,site+'globalThis.mem52OldPool(this.#batches.length);')};
}});
const {openHistoryStore}=await import(file('src/store.ts'));
const {speculationStats}=await import(file('src/crypto/parallel-verify.ts'));
const {setVerifyThreadsForTests}=await import(file('test/support/seams-live.mjs'));
const manifest=JSON.parse(fs.readFileSync(path.join(fixture,'manifest.json')));
await setVerifyThreadsForTests(2,{stalled:true,stallMs:2});
try{
  const store=openHistoryStore(path.join(fixture,'history.jsonl'),{witness:false});
  const state=store.state(), stats=speculationStats(),root=state.stateRoots.at(-1);
  console.log(JSON.stringify({oracle,head:state.head,root,stats,peak,expectedOldPeak:Math.ceil(manifest.signedEvents/256)}));
  assert.deepEqual({...state.head},manifest.head);
  assert.equal(root,manifest.root);assert.ok(stats.queued>=50000);
  assert.equal(peak,Math.ceil(manifest.signedEvents/256));assert.ok(peak<=8,'unfinished signature batches exceed eight');
}finally{await setVerifyThreadsForTests(undefined);}
