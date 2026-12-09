import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { registerHooks } from 'node:module';
const root = new URL('../../packages/mcp-gateway/dist/',import.meta.url);
const copy = new URL('snapshot2.js',root).href;
const mark='const r = streamHeldFile(opened, (chunk) => writeAllHeld(out, chunk));';
registerHooks({load(url,ctx,next) {
  const r=next(url,ctx);
  if (url!==copy) return r;
  const s=String(r.source);
  assert.equal(s.split(mark).length,2);
  console.log(JSON.stringify({copy,sha:createHash('sha256').update(s).digest('hex')}));
  return {...r,source:s.replace(mark,'const r = streamHeldFile(opened, (chunk) => { if (name === "history.jsonl") globalThis.mem52Copy(chunk); writeAllHeld(out, chunk); });')};
}});
const { snapshotCase }=await import(new URL('operations.js',root));
const tmp=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'m12-stream-')));
const storage=path.join(tmp,'records');
fs.mkdirSync(storage,{mode:0o700});
try {
  for(const name of ['migrated-format1-v2','migrated-legacy-v2']) {
    const file=path.resolve(process.argv[2], 'formats',name+'.jsonl'), hash=createHash('sha256'), chunks=[];
    globalThis.mem52Copy=chunk=>{chunks.push(chunk.byteLength); hash.update(chunk);};
    const report=snapshotCase({historyFile:file,storage,directory:path.join(tmp,name)});
    const expected=createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    assert.equal(report.memory.mode,'ORDINARY');
    assert.ok(chunks.length);
    assert.equal(hash.digest('hex'),expected);
    assert.equal(chunks.reduce((a,b)=>a+b,0),fs.statSync(file).size);
    console.log(JSON.stringify({name,chunks,historySha:expected,memory:report.memory}));
  }
} finally {fs.rmSync(tmp,{recursive:true});}
