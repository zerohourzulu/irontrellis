import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const [old,corpus,files] = process.argv.slice(2);
const {openHistoryStore} = await import(pathToFileURL(path.resolve(old,'packages/core/src/store.ts')));
const rows = fs.readFileSync(path.join(corpus,'cases.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
let errors=0;
for(const row of rows.filter(r=>r.kind==='length-8388609')) {
  const file=path.join(files,row.id+'.jsonl'),sha=createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  assert.equal(sha,row.sha256);
  let store;
  try {
    store=openHistoryStore(file,{inspect:true});
    const s=store.state();
    assert.equal(s.events.length,row.events);
    console.log(JSON.stringify({id:row.id,sha256:sha,accepted:true,events:s.events.length,head:s.head}));
  } catch (e) {errors++;console.log(JSON.stringify({id:row.id,sha256:sha,code:e.code,message:e.message,detail:e.detail}));}
  finally {store?.close();}
}
process.exitCode=errors?1:0;
