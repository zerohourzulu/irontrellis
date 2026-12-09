// Reuse the edition-03 M20 corpus and its held-reader verdicts, including all formats.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {loadBytes} from '../../../src/store.ts';
import {defaultReplayHooks} from '../../../src/replay.ts';
import {directCase} from './direct-case.mjs';
const [manifest,verdicts,dir]=process.argv.slice(2);
const rows=file=>fs.readFileSync(file,'utf8').trim().split('\n').filter(x=>x.startsWith('{')).map(x=>JSON.parse(x));
const prior=new Map(rows(verdicts).map(r=>[r.id,r]));
// MR-335 class S (M20-39), MR-427 S05b-v2: the archived verdicts predate the closed INVALID_HISTORY reason (b1b2065f; c87ce103 for
// NOT_CANONICAL) and MR-428's duplicate-key text (1183d385). Every refusing case must carry the closed reason of its generator kind
// (generate-m20.py); a refusing case with no mapping fails (fail closed). The legacy and format-1 length cases pad one line with
// spaces, so the line is not canonical (store.ts canonical-line check): NOT_CANONICAL. HISTORY_REJECTED is only for events that do
// not replay, which no M20 case has.
const REASON={eventByte:'RECORD_INTEGRITY',recordHash:'RECORD_INTEGRITY',previousHash:'HASH_CHAIN',invalidUtf8:'INVALID_UTF8',
  duplicateKey:'DUPLICATE_KEY','number1.0':'UNPARSABLE',bom:'BYTE_ORDER_MARK',cut:'INCOMPLETE_RECORD',cap:'FILE_TOO_LARGE'};
function expectedRefusal(c,v){
  const reason=v.detail?.reason??(c.kind.startsWith('length-')&&c.format!=='format2'?'NOT_CANONICAL':REASON[c.kind]);
  assert.ok(reason,`MR-427 S05b-v2: no closed INVALID_HISTORY reason mapped for ${c.id}`);
  // MR-428 (1183d385): a duplicate key gives DUPLICATE_KEY's text on every line; the archive has that text only at line 0.
  const message=c.kind==='duplicateKey'&&c.position!==0?prior.get('format2-duplicateKey-0').held.message.replace(/^record 0:/,`record ${c.position}:`):v.message;
  return {code:v.code,detail:{...v.detail,reason},message};
}
let violations=0,applied=0,ran=0;
for(const c of rows(manifest)){
  const file=path.join(dir,c.id+'.jsonl'), expected=prior.get(c.id);
  const h=createHash('sha256');for await(const part of fs.createReadStream(file))h.update(part);
  assert.equal(h.digest('hex'),c.sha256);assert.equal(expected.sha256,c.sha256);
  const r=directCase(file,{id:c.id}),v=expected.held;
  if(r.disposition==='ORDINARY'){
    // The bounded scanner only dispatches these formats. Complete the ordinary route.
    const loaded=loadBytes(fs.readFileSync(file),defaultReplayHooks);
    const got=JSON.parse(JSON.stringify({code:loaded.error?.code,detail:loaded.error?.detail,message:loaded.error?.message}));
    if(v.code)assert.deepEqual(got,expectedRefusal(c,v));
    else assert.deepEqual(JSON.parse(JSON.stringify(loaded.state.head)),v.head);
    assert.equal(r.commits,0);
  }else if(v.code)assert.deepEqual(JSON.parse(JSON.stringify(r.error)),expectedRefusal(c,v));
  else if(c.format==='format2' && !v.empty)assert.deepEqual(JSON.parse(JSON.stringify(r.head)),v.head);
  else assert.equal(r.disposition,v.empty?'EMPTY':'ORDINARY');
  const breaches=Object.keys(r.violations).filter(k=>k!=='arrayBuffers');
  if(breaches.length)violations++;
  ran++;applied+=r.commits;
}
console.log(JSON.stringify({group:'M20',ran,applied,violations}));
assert.equal(ran,39);if(violations)process.exitCode=1;
