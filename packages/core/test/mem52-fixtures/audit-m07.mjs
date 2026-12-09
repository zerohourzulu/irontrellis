// Replay the migration and upgrade subset of the retained M07 driver's expansion.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { detectFormat } from '../../src/replay.ts';
import { setCapacityLimitsForTests } from '#test-seams';
import { setChallengeProfile } from '../../src/session-auth.ts';
import { encodedHistoryBytes } from '../../src/store.ts';
import { directory, root, digest, sha, ordinary, bounded, summary, manifest } from './common.mjs';
const dir=directory(process.argv[2]), scratch=path.join(dir,'current.jsonl');
const inputs={}, rows=[], corpus=path.join(root,'conformance');
function read(file) {
  inputs[path.relative(root,file)]=digest(file);
  return JSON.parse(fs.readFileSync(file,'utf8'));
}
const capture=read => {
  try { return {accepted:true,metrics:read()}; }
  catch (e) {
    if (!e.code || !Number.isSafeInteger(e.detail?.position)) throw e;
    return {accepted:false,code:e.code,detail:e.detail,message:e.message};
  }
};
try {
  for(const suite of fs.readdirSync(corpus).filter(n=>n.startsWith('v2')).sort()) {
    const doc=path.join(corpus,suite,'vectors.json');
    if(!fs.existsSync(doc)) continue;
    setChallengeProfile(suite==='v2'?'frozen-r2.3':'g3');
    for(const v of read(doc)) {
      let events=v.events;
      if(!events && v.history?.ref) {
        const ref=read(path.join(corpus,suite,'histories',v.history.ref+'.json'));
        events=(Array.isArray(ref)?ref:ref.events).slice(0,v.history.eventCount);
      }
      if(!events || detectFormat(events)!=='irontrellis-event/2') continue;
      if(!events[0]?.data?.migratedFrom && !events.some(e=>e.type==='HISTORY_VERSION_UPGRADED') && !/migrat|upgrad/.test(v.id)) continue;
      const prefixes=v.history?.ref?.includes('upgrad') ? Array.from({length:events.length},(_,i)=>i+1) : [events.length];
      setCapacityLimitsForTests(v.input?.testCapacityLimits);
      for(const length of prefixes) {
        const bytes=encodedHistoryBytes('irontrellis-event/2',events.slice(0,length));
        fs.writeFileSync(scratch,bytes);
        const expected=capture(()=>summary(ordinary(bytes)));
        for(const mode of ['default','paged-all']) {
          const result=capture(()=>bounded(scratch,mode==='default'?{storeOptions:{}}:{}));
          assert.deepEqual(result,expected,suite+' '+v.id+' '+length+' '+mode);
        }
        if(length===events.length && v.kind==='replay') {
          assert.equal(expected.accepted,v.expect.status==='ACCEPTED',v.id);
          if(expected.accepted) {
            assert.deepEqual(expected.metrics.head,v.expect.head);
            assert.equal(expected.metrics.root,v.expect.stateRoot);
            assert.equal(expected.metrics.projection,v.expect.projectionHead);
          } else assert.equal(expected.detail.code??expected.code,v.expect.code);
        }
        rows.push({suite,id:v.id,length,sha256:sha(bytes),expected});
      }
    }
    console.log(suite,rows.length);
  }
} finally {
  setCapacityLimitsForTests();
  setChallengeProfile('g3');
  if(fs.existsSync(scratch)) fs.unlinkSync(scratch);
}
assert.ok(rows.some(r=>r.id.includes('accepts-migrated-format1-v2') && r.expected.accepted));
assert.ok(rows.some(r=>r.id.includes('hop-by-hop') && r.expected.accepted));
fs.writeFileSync(path.join(dir,'vectors.json'),JSON.stringify(rows,null,2)+'\n');
manifest(dir,'M07 migration and upgrade vectors',import.meta.filename,{},inputs,{cases:rows.length,
  accepted:rows.filter(r=>r.expected.accepted).length,refused:rows.filter(r=>!r.expected.accepted).length,
  readers:['ordinary','bounded-default','bounded-paged-all']},['vectors.json']);
