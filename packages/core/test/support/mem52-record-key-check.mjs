// Independent member/key check using the qualification inventory and ordinary replay.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {basename} from 'node:path';
import {createOrdinaryReplayState} from '../../src/state.ts';
import {applyEvent} from '../../src/replay.ts';
import {hashCanonical} from '../../src/hash.ts';
import {STATE_RECORD_KINDS} from '../../src/state-records.ts';

const [inventoryPath, ...files] = process.argv.slice(2);
const rows = JSON.parse(readFileSync(inventoryPath)).rows;
assert.deepEqual(rows.map(r=>r.kind),[...STATE_RECORD_KINDS]);
const rules = new Map(rows.map(r=>[r.kind,r.keyRule]));
function keyFromBody(rule, body) {
  if (Object.hasOwn(rule,'literal')) return rule.literal;
  const fields = rule.fields.map(path => path.split('.').reduce((value,field) => {
    assert(Object.hasOwn(value,field), 'absent key field ' + path);
    return value[field];
  }, body));
  if (rule.encoding === 'hashCanonical') return hashCanonical(fields,'sha256');
  if (rule.encoding === 'position16') return String(fields[0]).padStart(16,'0');
  assert.equal(rule.encoding,undefined);
  if (rule.separator !== undefined) return fields.join(rule.separator);
  assert.equal(fields.length,1);
  return String(fields[0]);
}

const stats = Object.fromEntries(rows.map(({kind})=>[kind,{writes:0,removals:0,bodyFields:new Set()}]));
const fixtures = [];
for (const file of files) {
  const bytes=readFileSync(file);
  const events=file.endsWith('.jsonl') ? bytes.toString().trimEnd().split('\n').map(s=>JSON.parse(s).event) : JSON.parse(bytes);
  const state=createOrdinaryReplayState('irontrellis-event/2');
  for (const event of events) {
    const result=applyEvent(state,event);
    assert(result.ok,JSON.stringify(result));
    for (const {kind,key,record} of state.lastRecordChanges) {
      if (record===undefined) {stats[kind].removals++; continue;}
      assert.equal(keyFromBody(rules.get(kind),record),key,'record key mismatch: '+kind);
      stats[kind].writes++;
      for (const field of Object.keys(record)) stats[kind].bodyFields.add(field);
    }
  }
  fixtures.push({name:basename(file),sha256:createHash('sha256').update(bytes).digest('hex'),events:events.length});
}
for (const [kind,item] of Object.entries(stats)) {
  assert(item.writes>0,'unobserved kind '+kind);
  item.bodyFields=[...item.bodyFields].sort();
}
console.log(JSON.stringify({fixtures,byKind:stats},null,2));
