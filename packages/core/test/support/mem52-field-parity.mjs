import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const repo = resolve(process.argv[2]);
const source = name => import(pathToFileURL(resolve(repo,'packages/core/src',name)));
const {createOrdinaryReplayState} = await source('state.ts');
const {installEntityRuntime, entityRuntime} = await source('entity-runtime.ts');
const {applyEvent} = await source('replay.ts');
const {takeRecordChanges} = await source('snapshot.ts');
const cases = [];
for (const name of ['rich-v2','migrated-legacy-v2','migrated-format1-v2']) {
  const fixture = 'conformance/v2-regenerated/histories/' + name + '.jsonl';
  const bytes = readFileSync(resolve(repo,fixture));
  const ordinary = createOrdinaryReplayState('irontrellis-event/2');
  const bounded = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'),
    {bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1});
  const runtime = entityRuntime(bounded);
  const result = {fixture,sha256:createHash('sha256').update(bytes).digest('hex'),events:0,changes:0,witnessWrites:0,markedViews:0,shadowHashes:0};
  try {
    for (const line of bytes.toString().trimEnd().split('\n')) {
      const {event} = JSON.parse(line);
      for (const state of [ordinary,bounded]) {
        const answer = applyEvent(state,event);
        assert(answer.ok, JSON.stringify(answer));
      }
      assert.deepEqual(ordinary.head,bounded.head);
      if (['WITNESSES_BOUND','WITNESSES_UNBOUND'].includes(event.type)) {
        assert.equal(bounded.boundPolicyPosition,result.events);
        result.witnessWrites++;
      }
      assert.equal(ordinary.boundPolicyPosition,bounded.boundPolicyPosition);
      assert.equal(bounded.prefixOfFormat2,undefined);
      assert.equal(bounded.shadow?.view.prefixOfFormat2,ordinary.shadow?.view.prefixOfFormat2);
      if (bounded.shadow?.view.prefixOfFormat2 === true) result.markedViews++;
      const backing = runtime.shadowHashBacking;
      if (ordinary.shadowHashes !== undefined) {
        assert(backing);
        assert.deepEqual(Array.from(bounded.shadowHashes),Array.from(ordinary.shadowHashes));
        const counts = backing.metrics();
        assert.equal(counts.livePackedBytes,ordinary.shadowHashes.length*32);
        assert.equal(counts.allocatedBytes,Array.from(backing.buffers()).reduce((n,buf)=>n+buf.byteLength,0));
        result.shadowHashes = counts.hashes;
      } else { assert.equal(bounded.shadowHashes,undefined); assert.equal(backing,undefined); }
      const changes = takeRecordChanges(bounded);
      assert.deepEqual(changes,takeRecordChanges(ordinary));
      assert.equal(changes.at(-1).kind,'event');
      assert.equal(changes.at(-1).key,String(result.events).padStart(16,'0'));
      assert.equal(bounded.lastRecordChanges,undefined);
      assert.deepEqual(takeRecordChanges(bounded),[]);
      result.changes += changes.length;
      result.events++;
    }
  } finally { runtime.close(); }
  if (name.startsWith('migrated')) {assert(result.markedViews>0);assert(result.shadowHashes>0);}
  else {assert(result.witnessWrites>0);assert.equal(result.shadowHashes,0);}
  cases.push(result);
}
console.log(JSON.stringify(cases,null,2));
