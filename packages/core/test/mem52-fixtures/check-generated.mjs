// OUT FIXTURE_DIR. Check the already published data through the consumer's real held reader.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { openHeldHistoryFacts } from '../../src/history-facts-held-owner.ts';
import { directory, digest, bounded, ordinary, summary, manifest } from './common.mjs';

const [output, input]=process.argv.slice(2), dir=directory(output);
const resolve=file=>path.resolve(input,file), data=JSON.parse(fs.readFileSync(resolve('manifest.json')));
for(const [file,hash] of Object.entries(data.files)) assert.equal(digest(resolve(file)),hash,file);
const history=resolve('history.jsonl');
const observations={};
if(data.name==='F-anchors') {
  const anchor=resolve('history.jsonl.anchors');
  const historyFd=fs.openSync(history,'r'), anchorFd=fs.openSync(anchor,'r');
  let facts;
  try {
    facts=openHeldHistoryFacts({history:{fd:historyFd,size:fs.fstatSync(historyFd).size},companions:{
      pin:{bytes:fs.readFileSync(resolve('history.jsonl.head')),label:history+'.head'},
      anchors:{fd:anchorFd,size:fs.fstatSync(anchorFd).size,label:anchor}},witness:false},{workParent:dir});
    assert.equal(facts.identity().head.hash,data.head.hash);
    observations.expectedPlanned=data.cases.find(c=>c.file==='history.jsonl.anchors').expected.plannedPositions;
    observations.actualPlanned=facts.memoryInputs().values.plannedPositions;
    observations.exactCount=observations.actualPlanned===observations.expectedPlanned.length;
    console.log(JSON.stringify(observations));
  } finally {
    try {facts?.close();} finally {fs.closeSync(historyFd);fs.closeSync(anchorFd);}
  }
} else {
  assert.deepEqual(bounded(history),data.expected);
  observations.pagedAllFinal=data.expected;
  if(data.name==='F-gov') {
    const prefix=fs.readFileSync(history);
    observations.rejections=[];
    const alternate=path.join(dir,'alternate.jsonl');
    try {
      for(const row of data.variants) {
        fs.writeFileSync(alternate,Buffer.concat([prefix.subarray(0,row.replaceFromByte),fs.readFileSync(resolve(row.file))]));
        assert.throws(()=>bounded(alternate),e=>{
          assert.equal(e.code,'INVALID_HISTORY');
          assert.deepEqual(e.detail,{position:row.position,reason:'HISTORY_REJECTED',code:row.code}); // MR-346
          assert.ok(e.message.includes(row.reason),e.message);
          observations.rejections.push({variant:row.file,code:e.code,detail:e.detail,message:e.message});
          return true;
        });
      }
    } finally {if(fs.existsSync(alternate)) fs.unlinkSync(alternate);}
  } else if(data.name==='F-migrated') {
    observations.upgrade=bounded(resolve('upgrade.jsonl'));
    const expectedUpgrade = data.upgradeExpected ?? summary(ordinary(fs.readFileSync(resolve('upgrade.jsonl'))));
    assert.deepEqual(observations.upgrade,expectedUpgrade);
  } else throw new Error('unsupported fixture '+data.name);
}
manifest(dir,data.name+' consumer check',import.meta.filename,{}, {'fixture manifest':digest(resolve('manifest.json')),...data.files},observations,[]);
if(observations.exactCount===false) process.exitCode=2;
