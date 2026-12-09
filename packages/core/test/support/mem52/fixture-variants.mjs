// Exercise the published signed alternatives without changing the fixture directory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {setCapacityLimitsForTests} from '#test-seams';
import {directCase} from './direct-case.mjs';

const [directory]=process.argv.slice(2);
const manifest=JSON.parse(fs.readFileSync(path.join(directory,'manifest.json')));
const read=name=>{
  const bytes=fs.readFileSync(path.join(directory,name));
  assert.equal(createHash('sha256').update(bytes).digest('hex'),manifest.files[name]);
  return bytes;
};
let cases=0, commits=0, breaches=0;
function record(r){
  cases++;
  commits+=r.commits;
  if(Object.keys(r.violations).some(k=>k!=='arrayBuffers'))breaches++;
}
if(manifest.name==='F-edge'){
  for(const c of manifest.cases){
    read(c.file);
    setCapacityLimitsForTests(c.limits);
    try{
      const r=directCase(path.join(directory,c.file),{id:c.label});
      if(c.expected.code){
        assert.deepEqual(r.error?.detail,{position:c.position,reason:'HISTORY_REJECTED',code:c.expected.code}); // MR-346
        assert.equal(r.error.message,c.expected.message);
      }else{
        assert.deepEqual(JSON.parse(JSON.stringify(r.head)),c.expected.head);
        assert.equal(r.memory.stateRecords,c.expected.records);
      }
      record(r);
    }finally{setCapacityLimitsForTests();}
  }
}else{
  assert.equal(manifest.name,'F-gov');
  const bytes=read('history.jsonl');
  const temp=fs.mkdtempSync(path.join(os.tmpdir(),'mem52-gov-'));
  try{
    for(const v of manifest.variants){
      const history=path.join(temp,'history.jsonl');
      fs.writeFileSync(history,Buffer.concat([bytes.subarray(0,v.replaceFromByte),read(v.file)]));
      const r=directCase(history,{id:v.file});
      assert.equal(r.error.code,'INVALID_HISTORY');
      assert.equal(r.error.detail.code,v.code);
      assert.equal(r.error.detail.position,v.position);
      assert.ok(r.error.message.includes(v.reason));
      record(r);
    }
  }finally{fs.rmSync(temp,{recursive:true,force:true});}
}
console.log(JSON.stringify({group:manifest.name,cases,commits,breaches}));
if(breaches)process.exitCode=1;
