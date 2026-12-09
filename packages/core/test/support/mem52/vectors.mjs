// Same suite expansion, capacity settings, challenge profiles and encodings as the M07 m07-run driver.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {setCapacityLimitsForTests} from '../seams-live.mjs';
import {encodedHistoryBytes,loadBytes} from '../../../src/store.ts';
import {detectFormat,defaultReplayHooks} from '../../../src/replay.ts';
import {setChallengeProfile} from '../../../src/session-auth.ts';
import {directCase} from './direct-case.mjs';
const [corpus]=process.argv.slice(2), tmp=fs.mkdtempSync(path.join(os.tmpdir(),'mem52-m07-')),file=path.join(tmp,'history');
let cases=0,commits=0,violations=0,parityFailures=0;
try{
  for(const suite of fs.readdirSync(corpus).filter(n=>n.startsWith('v2')).sort()){
    const p=path.join(corpus,suite,'vectors.json');if(!fs.existsSync(p))continue;
    setChallengeProfile(suite==='v2'?'frozen-r2.3':'g3');
    for(const v of JSON.parse(fs.readFileSync(p))){
      let events=v.events;
      if(!events&&v.history?.ref){
        const full=JSON.parse(fs.readFileSync(path.join(corpus,suite,'histories',v.history.ref+'.json')));
        events=(Array.isArray(full)?full:full.events).slice(0,v.history.eventCount);
      }
      if(!events||detectFormat(events)!=='irontrellis-event/2')continue;
      const lengths=[events.length];
      if(v.history?.ref?.includes('upgrad'))for(let n=1;n<events.length;n++)lengths.push(n);
      setCapacityLimitsForTests(v.input?.testCapacityLimits);
      for(const n of lengths){
        const id=suite+'/'+v.id+'/'+n, bytes=encodedHistoryBytes('irontrellis-event/2',events.slice(0,n));
        fs.writeFileSync(file,bytes);const sha256=createHash('sha256').update(bytes).digest('hex');
        const ordinary=loadBytes(bytes,defaultReplayHooks);
        const r=directCase(file,{id});
        const expected=ordinary.error?{code:ordinary.error.code,detail:ordinary.error.detail,message:ordinary.error.message}:ordinary.state.head;
        try{assert.deepEqual(JSON.parse(JSON.stringify(r.error??r.head)),JSON.parse(JSON.stringify(expected)));}
        catch(e){parityFailures++;console.log(JSON.stringify({id,sha256,error:e.message}));}
        console.log(JSON.stringify({id,sha256,commits:r.commits}));
        cases++;commits+=r.commits;if(Object.keys(r.violations).some(k=>k!=='arrayBuffers'))violations++;
      }
    }
  }
}finally{setCapacityLimitsForTests(undefined);fs.rmSync(tmp,{recursive:true,force:true});}
console.log(JSON.stringify({group:'M07',cases,commits,violations,parityFailures}));
if(violations||parityFailures||!cases)process.exitCode=1;
