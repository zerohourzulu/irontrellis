import "../../../scripts/test-runner-only.mjs"; import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createDemoCase} from '../dist/demo.js';
import {createGateway} from '../dist/gateway.js';
import {loadOwnerKeyFile,ownerKeyPathFor} from '@ramex-labs/irontrellis';
import {RecordTree} from '../../core/dist/state-roots.js';
import {storeCounters,resetStoreCountersForTests} from '../../core/test/support/seams-live.mjs';

test('NEW8 M2 gateway: signed per-call count at 40, 80 and 160 operations',{timeout:600000},async t=>{
 const root=mkdtempSync(join(tmpdir(),'m2-gateway-'));let g,f;
 t.after(async()=>{if(g)await g.close();if(f)f.owner.close();rmSync(root,{recursive:true,force:true,maxRetries:10});});
 f=await createDemoCase(join(root,'case'),{mode:'per-call',recordCalls:true});
 const local={...f.local,signer:loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile))};
 g=await createGateway({...f.config,local});
 const method=RecordTree.prototype.root;let pinCalls=0,pinHashes=0;
 RecordTree.prototype.root=function(...args){const inPin=(new Error().stack??'').includes('attestationCommitment'),before=this.hashes,out=Reflect.apply(method,this,args);if(inPin){pinCalls++;pinHashes+=this.hashes-before;}return out;};
 resetStoreCountersForTests();
 try {
  for(let i=1;i<=160;i++){
   const result=await g.run('create_incident_ticket',{title:`M2 ${i}`});assert.equal(result.status,'FORWARDED',JSON.stringify(result));
   if([40,80,160].includes(i)){
    const tickets=readdirSync(f.directory).filter(n=>/^ticket-\d+\.json$/.test(n));assert.equal(tickets.length,i);
    const hashCaps=new Map([[40,7000],[80,25000],[160,90000]]);
    assert.ok(pinCalls>0 && pinCalls<=3*i,`pin root calls ${pinCalls} at ${i}`);
    assert.ok(pinHashes>0 && pinHashes<=hashCaps.get(i),`pin root hashes ${pinHashes} at ${i}`);
    assert.ok(storeCounters.fullReplays<=2,`full replays ${storeCounters.fullReplays} at ${i}`);
    assert.ok(storeCounters.resumes===0 && storeCounters.resumes<=i+1,`resumes ${storeCounters.resumes} at ${i}`);
    assert.ok(storeCounters.snapshotRebuilds<=Math.ceil(i/128),`snapshot rebuilds ${storeCounters.snapshotRebuilds} at ${i}`);
    t.diagnostic(JSON.stringify({operations:i,pinCalls,pinHashes,fullReplays:storeCounters.fullReplays,resumes:storeCounters.resumes,snapshotRebuilds:storeCounters.snapshotRebuilds}));
   }
  }
 } finally {RecordTree.prototype.root=method;}
});
