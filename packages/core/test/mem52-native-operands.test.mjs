import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {test} from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {EntityRuntime} from '../src/entity-runtime.ts';
import {LEDGER} from './support/seams-live.mjs';
import {inspectOperands} from './support/mem52/native-operands.mjs';
import {paged} from './support/mem52/observer.mjs';
import allowlist from './support/mem52/native-allowlist.json' with {type:'json'};
import fixtures from './fixtures/mem52/operands/manifest.json' with {type:'json'};

test('class D native operands on both placements', async t => {
  const used = new Set();
  for (const fixture of fixtures) for (const route of ['disk','resident']) {
    await t.test(fixture.path+' '+route, () => {
      const file = fileURLToPath(new URL('./fixtures/mem52/'+fixture.path+'/history.jsonl',import.meta.url));
      const sha = bytes => createHash('sha256').update(bytes).digest('hex');
      const pin = fs.readFileSync(file+'.head');
      assert.equal(sha(pin),fixture.pin);
      assert.equal(sha(fs.readFileSync(file)),fixture.history);
      const work = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'operand-suite-'));
      const fd = fs.openSync(file,'r');
      let facts, ledger, probe, runtime, read;
      const commit = EntityRuntime.prototype.commit;
      try {
        LEDGER.buffers = (_owner, enumerate) => { read = enumerate; };
        ledger = new OwnerMemoryLedger({stage3A:true});
        probe = inspectOperands(visitor => read(visitor));
        EntityRuntime.prototype.commit = function(...args){ runtime=this; return commit.apply(this,args); };
        const companions = {pin:{bytes:pin,label:'pin'}};
        facts = openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions,witness:false},
          {memoryLedger:ledger,workParent:work,storeOptions:{tempParent:work,...(route==='disk'?paged:{})}});
        assert.equal(facts.identity().pinnedHeadStatus,'MATCHES');
        assert.deepEqual({...facts.identity().head},fixture.head);
        runtime.read(()=>runtime.store.get('event','0000000000000000'));
        facts.close();
        ledger.close();
        probe.verify();
        for (const site of probe.allowed) used.add(site);
      } finally {
        probe?.close(); EntityRuntime.prototype.commit=commit; delete LEDGER.buffers;
        try { facts?.close(); } finally {
          try { ledger?.close(); } finally { fs.closeSync(fd); fs.rmSync(work,{recursive:true,force:true}); }
        }
      }
    });
  }
  assert.deepEqual([...used].sort(),allowlist.map(e=>e.site).sort(),'every exception exercised');
});
