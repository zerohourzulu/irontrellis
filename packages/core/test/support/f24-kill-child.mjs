// f24 tests 23, 25, 34: a writer that SIGKILLs itself at the named store cut, during a witnessed rotate-key --reset-policy.
import {writeSync} from 'node:fs';
import {setStoreCutHookForTests, setWindowsRotationSeamsForTests} from '#test-seams';
import {applyF24Mutants} from './f24-mutants.mjs';

if (process.env.IT_F24_MUTANT) applyF24Mutants(process.env.IT_F24_MUTANT.split(','));
const a = JSON.parse(process.argv[2]);
const {openLocalOwner} = await import('../../src/owner.ts');
setWindowsRotationSeamsForTests({approved: true, records: a.records});
setStoreCutHookForTests((name) => { if (name === a.killAt) { writeSync(1, 'CUT ' + name + '\n'); process.kill(process.pid, 'SIGKILL'); } });
const owner = openLocalOwner({historyFile: a.historyFile, domain: a.domain, owner: 'ops', controller: 'ops', now: Date.now, witness: {mode: 'sync', witnesses: [{url: a.url, verifierKey: a.verifierKey}]}});
const disposition = {intentId: 'e'.repeat(32), path: 'owner rotate-key --reset-policy', reason: 'scheduled key change', noticeId: 'fixture/1', noticeSha256: '0x' + 'a'.repeat(64),
  intentAt: Date.now(), operator: {osUser: 'ops', uid: 501, host: 'fixture'}};
await owner.flush();
await owner.withDisposition(disposition, () => owner.rotateOwnerKey({resetPolicy: true}));
writeSync(1, 'NO CUT\n');
process.exit(1);
