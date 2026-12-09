import { openLocalOwner } from '../../core/src/owner.ts';
import { setStoreCutHookForTests } from '@ramex-labs/irontrellis/test-seams'; // TEST-SEAMS-01: test-only (one live seams module, shared by core src and dist)

const [historyFile, domainJson] = process.argv.slice(2);
const owner = openLocalOwner({ historyFile, domain: JSON.parse(domainJson), owner: 'operator', controller: 'host', now: Date.now, witness: false });
setStoreCutHookForTests((name) => {
 if (name === 'base-replaced') { process.stdout.write('CUT base-replaced\n'); process.kill(process.pid, 'SIGKILL'); }
});
await owner.checkpoint();
throw new Error('checkpoint did not reach the requested cut');
