import assert from 'node:assert/strict';
import {snapshotCase,verifySnapshot} from '../../../packages/mcp-gateway/dist/operations.js';
import {inspectCaseWithOwnedFacts} from '../../../packages/mcp-gateway/dist/inspect-owned.js';
const [command,historyFile,storage,directory] = process.argv.slice(2);
let error;
try {
  if(command==='verify') verifySnapshot(directory);
  else if(command==='snapshot') snapshotCase({historyFile,storage,directory});
  else inspectCaseWithOwnedFacts({historyFile,storage});
} catch(e) {error=e;}
console.log(JSON.stringify({code:error?.code,detail:error?.detail,message:error?.message}));
assert.equal(error?.code,'READ_UNAVAILABLE');
assert.deepEqual(error.detail,{reason:'PROJECTION_UNSUPPORTED',field:'memory'});
