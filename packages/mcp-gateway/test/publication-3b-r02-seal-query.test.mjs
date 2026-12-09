// The inspect seal line's QUERY count follows the storage's packed/ folder (Builder (Claude), 20 Nov 2026).
// Why, in plain words: a QUERY seal sweep checks the gateway query metadata work file before it is released, so it runs
// only when inspect made that file. Inspect makes it only to read the case's packed records. Without a packed/ folder in
// the storage, inspectPackedCounts (record-lookup.ts) returns before it creates the metadata work file, so nothing needs a
// QUERY sweep and the seal line says query 0. With packed/, it creates the work file and closes it in its own finally,
// before the history owner's CLOSE seal point; that release runs the QUERY sweep, so the line says query 1. The gate1
// 100 MiB fixture has no packed/ and printed query 0: the correct count, not a missed sweep. Both runs end SEALED.
// Rows (a format-2 case from fixtures.mjs after one gateway call; the real ops CLI inspect in a child process with
// IRONTRELLIS_REPLAY_PROGRESS=1, its stderr kept):
//  UNPACKED  before packCase: no packed/ folder; packed indexes and operations 0; one seal line: query 0, SEALED, open 1,
//            close 1.
//  PACKED    the same case after packCase: packed/ exists; packed indexes and operations 1; one seal line: query 1,
//            SEALED, open 1, close 1.
// Contrast (scratch build): the ledger's release of a gateway query metadata file takes a RETIRE sweep in place of QUERY:
// PACKED is red (query 0, one more retire); UNPACKED stays green.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
let shared;
async function unpackedCase(){
  if(shared)return shared;
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-seal-query-'))));
  const f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();try{f.owner?.close();}catch{/* closed */}
  shared={configFile:f.configFile,historyFile:f.local.historyFile,storage:f.config.storage};return shared;
}
/** The ops CLI's inspect with the progress variable set: its result and its seal lines. */
function inspect(c){
  const env={...process.env,IRONTRELLIS_REPLAY_PROGRESS:'1'};delete env.NODE_TEST_CONTEXT;
  const r=spawnSync(process.execPath,[OPS,'inspect','--history',c.historyFile,'--storage',c.storage,'--config',c.configFile],{encoding:'utf8',timeout:120000,env});
  assert.equal(r.status,0,r.stdout+r.stderr);
  const lines=r.stderr.split('\n').filter(Boolean).map(line=>{try{return JSON.parse(line);}catch{return {raw:line};}});
  return {result:JSON.parse(r.stdout),seal:lines.filter(l=>l.phase==='seal'),stderr:r.stderr};
}
const pick=s=>({schema:s.schema,seal:s.seal,open:s.open,close:s.close,query:s.query,sweeps:s.sweeps});

test('UNPACKED: inspect of a case with no packed/ folder makes no query metadata work file, and its seal line says query 0, SEALED',async()=>{
  const c=await unpackedCase();
  assert.equal(fs.existsSync(path.join(c.storage,'packed')),false,'the storage has no packed/ folder');
  const {result,seal,stderr}=inspect(c);
  assert.equal(result.packed.indexes,0);assert.equal(result.packed.operations,0);
  assert.equal(seal.length,1,'one seal line: '+stderr);
  assert.deepEqual(pick(seal[0]),{schema:'irontrellis-replay-progress/1',seal:'SEALED',open:1,close:1,query:0,sweeps:2+seal[0].retire});
});

test('PACKED: inspect of the same case after packCase makes and releases the query metadata work file before CLOSE, and its seal line says query 1, SEALED',async()=>{
  const c=await unpackedCase();
  assert.equal((await packCase(c.configFile)).committed.length,1,'one operation packed');
  assert.equal(fs.statSync(path.join(c.storage,'packed')).isDirectory(),true,'the storage has a packed/ folder');
  const {result,seal,stderr}=inspect(c);
  assert.equal(result.packed.indexes,1);assert.equal(result.packed.operations,1);
  assert.equal(seal.length,1,'one seal line: '+stderr);
  assert.deepEqual(pick(seal[0]),{schema:'irontrellis-replay-progress/1',seal:'SEALED',open:1,close:1,query:1,sweeps:3+seal[0].retire});
});
