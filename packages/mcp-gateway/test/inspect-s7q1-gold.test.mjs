// MEM-01 3B commit 2 (S7-Q1, 3B-R13), Builder's coding agent, 19 Nov 2026. GOLD for inspect: the metadata frames inspect
// reads (packed counts: the operation, namespace and sequence tables and the index snapshots) are now checked against the
// owner's in-memory authenticators. On an honest packed case the inspect output is the one pinned at 92a155a, in-process
// and through the ops CLI (D42). The view keeps every field except the run-variant ones, each handled exactly:
// observedHeadHash (fresh keys each run) must equal the pinned head's hash, and recordBytes (the attempt record names the
// case's temporary path, so its length follows the machine's temporary directory) must equal the bytes of the record files
// on disk; each is then replaced by a marker. As in the D26 GOLD (77ba69c), youngGenerationBound and oldGenerationGrowth
// (how the process was started) are left out, and memory keeps mode, version, events, admissions and historyBytes and
// leaves out the resource figures (maxRss, tables, buffers, ...).
// S7Q1_PRINT_GOLD=1 prints the GOLD view instead of asserting it.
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
import {inspectCaseWithOwnedFacts} from '../dist/inspect-owned.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const PRINT=process.env.S7Q1_PRINT_GOLD==='1';
// GOLD, pinned at 92a155a (S7Q1_PRINT_GOLD=1). fileBytes and historyBytes moved 16364 -> 16366 with the version bump to 1.0.0-rc.3.1:
// the genesis records writtenBy.release (IRONTRELLIS_RELEASE), two characters longer. They moved back to 16364 with 1.0.0-rc.4,
// two characters shorter: the history holds the release name once, in its first record, and nothing else in this output changed.
const GOLD="{\"profile\":\"irontrellis-capacity/1\",\"format\":\"irontrellis-event/2\",\"eventCount\":15,\"maxEvents\":null,\"mode\":\"OPEN\",\"canDeclareJob\":true,\"declaredJobs\":1,\"remainingCoreEvents\":null,\"capacity\":{\"profile\":\"irontrellis-capacity/1\",\"eventCount\":15,\"maxEvents\":null,\"mode\":\"OPEN\",\"canDeclareJob\":true,\"lifecycleReserved\":9,\"declaredJobs\":1,\"remainingPhysicalEvents\":null,\"pointInTimeOnly\":true,\"grantsAuthority\":false,\"stateRecords\":32,\"maxStateRecords\":null,\"reserved\":false,\"dutyReserved\":0,\"fileBytes\":16364,\"reserveThresholds\":{\"stateRecords\":1044480,\"fileBytes\":1056964608},\"hardLimits\":{\"stateRecords\":1048576,\"fileBytes\":1073741824}},\"chain\":\"OK\",\"pinnedHeadStatus\":\"MATCHES\",\"rollback\":false,\"recordFiles\":3,\"stoppingFiles\":0,\"packed\":{\"indexes\":1,\"operations\":1,\"admissions\":1},\"leasePresent\":false,\"warnings\":[],\"limits\":{\"recordEntries\":null,\"recordBytes\":131072,\"historyBytes\":1073741824},\"duties\":{\"total\":0,\"withPolicy\":0,\"outstanding\":0,\"byView\":{}},\"inspectionScope\":\"SLOT\",\"pointInTimeOnly\":true,\"restoreAuthorization\":false,\"observedHeadHash\":\"PINNED_HEAD\",\"recordBytes\":\"RECORD_FILE_BYTES\",\"memory\":{\"mode\":\"BOUNDED\",\"version\":\"irontrellis-memory/1\",\"events\":15,\"admissions\":1,\"historyBytes\":16364}}";

async function packedCase(){
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-s7q1-'))));
  const f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);
  return {...f,root,location:{historyFile:f.local.historyFile,storage:f.config.storage}};
}
function view(result,pin,storage){
  const {memory,observedHeadHash,recordBytes,youngGenerationBound,oldGenerationGrowth,...rest}=result;
  assert.equal(observedHeadHash,pin.hash,'the observed head is the pinned head');
  const files=fs.readdirSync(storage,{withFileTypes:true}).filter(e=>e.isFile()).map(e=>fs.statSync(path.join(storage,e.name)).size);
  assert.equal(result.recordFiles,files.length,'recordFiles counts the record files');
  assert.equal(recordBytes,files.reduce((a,b)=>a+b,0),'recordBytes is the bytes of the record files');
  return JSON.stringify({...rest,observedHeadHash:'PINNED_HEAD',recordBytes:'RECORD_FILE_BYTES',memory:{mode:memory.mode,version:memory.version,events:memory.events,admissions:memory.admissions,historyBytes:memory.historyBytes}});
}
const childEnv=()=>{const env={...process.env};delete env.NODE_TEST_CONTEXT;return env;};

test('S7-Q1 GOLD inspect: an honest packed case gives the inspect output pinned at 92a155a, in-process and through the ops CLI (D42)',async()=>{
  const c=await packedCase();
  try{
    const pin=JSON.parse(fs.readFileSync(c.location.historyFile+'.head','utf8'));
    const made=inspectCaseWithOwnedFacts({...c.location,configFile:c.configFile});
    assert.deepEqual(made.packed,{indexes:1,operations:1,admissions:1},'inspect read the packed metadata');
    const r=spawnSync(process.execPath,[OPS,'inspect','--history',c.location.historyFile,'--storage',c.location.storage,'--config',c.configFile],{encoding:'utf8',timeout:120000,env:childEnv()});
    assert.deepEqual([r.status,r.signal,r.stderr],[0,null,''],'the CLI succeeds');
    const inProcess=view(made,pin,c.location.storage),cli=view(JSON.parse(r.stdout),pin,c.location.storage);
    if(PRINT){console.log('GOLD '+JSON.stringify(inProcess));assert.equal(cli,inProcess,'the CLI view is the in-process view');return;}
    assert.equal(inProcess,GOLD,'in-process: the pinned inspect output');
    assert.equal(cli,GOLD,'CLI: the pinned inspect output');
  }finally{try{c.owner?.close();}catch{/* closed */}}
});
