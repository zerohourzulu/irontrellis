// MR-84. The real snapshot, verify and inspect CLIs spill at both arena sizes. Corrupt
// the first spill record and distinguish the logical-index lookup at six pages from the
// work-file seal at CLOSE at four pages. Untouched controls exercise the same spill path.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase, verifySnapshot} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const SEAMS=new URL('../../core/test/support/seams-live.mjs',import.meta.url).href;
const LEDGER = new URL('../../core/dist/owner-memory-ledger.js', import.meta.url).href;

// This preload runs only in the CLI child. Use the saved writeSync for the one-byte
// overwrite so the probe counts the original spill exactly once.
const PRELOAD = `import {createRequire, syncBuiltinESMExports} from 'node:module';
const seams = await import(process.env.SPILL_TEST_SEAMS);
seams.setLedgerSeamsForTests({residentRowBytes: Number(process.env.SPILL_TEST_ROW_BYTES)});
const fs = createRequire(import.meta.url)('node:fs');
const write = fs.writeSync;
const when = process.env.SPILL_TEST_TAMPER;
let runs = 0, writes = 0, changeFirstRecord;
function isSpillRun(b) {
  if (b.length < 4096 || b.length % 4096 !== 0) return false;
  const row = b.readUInt32LE(0), generation = b.readUInt32LE(4), length = b.readUInt32LE(8);
  return row < 1e7 && generation >= 1 && generation < 1e7 && length > 0 && length <= 4084;
}
fs.writeSync = function(fd, buffer, offset, length, position) {
  const n = write.apply(this, arguments);
  if (fd === 1 || fd === 2) return n;
  writes++;
  if (ArrayBuffer.isView(buffer) && typeof offset === 'number' &&
      typeof length === 'number' && typeof position === 'number') {
    const b = Buffer.from(buffer.buffer, buffer.byteOffset + offset, length);
    if (isSpillRun(b) && ++runs === 1 && when !== 'off') {
      const changed = Buffer.from([b[20] ^ 0x20]);
      changeFirstRecord = () => {
        if (write.call(fs, fd, changed, 0, 1, position + 20) !== 1) throw Error('short spill tamper');
        write.call(fs, 2, 'SPILL TAMPERED\\n');
        changeFirstRecord = undefined;
      };
      if (when === 'write') changeFirstRecord();
    }
  }
  return n;
};
syncBuiltinESMExports();
// An immediate four-page overwrite is already caught by OPEN. Change the saved
// byte after that sweep so the real CLOSE sweep gets to check it.
if (when === 'after-open') {
  const {OwnerMemoryLedger} = await import(${JSON.stringify(LEDGER)});
  const sealPoint = OwnerMemoryLedger.prototype.sealPoint;
  OwnerMemoryLedger.prototype.sealPoint = function(phase, claims) {
    let result;
    try {
      result = sealPoint.call(this, phase, claims);
    } catch (error) {
      write.call(fs, 2, 'SPILL SEAL REFUSAL ' + phase + ' ' + error.detail?.reason + '\\n');
      throw error;
    }
    if (phase === 'OPEN') changeFirstRecord?.();
    return result;
  };
}
process.on('exit', () => write.call(fs, 2, 'SPILL RUNS ' + runs + ' WRITES ' + writes + '\\n'));
`;
async function caseOnce(agentCount = 40){
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-spill-tamper-'))));
  const f=await setup(path.join(root,'case'));
  // Each agent adds a decision position. The four-page case must fill a record page.
  for (let i = 0; i < agentCount; i++) await f.owner.createAgent({id: 'filler-agent-' + i});
  const g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();await packCase(f.configFile);try{f.owner?.close();}catch{/* closed */}
  const preload=path.join(root,'preload.mjs');fs.writeFileSync(preload,PRELOAD);
  return {root,preload,configFile:f.configFile};
}
function ops(c,args,tamper,rowBytes,progress=false){
  const env={...process.env,SPILL_TEST_SEAMS:SEAMS,SPILL_TEST_TAMPER:tamper || 'off',SPILL_TEST_ROW_BYTES:String(rowBytes)};delete env.NODE_TEST_CONTEXT;if(progress)env.IRONTRELLIS_REPLAY_PROGRESS='1';else delete env.IRONTRELLIS_REPLAY_PROGRESS;
  const r=spawnSync(process.execPath,['--import',pathToFileURL(c.preload).href,OPS,...args],{encoding:'utf8',timeout:120000,env});
  let result;try{result=JSON.parse(r.stdout);}catch{result={raw:r.stdout};}
  const runs=Number((/SPILL RUNS (\d+)/.exec(r.stderr)??[])[1]??-1),writes=Number((/SPILL RUNS \d+ WRITES (\d+)/.exec(r.stderr)??[])[1]??-1);
  const refusal=r.stderr.split('\n').filter(l=>l.startsWith('{"status"')).map(l=>JSON.parse(l));
  const resident=r.stderr.split('\n').filter(l=>l.includes('"phase":"resident"')).map(l=>JSON.parse(l));
  return {status:r.status,result,stdout:r.stdout,refusal,tampered:r.stderr.includes('SPILL TAMPERED'),runs,writes,resident,stderr:r.stderr};
}

const cases = [
  {pages: 6, when: 'write', reason: 'LOGICAL_INDEX_CHECKSUM', at: 'the next logical lookup'},
  {pages: 4, when: 'after-open', reason: 'WORK_FILE_MISMATCH', at: 'the CLOSE seal sweep'},
];

for (const {pages, when, reason, at} of cases) {
  test(`SPILL-TAMPER: ${pages} pages refuse ${reason} at ${at} for snapshot, verify and inspect`, async ctx => {
    const c = await caseOnce(144);
    const good = path.join(c.root, 'snap-good'), bad = path.join(c.root, 'snap-bad');
    const commands = [
      {name: 'snapshot', args: ['snapshot', '--config', c.configFile, '--directory', good], success: 'PRIVATE_SNAPSHOT_CREATED'},
      {name: 'verify', args: ['verify', '--directory', good], success: 'PRIVATE_SNAPSHOT_VERIFIED'},
      {name: 'inspect', args: ['inspect', '--config', c.configFile], success: 'string'},
    ];
    const rowBytes = pages * 4096;
    for (const {name, args, success} of commands) {
      const control = ops(c, args, false, rowBytes);
      assert.equal(control.status, 0, name + ': ' + control.stderr);
      assert.equal(control.result.status ?? typeof control.result.chain, success, name);
      assert.ok(control.runs > 0, name + ': control must spill: ' + control.stderr);
      assert.equal(control.tampered, false, name);
      ctx.diagnostic(`${name} control: ${control.runs} spill run(s), ${success}`);
    }

    const actual = commands.map(({name, args}) => {
      const alteredArgs = name === 'snapshot' ? ['snapshot', '--config', c.configFile, '--directory', bad] : args;
      const r = ops(c, alteredArgs, when, rowBytes);
      // The work-file CLI refusal also carries human-readable guidance.
      const refusal = when === 'write' ? r.refusal : r.refusal.map(({status, reason, errorReason}) => ({status, reason, errorReason}));
      const seal = r.stderr.split('\n').filter(line => line.startsWith('SPILL SEAL REFUSAL '));
      ctx.diagnostic(`${name} tampered: exit=${r.status} spills=${r.runs} changed=${r.tampered} stdoutBytes=${Buffer.byteLength(r.stdout)} refusal=${JSON.stringify(refusal)} seal=${JSON.stringify(seal)}` +
        (name === 'snapshot' ? ' targetExists=' + fs.existsSync(bad) : ''));
      return {name, failed: Number.isInteger(r.status) && r.status > 0, spilled: r.runs > 0,
        changed: r.tampered, stdoutEmpty: r.stdout === '', refusal, seal,
        ...(name === 'snapshot' ? {targetExists: fs.existsSync(bad)} : {})};
    });
    // MR-173 (f22 step 3, G5/G14): the write case's generic refusal gains its sentence, effect and next step per command.
    const OUTCOME = {snapshot: 'No snapshot was created.', verify: 'Nothing was verified.', inspect: 'Nothing was reported.'};
    const refusalOf = (name) => when === 'write' ? {status: 'REFUSED', reason,
      detail: "This command's own temporary file (a spilled index page) was changed while it ran. The command stopped. " + OUTCOME[name],
      nextStep: 'Make sure nothing else writes to the temporary directory, then run the command again.'} : {status: 'REFUSED', reason: 'READ_UNAVAILABLE', errorReason: reason};
    const seal = when === 'write' ? [] : ['SPILL SEAL REFUSAL CLOSE WORK_FILE_MISMATCH'];
    assert.deepEqual(actual, commands.map(({name}) => ({
      name, failed: true, spilled: true, changed: true, stdoutEmpty: true, refusal: [refusalOf(name)], seal,
      ...(name === 'snapshot' ? {targetExists: when === 'after-open'} : {}),
    })), `all three commands refuse at ${at} before publication`);

    if (when === 'after-open') {
      // AT-M25, S11(a): the files have been copied before CLOSE. A completed
      // manifest would publish the snapshot, so verify the retained target independently.
      const manifest = fs.readFileSync(path.join(bad, 'snapshot.jsonl'), 'utf8').trimEnd().split('\n').map(line => JSON.parse(line));
      assert.ok(manifest.every(record => !Object.hasOwn(record, 'sha256OfLines')), 'refused snapshot has no completion trailer');
      assert.throws(() => verifySnapshot(bad), {code: 'SNAPSHOT_INVALID', reason: 'TRAILER_MISSING'});
      const retry = ops(c, ['verify', '--directory', bad], false, rowBytes);
      assert.equal(retry.status, 2, retry.stderr);
      assert.equal(retry.stdout, '');
      assert.deepEqual(retry.refusal.map(r => [r.status, r.reason]), [['REFUSED', 'SNAPSHOT_INVALID']]);
      ctx.diagnostic('incomplete target: no manifest trailer; independent verify refused SNAPSHOT_INVALID/TRAILER_MISSING; verify CLI exited 2 with empty stdout');
    }
  });
}

// SPILL-FALLBACK (rc3-full-01, Coordinator 20261127T063014Z): the two-page case stays covered. With an 8 KiB arena no spill can
// be set up (the spill's read page and extent pages are charged in the arena too), so admit() declines and the index keeps its
// rows on the physical path, in its work files: every command still succeeds, with no spill run, and the arena never holds
// more than its two pages.
test('SPILL-FALLBACK: with a two-page arena (8 KiB) snapshot, verify and inspect succeed on the physical path: no spill run, at most two resident pages, the rows in the work files',async()=>{
  const c=await caseOnce(),dir=path.join(c.root,'snap-two-page');
  const runs=[['snapshot',['snapshot','--config',c.configFile,'--directory',dir],'PRIVATE_SNAPSHOT_CREATED'],['verify',['verify','--directory',dir],'PRIVATE_SNAPSHOT_VERIFIED'],['inspect',['inspect','--config',c.configFile],'string']];
  for(const [n,args,want] of runs){
    const x=ops(c,args,false,8192,true);
    assert.equal(x.status,0,n+': '+x.stderr);
    assert.equal(x.result.status??typeof x.result.chain,want,n);
    assert.equal(x.runs,0,n+': no spill run');
    assert.equal(x.resident.length,1,n+': one resident progress line: '+x.stderr);
    assert.deepEqual([x.resident[0].arenaBytes,x.resident[0].spills],[8192,0],n+': the 8 KiB arena, no spill');
    assert.ok(x.resident[0].peakPages>=1&&x.resident[0].peakPages<=2,n+': the arena held at most its two pages ('+x.resident[0].peakPages+')');
    assert.ok(x.writes>0,n+': the rows the arena did not take went to the work files ('+x.writes+' writes)');
  }
});
