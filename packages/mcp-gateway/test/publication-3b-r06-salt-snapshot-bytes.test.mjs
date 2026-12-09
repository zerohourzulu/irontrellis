// MEM-01 3B commit 7 (the Coordinator's top claim): the per-run random order-key salt, and the resident tier, must not
// change a snapshot's bytes. Builder (Claude), 20 Nov 2026. Each command runs the ops CLI from dist in a child process (as
// publication-3b-r06-salt-output and publication-3b-r08-spill-tamper do) with a preload (--import, test code only) that
// keeps the dense-audit switch, sets LEDGER.orderKeySalt to observe every salt drawn (it writes only the salt's SHA-256,
// never the salt, to a side file outside the case, and changes nothing) and, for the spill row, gives the owner a
// four-page resident arena (LEDGER.residentRowBytes 16384: the smallest at which every command spills, since
// FIX-MEMCAPS-01 charges a spill's read page and extent pages in the arena, so a two-page arena cannot set up a spill; rc3-full-01, Coordinator 20261127T063014Z) and counts spill runs on node:fs writeSync as r08 does.
//  SNAP-EQ        two snapshots of one packed format-2 case (fixtures.mjs) through the stage-3A route, each run with
//                 its own fresh salts (the two runs' salt digests are disjoint): the two snapshot directories hold the
//                 same entries, each file with the same bytes and mode (directories the same mode); verify of each
//                 and two inspect runs print the same stdout once the measured fields (memory figures, maxRss,
//                 timings) are taken out.
//  SNAP-EQ-SPILL  the same with the four-page arena, every command having spilled.
// The two snapshot directories are compared first, before verify reads them. Contrast mutant (scratch build, receipts): the
// snapshot writer adds a manifest-listed file naming six namespaces in the order of their salted tags: both rows go red at
// the byte comparison (that file and the manifest differ).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const SEAMS=new URL('../../core/test/support/seams-live.mjs',import.meta.url).href;
const PRELOAD=[
"import {createRequire,syncBuiltinESMExports} from 'node:module';",
"import {createHash} from 'node:crypto';",
"const seams=await import(process.env.SNAPEQ_SEAMS),dense=seams.LEDGER.denseAudit===true,bytes=Number(process.env.SNAPEQ_ROW_BYTES);",
"const require=createRequire(import.meta.url),fs=require('node:fs'),real=fs.writeSync,appendSync=fs.appendFileSync;let runs=0;",
"seams.setLedgerSeamsForTests({...(dense?{denseAudit:true}:{}),...(bytes>0?{residentRowBytes:bytes}:{}),orderKeySalt:drawn=>{appendSync(process.env.SNAPEQ_SALTS,process.pid+' '+createHash('sha256').update(drawn).digest('hex')+'\\n');return undefined;}});",
"const record=b=>{if(b.length<4096||b.length%4096!==0)return false;const row=b.readUInt32LE(0),generation=b.readUInt32LE(4),length=b.readUInt32LE(8);return row<1e7&&generation>=1&&generation<1e7&&length>0&&length<=4084;};",
"fs.writeSync=function(fd,buffer,offset,length,position){const n=real.apply(this,arguments);",
"  if(ArrayBuffer.isView(buffer)&&typeof offset==='number'&&typeof length==='number'&&typeof position==='number'&&fd!==1&&fd!==2&&record(Buffer.from(buffer.buffer,buffer.byteOffset+offset,length)))runs++;",
"  return n;};",
"syncBuiltinESMExports();",
"process.on('exit',()=>{real.call(fs,2,'SPILL RUNS '+runs+'\\n');});"
].join('\n')+'\n';
let shared;
async function caseOnce(){
  if(shared)return shared;
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-snapeq-'))));
  const f=await setup(path.join(root,'case'));
  // Each agent adds a decision position. The four-page case must fill a record page.
  for (let i = 0; i < 144; i++) await f.owner.createAgent({id: 'filler-agent-' + i});
  const g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const side=path.join(root,'side');fs.mkdirSync(side);const preload=path.join(side,'preload.mjs');fs.writeFileSync(preload,PRELOAD);
  shared={root,side,preload,configFile:f.configFile};return shared;
}
let serial=0;
function ops(c,args,rowBytes){
  const salts=path.join(c.side,'salts-'+(++serial));fs.writeFileSync(salts,'');
  const env={...process.env,SNAPEQ_SEAMS:SEAMS,SNAPEQ_SALTS:salts,SNAPEQ_ROW_BYTES:String(rowBytes)};delete env.NODE_TEST_CONTEXT;delete env.IRONTRELLIS_REPLAY_PROGRESS;
  const r=spawnSync(process.execPath,['--import',pathToFileURL(c.preload).href,OPS,...args],{encoding:'utf8',timeout:120000,env});
  const runs=Number((/SPILL RUNS (\d+)/.exec(r.stderr)??[])[1]??-1);
  const drawn=fs.readFileSync(salts,'utf8').split('\n').filter(Boolean).map(l=>l.split(' ')[1]);
  return {status:r.status,stdout:r.stdout,stderr:r.stderr,runs,drawn};
}
/** Every entry under a directory: relative path, kind, mode, and for a file its bytes. */
const tree=(d,base=d)=>fs.readdirSync(d,{withFileTypes:true}).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0).flatMap(e=>{
  const p=path.join(d,e.name),rel=path.relative(base,p),mode=(fs.lstatSync(p).mode&0o7777).toString(8);
  if(e.isDirectory())return [{rel,kind:'dir',mode},...tree(p,base)];
  return [{rel,kind:e.isFile()?'file':'other',mode,bytes:e.isFile()?fs.readFileSync(p):null}];
});

/** The measured fields: figures the process measures, not the case decides (here the peak resident set size). Each is
 * replaced by a placeholder before two outputs are compared; every other byte of stdout must match. */
const MEASURED=['maxRss'];
const unmeasured=text=>MEASURED.reduce((t,k)=>t.replace(new RegExp('"'+k+'": \\d+','g'),'"'+k+'": "MEASURED"'),text);
function sameSnapshot(ctx,rowBytes,label){
  return async()=>{
    const c=await caseOnce(),a=path.join(c.root,label+'-a'),b=path.join(c.root,label+'-b');
    const sa=ops(c,['snapshot','--config',c.configFile,'--directory',a],rowBytes),sb=ops(c,['snapshot','--config',c.configFile,'--directory',b],rowBytes);
    const check=(n,r)=>{
      assert.equal(r.status,0,label+' '+n+': '+r.stderr);
      assert.ok(r.drawn.length>=1,label+' '+n+': not vacuous: the stage-3A route drew '+r.drawn.length+' salt(s)');
      assert.ok(rowBytes>0?r.runs>0:r.runs===0,label+' '+n+': '+(rowBytes>0?'the '+rowBytes/4096+'-page arena spilled':'the default arena did not spill')+' (spill runs '+r.runs+')');
      assert.match(r.stdout,/"maxRss": \d+/,label+' '+n+': the measured field is where the comparison expects it');
    };
    check('snapshot a',sa);check('snapshot b',sb);
    assert.deepEqual([sa,sb].map(r=>JSON.parse(r.stdout).status),['PRIVATE_SNAPSHOT_CREATED','PRIVATE_SNAPSHOT_CREATED']);
    // Different salts: the two snapshot runs drew disjoint salts (compared by digest; no salt is printed).
    assert.equal(sa.drawn.filter(d=>sb.drawn.includes(d)).length,0,label+': the two snapshot runs drew different salts');
    // Same file set, same modes, same bytes (compared before anything reads the snapshots).
    const ta=tree(a),tb=tree(b);
    assert.ok(ta.filter(e=>e.kind==='file').length>=5&&ta.some(e=>e.rel==='snapshot.jsonl'),label+': not vacuous: the snapshot holds its files');
    assert.deepEqual(tb.map(e=>e.rel+' '+e.kind+' '+e.mode),ta.map(e=>e.rel+' '+e.kind+' '+e.mode),label+': the same entries with the same modes');
    const differ=ta.flatMap((e,i)=>e.kind!=='file'||e.bytes.equals(tb[i].bytes)?[]:[e.rel+' (first differing byte at '+e.bytes.findIndex((x,j)=>x!==tb[i].bytes[j])+')']);
    assert.deepEqual(differ,[],label+': every snapshot file has the same bytes in both runs');
    ctx.diagnostic(label+': '+ta.filter(e=>e.kind==='file').length+' files, '+ta.filter(e=>e.kind==='file').reduce((n,e)=>n+e.bytes.length,0)+' bytes, byte-identical');
    const va=ops(c,['verify','--directory',a],rowBytes),vb=ops(c,['verify','--directory',b],rowBytes);
    const ia=ops(c,['inspect','--config',c.configFile],rowBytes),ib=ops(c,['inspect','--config',c.configFile],rowBytes);
    const all={sa,sb,va,vb,ia,ib};
    for(const [n,r] of Object.entries({va,vb,ia,ib}))check(n,r);
    assert.deepEqual([va,vb].map(r=>JSON.parse(r.stdout).status),['PRIVATE_SNAPSHOT_VERIFIED','PRIVATE_SNAPSHOT_VERIFIED']);
    const digests=Object.values(all).flatMap(r=>r.drawn);
    assert.equal(new Set(digests).size,digests.length,label+': every command drew its own salt');
    ctx.diagnostic(label+': salts drawn per command '+Object.entries(all).map(([n,r])=>n+' '+r.drawn.length).join(', ')+'; distinct '+new Set(digests).size+' of '+digests.length+'; spill runs '+Object.values(all).map(r=>r.runs).join('/'));
    // The printed results match apart from the measured fields.
    for(const [x,y,n] of [[sa,sb,'snapshot'],[va,vb,'verify'],[ia,ib,'inspect']])
      assert.equal(unmeasured(y.stdout),unmeasured(x.stdout),label+' '+n+': stdout equal apart from '+MEASURED.join(', '));
  };
}

test('SNAP-EQ: two stage-3A snapshots of one case, each with its own salt, are byte-identical (files, modes, file set); verify and inspect print the same apart from the measured fields',ctx=>sameSnapshot(ctx,0,'resident')());
test('SNAP-EQ-SPILL: the same with a four-page resident arena, every command having spilled',ctx=>sameSnapshot(ctx,16384,'spilled')());
