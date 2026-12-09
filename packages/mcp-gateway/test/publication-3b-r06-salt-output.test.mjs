// MEM-01 3B commit 7 (3B-R06; Fable F3 in Coordinator rulings 07: "keep the random order-key salt (never output)"). The
// salt each stage-3A logical index draws must reach no output: no stdout, no stderr line (the opt-in progress and seal
// lines included), no file a command writes. Builder (Claude), 20 Nov 2026. Row:
//  GREP     snapshot, verify and inspect through the ops CLI (dist/ops-cli.js, re-exec included) with
//           IRONTRELLIS_REPLAY_PROGRESS=1, on a packed format-2 case (fixtures.mjs). A test entry module sets
//           LEDGER.orderKeySalt (test seam) to record every salt drawn, in both process images, into a file outside the
//           case, then runs the CLI. Each command draws at least one salt; no salt (hex either case, base64, base64url,
//           unpadded base64, raw bytes) is in its stdout, its stderr (which carries the progress lines) or any file under
//           the case and snapshot folders.
// Red on 9f621705 (the parent): no salt is drawn there (the stage-3A index uses the head encoding).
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

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-r06-salt-'))));
const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url)),SEAMS=new URL('../../core/test/support/seams-live.mjs',import.meta.url).href;
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const side=temp(),entry=path.join(side,'entry.mjs');
  fs.writeFileSync(entry,`import {appendFileSync} from 'node:fs';
const {setLedgerSeamsForTests,LEDGER}=await import(${JSON.stringify(SEAMS)});
const dense=LEDGER.denseAudit===true;
setLedgerSeamsForTests({...(dense?{denseAudit:true}:{}),orderKeySalt:drawn=>{appendFileSync(process.env.R06_SALT_OUT,process.pid+' '+Buffer.from(drawn).toString('hex')+'\\n');return undefined;}});
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
  return fixture={root,side,entry,configFile:f.configFile};
}
const forms=salt=>[salt.toString('hex'),salt.toString('hex').toUpperCase(),salt.toString('base64'),salt.toString('base64url'),salt.toString('base64').replace(/=+$/,'')];
const walk=d=>fs.readdirSync(d,{withFileTypes:true}).flatMap(e=>{const p=path.join(d,e.name);return e.isDirectory()?walk(p):e.isFile()?[p]:[];});
function found(salt,buffers){const hits=[];for(const [where,b] of buffers){if(b.includes(salt))hits.push(where+': raw');const text=b.toString('latin1');for(const f of forms(salt))if(text.includes(f))hits.push(where+': '+f);}return hits;}

test('GREP: no order-key salt drawn by snapshot, verify or inspect reaches stdout, stderr (progress and seal lines included) or any file the command writes',async ctx=>{
  const c=await caseOnce(),snap=path.join(c.root,'snap');
  const runs=[['snapshot',['snapshot','--config',c.configFile,'--directory',snap]],['verify',['verify','--directory',snap]],['inspect',['inspect','--config',c.configFile]]];
  const all=[],buffers=[];
  for(const [name,args] of runs){
    const out=path.join(c.side,name+'.salts');fs.writeFileSync(out,'');
    const r=spawnSync(process.execPath,[c.entry,...args],{timeout:120_000,env:{...process.env,IRONTRELLIS_REPLAY_PROGRESS:'1',R06_SALT_OUT:out}});
    assert.equal(r.status,0,name+': '+r.stderr);
    const salts=fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>Buffer.from(l.split(' ')[1],'hex'));
    assert.ok(salts.length>=1&&salts.every(s=>s.length===16),name+': not vacuous: the command drew '+salts.length+' salt(s)');
    const progress=r.stderr.toString('utf8').split('\n').filter(l=>l.includes('irontrellis-replay-progress/1'));
    assert.ok(progress.length>=1&&progress.some(l=>l.includes('"phase":"seal"')),name+': not vacuous: stderr carries the progress lines, the seal line included');
    ctx.diagnostic(name+': '+salts.length+' salt(s), '+progress.length+' progress line(s), stdout '+r.stdout.length+' bytes');
    all.push(...salts);buffers.push([name+' stdout',r.stdout],[name+' stderr',r.stderr]);
  }
  for(const f of walk(c.root))buffers.push([path.relative(c.root,f),fs.readFileSync(f)]);
  assert.ok(buffers.some(([w])=>w.startsWith('snap'+path.sep)),'not vacuous: the snapshot files are searched');
  assert.equal(new Set(all.map(s=>s.toString('hex'))).size,all.length,'each index drew its own salt');
  for(const salt of all)assert.deepEqual(found(salt,buffers),[],'salt found');
});
