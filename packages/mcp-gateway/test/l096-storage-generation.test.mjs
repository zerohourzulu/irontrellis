// L-096: one current storage generation has one accepted publication, under the history writer lock.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { mkdtempSync, realpathSync, mkdirSync, rmSync, readdirSync, readFileSync, writeFileSync, existsSync, unlinkSync, renameSync, symlinkSync, linkSync } from 'node:fs';
import { spawn, execFileSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createLocalDomain, createLocalOwner, openHistoryStore, storageGenerationView } from '@ramex-labs/irontrellis';
import { hash } from '../src/data.ts';
import { publishStorageGeneration, checkStorageGeneration, STORAGE_PAIR_VERSION, STORAGE_REMEDIES } from '../src/storage-generation.ts';
import { describeError } from '../dist/data.js';
import { recoverAttemptStorage } from '../dist/operations.js';
import { setup } from './fixtures.mjs';
import { tracked } from './support/tmp.mjs';
const WIN_SKIP_FIFO = process.platform === "win32" && "makes a FIFO with mkfifo; Windows has no FIFOs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";

const H = n => '0x'+n.repeat(64), marker = dir => join(dir,'irontrellis-storage-generation.json');
const anchor = (history,dir) => `${history}.attempt-storage-${hash({storage:resolve(dir)}).slice(2)}.json`;
const refused = reason => e => e.code==='STORAGE_UNAVAILABLE' && e.reason===reason && e.mayHaveCommitted===false;
const scanLimited = e => {
 assert.equal(e.code,'STORAGE_UNAVAILABLE');assert.equal(e.reason,'GENERATION_SCAN_LIMIT');assert.equal(e.mayHaveCommitted,false);
 assert.equal(e.detail,STORAGE_REMEDIES.GENERATION_SCAN_LIMIT);
 assert.match(e.detail,/4096 total directory entries or 64 exact anchor-family candidates/);
 assert.match(e.detail,/Keep all files/);assert.match(e.detail,/review and correct the history directory layout/);
 assert.match(e.detail,/retry the same command/);assert.match(e.detail,/Repeating `--new` cannot resolve this scan limit/);
 assert.ok(e.detail.length<=300,'the complete remedy fits the operator formatter');
 return true;
};
async function fixture(t) {
 const root=tracked(mkdtempSync(join(realpathSync(tmpdir()),'l096-')));t.after(()=>rmSync(root,{recursive:true,force:true}));
 const a=join(root,'a'),b=join(root,'b'),history=join(root,'history.jsonl');mkdirSync(a,{mode:0o700});mkdirSync(b,{mode:0o700});
 const owner=await createLocalOwner({historyFile:history,domain:createLocalDomain(),owner:'ops',controller:'operator',witness:false,now:()=>100});t.after(()=>owner.close());
 const written=await owner.advanceStorageGeneration({slot:'attempts',storageId:H('1'),generationId:H('2'),reason:'test'});
 const store=openHistoryStore(history,{inspect:true,witness:false});t.after(()=>store.close());
 const historyId=store.state().eventHistoryHashes[0],record={slot:'attempts',storageId:H('1'),generationId:H('2'),eventPosition:written.head.position};
 const locked=fn=>store.withExclusiveWriter(fn),pub=(dir,r=record)=>locked(()=>publishStorageGeneration(history,dir,historyId,r));
 const check=dir=>checkStorageGeneration(history,dir,{slot:record.slot,id:record.storageId},storageGenerationView(store.state(),{slot:record.slot,id:record.storageId}));
 return {root,a,b,history,historyId,record,owner,store,locked,pub,check};
}
for(const reverse of [false,true]) test(`only the first folder publishes (reverse=${reverse})`,async t=>{
 const f=await fixture(t),[first,second]=reverse?[f.b,f.a]:[f.a,f.b];f.pub(first);f.check(first);
 assert.throws(()=>f.pub(second),refused('GENERATION_PUBLISHED_ELSEWHERE'));
 assert.equal(existsSync(marker(second)),false);assert.equal(existsSync(anchor(f.history,second)),false);
});
test('same-folder marker/anchor crash republish; a competing winner prevents a stale republish',async t=>{
 const f=await fixture(t);f.pub(f.a);f.pub(f.a);const pair=readFileSync(marker(f.a));
 unlinkSync(anchor(f.history,f.a));f.pub(f.a);f.check(f.a); // marker persisted, anchor did not
 unlinkSync(marker(f.a));unlinkSync(anchor(f.history,f.a));f.pub(f.a);f.check(f.a); // neither persisted
 unlinkSync(anchor(f.history,f.a));writeFileSync(marker(f.a),pair,{mode:0o600});
 f.pub(f.b);assert.throws(()=>f.pub(f.a),refused('GENERATION_PUBLISHED_ELSEWHERE'));f.check(f.b);
 assert.equal(existsSync(anchor(f.history,f.a)),false);
});
test('the same path with a replacement directory identity cannot reuse the generation',async t=>{
 const f=await fixture(t);f.pub(f.a);renameSync(f.a,f.a+'-old');mkdirSync(f.a,{mode:0o700});
 assert.throws(()=>f.pub(f.a),refused('GENERATION_PUBLISHED_ELSEWHERE'));assert.equal(existsSync(marker(f.a)),false);
});
test('older other-folder anchor permits a new generation and a rebind; old binding stays retired',async t=>{
 const f=await fixture(t);f.pub(f.a);
 const newer=await f.owner.advanceStorageGeneration({slot:'attempts',storageId:H('1'),generationId:H('3'),reason:'new'});
 f.pub(f.b,{...f.record,generationId:H('3'),eventPosition:newer.head.position});
 const rebound=await f.owner.advanceStorageGeneration({slot:'attempts',storageId:H('4'),generationId:H('5'),rebind:{previousStorageId:H('1')},reason:'rebind'});
 f.pub(f.a,{...f.record,storageId:H('4'),generationId:H('5'),eventPosition:rebound.head.position});
 assert.throws(()=>f.check(f.b),refused('STORAGE_ID_MISMATCH'));
});
for(const kind of ['malformed','symlink','hardlink','directory','fifo','oversize']) test(`anchor family fails closed without writing marker: ${kind}`,{ skip: (kind === 'symlink' && WIN_SKIP_SYMLINK) || (kind === 'fifo' && WIN_SKIP_FIFO) }, async t=>{
 const f=await fixture(t),bad=`${f.history}.attempt-storage-${'a'.repeat(64)}.json`;
 if(kind==='malformed')writeFileSync(bad,'{}',{mode:0o600});
 if(kind==='symlink')symlinkSync(join(f.root,'absent'),bad);
 if(kind==='hardlink'){const x=join(f.root,'x');writeFileSync(x,'{}',{mode:0o600});linkSync(x,bad);}
 if(kind==='directory')mkdirSync(bad,{mode:0o700});
 if(kind==='fifo')execFileSync('mkfifo',[bad]);
 if(kind==='oversize')writeFileSync(bad,' '.repeat(131073),{mode:0o600});
 assert.throws(()=>f.pub(f.a),refused('GENERATION_ANCHOR_INVALID'));assert.equal(existsSync(marker(f.a)),false);
});
test('a changing anchor is refused by the existing private reader, before marker creation',async t=>{
 const f=await fixture(t);f.pub(f.a);const file=anchor(f.history,f.a),read=fs.readFileSync;let changed=false;
 const stub=mock.method(fs,'readFileSync',function(path,...args){const bytes=read.call(this,path,...args);if(typeof path==='number'&&!changed){changed=true;writeFileSync(file,Buffer.concat([bytes,Buffer.from(' ')]));}return bytes;});syncBuiltinESMExports();
 try {assert.throws(()=>f.pub(f.b),refused('GENERATION_ANCHOR_INVALID'));assert.equal(changed,true);assert.equal(existsSync(marker(f.b)),false);}
 finally {stub.mock.restore();syncBuiltinESMExports();}
});
for(const count of [4096,4097]) test(`total directory-entry boundary ${count}`,async t=>{
 const f=await fixture(t);
 f.locked(()=>{for(let i=readdirSync(f.root).length;i<count;i++)writeFileSync(join(f.root,'ordinary-'+i),'',{mode:0o600});
  if(count===4096)publishStorageGeneration(f.history,f.a,f.historyId,f.record);
  else assert.throws(()=>publishStorageGeneration(f.history,f.a,f.historyId,f.record),scanLimited);
 });
 assert.equal(existsSync(marker(f.a)),count===4096);
});
for(const count of [64,65]) test(`exact anchor-family boundary ${count}`,async t=>{
 const f=await fixture(t);
 for(let i=0;i<count;i++){const storage=join(f.root,'old-'+i),path=anchor(f.history,storage);writeFileSync(path,JSON.stringify({version:STORAGE_PAIR_VERSION,historyId:f.historyId,slot:'old',storageId:H('7'),storage,generationId:H('8'),eventPosition:0,directoryDevice:'1',directoryInode:'1'}),{mode:0o600});}
 if(count===64)f.pub(f.a);else assert.throws(()=>f.pub(f.a),scanLimited);
 assert.equal(existsSync(marker(f.a)),count===64);
});
for(const bound of ['entries','anchors']) test(`actual recovery refuses scan-limit before --new append: ${bound}`,async t=>{
 const root=tracked(realpathSync(mkdtempSync(join(tmpdir(),'l096-recovery-limit-'))));let f;
 t.after(async()=>{await f?.owner.close();rmSync(root,{recursive:true,force:true});});
 f=await setup(join(root,'case'));const parent=dirname(f.local.historyFile),storage=f.config.storage;
 if(bound==='entries')for(let i=readdirSync(parent).length;i<4097;i++)writeFileSync(join(parent,'ordinary-'+i),'',{mode:0o600});
 else for(let i=0;i<64;i++){const old=join(parent,'old-'+i);writeFileSync(anchor(f.local.historyFile,old),JSON.stringify({version:STORAGE_PAIR_VERSION,historyId:f.config.historyId,slot:'old',storageId:H('7'),storage:old,generationId:H('8'),eventPosition:0,directoryDevice:'1',directoryInode:'1'}),{mode:0o600});}
 const files=readdirSync(parent).sort(),pairFiles=[marker(storage),anchor(f.local.historyFile,storage)],pairs=pairFiles.map(p=>readFileSync(p));
 const count=()=>{const s=openHistoryStore(f.local.historyFile,{inspect:true,witness:false});try{return s.state().events.filter(e=>e.type==='STORAGE_GENERATION_ADVANCED').length;}finally{s.close();}};
 const before=count(),history=readFileSync(f.local.historyFile);
 for(let retry=0;retry<2;retry++)await assert.rejects(recoverAttemptStorage(f.configFile,{new:true}),e=>{scanLimited(e);assert.equal(describeError(e),e.detail);return true;});
 assert.equal(count(),before,'refused --new retries append no generation');
 assert.deepEqual(readFileSync(f.local.historyFile),history,'the history is unchanged');
 assert.deepEqual(readdirSync(parent).sort(),files,'all existing files are kept and no publication file is created');
 for(let i=0;i<pairFiles.length;i++)assert.deepEqual(readFileSync(pairFiles[i]),pairs[i],'previous marker/anchor stay unchanged');
});
test('only the exact lowercase anchor family counts as candidates',async t=>{
 const f=await fixture(t);for(const suffix of ['A'.repeat(64)+'.json','a'.repeat(63)+'.json','a'.repeat(64)+'.json.tmp'])writeFileSync(`${f.history}.attempt-storage-${suffix}`,'{}',{mode:0o600});
 f.pub(f.a);f.check(f.a);
});
test('two configs with separate folder leases serialize on the same history writer lock', {timeout:15000},async t=>{
 const f=await fixture(t),url=new URL('../src/storage-generation.ts',import.meta.url).href;
 const code=`import fs from 'node:fs';import {openHistoryStore} from '@ramex-labs/irontrellis';import {publishStorageGeneration} from ${JSON.stringify(url)};const c=JSON.parse(fs.readFileSync(process.argv[1]));const lease=fs.openSync(c.storage+'/test.host-lease','wx',0o600);const s=openHistoryStore(c.history,{inspect:true,witness:false,lockTimeoutMs:5000});try{await s.withExclusiveWriter(async()=>{publishStorageGeneration(c.history,c.storage,c.historyId,c.record);await new Promise(r=>setTimeout(r,100));});console.log('PUBLISHED');}catch(e){console.log(e.code+':'+e.reason);}finally{s.close();fs.closeSync(lease);fs.unlinkSync(c.storage+'/test.host-lease');}`;
 const run=dir=>new Promise((resolve,reject)=>{const path=join(f.root,dir===f.a?'config-a.json':'config-b.json');writeFileSync(path,JSON.stringify({history:f.history,storage:dir,historyId:f.historyId,record:f.record}),{mode:0o600});const p=spawn(process.execPath,['--experimental-strip-types','--input-type=module','-e',code,path],{cwd:process.cwd(),env:process.env});let out='',err='';p.stdout.on('data',b=>out+=b);p.stderr.on('data',b=>err+=b);p.on('error',reject);p.on('exit',c=>c===0?resolve(out.trim()):reject(new Error(err)));});
 const results=await Promise.all([run(f.a),run(f.b)]);assert.deepEqual(results.sort(),['PUBLISHED','STORAGE_UNAVAILABLE:GENERATION_PUBLISHED_ELSEWHERE']);
 assert.equal(Number(existsSync(marker(f.a)))+Number(existsSync(marker(f.b))),1);
 assert.equal(Number(existsSync(anchor(f.history,f.a)))+Number(existsSync(anchor(f.history,f.b))),1);
});
