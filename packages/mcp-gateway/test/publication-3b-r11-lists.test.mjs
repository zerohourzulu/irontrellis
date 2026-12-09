// MEM-01 3B commit 14, edition b (lists: the snapshot census packed in UTF-8 byte order after classification; verify drops ordinary
// digest and size after the checked read and retains membership until the disk walk). Builder (Claude),
// 20 Nov 2026. Rows:
//  CENSUS     the census of a typical record directory, packed by the plan's packCensusLists (1,000 admitted calls: attempt, report and request files, barrier folders with two
//             records for half of them) gives packed lists that decode to exactly the byte-ordered files (with their
//             class) and directories, forwards and the directories backwards; at most 48 allocated bytes per listed file
//             (bytes by name class reported); a small census (10 calls) is reported, its first 1 KiB chunk dominating.
//  UNUSUAL    unusual names (uppercase stems, orphans, non-ASCII, a lone surrogate, a barrier number past 32 bits, a stray
//             barrier folder) keep their exact strings and classes in order (the raw UTF-8 and UTF-16 entries).
//  PRUNE      a real snapshot (ops CLI): after verifyManifest2 the ordinary record paths are gone from the lookup maps and
//             their held directories are closed; the top-level files and records/packed stay; the list counts the report
//             reads are the ones of the complete manifest (an independent count of its lines); verify succeeds.
//  UNLISTED   an extra file under records/ (and an extra empty directory) refuses SNAPSHOT_INVALID / UNLISTED_ENTRY, no
//             position.
// Red on the parent (commit 13, 70b9b780): no packed lists and no pruning.
// Contrast mutant (receipts): pruning before the walk: PRUNE and UNLISTED red (a listed record file is then "unlisted").
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {storageCensusFromAdmissions,LEASE_NAMES} from '../dist/storage-census.js';
import {CensusFileList,CensusDirectoryList} from '../dist/census-list.js';
import {CensusAdmissions} from '../dist/census-admissions.js';
import {verifyManifest2,captureVerifiedManifestListEntries,packCensusLists,captureCensusListsBytes} from '../dist/snapshot2.js';
import {openRoot,closeHeld} from '../dist/anchored-walk.js';
import {tracked} from './support/tmp.mjs';

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const hex=(label,i)=>createHash('sha256').update(label+':'+i).digest('hex');
/** An in-memory record directory: root entries in order; folders map a path to its entries. */
function memoryTree(root,folders){return {children(p){return (p===''?root:folders.get(p)??[]).map(([name,kind])=>({name,kind}));},other(){}};}
function typical(n){
  const calls=new CensusAdmissions(n),root=[],folders=new Map(),files=[],dirs=[],barrierFolders=[];
  for(let i=0;i<n;i++){const stem=hex('stem',i),terms=hex('terms',i);calls.set(stem,terms);
    for(const rest of ['attempt.json','report.json','request-'+terms+'.json']){root.push([stem+'.'+rest,'file']);files.push({path:stem+'.'+rest,kind:'family'});}
    if(i%2===0)barrierFolders.push(stem);}
  root.push(['barriers','directory']);dirs.push('barriers');folders.set('barriers',barrierFolders.map(s=>[s,'directory']));
  for(const s of barrierFolders){dirs.push('barriers/'+s);folders.set('barriers/'+s,[['barrier-0.json','file'],['barrier-1.json','file']]);files.push({path:'barriers/'+s+'/barrier-0.json',kind:'barrier'},{path:'barriers/'+s+'/barrier-1.json',kind:'barrier'});}
  return {calls,tree:memoryTree(root,folders),files,dirs};
}

test('CENSUS: a typical census packs to at most 48 allocated bytes per listed file and decodes to the exact UTF-8 path order',ctx=>{
  for(const n of [1000,10]){
    const t=typical(n),census=storageCensusFromAdmissions(t.tree,t.calls,LEASE_NAMES,true);
    const byteOrder = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
    t.files.sort((a,b) => byteOrder(a.path,b.path));
    t.dirs.sort(byteOrder);
    assert.deepEqual(census.files,t.files,n+' calls: the census files are in path byte order');
    assert.deepEqual(census.directories,t.dirs,n+' calls: the census directories are in path byte order');
    const lists=packCensusLists(census);
    assert.deepEqual([census.files.length,census.directories.length],[0,0],'the census arrays are emptied once packed');
    assert.deepEqual([...lists.files],t.files,n+' calls: files and classes in order');
    assert.deepEqual([...lists.directories],t.dirs,'directories in order');assert.deepEqual([...lists.directories.reversed()],[...t.dirs].reverse(),'and backwards');
    assert.deepEqual([lists.files.length,lists.directories.length,census.familyFiles,census.barrierRecords,census.orphans],[t.files.length,t.dirs.length,3*n,2*Math.ceil(n/2),0]);
    const bytes=captureCensusListsBytes(lists),perFile=bytes/lists.files.length;
    ctx.diagnostic(n+' calls: '+lists.files.length+' files, '+lists.directories.length+' directories, '+bytes+' allocated bytes ('+perFile.toFixed(1)+' per listed file; by class: family 33, request 65, barrier record 35 (37 past 16 bits), barrier folder 35 bytes per entry; chunks 1 KiB then 4 KiB)');
    if(n===1000)assert.ok(perFile<=48,'typical census: '+perFile.toFixed(1)+' bytes per listed file');
  }
});

test('census and packed lists use UTF-8 path bytes across independent enumeration orders', () => {
  // U+10000 sorts before U+E000 in UTF-16 code units, but after it in UTF-8.
  const names = ['a-', 'a', 'z', '\u{10000}', '\ue000', '00', 'é', '\ufffd', '\udfff', '\ud800'];
  const dirs = ['prefix', 'prefix-', 'prefix/nested', 'prefix/\u{10000}', 'prefix/\ue000'];
  const files = [...names, ...dirs.map(dir => dir + '/leaf')];
  const byteOrder = (a,b) => Buffer.compare(Buffer.from(a),Buffer.from(b)) || (a < b ? -1 : a > b ? 1 : 0);
  const expectedFiles = files.toSorted(byteOrder).map(path => ({path,kind:'orphan'}));
  const expectedDirs = dirs.toSorted(byteOrder);

  for (const paths of [[...dirs,...files], [...files,...dirs].reverse(), [...files,...dirs].toSorted(byteOrder)]) {
    const folders = new Map();
    for (const path of paths) {
      const slash = path.lastIndexOf('/'), parent = path.slice(0, Math.max(0, slash));
      if (!folders.has(parent)) folders.set(parent, []);
      folders.get(parent).push([path.slice(slash + 1), dirs.includes(path) ? 'directory' : 'file']);
    }
    const tree = memoryTree(folders.get(''),folders);
    const census = storageCensusFromAdmissions(tree,new CensusAdmissions(0),LEASE_NAMES,true);
    assert.deepEqual(census.files, expectedFiles, 'census file order differs from UTF-8 path byte order');
    assert.deepEqual(census.directories, expectedDirs, 'census directory order differs from UTF-8 path byte order');
    const lists = packCensusLists(census);
    assert.deepEqual([...lists.files], expectedFiles);
    assert.deepEqual([...lists.directories], expectedDirs);
    assert.deepEqual([...lists.directories.reversed()], expectedDirs.toReversed());
  }
});

test('UNUSUAL: unusual names keep their exact strings and classes in order (raw UTF-8 and UTF-16 entries)',()=>{
  const files=[['README.txt','orphan'],[hex('a',1).toUpperCase()+'.attempt.json','orphan'],['été-ü.json','orphan'],['x\u{D800}y.json','orphan'],
    [hex('a',2)+'.attempt.json','family'],[hex('a',2)+'.request-'+hex('t',2)+'.json','family'],['barriers/'+hex('a',2)+'/barrier-99999999999.json','barrier'],
    ['barriers/'+hex('a',2)+'/barrier-7.json','barrier'],[hex('a',3)+'.weird.json','family'],['a/b/c/'+'n'.repeat(300),'orphan'],['','orphan']];
  const f=new CensusFileList();for(const [p,k] of files)f.push(p,k);
  assert.deepEqual([...f].map(e=>[e.path,e.kind]),files);assert.equal(f.length,files.length);
  const dirs=['barriers','barriers/'+hex('a',2),'barriers/'+hex('a',3).toUpperCase(),'stray','stray/\u{D800}','été'];
  const d=new CensusDirectoryList();for(const p of dirs)d.push(p);
  assert.deepEqual([...d],dirs);assert.deepEqual([...d.reversed()],[...dirs].reverse());
  // a list over many chunks: forwards and backwards across chunk ends
  const many=new CensusDirectoryList(),names=Array.from({length:5000},(_,i)=>i%3===0?'barriers/'+hex('m',i):i%3===1?'odd/'+i+'/'+'z'.repeat(i%50):'ü'+i);
  for(const p of names)many.push(p);assert.ok(many.chunks>3);assert.deepEqual([...many],names);assert.deepEqual([...many.reversed()],[...names].reverse());
});

test('snapshot packing merges grouped barrier leaves with other paths in full UTF-8 byte order', () => {
  const stem = hex('admitted', 1), otherStem = hex('admitted', 2);
  const calls = new CensusAdmissions(2);
  calls.set(stem, undefined);
  calls.set(otherStem, undefined);
  const root = [['barriers', 'directory'], [stem + '.report.json', 'file']];
  const folder = 'barriers/' + stem;
  const leaves = [['barrier-10.json', 'file'], ['barrier-1.json-extra', 'file'],
    ['barrier-1.json', 'file'], ['barrier-99999999999.json', 'file'], ['barrier-00.json', 'file']];
  const folders = new Map([
    ['barriers', [[otherStem, 'directory'], [stem, 'directory'], [stem + '-', 'file']]],
    [folder, leaves],
    ['barriers/' + otherStem, [['barrier-0.json', 'file']]],
  ]);
  const tree = memoryTree(root, folders);
  const ordinary = storageCensusFromAdmissions(tree, calls, LEASE_NAMES, true);
  const snapshot = storageCensusFromAdmissions(tree, calls, LEASE_NAMES, 'snapshot');
  const lists = packCensusLists(snapshot);
  assert.deepEqual([...lists.files], ordinary.files);
  assert.deepEqual([...lists.directories], ordinary.directories);
  assert.deepEqual([...lists.directories.reversed()], ordinary.directories.toReversed());
  assert.equal(snapshot.entries, ordinary.entries);
  assert.equal(snapshot.barrierRecords, 4);
  assert.deepEqual([snapshot.files.length, snapshot.directories.length, snapshot.barrierNames.size], [0, 0, 0]);
});

let shared;
async function snapshotCase(){
  if(shared)return shared;
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-r11-lists-'))));
  const f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),env={...process.env};delete env.NODE_TEST_CONTEXT;delete env.IRONTRELLIS_REPLAY_PROGRESS;
  const r=spawnSync(process.execPath,[OPS,'snapshot','--config',f.configFile,'--directory',snap],{encoding:'utf8',timeout:120000,env});
  assert.equal(r.status,0,r.stderr);
  shared={root,snap,env};return shared;
}
const TOP={'history.jsonl':2**31,'history.jsonl.head':2**20,'history.jsonl.anchors':2**30,'history.jsonl.witness.json':2**20,'gateway.json':2**20};
const ordinary=p=>p.startsWith('records/')&&p!=='records/packed'&&!p.startsWith('records/packed/');

test('PRUNE: after the complete walk the ordinary record paths leave the lookup maps and their held directories close; the report counts are those of the complete manifest; verify succeeds',async()=>{
  const c=await snapshotCase();
  const lines=fs.readFileSync(path.join(c.snap,'snapshot.jsonl'),'utf8').trim().split('\n').slice(1,-1).map(l=>JSON.parse(l));
  const listedFiles=lines.filter(l=>!l.directory),listedDirs=lines.filter(l=>l.directory);
  assert.ok(listedFiles.some(l=>ordinary(l.path)),'precondition: the snapshot lists record files');
  const root=openRoot(c.snap);let v;
  try{
    v=verifyManifest2(root,TOP);
    assert.deepEqual([...v.files.keys()].filter(ordinary),[],'no ordinary record file left in files');
    assert.deepEqual([...v.expected.keys()].filter(ordinary),[],'nor in expected');
    assert.deepEqual([...v.directories].filter(ordinary),[],'nor in directories');
    assert.deepEqual([...v.files.keys()].sort(),listedFiles.filter(l=>!ordinary(l.path)).map(l=>l.path).sort(),'the top-level (and packed) files stay');
    assert.ok(v.expected.has('history.jsonl'));assert.equal(v.entries,lines.length);
    const opened=new Set([...listedDirs.map(l=>l.path),...listedFiles.map(l=>path.posix.dirname(l.path)).filter(d=>d!=='.')]);
    assert.ok(opened.has('records'),'precondition: record files listed under records/');
    // The digest map covers top-level and packed files. Ordinary record files are counted separately.
    const want={files:listedFiles.length,directories:1+listedDirs.length,expected:listedFiles.filter(l=>!ordinary(l.path)).length,heldDirectories:1+opened.size};
    assert.deepEqual(captureVerifiedManifestListEntries(v),{...want,entries:want.files+want.directories+want.expected+want.heldDirectories},'the report reads the complete manifest\'s counts');
  }finally{v?.release();closeHeld(root);}
  const r=spawnSync(process.execPath,[OPS,'verify','--directory',c.snap],{encoding:'utf8',timeout:120000,env:c.env});
  assert.equal(r.status,0,r.stderr);assert.equal(JSON.parse(r.stdout).status,'PRIVATE_SNAPSHOT_VERIFIED');
});

test('UNLISTED: an extra file under records/, or an extra empty directory, refuses SNAPSHOT_INVALID / UNLISTED_ENTRY with no position',async()=>{
  const c=await snapshotCase();
  for(const [label,make,undo] of [['file',p=>fs.writeFileSync(path.join(p,'records','extra.json'),'{}',{mode:0o600}),p=>fs.rmSync(path.join(p,'records','extra.json'))],
    ['directory',p=>fs.mkdirSync(path.join(p,'records','extra-dir'),{mode:0o700}),p=>fs.rmdirSync(path.join(p,'records','extra-dir'))]]){
    make(c.snap);
    const root=openRoot(c.snap);let error;
    try{verifyManifest2(root,TOP).release();}catch(e){error=e;}finally{closeHeld(root);}
    assert.deepEqual({code:error?.code,reason:error?.reason,position:error?.detail?.position},{code:'SNAPSHOT_INVALID',reason:'UNLISTED_ENTRY',position:undefined},label+': '+error?.message);
    const r=spawnSync(process.execPath,[OPS,'verify','--directory',c.snap],{encoding:'utf8',timeout:120000,env:c.env});
    assert.notEqual(r.status,0);assert.match(r.stderr,/"reason":"SNAPSHOT_INVALID".*manifest does not list: records\/extra/);assert.equal(r.stdout,'');
    undo(c.snap);
  }
});
