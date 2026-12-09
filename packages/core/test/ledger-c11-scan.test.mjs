// MEM-01 contract C11 (DESIGN-03 section 2.1, ruling D18): the reader and the enumerator of a versioned provider do not
// call the ledger and do not change any provider, counter or registration. T-LED-00.
// Stage 2 AMEND item 3 (Astra 20261118T024202Z): the argument scan alone misses callback helpers and prebound providers
// (entity-runtime registers this.index.memoryProviders() by name). So T-LED-00 now has four parts:
//   a. the argument scan (as before); since the MR-16 follow-up, a provider or counter passed as a bare identifier is
//      resolved in the same file and its body scanned too (an identifier that cannot be resolved fails);
//   b. the bodies of every memoryProviders() method are scanned too;
//   c. the registration sites are pinned: a new or changed registration fails here until it is reviewed and re-pinned;
//      3A commit 9 (3A note 01 R09, R10) re-pinned on purpose: eventTables and eventStaging counted, heldCompanionBytes and
//      the anchored route's inspectAnchor and inspectMetadata counted, the ledger's own counted temporary (withCountedProvider) and its one
//      caller, the scan (s1/foundation.ts); withCountedProvider sites are now scanned and pinned like registrations;
//      3A commit 11 re-pinned on purpose: those counted registrations are made only on stage-3A ledgers, and each site's
//      pre-3A registration (eventTables registerVersioned) is back for every other ledger;
//      3A fix H4 (blind review 3A-01, finding 4) re-pinned on purpose: the gateway connection shows each granted store as
//      its borrowed whole view (a bare record only for a store without a live grant), so the ledger can check that every
//      bare record refers to a live checked borrow;
//      3B commit S2 re-pinned on purpose (D40): the ledger's own 'slabPool' (its scratch slab pool's whole slabs, counted,
//      line buffers), registered only on stage-3A ledgers by the first withScratchSlots outside a stable frame;
//      3B slice-A review M3 re-pinned on purpose: that registration moved into a helper whose reader and counter close over
//      the pool only (not over withScratchSlots' context); the reader and counter are unchanged;
//      3B commit 12 re-pinned on purpose: 'canonicalOrder' (a stage-3A owner's canonical first-set stamps, counted, line
//      tables): its reader yields the stamp segments and its counter reads their version; neither calls the ledger;
//      MEM52 f6 round 3 (FIX-M64-BATCH-01, 7a3aadd9) re-pinned on purpose (MR-16): 'gatewayCommandBuffers' now names its
//      provider `stores`, which also yields the scope-owned read buffers not currently borrowed; it iterates scope.refs,
//      scope.wholeViews and scope.ownedReadBuffers only and calls no ledger method; the counter (issued.value) is unchanged;
//   d. a runtime guard over whole combined replays: while any versioned reader or enumerator runs, any call of a ledger
//      method is recorded as a violation. This follows closures and helpers wherever they live.
//   The guard also runs process-wide (test/support/c11-guard.mjs) over the Stage 1 and Stage 2 provider control files,
//   which exercise every converted structure, so providers the whole-run history never reaches are covered too. The
//   T-LED-09 re-entry rows (names containing "re-entry") are skipped in that run: they break C11 on purpose, to test the
//   ledger's tolerance of a re-entrant provider.
// Contrasts: a helper-based violation that the static scan misses and the guard catches; a prebound provider list that
// the body scan and the guard catch; a direct closure that both catch.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {backingEpoch,backingEpochGeneration} from '../src/backing-version.ts';
import {tracked} from './support/tmp.mjs';
const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const FORBIDDEN=/\b(sample|snapshot|classifiedBacking|classifiedAllocationSamples|withScratch|withProvider|withStableBacking|register\w*|audit|commit|refuse|begin|track\w*|release\w*|residentDelta|observeHistoricalOutput|nextTrial|workFileInputs|settledWorkFileValues|recordWorkFileCompaction)\s*\(/;
const sources=()=>{const out=[];for(const dir of ['packages/core/src','packages/mcp-gateway/src'])for(const f of fs.readdirSync(path.join(root,dir),{recursive:true})){if(!/\.(ts|mts)$/.test(f))continue;out.push([dir+'/'+f.split(path.sep).join('/'),fs.readFileSync(path.join(root,dir,f),'utf8')]);}return out;}; // f21 round 3: '/' keys on Windows too
const balanced=(t,i,open,close)=>{let depth=1;const s=i;while(i<t.length&&depth>0){const ch=t[i];if(ch===open)depth++;else if(ch===close)depth--;i++;}return t.slice(s,i-1);};
/** a. Registration arguments that call a ledger method. MR-16 follow-up (Coordinator, 26 Nov 2026): a provider or counter
 * given as a bare identifier is resolved in the same file and what it names is scanned too, so naming a provider cannot hide
 * its body from this scan. It resolves only as (1) a const, let, var or function declaration in the file (its initializer or
 * body is scanned; the nearest one before the call wins), (2) a binding destructured by the `for (const [...] of
 * <expr>.memoryProviders())` header right before the call (those bodies are T-LED-00b's), or (3) in the ledger itself, a
 * parameter of the enclosing registration method that forwards it (its callers are the sites this scan checks). An identifier
 * that resolves none of these ways fails. */
const PROVIDER_ARGS={registerVersioned:[1,2],registerCounted:[1,2],withCountedProvider:[0,1]};
const LEDGER_SOURCE='packages/core/src/owner-memory-ledger.ts';
const IDENT=/^[A-Za-z_$][\w$]*$/;
/** The index after a // or /* comment starting at i, else i (comments may hold quote marks: "reader's"). */
const pastComment=(s,i)=>s[i]!=='/'?i:s[i+1]==='/'?(s.indexOf('\n',i)<0?s.length:s.indexOf('\n',i)):s[i+1]==='*'?(s.indexOf('*/',i+2)<0?s.length:s.indexOf('*/',i+2)+2):i;
/** Top-level comma split (quotes and bracket depth respected). */
const splitArgs=s=>{const out=[];let d=0,q,cur='';for(let i=0;i<s.length;i++){if(!q){const j=pastComment(s,i);if(j!==i){i=j-1;continue;}}const c=s[i];if(q){cur+=c;if(c==='\\'){cur+=s[++i]??'';}else if(c===q)q=undefined;continue;}
  if(c==='"'||c==="'"||c==='`'){q=c;cur+=c;continue;}if('([{'.includes(c))d++;else if(')]}'.includes(c))d--;if(c===','&&d===0){out.push(cur.trim());cur='';continue;}cur+=c;}
  if(cur.trim()!=='')out.push(cur.trim());return out;};
/** The initializer or body of the nearest declaration of id before index at (else the first after), or undefined. */
function declarationOf(t,id,at){
  let hit;for(const m of t.matchAll(new RegExp('\\b(?:(?:const|let|var)\\s+'+id+'\\s*=(?!=)|function\\s*\\*?\\s*'+id+'\\s*\\()','g'))){if(m.index<at||hit===undefined)hit=m;if(m.index>=at)break;}
  if(hit===undefined)return undefined;
  let i=hit.index+hit[0].length;
  if(hit[0].endsWith('(')){i+=balanced(t,i,'(',')').length+1;const open=t.indexOf('{',i);return open<0?undefined:balanced(t,open+1,'{','}');}
  const start=i;let d=0,q;for(;i<t.length;i++){if(!q){const j=pastComment(t,i);if(j!==i){i=j-1;continue;}}const c=t[i];if(q){if(c==='\\')i++;else if(c===q)q=undefined;continue;}if(c==='"'||c==="'"||c==='`'){q=c;continue;}
    if('([{'.includes(c))d++;else if(')]}'.includes(c)){if(d===0)break;d--;}else if(d===0&&(c===';'||c===','||c==='\n'))break;}
  return t.slice(start,i);
}
const fromProviderList=(t,id,at)=>{const m=/for\s*\(\s*const\s*\[([^\]]*)\]\s*of\s*[\w$.]+\.memoryProviders\(\)\s*\)\s*[\w$.]*$/.exec(t.slice(Math.max(0,at-400),at));
  return m!==null&&m[1].split(',').map(s=>s.trim()).includes(id);};
function forwardedByLedger(name,t,id,at){
  if(name!==LEDGER_SOURCE)return false;let header;
  for(const m of t.matchAll(/\b(registerVersioned|registerCounted|registerDynamic|withCountedProvider)\s*(?:<[^<>()]*>)?\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?::[^{;]*)?\{/g)){if(m.index>=at)break;header=m;}
  if(header===undefined)return false;const end=header.index+header[0].length;
  if(at>=end+balanced(t,end,'{','}').length)return false;
  return splitArgs(header[2]).map(p=>/^[A-Za-z_$][\w$]*/.exec(p)?.[0]).includes(id);
}
export function scanArguments(name,t){const bad=[];for(const m of t.matchAll(/\.(registerVersioned|registerCounted|withCountedProvider)\(/g)){const all=balanced(t,m.index+m[0].length,'(',')');
  const args=all.replace(/^\s*['"][^'"]+['"]\s*,/,'').replace(/^\s*name\s*,/,'');if(FORBIDDEN.test(args))bad.push(name+': '+args.slice(0,120));
  const parts=splitArgs(all);for(const p of PROVIDER_ARGS[m[1]]){const id=parts[p];if(id===undefined||!IDENT.test(id))continue;
    const body=declarationOf(t,id,m.index);
    if(body!==undefined){if(FORBIDDEN.test(body))bad.push(name+': '+id+' (declared in this file) calls '+body.match(FORBIDDEN)[0]);continue;}
    if(fromProviderList(t,id,m.index)||forwardedByLedger(name,t,id,m.index))continue;
    bad.push(name+': '+id+': unresolved provider or counter');}}
  return bad;}

/** b. Bodies of memoryProviders() methods, whose entries are registered by name. */
export function scanProviderLists(name,t){const bad=[];for(const m of t.matchAll(/\bmemoryProviders\s*\(\s*\)\s*(?::[^{]*)?\{/g)){const body=balanced(t,m.index+m[0].length,'{','}');if(FORBIDDEN.test(body))bad.push(name+': memoryProviders() '+body.match(FORBIDDEN)[0]);}return bad;}
const sites=()=>{const out=[];for(const [name,t] of sources())for(const m of t.matchAll(/\.(registerVersioned|registerCounted|withCountedProvider)\(/g))out.push(name+' | '+m[1]+' | '+balanced(t,m.index+m[0].length,'(',')').replace(/\s+/g,' '));return out.sort();};
const PINNED=[
 "packages/core/src/entity-runtime.ts | registerCounted | \"canonicalOrder\",()=>stamps.privateMemoryBuffers(),()=>stamps.memoryBackingVersion,\"tables\"",
"packages/core/src/entity-runtime.ts | registerCounted | \"eventRows\",()=>this.eventRecords.privateMemoryBuffers(),()=>this.eventRecords.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"eventStaging\",()=>this.eventPayloads.privateStagingBuffers(),()=>this.eventPayloads.stagingVersion.value,\"staging\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"eventTables\",()=>this.eventPayloads.privateTableBuffers(),()=>this.eventPayloads.table.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"factIndex\",function*(){yield*owner.factRows.descriptorBuffers();yield*owner.factRows.lookup.privateMemoryBuffers();},()=>owner.factRows.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"knownRoots\",()=>this.rootMemo.privateMemoryBuffers(),()=>this.rootMemo.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"projectionHeads\",()=>this.projectionHashBacking.buffers(),()=>this.projectionHashBacking.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"selector\",()=>this.selector.privateMemoryBuffers(),()=>this.selector.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"shadowHashes\",function*(){if(owner.shadowHashBacking!==undefined)yield*owner.shadowHashBacking.buffers();},()=>optionalBackingVersion(shadowVersion,owner.shadowHashBacking),\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"storeBodies\",()=>this.store.privateBodyBuffers(),()=>this.store.bodyBackingVersion,\"bodiesInMemory\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"storeTables\",()=>this.store.privateTableBuffers(),()=>this.store.tableBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | \"undoRows\",()=>this.undoRecords.privateMemoryBuffers(),()=>this.undoRecords.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'anchors',()=>this.anchorList.privateMemoryBuffers(),()=>this.anchorList.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'dutySources',()=>this.dutySources.privateMemoryBuffers(),()=>this.dutySources.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'evidencePositions',()=>this.evidencePositions?.privateMemoryBuffers()??[],()=>this.evidenceBackingVersion.value,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'foreignCredentials',()=>this.foreignIndex.privateMemoryBuffers(),()=>this.foreignIndex.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'obligationSources',()=>this.obligationSources.privateMemoryBuffers(),()=>this.obligationSources.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'packedItemGenerations',()=>this.packedItemGenerations.privateMemoryBuffers(),()=>this.packedItemGenerations.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | 'referenceMetadata',()=>this.backing.privateMemoryBuffers(),()=>this.backing.memoryBackingVersion,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerCounted | name,buffers,version,\"tables\"",
 "packages/core/src/entity-runtime.ts | registerVersioned | \"eventTables\",()=>this.eventPayloads.privateTableBuffers(),()=>this.eventPayloads.table.memoryBackingVersion,\"tables\"",
 "packages/core/src/history-facts-anchor-stream.ts | registerCounted | `inspectAnchor:${++anchorMemoryOrdinal}`,()=>closed?[]:[block],()=>blockVersion.value,'buffers'",
 "packages/core/src/history-facts-held-owner.ts | registerCounted | 'heldCompanionBytes',()=>copiedBuffers,()=>companionVersion.value,'buffers',true",
 "packages/core/src/inspect-metadata-work.ts | registerCounted | 'inspectMetadata:'+ ++memoryOwnerOrdinal,()=>this.privateMemoryBuffers(),()=>this.#version.value,'tables'",
 "packages/core/src/owner-memory-ledger.ts | registerCounted | 'slabPool',()=>slabs.privateMemoryBuffers(),()=>slabs.memoryBackingVersion,'buffers'",
 "packages/core/src/owner-memory-ledger.ts | registerCounted | id, () => stores, () => version.value, 'buffers'",
 "packages/core/src/owner-memory-ledger.ts | registerCounted | key,provider,version,line",
 "packages/core/src/owner-memory-ledger.ts | registerVersioned | name, provider, version, line",
 "packages/core/src/replay-held-combined-owner.ts | registerCounted | 'plannedPositionConstruction',()=>[planned],()=>plannedVersion.value,'tables'",
 "packages/core/src/s1/foundation.ts | withCountedProvider | ()=>owned,()=>version.value,run,'buffers'",
 "packages/mcp-gateway/src/command-buffer-accounting.ts | registerCounted | 'gatewayCommandBuffers',stores,()=>issued.value,'buffers',true"
];

test('T-LED-00a (C11): no registration argument of a versioned provider calls a ledger method',()=>{
  const bad=[];for(const [n,t] of sources())bad.push(...scanArguments(n,t));assert.deepEqual(bad,[]);
});
test('T-LED-00b (C11): no memoryProviders() body (providers registered by name) calls a ledger method',()=>{
  const bad=[],found=[];for(const [n,t] of sources()){if(/\bmemoryProviders\s*\(\s*\)\s*(?::[^{]*)?\{/.test(t))found.push(n);bad.push(...scanProviderLists(n,t));}
  assert.deepEqual(bad,[]);assert.ok(found.includes('packages/core/src/entity-runtime.ts'),'the scan sees the entity runtime list');
});
test('T-LED-00c (C11): the registration sites are the pinned, reviewed list',()=>{
  assert.deepEqual(sites(),PINNED,'a registration was added or changed: review its reader and enumerator for C11 (T-LED-00d covers it at run time), then re-pin');
});

/** d. A ledger that records any ledger-method call made while a versioned reader or enumerator is running. */
class C11Guard extends OwnerMemoryLedger{
  // A call made from inside is recorded and not forwarded, so a violating provider cannot recurse into the ledger.
  inside=0;violations=[];entered=0;
  #wrapEnumerator(name,provider){const g=this;return()=>{g.inside++;g.entered++;let it;try{it=provider()[Symbol.iterator]();}finally{g.inside--;}
    return {[Symbol.iterator](){return this;},next(){g.inside++;try{return it.next();}finally{g.inside--;}},return(v){g.inside++;try{return typeof it.return==='function'?it.return(v):{done:true,value:v};}finally{g.inside--;}}};};}
  registerVersioned(name,provider,version,line){if(this.inside){this.violations.push('registerVersioned');return;}const g=this;return super.registerVersioned(name,this.#wrapEnumerator(name,provider),()=>{g.inside++;g.entered++;const e=backingEpoch(),q=backingEpochGeneration();try{return version();}finally{g.inside--;if(backingEpoch()!==e||backingEpochGeneration()!==q)g.violations.push('epochMovedByReader');}},line);}
}
for(const m of Object.getOwnPropertyNames(OwnerMemoryLedger.prototype)){if(m==='constructor'||m==='registerVersioned')continue;const d=Object.getOwnPropertyDescriptor(OwnerMemoryLedger.prototype,m);if(typeof d?.value!=='function')continue;
  Object.defineProperty(C11Guard.prototype,m,{configurable:true,writable:true,value:function(...a){if(this.inside){this.violations.push(m);return undefined;}return d.value.apply(this,a);}});}
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-c11-')));
function history(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
// 3A commit 11: the counted 3A providers are registered only on stage-3A ledgers, so the guard also runs on one.
for(const [label,storeOptions,options] of [['default body budget',{},{}],['every body on disk',{bodyBudgetBytes:0},{}],['stage-3A ledger (the 3A counted providers)',{},{stage3A:true}]])
test('T-LED-00d (C11) runtime guard, '+label+': a whole combined replay and every report make no ledger call from a versioned reader or enumerator',()=>{
  const l=new C11Guard(options),fd=fs.openSync(history(),'r');
  try{const r=replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp(),...storeOptions}});
    try{l.snapshot();l.classifiedBacking();l.classifiedAllocationSamples();r.memoryInputs();r.workFileInputs();l.audit();}finally{r.recordView?.close();}}
  finally{fs.closeSync(fd);}
  assert.ok(l.classifiedAllocationSamples().samples>0);
  assert.ok(l.entered>1000,'the guard was entered '+l.entered+' times');
  assert.deepEqual(l.violations,[]);
});

test('T-LED-00d (C11) runtime guard over the provider controls: Stage 1 and Stage 2 ledger control files run under the process-wide guard with no violation',async()=>{
  const report=path.join(temp(),'c11-report.jsonl');
  const {spawnSync}=await import('node:child_process');
  const {spawnSyncBounded}=await import('./support/bounded-child.mjs'); // MR-475 addendum: bounded, the hang named
  const preloadUrl=new URL('./support/c11-guard-preload.mjs',import.meta.url).href;
  const files=['ledger-backing-version.test.mjs','ledger-stage2-controls.test.mjs'].map(f=>path.join(here,f));
  const r=spawnSyncBounded(process.execPath,[path.join(root,'scripts/with-test-seams.mjs'),'--test','--experimental-strip-types','--test-concurrency=1','--test-skip-pattern=re-entry',...files],{env:{...Object.fromEntries(Object.entries(process.env).filter(([k])=>k!=='NODE_TEST_CONTEXT')),IRONTRELLIS_TEST_C11_REPORT:report,NODE_OPTIONS:((process.env.NODE_OPTIONS??'')+' --import='+preloadUrl).trim()},encoding:'utf8',timeout:process.platform==='win32'?2700000:900000 /* f21 round 3: the two T-EQ-01 replays alone take about 4 minutes on the Windows VM */});
  const rows=fs.existsSync(report)?fs.readFileSync(report,'utf8').trim().split('\n').filter(Boolean).map(l=>JSON.parse(l)):[];
  const entered=rows.reduce((a,x)=>a+x.entered,0),violations=rows.flatMap(x=>x.violations);
  assert.equal(r.status,0,'the control files pass under the guard: '+(r.stdout??'').slice(-1500));
  assert.ok(rows.length>=2&&entered>10000,'the guard ran in '+rows.length+' processes and was entered '+entered+' times');
  assert.deepEqual(violations,[],'a versioned reader or enumerator called a ledger method');
});

test('T-LED-00 contrast: a helper-based violation is missed by the argument scan and caught by the runtime guard',()=>{
  // A helper called from inside a provider closure is still out of the static scan's reach (only the guard sees it).
  const src="ledger.registerCounted('h',()=>enumerate(),()=>0,'tables');\nfunction enumerate(){ledger.sample();return [];}";
  assert.deepEqual(scanArguments('synthetic',src),[],'the argument scan cannot see into a helper called from a closure');
  // Passed by name, the same helper is resolved and caught by the scan as well (MR-16 follow-up).
  assert.deepEqual(scanArguments('synthetic',"ledger.registerCounted('h',enumerate,()=>0,'tables');\nfunction enumerate(){ledger.sample();return [];}"),['synthetic: enumerate (declared in this file) calls sample(']);
  const l=new C11Guard();const buffers=[Buffer.alloc(8)];
  function enumerate(){l.sample();return buffers;}
  l.registerCounted('h',enumerate,()=>0,'tables');l.audit();
  assert.ok(l.violations.includes('sample'),'the guard records the call made from the helper');
});
test('T-LED-00 contrast: a prebound provider list that calls the ledger is caught by the body scan and the runtime guard',()=>{
  const src="class X{memoryProviders(){const o=this;return [['p',()=>{o.ledger.withScratch('',[],()=>{});return [];},()=>0]];}}";
  assert.equal(scanProviderLists('synthetic',src).length,1);
  const l=new C11Guard();const index={memoryProviders(){return [['p',function*(){l.withScratch('',[],()=>{});},()=>0]];}};
  for(const [name,buffers,version] of index.memoryProviders())l.registerCounted(name,buffers,version,'tables');
  l.audit();assert.ok(l.violations.includes('withScratch'));
});
test('T-LED-00 contrast: a direct closure that calls the ledger is caught by the argument scan and the runtime guard',()=>{
  assert.equal(scanArguments('synthetic',"ledger.registerCounted('c',()=>{ledger.audit();return [];},()=>0,'tables');").length,1);
  const l=new C11Guard();l.registerCounted('c',()=>{l.classifiedBacking();return [];},()=>0,'tables');l.sample();
  assert.ok(l.violations.includes('classifiedBacking'));
});
test('T-LED-00 contrast: a ledger call planted in a provider passed by name (gatewayCommandBuffers, stores) fails the argument scan; without it the scan passes',()=>{
  const n='packages/mcp-gateway/src/command-buffer-accounting.ts',t=fs.readFileSync(path.join(root,n),'utf8'),anchor='const stores=function*(){',at=t.indexOf(anchor);
  assert.ok(at>=0,'the stores provider is where this contrast expects it');
  const planted=t.slice(0,at+anchor.length)+'ledger.sample();'+t.slice(at+anchor.length);
  assert.deepEqual(scanArguments(n,planted),[n+': stores (declared in this file) calls sample(']);
  assert.deepEqual(scanArguments(n,t),[]);
  // A name the scan cannot resolve fails too, and a parameter is resolved only in the ledger's own forwarding methods.
  assert.deepEqual(scanArguments('synthetic',"ledger.registerCounted('c',elsewhere,()=>0,'tables');"),['synthetic: elsewhere: unresolved provider or counter']);
  assert.deepEqual(scanArguments('synthetic',"function f(provider){ledger.registerCounted('c',provider,()=>0,'tables');}"),['synthetic: provider: unresolved provider or counter']);
  assert.deepEqual(scanArguments('synthetic',"function p(){ledger.audit();return [];}ledger.registerCounted('c',p,()=>0,'tables');"),['synthetic: p (declared in this file) calls audit(']);
});
