// MEM-01 Stage 3A, commit "dedicated storage at every feeder" (Builder's coding agent, 18 Nov 2026). 3A note 01 R05 part 1;
// PSEUDOCODE-06 A1 (allocate/stage); Coordinator ruling Q1 (18 Nov): every site that shows a buffer to an owner ledger (a
// scratch scope, a provider, a gateway borrow) uses a dedicated allocation, every byte written before use, and a source
// scan fails on a pooled allocation feeding a scratch scope or a provider. No new refusal yet (plan commit 5 adds it).
// Pooled means a view of Node's shared allocation pool (Buffer.poolSize, 64 KiB on Node 24): Buffer.from of a string or of
// a small buffer, a small Buffer.allocUnsafe, Buffer.concat, Buffer.copyBytesFrom, Buffer.of, a small readFileSync.
// Rows:
//  1. data flow: no ledger call, gateway borrow or borrowing parser is fed a pooled value bound in the same function.
//  2. review: every other pooled allocation in a file that feeds the ledger is used at once and dropped (hash input,
//     comparison, decode, copy, length), or is on the pinned list below with the reason it is never shown.
//  3. run time: real combined replays (bodies in memory and on disk) and a held format-2 history with anchors through
//     the facts owner, every scratch scope and provider watched: no store of the shared pool reaches the ledger.
//  4. the helpers: a dedicated store of exact capacity with every byte written (utf8, base64, bytes); a string that does
//     not encode to its computed length is refused; a native read is kept only when it cannot be pooled.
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
import {openHistoryFacts} from '../src/history-facts.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';
import {SlabPool} from '../src/slab-pool.ts';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-dedicated-')));

// ---------- the source scan ----------
const POOLED=/\bBuffer\.(?:from|allocUnsafe|concat|copyBytesFrom|of)\s*\(|\breadFileSync\s*\(/g;
/** Calls that show their argument to the ledger: scratch scopes, providers, gateway borrows, and the gateway parsers that
 * borrow their input inside a command scope. Value: which argument is shown. */
const SHOWS={withScratch:1,withProvider:0,withCountedProvider:0,registerDynamic:1,registerVersioned:1,registerCounted:1,borrowCommandBuffers:0}; // 3A commit 9: withCountedProvider shows its provider too
/** Gateway functions that borrow an argument inside a command scope, with the module that defines them. */
const PARSERS={parseStrictJson:[0,'strict-json'],parseIndex:[0,'pack-format'],decodeSegment:[0,'pack-format'],parseRecord:[1,'pack-records'],parseNamedRecord:[1,'pack-records'],slotFromConfigBytes:[0,'snapshot2'],withoutTokens:[0,'operations']};
/** The calls of a file that show an argument: the ledger and borrow calls, and in a gateway file the borrowing parsers it
 * defines or imports from their module (Core has its own, non-borrowing parseStrictJson). */
function shows(file,t){const out={...SHOWS};if(file.startsWith('packages/mcp-gateway/src/'))for(const [name,[arg,mod]] of Object.entries(PARSERS))if(file==='packages/mcp-gateway/src/'+mod+'.ts'||new RegExp('import[^;]*\\b'+name+'\\b[^;]*from\\s*["\']\\./'+mod+'\\.ts["\']').test(t))out[name]=arg;return out;}
const callsOf=s=>new RegExp('(?<![\\w$])('+Object.keys(s).join('|')+')\\s*\\(|\\.(register)\\(\\s*(?=[\\x60\'"])','g');
const feeds=(file,t)=>callsOf(shows(file,t)).test(t)||/\*\s*(privateMemoryBuffers|privateTableBuffers|privateBodyBuffers|privateStagingBuffers|buffers|descriptorBuffers)\s*\(/.test(t);
const sources=()=>{const out=[];for(const dir of ['packages/core/src','packages/mcp-gateway/src'])for(const f of fs.readdirSync(path.join(root,dir),{recursive:true})){if(!/\.(ts|mts)$/.test(f))continue;out.push([dir+'/'+f.split(path.sep).join('/'),fs.readFileSync(path.join(root,dir,f),'utf8')]);}return out;}; // f21 round 3: '/' keys on Windows too
const balanced=(t,i,open,close)=>{let depth=1;const s=i;while(i<t.length&&depth>0){const ch=t[i];if(ch===open)depth++;else if(ch===close)depth--;i++;}return t.slice(s,i-1);};
function args(a){const out=[];let d=0,s=0,q=null;for(let i=0;i<a.length;i++){const c=a[i];if(q){if(c==='\\'){i++;continue;}if(c===q)q=null;continue;}if(c==='"'||c==="'"||c==='\x60'){q=c;continue;}if('([{'.includes(c))d++;else if(')]}'.includes(c))d--;else if(c===','&&d===0){out.push(a.slice(s,i));s=i+1;}}out.push(a.slice(s));return out.map(x=>x.trim());}
const KEYWORDS=new Set(['const','let','var','return','function','yield','if','else','for','of','in','new','this','true','false','undefined','null','try','finally','catch','throw','typeof','void','await','async','Buffer']);
/** The value most recently bound to name before at (within the enclosing 4,000 characters), unless a parameter list
 * between that binding and at rebinds the name. */
function boundValue(t,at,name){
  const from=Math.max(0,at-4000),win=t.slice(from,at),re=new RegExp('(?:^|[^\\w$.])'+name.replace(/\$/g,'\\$')+'\\s*(?::[^=;,()]+)?=(?![=>])','g');let m,last;while((m=re.exec(win)))last=m;if(!last)return undefined;
  const start=last.index+last[0].length;let d=0,i=start;for(;i<win.length;i++){const c=win[i];if('([{'.includes(c))d++;else if(')]}'.includes(c)){if(d===0)break;d--;}else if((c===';'||c===','||c==='\n')&&d===0)break;}
  if(new RegExp('\\(([^()]*[(,]\\s*)?'+name.replace(/\$/g,'\\$')+'\\s*[:,)?]').test(win.slice(i)))return undefined;
  return win.slice(start,i);
}
/** A pooled expression not handed straight to a dedicating helper. */
const SANITIZED=/(stagingBuffer|dedicatedRead|dedicatedBytes)\(\s*$/;
function pooledIn(text){POOLED.lastIndex=0;let m;while((m=POOLED.exec(text)))if(!SANITIZED.test(text.slice(0,m.index)))return true;return false;}
export function dataFlow(file,t){const bad=[],s=shows(file,t);for(const m of t.matchAll(callsOf(s))){const name=m[1]??m[2];if(/function\s*$/.test(t.slice(Math.max(0,m.index-12),m.index)))continue;
  const a=balanced(t,m.index+m[0].length,'(',')'),shown=args(a)[name==='register'?1:s[name]];if(shown===undefined)continue;
  if(pooledIn(shown)){bad.push(file+' | '+name+' | '+shown.slice(0,100));continue;}
  for(const id of new Set(shown.match(/[A-Za-z_$][\w$]*/g)??[])){if(KEYWORDS.has(id))continue;const v=boundValue(t,m.index,id);if(v===undefined)continue;if(pooledIn(v))bad.push(file+' | '+name+' | '+id+' = '+v.trim().slice(0,100));}}
  return bad;}
/** A pooled value used at once and dropped: hash input, comparison, decode, copy, length. */
function usedAtOnce(t,at,end){const before=t.slice(Math.max(0,at-40),at),after=t.slice(end,end+40);
  return /(\.update\(|Buffer\.compare\(|\.equals\(|Buffer\.compare\([^()]*,|stagingBuffer\(|dedicatedRead\(|dedicatedBytes\()\s*$/.test(before)||/^\s*\.(equals|toString|copy|compare|readU\w+|readDouble\w+|length\b|subarray\([^()]*\)\s*\.toString)/.test(after);}
export function pooledOccurrences(file,t){const out=[];POOLED.lastIndex=0;let m;while((m=POOLED.exec(t))){const open=m.index+m[0].length,end=open+balanced(t,open,'(',')').length+1;if(usedAtOnce(t,m.index,end))continue;out.push(file+' | '+t.slice(m.index,Math.min(end,m.index+110)).replace(/\s+/g,' '));}return out;}
/** Reviewed: pooled allocations in feeder files whose value is never shown to a ledger, a provider or a borrow. */
const REVIEWED=[
 ["packages/core/src/state-records.ts | Buffer.concat([ZERO, UTF8.encode(kind), ZERO, UTF8.encode(key), ZERO, inner])","unowned leaf preimage: consumed by the one-shot hash, never shown to a ledger"],
 ["packages/core/src/canonical-record-backing.ts | Buffer.from(value.leaf, \"hex\")","decoded undo leaf: copied into a dedicated query row (historical-root-query set) or compared"],
 ["packages/core/src/entity-runtime.ts | Buffer.from(JSON.stringify([name, key]))","lookup key: hashed and compared, never stored or shown"],
 ["packages/core/src/entity-runtime.ts | Buffer.from(JSON.stringify(name))","comparison key, dropped"],
 ["packages/core/src/entity-runtime.ts | Buffer.from(`${JSON.stringify(name)}\\0${String(sequence).padStart(16, \"0\")}`)","order key: its prefix is copied into a dedicated page, never shown"],
 ["packages/core/src/entity-runtime.ts | Buffer.from(raw,'base64')","decoded at once (deserialize), dropped"],
 ["packages/core/src/hash.ts | Buffer.from(hash.slice(2), \"hex\")","hexToBytes copies decoded bytes immediately into an independent Uint8Array"],
 ["packages/core/src/historical-root-query.ts | Buffer.from(key)","key bytes: appended to the work file, hashed, compared; never shown"],
 ["packages/core/src/historical-root-query.ts | Buffer.from(key)","key bytes: appended to the work file, hashed, compared; never shown"],
 ["packages/core/src/historical-root-query.ts | Buffer.from(row.subarray(43,75))","leaf copy yielded to callers; the frontier stages it (push)"],
 ["packages/core/src/historical-root-query.ts | Buffer.from(row.subarray(43,75))","leaf copy yielded to callers; the frontier stages it (push)"],
 ["packages/core/src/packed-logical-rows.ts | Buffer.from(value.sha256,\"hex\")","copied into a dedicated row segment, dropped"],
 ["packages/core/src/packed-shadow-hashes.ts | Buffer.from(hash.slice(2),\"hex\")","copied into a dedicated row segment, dropped"],
 ["packages/core/src/s1/compact-record-store.ts | Buffer.from(full)","transient round-trip check, dropped"],
 ["packages/core/src/s1/compact-record-store.ts | Buffer.from(recordKey(kind, key), 'utf8')","lookup key (keyBytes): hashed and compared; the stored copy is a slot (put, 3B S3b)"],
 ["packages/core/src/s1/compact-record-store.ts | Buffer.from(this.#eventLeaf(position))","leaf() copy returned to callers that compare, hash or stage it"],
 ["packages/core/src/s1/compact-record-store.ts | Buffer.from(this.#row(id).subarray(0,32))","leaf() copy returned to callers that compare, hash or stage it"],
 ["packages/core/src/s1/foundation.ts | Buffer.from(b.subarray(at + 80, at + 96))","row id fingerprint in a returned row object: compared, never shown"],
 ["packages/mcp-gateway/src/data.ts | Buffer.from(indent === undefined ? JSON.stringify(data(value)) : `${JSON.stringify(data(value), null, indent)}","writer output (a file write), never borrowed"],
 ["packages/mcp-gateway/src/guard.ts | Buffer.concat([frame, Buffer.from(\"\\n\")])","server stdio framing: borrows happen only inside the synchronous command scope, never in a stream handler"],
 ["packages/mcp-gateway/src/guard.ts | Buffer.concat([pending, chunk])","server stdio framing: borrows happen only inside the synchronous command scope, never in a stream handler"],
 ["packages/mcp-gateway/src/guard.ts | Buffer.from(\"\\n\")","server stdio framing: borrows happen only inside the synchronous command scope, never in a stream handler"],
 ["packages/mcp-gateway/src/cli.ts | Buffer.concat([pending, chunk])","MR-217(1)(b) stdin framing before the first session frame: a stream handler, never borrowed; the bytes go to the strict-JSON parse and the discovery answer, then are replayed to the guarded input"],
 ["packages/mcp-gateway/src/cli.ts | Buffer.from(pending.subarray(0, end + 1))","MR-217(1)(b) one server/discover frame copied for its answer (written to an in-memory stream, never borrowed or shown to a ledger)"],
 ["packages/mcp-gateway/src/operations-lease.ts | Buffer.from(JSON.stringify(value))","MR-217(1)(a) host lease record bytes: a file write (the lease, or a takeover's new lease), never borrowed"],
 ["packages/mcp-gateway/src/operations-lease.ts | Buffer.from(JSON.stringify(value))","MR-217(1)(a) host lease record bytes: a file write (the lease, or a takeover's new lease), never borrowed"],
 ["packages/mcp-gateway/src/operations-lease.ts | readFileSync(\"/proc/sys/kernel/random/boot_id\", \"utf8\")","MR-217(1)(a), MR-221 H1 the Linux boot id (bootId, read in one place since MR-224): a short string, trimmed, shape-checked and compared, never shown to a ledger"],
 ["packages/mcp-gateway/src/operations-lease.ts | readFileSync(`/proc/${pid}/stat`, \"utf8\")","MR-217(1)(a) a process identity (Linux start tick): a short string, parsed and compared, never shown to a ledger"],
 ["packages/mcp-gateway/src/operations-lease.ts | readFileSync(\"/etc/machine-id\", \"utf8\")","MR-221 H1 where this process runs (Linux machine id): a short string, trimmed, shape-checked and compared, never shown to a ledger"],
 ["packages/mcp-gateway/src/operations-lease.ts | readFileSync(\"/var/lib/dbus/machine-id\", \"utf8\")","MR-221 H1 where this process runs (Linux machine id, the older place): a short string, trimmed, shape-checked and compared, never shown to a ledger"],
 ["packages/mcp-gateway/src/stdio.ts | Buffer.concat([this.#pending, chunk])","server stdio framing: borrows happen only inside the synchronous command scope, never in a stream handler"],
 ["packages/mcp-gateway/src/stdio.ts | Buffer.from(JSON.stringify(message) + \"\\n\")","server stdio output (a write), never borrowed"],
];
test('R05 part 1 scan, data flow: no ledger call, gateway borrow or borrowing parser is fed a pooled value',()=>{
  const bad=[];for(const [f,t] of sources())bad.push(...dataFlow(f,t));
  assert.deepEqual(bad,[],'a pooled allocation feeds the ledger: use stagingBuffer, dedicatedBuffer, dedicatedBytes or dedicatedRead (staging-buffer.ts)');
});
test('R05 part 1 scan, review: every other pooled allocation in a feeder file is used at once or reviewed as never shown',()=>{
  const found=[],files=[];for(const [f,t] of sources())if(feeds(f,t)){files.push(f);found.push(...pooledOccurrences(f,t));}
  assert.ok(files.includes('packages/core/src/source-intent-index.ts')&&files.includes('packages/mcp-gateway/src/strict-json.ts'),'the scan sees the feeder files');
  assert.deepEqual(found.sort(),REVIEWED.map(([k])=>k).sort(),'a pooled allocation was added or removed in a file that feeds the ledger: show it dedicated storage, or review it and pin it with its reason');
});

// ---------- the run-time watch ----------
/** Every store of Node's shared pool: the pools seen at each ledger call, and every pool made after the marker size. */
const MARK=Buffer.poolSize+8,pools=new WeakSet();
const notePool=()=>{pools.add(Buffer.allocUnsafe(1).buffer);};
const pooled=ab=>pools.has(ab)||ab.byteLength===MARK;
const seen=[];
function watch(){const P=OwnerMemoryLedger.prototype,o={withScratch:P.withScratch,withProvider:P.withProvider,register:P.register};
  const check=(where,v)=>{if(pooled(v.buffer))seen.push(where+' '+v.byteLength+'/'+v.buffer.byteLength);};
  const wrap=(name,provider)=>function(){const out=[];for(const v of provider()){check('provider '+String(name),v);out.push(v);}return out;};
  P.withScratch=function(text,buffers,op,line){notePool();for(const b of buffers)check('scratch '+(new Error().stack.split('\n')[2]??'').trim(),b);return o.withScratch.call(this,text,buffers,op,line);};
  P.withProvider=function(provider,op,line){notePool();return o.withProvider.call(this,wrap('temporary '+(new Error().stack.split('\n')[2]??'').trim(),provider),op,line);};
  P.register=function(name,provider,line){return o.register.call(this,name,wrap(name,provider),line);};
  return ()=>Object.assign(P,o);}
function budgetHistory(rel='conformance/v2-regenerated/histories/budget-set-v2.json'){
  const events=JSON.parse(fs.readFileSync(path.join(root,rel),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
let tick=1000;const now=()=>++tick;
async function anchoredHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
test('R05 part 1 run time: no store of the shared pool reaches a scratch scope or a provider (combined replays, held facts with anchors)',async()=>{
  const anchored=await anchoredHistory();
  Buffer.poolSize=MARK;notePool();const restore=watch();seen.length=0;
  try{
    for(const budget of [undefined,0]){const fd=fs.openSync(budgetHistory(),'r');
      try{const ledger=new OwnerMemoryLedger(),replay=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,plannedRoots:[0],storeOptions:{tempParent:temp(),...(budget===undefined?{}:{bodyBudgetBytes:budget})}});
        replay.withRead(()=>ledger.sample());replay.memoryInputs();replay.recordView?.close();}
      finally{fs.closeSync(fd);}}
    const fd=fs.openSync(anchored,'r'),afd=fs.openSync(anchored+'.anchors','r');
    try{const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:anchored+'.anchors'},pin:{bytes:fs.readFileSync(anchored+'.head'),label:anchored+'.head'}},witness:false});
      facts.identity();facts.capacity();facts.memory();facts.close();}
    finally{fs.closeSync(fd);fs.closeSync(afd);}
  }finally{restore();Buffer.poolSize=MARK-8;}
  assert.deepEqual([...new Set(seen)],[]);
});

// ---------- SL-4 (3B note 01 §2.6; 3B commits S3a-d) ----------
/** The scratch sites moved to the slab pool so far (3B note 01 §2.3, §5 rows S3a-d) that the run-time workload below
 * reaches, as 'file' or 'file function'. Each must show slot views; the others are covered by
 * test/ledger-3b-slab-sites.test.mjs. */
const MOVED_SITES=['source-intent-index.ts','compact-record-store.ts','entity-runtime.ts insert','json-packet.ts writeJsonPacket','indexed-event-backing.ts','inspect-metadata-work.ts'];
test('SL-4 run time: slot views reach a scratch scope only through withScratchSlots, each moved site shows them, no pooled store reaches the ledger',async()=>{
  const anchored=await anchoredHistory(),slots=new WeakSet(),violations=[],sites=new Set(),A=SlabPool.prototype.allocate,W=OwnerMemoryLedger.prototype.withScratch;
  SlabPool.prototype.allocate=function(...a){const lease=A.apply(this,a);slots.add(lease.view);return lease;};
  OwnerMemoryLedger.prototype.withScratch=function(text,buffers,op,line){
    if(buffers.some(b=>slots.has(b))){const frames=(new Error().stack??'').split('\n').slice(1).filter(f=>!/ledger-3a-dedicated\.test/.test(f)); // the watch's own wrappers drop out
      if(!/withScratchSlots/.test(frames[0]??''))violations.push('slot view shown outside withScratchSlots: '+(frames[0]??'').trim());
      const site=frames.slice(1).find(f=>!/owner-memory-ledger\.ts|staging-buffer\.ts/.test(f))??'';const m=/\/([\w-]+\.ts):\d+/.exec(site),fn=/^\s*at (?:new )?([\w$.<>]+) \(/.exec(site);sites.add((m?m[1]:'?')+' '+(fn?fn[1]:'?'));}
    return W.call(this,text,buffers,op,line);};
  Buffer.poolSize=MARK;notePool();const restore=watch();seen.length=0;
  try{
    // budget-set-v2 (the R05 workload) and the v2-g3 budget-v2 history, which admits intents (its fact rows are written).
    for(const history of [budgetHistory(),budgetHistory('conformance/v2-g3/histories/budget-v2.json')])for(const budget of [undefined,0])for(const option of [{},{stage3A:true}]){const fd=fs.openSync(history,'r');
      try{const ledger=new OwnerMemoryLedger(option),replay=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,plannedRoots:[0],storeOptions:{tempParent:temp(),...(budget===undefined?{}:{bodyBudgetBytes:budget})}});
        replay.withRead(()=>ledger.sample());replay.memoryInputs();replay.recordView?.close();}
      finally{fs.closeSync(fd);}}
    const fd=fs.openSync(anchored,'r'),afd=fs.openSync(anchored+'.anchors','r');
    try{const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:anchored+'.anchors'},pin:{bytes:fs.readFileSync(anchored+'.head'),label:anchored+'.head'}},witness:false});
      facts.identity();facts.capacity();facts.memory();facts.close();}
    finally{fs.closeSync(fd);fs.closeSync(afd);}
  }finally{restore();Buffer.poolSize=MARK-8;SlabPool.prototype.allocate=A;OwnerMemoryLedger.prototype.withScratch=W;}
  assert.deepEqual(violations,[]);assert.deepEqual([...new Set(seen)],[],'no store of the shared pool');
  const missing=MOVED_SITES.filter(site=>![...sites].some(s=>s.includes(site)));
  assert.deepEqual(missing,[],'moved sites that show no slot view (the site is not moved); seen: '+[...sites].sort().join(', '));
  console.log('SL-4 sites showing slot views: '+[...sites].sort().join(', '));
});

// ---------- the helpers ----------
test('R05 part 1 helpers: dedicated, exact, every byte written; a short encoding is refused; a native read is adopted only when it cannot be pooled',async()=>{
  const {stagingBuffer,dedicatedBuffer,dedicatedBytes,dedicatedRead}=await import('../src/staging-buffer.ts');
  const own=b=>b.byteOffset===0&&b.byteLength===b.buffer.byteLength&&b.buffer!==Buffer.allocUnsafe(1).buffer;
  const word='h\u{e9}llo \u{1F600}';
  for(const [value,encoding,expected] of [[word,'utf8',Buffer.from(word)],['','utf8',Buffer.alloc(0)],['AAECAwQ=','base64',Buffer.from([0,1,2,3,4])]]){
    const b=stagingBuffer(value,encoding);assert.ok(own(b),'own store of exact capacity');assert.deepEqual([...b],[...expected]);}
  const src=Buffer.from('abcdef').subarray(1,4),copy=stagingBuffer(src);assert.ok(own(copy));assert.equal(copy.toString(),'bcd');
  const bytes=dedicatedBytes(src);assert.ok(own(bytes)&&!Buffer.isBuffer(bytes));assert.deepEqual([...bytes],[...src]);
  const zero=dedicatedBuffer(9);assert.ok(own(zero));assert.deepEqual([...zero],new Array(9).fill(0));
  assert.throws(()=>stagingBuffer('!!!!','base64'),e=>e instanceof Error&&e.message==='STAGING_BUFFER_WRITE'&&e.code===undefined);
  const small=Buffer.from('x'.repeat(10));assert.ok(!own(small),'Buffer.from of a short string is pooled on this runtime');
  const adopted=dedicatedRead(small);assert.ok(own(adopted)&&adopted!==small&&adopted.equals(small),'a small read is copied');
  const large=Buffer.allocUnsafeSlow(Buffer.poolSize>>>1);assert.equal(dedicatedRead(large),large,'a whole store too large for the pool is kept');
  const view=Buffer.allocUnsafeSlow(Buffer.poolSize).subarray(0,Buffer.poolSize>>>1);assert.notEqual(dedicatedRead(view),view,'a partial view is copied');
});
