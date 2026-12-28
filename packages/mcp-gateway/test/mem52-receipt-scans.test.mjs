import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {registerHooks} from 'node:module';
import ts from 'typescript';

const packages = fileURLToPath(new URL('../../../',import.meta.url)) + '/packages';
const core = new URL('../../core/dist/',import.meta.url);
const gateway = new URL('../dist/',import.meta.url);
const sdk = {
  firstReceiptForIntent: ['core/src/execution.ts','recordReceipt'],
  receiptCountAndFirstForIntent: ['core/src/runtime.ts','obligate'],
};

function receiptScanSites(file, text) {
  const sites = [];
  if (!/receipt-lookup|firstReceiptForIntent|receiptCountAndFirstForIntent/.test(text)) return sites;
  const source = ts.createSourceFile(file,text,ts.ScriptTarget.Latest,true);
  function walk(node) {
    if (ts.isStringLiteralLike(node) && /(?:^|\/)receipt-lookup(?:\.[cm]?[jt]s)?$/.test(node.text)) {
      const parent = node.parent;
      const names = ts.isImportDeclaration(parent) && parent.importClause?.namedBindings;
      const imported = names && ts.isNamedImports(names) ? names.elements.map(e => e.getText(source)).join(',') : 'indirect';
      sites.push([file,'import',imported]);
    }
    if (ts.isIdentifier(node) && Object.hasOwn(sdk,node.text) && !ts.isImportSpecifier(node.parent)) {
      if (ts.isCallExpression(node.parent) && node.parent.expression === node) {
        let method = node.parent.parent;
        while (method && !ts.isMethodDeclaration(method)) method = method.parent;
        sites.push([file,'call',node.text,method?.name.getText(source) ?? '<outside method>']);
      } else if (!(file==='core/src/receipt-lookup.ts' && ts.isFunctionDeclaration(node.parent) && node.parent.name===node)) {
        sites.push([file,'unexpected reference',node.text]);
      }
    }
    ts.forEachChild(node,walk);
  }
  walk(source);
  return sites;
}

test('only the two SDK methods import and invoke the receipt scans', () => {
  const expected = Object.entries(sdk).flatMap(([name,[file,method]]) => [[file,'import',name],[file,'call',name,method]]);
  const sites = [];
  for (const pkg of fs.readdirSync(packages)) {
    const src = path.join(packages,pkg,'src');
    if (!fs.existsSync(src)) continue;
    for (const entry of fs.readdirSync(src,{recursive:true})) {
      if (!/\.[cm]?[jt]sx?$/.test(entry)) continue;
      sites.push(...receiptScanSites(pkg+'/src/'+entry,fs.readFileSync(path.join(src,entry),'utf8')));
    }
  }
  const verify = rows => assert.deepEqual([...rows].sort(),[...expected].sort());
  verify(sites);
  const extra = receiptScanSites('core/src/replay.ts',
    'import {firstReceiptForIntent} from "./receipt-lookup.ts"; function replay(s){return firstReceiptForIntent(s,"x");}');
  assert.throws(() => verify([...sites,...extra]),{code:'ERR_ASSERTION'});
});

test('replay and operator commands use neither SDK receipt scan', async t => {
  const lookup = new URL('receipt-lookup.js',core).href;
  const key = Symbol.for('test.mr48a.sdk-receipt-scans');
  const counts = {firstReceiptForIntent:0,receiptCountAndFirstForIntent:0};
  globalThis[key] = counts;
  const hook = registerHooks({load(url,context,next) {
    const result = next(url,context);
    if (url!==lookup) return result;
    let source = Buffer.from(result.source).toString();
    for (const name of Object.keys(counts)) {
      const pattern = new RegExp('export function '+name+'\\([^)]*\\)\\s*\\{','g');
      assert.equal([...source.matchAll(pattern)].length,1);
      source=source.replace(pattern, m => m+'globalThis[Symbol.for("test.mr48a.sdk-receipt-scans")].'+name+'++;');
    }
    return {...result,source};
  }});
  t.after(() => {hook.deregister();delete globalThis[key];});
  const load = (dir,file) => import(new URL(file,dir));
  const {createLocalDomain,createLocalOwner}=await load(core,'owner.js');
  const {signHashWith,generateKeyPair}=await load(core,'crypto/suites.js');
  const {commitTerms,openLocalSimulation}=await load(core,'simulation.js');
  const {openLocalRuntime}=await load(core,'runtime.js');
  const {replay}=await load(core,'replay.js');
  const {replayHeldWithCombinedOwner,HELD_EVENT_SOURCE}=await load(core,'replay-held-combined-owner.js');
  const {OwnerMemoryLedger}=await load(core,'owner-memory-ledger.js');
  const {attemptSnapshotCaseAwaited,verifySnapshot}=await load(gateway,'operations.js');
  const {inspectCaseWithOwnedFacts}=await load(gateway,'inspect-owned.js');
  const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'mr48a-')));
  t.after(() => fs.rmSync(dir,{recursive:true,force:true}));
  const historyFile=path.join(dir,'history.jsonl'), storage=path.join(dir,'records');
  fs.mkdirSync(storage,{mode:0o700});
  let tick=100;
  const config={historyFile,domain:createLocalDomain(),owner:'operations',controller:'operator',now:()=>tick,witness:false};
  const owner=await createLocalOwner(config);
  try {
    for (const id of ['a','b']) await owner.createAgent({id});
    await owner.createRole({id:'reviewer'});
    await owner.declareSuccession({id:'handover',from:'a',to:'b',role:'reviewer'});
    await owner.appoint({agent:'a',role:'reviewer',tenure:'shift:1',number:1,succession:'handover'});
    const pair=generateKeyPair('ed25519','key:a');
    await owner.admitRuntime({session:'s:a',agent:'a',epoch:1,key:'k:a',credential:pair.credential,expiresAt:1000});
    await owner.grant({id:'pay',to:'a',actions:['pay'],resources:['vendor'],expiresAt:900});
    await owner.grant({id:'collect',to:'a',actions:['OBLIGATE'],resources:['vendor'],expiresAt:900});
    await owner.grant({id:'review',to:'b',actions:['record-collection-disposition'],resources:['duty:42'],expiresAt:900});
    const actor={...config,session:'s:a',signHash:signHashWith(pair)};
    const op={id:'op:1',action:'pay',resource:'vendor',role:'reviewer',tenure:'shift:1',termsCommitment:commitTerms({invoice:1})};
    const sim=openLocalSimulation(actor);
    try {
      tick++;
      assert.equal((await sim.run(op)).invocation.status,'SUBMITTED');
      assert.deepEqual(Object.values(counts),[0,0]);
      tick++;
      assert.equal((await sim.recordReceipt(op)).recording.status,'ADMITTED');
      assert.deepEqual(Object.values(counts),[1,0]);
    } finally {await sim.close();}
    const runtime=openLocalRuntime(actor);
    try {
      tick++;
      await runtime.obligate({id:'duty:42',operation:op.id,description:'Review.',deadline:800,succession:'handover',reviewAuthority:'review'});
      assert.deepEqual(Object.values(counts),[1,1]);
    } finally {await runtime.close();}
  } finally {await owner.close();}
  counts.firstReceiptForIntent=0; counts.receiptCountAndFirstForIntent=0;
  const clean = phase => assert.deepEqual(Object.values(counts),[0,0],phase);
  const events=fs.readFileSync(historyFile,'utf8').trimEnd().split('\n').map(line=>JSON.parse(line).event);
  for (const type of ['RECEIPT_RECORDED','OBLIGATION_CREATED']) assert.ok(events.some(e=>e.type===type));
  const ordinary=replay(events);
  assert.equal(ordinary.status,'ACCEPTED');clean('ordinary replay');
  const ledger=new OwnerMemoryLedger({stage3A:true}),fd=fs.openSync(historyFile,'r');
  let held;
  try {
    held=replayHeldWithCombinedOwner(fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,
      storeOptions:{bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1}});
    held.withRead(()=>assert.deepEqual(held.state.head,ordinary.state.head));
  } finally {try{held?.recordView?.close();}finally{try{ledger.close();}finally{fs.closeSync(fd);}}}
  clean('bounded pass');
  const directory=path.join(dir,'snapshot');
  const snapshot=await attemptSnapshotCaseAwaited({historyFile,storage,directory});
  assert.ok(snapshot.ok,snapshot.error?.message);clean('snapshot');
  assert.equal(verifySnapshot(directory).eventCount,events.length);clean('verify');
  assert.equal(inspectCaseWithOwnedFacts({historyFile,storage}).observedHeadHash,ordinary.state.head.hash);clean('inspect');
});
