// MEM-01 Stage 3A, Coordinator addition (18 Nov 2026), Builder's coding agent. Snapshot, full verify and inspect never reach
// the older facts route of inspect-history-facts.ts (openInspectHistoryFacts / openOfflineSnapshotHistoryFacts, whose
// ledger at :87 was created with the stage-3A option off until f20; MR-145 gives it the option, as a library default owner).
// 1. Call trace: each command runs in-process through its CLI entry (attemptSnapshotCase, verifySnapshot,
//    inspectCaseWithOwnedFacts) on a small packed case, with every ledger's first sample traced. No ledger is created on
//    the older route, and the gateway owner's ledgers carry the option.
// 2. Source scan: in gateway src, the older route is called only by two wrappers (the public query adapter and
//    withOwnedSnapshotHistory), neither of which is called anywhere in gateway src; the three commands' modules and their
//    import closure call neither the route nor the wrappers.
// 3. MR-145 (f20, the D7 reversal for library owners): a ledger made on the older route (openInspectHistoryFacts on the
//    same case) now has the option on: OPEN at its first sample, and after close INELIGIBLE (this route never latches
//    seal eligibility, so it never seals and requirePublishableOwner is not on it). Until f20 it was UNRECORDED (off).
// Contrasts (built copies): wiring a command to the older route turns 1 and 2 red; the f20 parent (fdcc0597) turns 3 red.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {attemptSnapshotCase,packCase,verifySnapshot} from '../dist/operations.js';
import {inspectCaseWithOwnedFacts} from '../dist/inspect-owned.js';
import {openInspectHistoryFacts} from '../dist/inspect-history-facts.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),src=path.resolve(here,'../src');
const OLD_ROUTE=/\bat (?:openHistoryFacts|openInspectHistoryFacts|openOfflineSnapshotHistoryFacts) \([^)\n]*inspect-history-facts\.js/;
const GATEWAY_OWNER=/\bat openGatewayCoreFacts \([^)\n]*held-core-facts\.js/;
/** Records each ledger's first sample: the stack that reached it and its disposition (UNRECORDED: option off). */
function trace(){const P=OwnerMemoryLedger.prototype,original=P.sample,ledgers=new Map(),limit=Error.stackTraceLimit;Error.stackTraceLimit=200;
  P.sample=function(...a){if(!ledgers.has(this))ledgers.set(this,{stack:new Error().stack??'',disposition:this.closeOutcome().disposition});return original.apply(this,a);};
  return {ledgers,restore(){P.sample=original;Error.stackTraceLimit=limit;}};}
async function packedCase(){
  const root=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-route-'))));
  const f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);
  return {...f,root,location:{historyFile:f.local.historyFile,storage:f.config.storage}};
}

test('route, call trace: snapshot, full verify and inspect create no ledger on the older facts route; the gateway owner\'s ledgers carry the option',async()=>{
  const c=await packedCase(),dir=path.join(c.root,'snap');
  try{
    for(const [name,run] of [['snapshot',()=>{const r=attemptSnapshotCase({...c.location,directory:dir,configFile:c.configFile});assert.equal(r.ok,true,String(r.error?.code));}],
      ['verify',()=>{assert.equal(verifySnapshot(dir).status,'PRIVATE_SNAPSHOT_VERIFIED');}],
      ['inspect',()=>{inspectCaseWithOwnedFacts({...c.location,configFile:c.configFile});}]]){
      const t=trace();let threw=false,error;try{run();}catch(e){threw=true;error=e;}finally{t.restore();}
      const all=[...t.ledgers.values()],old=all.filter(l=>OLD_ROUTE.test(l.stack)),owner=all.filter(l=>GATEWAY_OWNER.test(l.stack));
      assert.deepEqual(old.map(l=>l.disposition),[],name+': no ledger is created on the older route');
      assert.ok(owner.length>=1,name+': the command runs through the gateway owner (openGatewayCoreFacts)');
      assert.deepEqual([...new Set(owner.map(l=>l.disposition))],['OPEN'],name+': the gateway owner\'s ledgers carry the stage-3A option');
      if(threw)throw error;
    }
  }finally{try{c.owner.close();}catch{/* closed */}}
});

const sources=()=>{const out=new Map();for(const f of fs.readdirSync(src,{recursive:true}))if(/\.(ts|mts)$/.test(f))out.set(f,fs.readFileSync(path.join(src,f),'utf8'));return out;};
const calls=(text,name)=>[...text.matchAll(new RegExp('(?<![\\w$.])'+name+'\\s*\\(','g'))].filter(m=>!/function\s*$/.test(text.slice(Math.max(0,m.index-10),m.index))).length;
function closure(files,entries){const seen=new Set(),todo=[...entries];while(todo.length){const f=todo.pop();if(seen.has(f)||!files.has(f))continue;seen.add(f);
  for(const m of files.get(f).matchAll(/(?:from|import)\s*\(?\s*["']\.\/([\w./-]+\.m?ts)["']/g))todo.push(path.normalize(path.join(path.dirname(f),m[1])));}return seen;}
test('route, source scan: the older route is called only by two wrappers that nothing in gateway src calls; the three commands\' import closure calls neither',()=>{
  const files=sources(),route=['openInspectHistoryFacts','openOfflineSnapshotHistoryFacts'],wrappers=['openHistoryFactsQueryAdapter','withOwnedSnapshotHistory'];
  const sites=[];for(const [f,t] of files)for(const name of [...route,...wrappers])for(let i=calls(t,name);i>0;i--)sites.push(f+' | '+name);
  assert.deepEqual(sites.sort(),['history-facts-queries.ts | openInspectHistoryFacts','snapshot-verification-owner.ts | openOfflineSnapshotHistoryFacts'],'every call of the older route and of its wrappers in gateway src');
  const reach=closure(files,['operations.ts','inspect-owned.ts']);
  for(const f of ['operations.ts','operations-snapshot.ts','operations-inspect.ts','operations.facts.ts','inspect-owned.ts','held-core-facts.ts','snapshot-verification-owner.ts','snapshot2.ts'])assert.ok(reach.has(f),'closure includes '+f);
  const bad=[];for(const f of reach)if(f!=='history-facts-queries.ts'&&f!=='snapshot-verification-owner.ts')for(const name of [...route,...wrappers])if(calls(files.get(f),name))bad.push(f+' | '+name);
  assert.deepEqual(bad,[]);
  for(const f of ['operations-snapshot.ts','operations.facts.ts','snapshot-verification-owner.ts'])assert.ok(calls(files.get(f),'openCommonInspectHistoryFacts')>=1,f+' opens facts through openCommonInspectHistoryFacts');
});

test('route, MR-145: a ledger made on the older route (a library default owner) has the stage-3A option (OPEN at its first sample, INELIGIBLE after close)',async()=>{
  const c=await packedCase(),work=fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-route-work-'))));
  const t=trace();let facts;
  try{facts=openInspectHistoryFacts(c.location.historyFile,{workParent:work});}finally{t.restore();}
  try{
    const old=[...t.ledgers.entries()].filter(([,l])=>OLD_ROUTE.test(l.stack));
    assert.equal(old.length,1,'the older route made exactly one ledger');
    assert.equal(old[0][0].stage3A,true,'MR-145: the older route builds a stage-3A ledger');
    assert.equal(old[0][1].disposition,'OPEN','the option is on at its first sample');
    facts.close();assert.equal(old[0][0].closeOutcome().disposition,'INELIGIBLE','and after close: never latched, never sealed');
  }finally{try{facts?.close();}catch{/* closed */}try{c.owner.close();}catch{/* closed */}}
});
