// Port of m64-live-row172 / m64-consumer156 and M46's weak-key marker census.
// Invoke against a genuine packed case and its snapshot. The long case checks EVERY batch.
import fs from 'node:fs';
import path from 'node:path';
import v8 from 'node:v8';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
const [dir,snap,mode='substitution',expectedArg] = process.argv.slice(2);
const expected=Number(expectedArg);
assert.ok(Number.isSafeInteger(expected)&&expected>0);
assert.ok(['reachability','substitution','scope-contrast'].includes(mode));
if(mode==='reachability')assert.equal(expected,10000);
const product = file=>new URL('../../packages/'+file,import.meta.url).href;
const gateway = name=>product('mcp-gateway/dist/'+name+'.js');
const marks=new WeakMap();
class BatchMark {}
let peak=0, issued=0, verified=0, selected='none', q, liveRow, inside=false;
globalThis.mem52Operator={
  batch(b) {
    if(inside)return b;
    issued++;
    if(mode==='reachability'){
      marks.set(b,new BatchMark());
      const reachable=v8.queryObjects(BatchMark,{format:'count'});
      peak=Math.max(peak,reachable);
      assert.ok(marks.has(b));assert.equal(reachable,1,'reachable at batch '+issued);
    }
    switch(selected){
      case 'other':inside=true;try{return q.recordReads(b.rows.map(row=>structuredClone(row.selector)));}finally{inside=false;}
      case 'copy':return structuredClone(b);
      case 'constructed':return {scope:b.scope,pass:{...b.pass},rows:b.rows.map(row=>({...row}))};
      case 'live':return liveRow;
      default:return b;
    }
  },
  item(){verified++;}
};
registerHooks({load(url,context,next){
  const r=next(url,context);let needle,replace;
  if(url===gateway('snapshot2')){
    needle='const batch = facts.recordReads([selector]), identity = facts.identity;';
    replace=needle.replace('facts.recordReads([selector])','globalThis.mem52Operator.batch(facts.recordReads([selector]))');
  } else if(url===gateway('verify-family')){
    needle='export function verifyItem(history, historyId, item) {';replace=needle+'globalThis.mem52Operator.item();';
  } else if(mode==='scope-contrast'&&url===product('core/dist/history-facts-queries.js')){
    needle='issued.has(batch)';replace="batch.scope === 'OFFLINE_COMPLETED_PASS'";
  } else return r;
  const text=String(r.source);assert.equal(text.split(needle).length,2,needle);
  return {...r,source:text.replace(needle,replace)};
}});
const {verifySnapshot}=await import(gateway('operations'));
const {openHistoryFacts,openGatewaySharedCore}=await import(product('core/dist/adapter.js'));
const {projectRelayHostFacts}=await import(product('core/dist/record-read-facts.js'));
const {loadGatewayConfig}=await import(gateway('config'));
const file=path.join(dir,'gateway.json');
const fd=fs.openSync(path.join(snap,'history.jsonl'),'r');
try{
  if(mode!=='reachability'){
    const cfg=JSON.parse(fs.readFileSync(file));
    const binding={slot:cfg.storageSlot,id:cfg.storageId};
    q=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{pin:{label:'pin',bytes:fs.readFileSync(path.join(snap,'history.jsonl.head'))}},witness:false,storageBinding:binding});
    const loaded=loadGatewayConfig(file);
    const shared=await openGatewaySharedCore({...loaded.options.local,...(loaded.options.connectorSigner?{connectorSigner:loaded.options.connectorSigner}:{}),storageBinding:binding});
    try{
      const operationId=q.admittedCalls({after:null,limit:1}).rows[0].operationId;
      liveRow=await shared.withPackState(state=>projectRelayHostFacts(state,q.identity().historyId,binding,{operationId,packedItem:null}).recordRead);
      assert.ok(liveRow);
    }finally{await shared.close();}
  }
  for(selected of mode==='reachability'?['none']:mode==='scope-contrast'?['copy','constructed']:['none','other','copy','constructed','live']){
    verified=0;issued=0;let error, result;
    try{result=verifySnapshot(snap);}catch(e){error={code:e.code,reason:e.reason,message:e.message};}
    console.log(JSON.stringify({selected,mode,issued,verified,peak,operations:result?.packedOperations,error}));
    if(selected==='none'||mode==='scope-contrast'){
      assert.equal(error,undefined);assert.equal(result.packedOperations,expected);assert.equal(issued,expected);assert.equal(verified,expected);
    }else{
      assert.equal(issued,1);assert.equal(verified,0);assert.deepEqual([error?.code,error?.reason],['SNAPSHOT_INVALID','EVIDENCE_INVALID']);
    }
  }
}finally{q?.close();fs.closeSync(fd);}
