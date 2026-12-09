// Compare observer locations while preserving H10's ordinary gateway and the exact-one assertion.
import assert from 'node:assert/strict';
import v8 from 'node:v8';
import {registerHooks} from 'node:module';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
const [tree,snapshot,mode,size,stop]=process.argv.slice(2);
const expected=Number(size);
assert.ok(Number.isSafeInteger(expected)&&expected>1);
assert.ok(stop===undefined||stop==='--fail-at-overlap');
const file=relative=>pathToFileURL(join(resolve(tree),relative)).href;
class BatchMark {}
const marks=new WeakMap();
const counts=new Map();
const held=[];
let issued=0,maximum=0,firstOverlap=null;
function mark(batch){
  if(mode==='consumer-hold')held.push(batch);
  marks.set(batch,new BatchMark());
  const count=v8.queryObjects(BatchMark,{format:'count'});
  assert.ok(marks.has(batch));
  issued++;maximum=Math.max(maximum,count);
  if(count>1&&firstOverlap===null)firstOverlap=issued;
  counts.set(count,(counts.get(count)??0)+1);
  if(stop==='--fail-at-overlap'&&count>1){
    console.log(JSON.stringify({mode,expected,issued,maximum,firstOverlap,counts:Object.fromEntries(counts)}));
    assert.equal(count,1,'at most one live batch at issuance');
  }
  if(expected>=10000&&issued%1000===0)console.log(JSON.stringify({checkpoint:issued,maximum,firstOverlap}));
  return batch;
}
globalThis.mem52BatchProbe=mark;
if(mode==='control-drop'||mode==='control-hold'){
  const keep=[];
  for(let i=0;i<expected;i++){
    const batch=mark(Object.freeze({rows:Object.freeze([i]),pass:Object.freeze({batch:i+1})}));
    if(mode==='control-hold')keep.push(batch);
    assert.equal(batch.pass.batch,i+1);
  }
  if(mode==='control-hold')assert.equal(keep.length,expected);
}else{
  const locations={
    'wrapped-call':[file('packages/mcp-gateway/dist/snapshot2.js'),'facts.recordReads([selector])','globalThis.mem52BatchProbe(facts.recordReads([selector]))'],
    'consumer-issued':[file('packages/core/dist/history-facts-queries.js'),'issued(batch) { guard();','issued(batch) { guard(); globalThis.mem52BatchProbe(batch);'],
    'issuer-return':[file('packages/core/dist/history-facts-queries.js'),'issued.add(batch);','issued.add(batch); globalThis.mem52BatchProbe(batch);']
  };
  const [target,needle,change]=locations[mode==='consumer-hold'?'consumer-issued':mode];
  registerHooks({load(url,context,next){
    const result=next(url,context);
    if(url!==target)return result;
    const code=String(result.source);
    assert.equal(code.split(needle).length,2);
    return {...result,source:code.replace(needle,change)};
  }});
  const {verifySnapshot}=await import(file('packages/mcp-gateway/dist/operations.js'));
  const result=verifySnapshot(resolve(snapshot));
  assert.equal(result.packedOperations,expected);
}
console.log(JSON.stringify({mode,expected,issued,maximum,firstOverlap,counts:Object.fromEntries(counts)}));
assert.equal(issued,expected);
if(mode==='consumer-hold')assert.equal(held.length,expected);
assert.equal(maximum,mode==='control-hold'||mode==='consumer-hold'?expected:1,'at most one live batch per ordinary check');
