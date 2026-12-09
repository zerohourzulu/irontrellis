// Verify every observed write against its own event and backing, including deferred writes.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {EVENT_TYPE_CODES} from '../../src/types.ts';
const [inventory,...files] = process.argv.slice(2);
const model = JSON.parse(readFileSync(inventory));
assert.deepEqual(model.rows.map(r=>[r.type,r.code]),[...EVENT_TYPE_CODES],'event catalogue changed');
const byType = new Map(model.rows.map(r=>[r.type,r]));
const coverage = new Map();
const boundary = {keys:0,batches:0,budgets:0,periods:0,recovered:0};
let count=0, deferred=0, delayed=0, maxDeferred=0, packed=0;
for(const file of files){
  const trace=JSON.parse(readFileSync(file));
  assert.deepEqual(trace.eventCodes,Object.fromEntries(EVENT_TYPE_CODES));
  const stores=new Map();
  for(const row of trace.rows){
    count++;
    const bounds=byType.get(row.type), p={...row.parameters,twiceKeys:2*(row.parameters.keys??0)};
    for(const [field,cap] of Object.entries({keys:16,batches:16,budgets:16,periods:p.budgets,authorities:256})){
      if(p[field]!==undefined) assert(p[field]>=0 && p[field]<=cap && Number.isSafeInteger(p[field]),field);
    }
    for(const field of Object.keys(boundary)) boundary[field]=Math.max(boundary[field],p[field]??0);
    const observed=coverage.get(row.type)??{applications:0,byOwner:{}};
    coverage.set(row.type,observed);observed.applications++;
    const limit={...bounds.direct};
    for(const [owner,term] of Object.entries(limit)) if(typeof term==='string'){
      assert(Number.isSafeInteger(p[term]),row.type+' missing parameter '+term);
      limit[owner]=p[term];
    }
    limit['logical/five/roleLatest']=p.roles;
    limit.namespaceCount=Object.entries(row.additions).reduce((sum,[name,n])=>sum+(name.startsWith('logical/')?n:0),0);
    const positions=row.additions['evidence/position']??0;
    assert.equal(positions,row.origins.length);
    limit['evidence/length']=positions;
    limit['evidence/position']=row.origins.length;
    maxDeferred=Math.max(maxDeferred,positions);
    for(const origin of row.origins){
      assert(Number.isSafeInteger(origin.origin)&&origin.origin>=0&&origin.origin<=row.position);
      const key=JSON.stringify([origin.index,origin.family,origin.origin]);
      if(!stores.has(key))stores.set(key,new Set());
      const seen=stores.get(key);
      assert(!seen.has(origin.selector),'duplicate selector for evidence source position');
      seen.add(origin.selector);
      const from=byType.get(trace.rows[origin.origin].type);
      assert(seen.size<=from.evidencePerOriginPerContext[origin.family],
        'evidence bound '+from.type+' '+origin.family);
      deferred++;if(origin.origin!==row.position)delayed++;
    }
    for(const [name,n] of Object.entries(row.additions)){
      assert(Object.hasOwn(limit,name),'unclassified '+row.type+' '+name);
      assert(Number.isSafeInteger(n)&&n>=0&&n<=limit[name],row.type+' '+name+' observed '+n+' bound '+limit[name]);
      observed.byOwner[name]=Math.max(n,observed.byOwner[name]??0);
    }
  }
  const generations=trace.rows.reduce((n,row)=>n+byType.get(row.type).packedGenerationPerOrigin,0);
  const fromSlots=trace.packedReads.reduce((n,r)=>n+r.generations,0);
  assert.equal(fromSlots,generations,'generation source credits');
  for(const r of trace.packedReads){
    assert(r.firstReadAdds<=r.generations);assert.equal(r.repeatReadAdds,0);packed+=r.firstReadAdds;
  }
}
assert.equal(coverage.size,52,'all 52 types must run');
for(const key of ['keys','batches','budgets','periods']) assert.equal(boundary[key],16,'missing boundary witness for '+key);
assert(boundary.recovered>=2,'missing multiple-relay recovery witness');
const maxima = name=>Math.max(...Array.from(coverage.values(),result=>result.byOwner[name]??0));
for(const [name,n] of Object.entries({'foreign/count':32,'logical/rateCountBatches':16,'logical/budgetUsage':16,
  budgetPeriod:16,nestedFacts:16})) assert.equal(maxima(name),n,'missing observed boundary for '+name);
assert(maxima('logical/relayRecovered')>=2);
assert(delayed>0 && packed>0);
console.log(JSON.stringify({histories:files.length,accepted:count,types:coverage.size,boundary,
  evidencePositions:deferred,earlierPositions:delayed,maxEvidencePositionsInOneWindow:maxDeferred,
  packedGenerationInsertions:packed,byType:Object.fromEntries(coverage)},null,2));
