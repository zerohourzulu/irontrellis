// Merge complete event windows. Each input is one bounded runner process.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const [fieldsPath,cachesPath,...reports]=process.argv.slice(2);
const load=p=>JSON.parse(readFileSync(p));
const inventory=load(fieldsPath);
const fields=new Set(Object.keys(inventory.stateFields));
const caches=new Set(load(cachesPath).weakCollectionSites.filter(s=>s.keyClass==='state-result-cache')
  .map(s=>s.file.slice(4,-3)+'.'+s.binding));
const matrix=Object.fromEntries(inventory.eventTypes.map(type=>[type,{accepted:0,refused:0,reads:{}}]));
const seen=new Set();
let applications=0;
for(const file of reports){
  const {reader,reads,fixtureSha256}=load(file);
  assert.equal(reader,'observed');
  assert.ok(!seen.has(fixtureSha256),'duplicate fixture report');
  seen.add(fixtureSha256);
  let counted=0;
  for(const [key,row] of Object.entries(reads.byEventTypeAndVerdict)){
    const [type,outcome]=key.split('/');
    assert.ok(Object.hasOwn(matrix,type),type+' outside the event catalogue');
    assert.ok(['accepted','refused'].includes(outcome),'unexpected replay trap '+key);
    assert.ok(Number.isSafeInteger(row.applications)&&row.applications>0);
    counted+=row.applications;
    matrix[type][outcome]+=row.applications;
    const dest=matrix[type].reads[outcome]??={fields:{},caches:{},positions:{}};
    for(const [group,allowed] of [['fields',fields],['caches',caches],['positions',new Set(['earlier','current','later'])]]){
      for(const [name,n] of Object.entries(row[group])){
        assert.ok(allowed.has(name),'unlisted '+group+' entry '+name);
        assert.ok(Number.isSafeInteger(n)&&n>0);
        dest[group][name]=(dest[group][name]??0)+n;
      }
    }
  }
  assert.equal(counted,reads.counters.applications);
  applications+=counted;
}
assert.ok(applications>0);
console.log(JSON.stringify({applications,fixtureDigests:[...seen],coveredAccepts:Object.keys(matrix).filter(k=>matrix[k].accepted),
  coveredRefusals:Object.keys(matrix).filter(k=>matrix[k].refused),matrix},null,2));
