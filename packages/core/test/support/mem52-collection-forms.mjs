import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// The independently exported type inventory contains both inherited and redeclared fields.
const [source,control]=process.argv.slice(2);
const types=JSON.parse(readFileSync(source));
const native=JSON.parse(readFileSync(new URL('./mem52-iteration-forms.json',import.meta.url)));
const custom={sortedRecordKeys:'ordered keys',rootLog:'root by position and ordered record entries',shadow:'shadow.hashes and shadow.events'};
const ordinaryFields=new Set(['format','hashAlgorithm','signatureScheme','head','genesis','hasher','lastTimestamp','ownerTime',
  'boundPolicy','prefixOfFormat2','boundPolicyPosition','historyVersion','relayPolicy','canonicalBytes','lifecycleReserved','dutyReserved']);
const lists=['events','eventHistoryHashes','anchors','ownerKeyEpochs','boundWitnesses','shadowHashes','lastRecordChanges','stateRoots','projectionHeads'];
if(control==='--omit-list') lists.splice(lists.indexOf('anchors'),1);
const actual=new Set(),nested=new Set();
for(const iface of ['stateFields','replayStateFields']){
  for(const [name,{type}] of Object.entries(types[iface])){
    if(Object.hasOwn(native,name)){
      assert.match(type,/^(Readonly)?(Map|Set)</,name);
      if(/Map<[^,]+, (?:readonly .*\[\]|[^,]*\[\]|(?:Readonly)?(?:Set|Map)<)/.test(type))nested.add(name);
    }else if(lists.includes(name)){
      assert.ok(type.includes('[]'),name);
      actual.add(name);
    }else if(Object.hasOwn(custom,name)){
      actual.add(name);
    }else {
      assert.ok(ordinaryFields.has(name),'unclassified replay field '+name);
      assert.ok(!/\[\]|(?:Readonly)?(?:Array|Map|Set)</.test(type),'collection labelled scalar '+name);
    }
  }
}
assert.deepEqual([...actual].sort(),[...lists,...Object.keys(custom)].sort());
console.log(JSON.stringify({lists,custom,nested:[...nested].sort(),nativeFields:Object.keys(native).length},null,2));
