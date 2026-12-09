// OUT FCOLD_CASE [scalePositions=8]. FCOLD_CASE is bundle/fixtures/fcold/case from the sealed M21 original.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createOrdinaryReplayState } from '../../src/state.ts';
import { applyEvent } from '../../src/replay.ts';
import { encodeLine } from '../../src/store.ts';
import { ownerKeysAt } from '../../src/owner-keys.ts';
import { projectionHeadAt } from '../../src/state-records.ts';
import { loadOwnerKeyFile, attestHeadSync, signControlEvent, verifyHeadAttestation } from '../../src/signer.ts';
import { localAnchorLog, checkAnchorLogs, checkLocalAnchorReceipts } from '../../src/anchor.ts';
import { directory, integer, digest, manifest, sha } from './common.mjs';

const [output, cold, scale='8'] = process.argv.slice(2);
const count = integer(scale,'number of distinct positions and duplicates',1);
const base = path.resolve(cold), dir = directory(output);
const name='history.jsonl', pin=name+'.head', log=name+'.anchors';
const source = file => path.join(base,file);
const outputPath = file => path.join(dir,file);
const inputFiles=[name,pin,log,name+'.owner-key.owner_1.retired.json',name+'.owner-key.json'];
const inputs=Object.fromEntries(inputFiles.map(file=>[file,digest(source(file))]));
assert.equal(inputs[name],'999b1878726edbe00edb44969b02ee50d08dc0d3005bad460ed03aec80fc415b','sealed M21 F-cold');
const keys=new Map(inputFiles.slice(3).map(file=>{const signer=loadOwnerKeyFile(source(file));return [signer.keyId,signer];}));
const bytes=fs.readFileSync(source(name));
const lines=bytes.toString().trimEnd().split('\n');
const last=Math.max(lines.length,count)-1, middle=Math.floor(last/2);
const distinct=Array.from({length:count},(_,i)=>count===1 ? last : Math.floor(i*last/(count-1)));
const originalEntry=JSON.parse(fs.readFileSync(source(log),'utf8'));
const originalAt=originalEntry.attestation.head.position;
// Both scale logs must retain the entry hash referenced by F-cold's ANCHOR_RECORDED event.
if (!distinct.includes(originalAt)) {
  distinct[0]=originalAt;
  distinct.sort((a,b)=>a-b);
}
const wanted=new Set([0,1,2,3,middle,originalAt,last,...distinct]);
const state=createOrdinaryReplayState('irontrellis-event/2');
const rows=new Map(), pathHistory=outputPath(name);
fs.writeFileSync(pathHistory,bytes);
const fd=fs.openSync(pathHistory,'a');
function apply(event) {
  const result=applyEvent(state,event);
  assert.equal(result.ok,true,event.type+' at '+state.events.length+' '+result.reason);
}
function entry(position, version=2, bad=false) {
  const row=rows.get(position);
  const commitment=version===2 ? {stateRoot:bad ? '0x'+'f'.repeat(64) : row.stateRoot, projectionHead:row.projectionHead} : undefined;
  const attestation=attestHeadSync(keys.get(row.ownerId),state.genesis.domain,row.head,state.hashAlgorithm,commitment);
  assert.ok(verifyHeadAttestation(attestation,state.genesis.domain,ownerKeysAt(state,position),state.hashAlgorithm));
  return {attestation,receivedAt:row.head.canonicalTime};
}
try {
  for(let p=0; p<=last; p++) {
    if(p<lines.length) apply(JSON.parse(lines[p]).event);
    else {
      const roleId='mem52:anchor-role:'+String(p).padStart(8,'0');
      const e=await signControlEvent(keys.get('owner:2'),{id:roleId,type:'ROLE_CREATED',timestamp:state.head.canonicalTime,
        data:{roleId,principalId:'operations',exclusive:true}},state.genesis.domain,state.head,state.hashAlgorithm);
      const line=encodeLine(state.format,state.head.hash,e,p);
      apply(e);
      fs.writeFileSync(fd,line.bytes);
    }
    if(wanted.has(p)) rows.set(p,{head:{...state.head},ownerId:ownerKeysAt(state,p)[0].keyId,
      stateRoot:state.stateRoots[p],projectionHead:projectionHeadAt(state,p)});
  }
} finally {fs.closeSync(fd);}
if(last===lines.length-1) fs.copyFileSync(source(pin),outputPath(pin));
else fs.writeFileSync(outputPath(pin),JSON.stringify({version:'irontrellis-pinned-head/1',...state.head,
  recordHash:state.head.hash,pinnedAt:state.head.canonicalTime,attestation:entry(last).attestation})+'\n');
const line = value => JSON.stringify(value)+'\n';
const good = entry(middle), bad = entry(middle,2,true);
const futureEvent=await signControlEvent(keys.get('owner:2'),{id:'mem52:anchor-future',type:'ROLE_CREATED',
  timestamp:state.head.canonicalTime,data:{roleId:'mem52:future-role',principalId:'operations',exclusive:true}},
  state.genesis.domain,state.head,state.hashAlgorithm);
const futureLine=encodeLine(state.format,state.head.hash,futureEvent,last+1);
const beyond={hash:futureLine.recordHash,position:last+1,canonicalTime:futureEvent.timestamp};
const future={attestation:attestHeadSync(keys.get('owner:2'),state.genesis.domain,beyond,state.hashAlgorithm),receivedAt:beyond.canonicalTime};
const valid=[originalEntry,entry(0),entry(1,1),good,good,entry(2,1),entry(last)];
const files=[name,pin], cases=[];
function save(file,text,expected) {
  fs.writeFileSync(outputPath(file),text);
  files.push(file);
  cases.push({file,expected});
}
const mixed=valid.map(line).join('');
const plan=[...new Set([originalAt,0,middle,last])].sort((a,b)=>a-b);
save(log,mixed,{status:'OK',entries:valid.length,plannedPositions:plan});
save('wrong-root.anchors',valid.map((v,i)=>line(i===4 ? bad : v)).join(''),{status:'INVALID',code:'ATTESTED_STATE_ROOT_MISMATCH',reason:'ANCHOR_LOG',position:middle});
save('rollback.anchors',mixed+line(future),{status:'ROLLBACK',code:'ANCHOR_LOG_ROLLBACK',position:last+1});
const pad=n=>JSON.stringify(good).padEnd(n,' ')+'\n';
assert.equal(Buffer.byteLength(pad(65536)),65537);
save('exact-limit.anchors',mixed+pad(65536),{status:'OK',lineBytes:65536});
for(const [fault,fragment] of [['invalid-json','{\n'],['missing-head',line({attestation:{keyId:'owner:1'}})],['overlong',pad(65537)],['unfinished',JSON.stringify(good)]]) {
  for(const [defect,companion] of [['alone',line(good)],['with-rollback',line(future)],['with-wrong-root',line(bad)]]) {
    const placements=fault==='unfinished' ? ['last'] : ['first','middle','last'];
    for(const placement of placements) {
      const content=placement==='first' ? fragment+companion+line(good) : placement==='middle' ? companion+fragment+line(good) : companion+line(good)+fragment;
      save([fault,placement,defect].join('-')+'.anchors',content,{status:'UNREADABLE',code:'ANCHOR_LOG_UNREADABLE',fault,placement,defect});
    }
  }
}
save('append-after.anchors',mixed+line(entry(3,2,true)),{status:'INVALID',change:'append',newPosition:3});
const rewritten=valid.map((v,i)=>line(i===3 ? bad : v)).join('');
assert.equal(Buffer.byteLength(mixed),Buffer.byteLength(rewritten));
save('rewrite-after.anchors',rewritten,{status:'INVALID',change:'same-length rewrite',position:middle});
// A carried attestation is allowed in a matching pin. This keeps a single planned root
// even for the duplicate case, while the top-level pin still names the actual history head.
const scalePin='scale.head';
fs.writeFileSync(outputPath(scalePin),JSON.stringify({...JSON.parse(fs.readFileSync(outputPath(pin))),attestation:originalEntry.attestation})+'\n');
files.push(scalePin);
save('distinct.anchors',distinct.map(p=>line(p===originalAt ? originalEntry : entry(p))).join(''),
  {status:'OK',pin:scalePin,entries:count,plannedCount:count,positions:distinct});
save('duplicates.anchors',line(originalEntry).repeat(count),{status:'OK',pin:scalePin,entries:count,plannedCount:1,position:originalAt});
// Give each alternative the same on-disk log identity the recorded F-cold receipt names.
for(const c of cases) {
  const target=localAnchorLog(outputPath(c.file));
  const judgement=checkAnchorLogs([{...target,location:outputPath(log)}],state,state.format);
  assert.equal(judgement.status,c.expected.status,c.file+': '+judgement.failures.join(', '));
  if(c.expected.code) assert.ok(judgement.failures.some(f=>f.startsWith(c.expected.code+':')),c.file);
  if(c.expected.entries!==undefined) assert.equal(judgement.heads.length,c.expected.entries);
  if(c.expected.status==='OK') {
    const receipts=checkLocalAnchorReceipts(state,{given:[outputPath(c.file)]});
    assert.equal(receipts.length,1);
    assert.equal(receipts[0].status,'VERIFIED',c.file);
  }
}
manifest(dir,'F-anchors',import.meta.filename,{scalePositions:count},inputs,{sourceEvents:lines.length,
  unchangedPrefixBytes:bytes.length,historyEvents:last+1,head:state.head,sourcePinSha256:inputs[pin],cases,
  betweenReads:{before:log,append:'append-after.anchors',replace:'rewrite-after.anchors',expectedCode:'HISTORY_CONFLICT',
    expectedReason:'COMPANION_CHANGED_DURING_RUN',withoutDigest:{after:'append-after.anchors',expectedCode:'READ_UNAVAILABLE',expectedReason:'PROJECTION_UNSUPPORTED'}}},files);
