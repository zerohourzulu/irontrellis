// Run through node scripts/with-test-seams.mjs with the H10 checkout as argv[2].
// Optional [first,count] partitions the fixed seeds for parallel CI shards.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {pathToFileURL, fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {inspectOperands} from './native-operands.mjs';
import {LEDGER} from '../seams-live.mjs';
import {installObserver, lines, paged} from './observer.mjs';

const h10 = path.resolve(process.argv[2]);
const seenTypes = new Set();
assert.equal(execFileSync('git', ['-C', h10, 'rev-parse', 'HEAD'], {encoding:'utf8'}).trim(),
  'b68970f066dc4b96e30a48d425ad8970c47b9550');
const base = new URL('../../../src/', import.meta.url);
const oracle = pathToFileURL(path.join(h10,'packages/core/src/'));
const load = (root, name) => import(new URL(name+'.ts',root));
const {createLocalDomain,createLocalReviewOwner} = await load(oracle,'owner');
const {keyPairFromPrivateKey} = await load(oracle,'crypto/suites');
const {authorizeControlEvent} = await load(oracle,'index');
const {signerFromKeyPair} = await load(oracle,'signer');
const key = (id, n) => signerFromKeyPair(keyPairFromPrivateKey('ed25519', id, '0x'+n.repeat(32)));
const signer = key('owner:1','11'), next = key('owner:2','22'), third = key('owner:3','33');
const session = key('session-key','44'), party = key('party-key','55');

// Independently shuffle each field's length deck. Every field visits 1..256
// exactly once, without tying another field's length or its spelling to that draw.
const lengths=Array.from({length:7},(_,field)=>{
  const deck=Array.from({length:256},(_,i)=>i+1);
  for(let i=255;i>0;i--){
    const choices=i+1, limit=0x100000000-(0x100000000%choices);
    let nonce=0,draw;
    do{draw=createHash('sha256').update('mem52/'+field+'/'+i+'/'+nonce++).digest().readUInt32LE(0);}while(draw>=limit);
    const j=draw%choices;[deck[i],deck[j]]=[deck[j],deck[i]];
  }
  return deck;
});
async function generate(file, seed, fixedLength) {
  const versionSet = seed % 2 ? '2.4' : '2.1';
  // The PRNG varies both escapes and dependency-independent operation order.
  let state = seed+1;
  const random = () => (state = (Math.imul(1664525,state)+1013904223)>>>0);
  function id(prefix, column) {
    const length = fixedLength ?? lengths[column][seed];
    let text = prefix;
    const alphabet = ['q','"','\\','é','界','😀'];
    if(!fixedLength)alphabet.push('"','\\','\u0085','\u009f');
    while (Buffer.byteLength(text) < length) {
      const ch = fixedLength ? alphabet[1+random()%2] : seed%4===3 ? alphabet[1 + (random()>>>16)%2] : alphabet[(random()>>>16)%alphabet.length];
      text += Buffer.byteLength(text)+Buffer.byteLength(ch)<=length ? ch : 'x';
    }
    assert.equal(Buffer.byteLength(text),length);
    return text;
  }
  const agent=id('a',0),role=id('r',1),tenure=id('t',2),authority=id('g',3),budgetId=id('b',4);
  const counterpartyId=id('c',5), sessionId=id('s',6);
  let tick=0;
  const owner=await createLocalReviewOwner({historyFile:file,versionSet,signer,nextSigner:next,
    domain:createLocalDomain({ids:()=>String(seed)}),now:()=>100,ids:()=>String(++tick),
    owner:'principal',controller:'controller',witness:false});
  try {
    const add = async (type,data) => {
      const prepared = await owner.prepareControlEvent({type,data});
      await owner.submitControlEvent(prepared,[await authorizeControlEvent(signer,prepared)]);
    };
    const principalId='principal', controllerId='controller';
    const appointment={agentId:agent,roleId:role,roleTenureId:tenure,principalId};
    if(!fixedLength){
      // H10 forbids C0/DEL identifiers. Check that boundary before signing;
      // the raw pending-packet regression exercises their expanded spelling.
      const invalid=String.fromCharCode(seed%32)+'x'.repeat(lengths[0][seed]-1);
      await assert.rejects(()=>owner.prepareControlEvent({type:'AGENT_CREATED',data:{
        agentId:invalid,principalId,controllerId,initialControlEpoch:1}}),
        e=>e.code==='INVALID_INPUT' && e.message.includes('must be an Identifier'));
    }
    await add('AGENT_CREATED',{agentId:agent,principalId,controllerId,initialControlEpoch:1});
    await add('ROLE_CREATED',{roleId:role,principalId,exclusive:true});
    await add('AGENT_APPOINTED',{...appointment,tenureNumber:1});
    const tracks = [
      async () => {
        const constraints={actions:['read'],resources:['unit'],expiresAt:900,maxDelegationDepth:0,quantitative:false,requiredIntersectionIds:[]};
        await add('AUTHORITY_GRANTED',{grant:{authorityId:authority,rootAuthorityId:authority,grantorId:principalId,granteeId:agent,kind:'PERMISSION',independent:true,constraints}});
        await add('AUTHORITY_REVOKED',{authorityId:authority,revokerId:principalId});
      },
      async () => {
        await add('RUNTIME_SESSION_ADMITTED',{sessionId,agentId:agent,controlEpoch:1,controllerId,credentialKeyId:'session-key',credentialScheme:'ed25519',credentialPublicKey:session.credential,expiresAt:900});
        await add('CONTROL_EPOCH_ADVANCED',{agentId:agent,controllerId,fromEpoch:1,toEpoch:2});
      },
      async () => { await owner.registerCounterparty({counterpartyId,keys:[{keyId:'party-key',scheme:'ed25519',credential:party.credential}]}); await add('COUNTERPARTY_RETIRED',{counterpartyId}); },
      async () => {
        const update={budgetId,subjects:{actorIds:[agent],roleIds:null,actions:null,resources:null},amountCap:null,countCap:2,perOperationCap:null,expiresAt:null};
        await owner.declareBudget({...update,metric:null,period:{kind:'NONE'},notBefore:null});
        await owner.updateBudget({...update,countCap:3}); await add('BUDGET_CLOSED',{budgetId});
      },
    ];
    while(tracks.length) await tracks.splice(random()%tracks.length,1)[0]();
    await add('AGENT_UNAPPOINTED',appointment);
    await owner.rotateOwnerKey({nextSigner:next,newNextSigner:third});
    await owner.flush();
  } finally {owner.close();}
}

async function replay(root,file,dir,route,expected) {
  const {OwnerMemoryLedger} = await load(root,'owner-memory-ledger');
  const {openHeldHistoryFacts} = await load(root,'history-facts-held-owner');
  const {EntityRuntime} = await load(root,'entity-runtime');
  const {EventRecordTable} = await load(root,'canonical-record-backing');
  const {canonicalRecordText} = await load(root,'state-records');
  const {CompactRecordStore} = await load(root,'s1/compact-record-store');
  const {WorkFile} = await load(root,'s1/work-file');
  const disk=route!=='resident', commits=[], intervals=[], restores=[];
  const observer=expected && installObserver({budgets:disk?paged:{},emit(row){
    if(row.phase!=='commit')return;
    assert.equal(row.charged.staging,0);
    for(const k of lines) assert.ok(row.interval[k]<=row.caps[k],JSON.stringify({position:intervals.length,line:k,peak:row.interval[k],cap:row.caps[k]}));
    intervals.push({peaks:row.interval,caps:row.caps,stagingAtCommit:row.charged.staging});
  }});
  let read, runtime;
  if(expected){
    LEDGER.auditStagingPolls=true;
    const observe=LEDGER.buffers;
    LEDGER.buffers=(owner,enumerate)=>{read=enumerate;return observe(owner,enumerate);};
  }
  const probe=expected && process.env.MEM52_PROPERTY_CHECK!=='caps' ? inspectOperands(visitor=>read(visitor)) : undefined;
  const patch=(proto,name,fn)=>{const original=proto[name];proto[name]=function(...args){return fn.call(this,original,args);};restores.push(()=>{proto[name]=original;});};
  let writing=false, parts=[], eventRow, offset=0;
  patch(CompactRecordStore.prototype,'put',function(original,args){
    writing=true;try{return original.apply(this,args);}finally{writing=false;}
  });
  patch(WorkFile.prototype,'append',function(original,args){
    if(disk && writing)parts.push(Buffer.from(args[0]));
    return original.apply(this,args);
  });
  patch(EventRecordTable.prototype,'append',function(original,args){
    eventRow=Buffer.from(canonicalRecordText(args[0].record));
    return original.apply(this,args);
  });
  patch(EntityRuntime.prototype,'commit',function(original,args){
    runtime=this;
    const value=original.apply(this,args),position=commits.length;
    const head={...this.state.head};
    assert.equal(head.position,position);
    let bytes;
    if(disk)bytes=Buffer.concat(parts);
    else {
      const slabs=[...this.store.privateBodyBuffers()];
      assert.equal(slabs.length,1);
      assert.equal(this.store.metrics().workFileAppendedBytes,0);
      const end=offset+expected[position].bytes.length;
      bytes=Buffer.from(slabs[0].subarray(offset,end));offset=end;
      assert.ok(slabs[0].subarray(end).every(b=>b===0),'resident write extends beyond oracle extent');
    }
    assert.ok(eventRow);
    const result={head,eventRow,bytes};
    if(expected)assert.deepEqual(result,expected[position],route+' at '+position);
    commits.push(result);parts=[];eventRow=undefined;
    return value;
  });
  const ledger=new OwnerMemoryLedger({stage3A:true}),fd=fs.openSync(file,'r');
  let facts, anchorFd;
  try {
    const pin=fs.readFileSync(file+'.head');
    const companions={pin:{bytes:pin,label:'pin'}};
    if (fs.existsSync(file+'.anchors')) {
      anchorFd=fs.openSync(file+'.anchors','r');
      companions.anchors={fd:anchorFd,size:fs.fstatSync(anchorFd).size,label:'anchors'};
    }
    facts=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions,witness:false},
      {memoryLedger:ledger,workParent:dir,storeOptions:{tempParent:dir,...(disk?paged:{})}});
    assert.equal(facts.identity().pinnedHeadStatus,'MATCHES');
    assert.deepEqual({...facts.identity().head},commits.at(-1).head);
    if(expected) {
      assert.equal(commits.length,expected.length);assert.equal(intervals.length,expected.length);
      const failures=Object.keys(observer.failures()).filter(k=>k.startsWith('cap/')||k.startsWith('buffer-sum/')||k.startsWith('text-and-buffers/'));
      assert.deepEqual(failures,[]);
    }
    if(probe){
      runtime.read(()=>runtime.store.get('event','0000000000000000'));
      probe.verify();
    }
    return {commits,intervals,operands:probe?.calls};
  } finally {probe?.close();for(const undo of restores.reverse())undo(); observer?.clear();if(expected)delete LEDGER.auditStagingPolls;facts?.close();ledger.close();fs.closeSync(fd);if(anchorFd!==undefined)fs.closeSync(anchorFd);}
}

const first=Number(process.argv[3]??0), count=Number(process.argv[4]??256);
assert.ok(Number.isInteger(first)&&Number.isInteger(count)&&first>=0&&count>=1&&first+count<=256);
async function check(file,dir,label) {
  const bytes=fs.readFileSync(file), events=bytes.toString().trimEnd().split('\n').map(l=>JSON.parse(l).event.type);
  for (const type of events) seenTypes.add(type);
  const {commits:expected}=await replay(oracle,file,dir,'oracle');
  const routes={};
  for(const route of (process.env.MEM52_PROPERTY_ROUTE?[process.env.MEM52_PROPERTY_ROUTE]:['disk','resident'])){
    try{routes[route]=await replay(base,file,dir,route,expected);}
    catch(error){console.error(JSON.stringify({label,route,error:error.message}));throw error;}
  }
  console.log(JSON.stringify({label,events,...(typeof label==='number'?{identifierBytes:lengths.map(column=>column[label]),rejectedC0:label%32}:{}),commits:expected.length,sha256:createHash('sha256').update(bytes).digest('hex'),
    operands:Object.fromEntries(Object.entries(routes).map(([k,v])=>[k,v.operands])),head:expected.at(-1).head.hash,bytes:expected.reduce((sum,c)=>sum+c.eventRow.length+c.bytes.length,0),
    checkpoints:expected.map(({head,eventRow,bytes},i)=>({head,eventBytes:eventRow.length,
      eventSHA256:createHash('sha256').update(eventRow).digest('hex'),bodyBytes:bytes.length,
      bodySHA256:createHash('sha256').update(bytes).digest('hex'),disk:routes.disk?.intervals[i],resident:routes.resident?.intervals[i]}))}));

}
const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'signed-property-'));
try {
  if(process.env.MEM52_PROPERTY_FIXTURE){
    const file=path.resolve(process.env.MEM52_PROPERTY_FIXTURE);
    await check(file,dir,path.basename(path.dirname(file)));
  }else{
  if(!first){
    const fixtures=new URL('../../fixtures/mem52/recheck/',import.meta.url);
    for(const name of fs.readdirSync(fixtures).sort())await check(fileURLToPath(new URL(name+'/history.jsonl',fixtures)),dir,name);
    for (const length of [128,180,256]) for (const seed of [0,1]) {
      const sub=fs.mkdtempSync(path.join(dir,'esc-')),file=path.join(sub,'history.jsonl');
      try {await generate(file,seed,length);await check(file,sub,'escaped-'+(seed?'2.4':'2.1')+'-'+length);}
      finally{fs.rmSync(sub,{recursive:true,force:true});}
    }
    const writers=new URL('../../fixtures/mem52/writers/',import.meta.url);
    const sources=JSON.parse(fs.readFileSync(new URL('sources.json',writers),'utf8'));
    for (const source of sources) {
      const file=fileURLToPath(new URL(source.case+'/history.jsonl',writers));
      assert.equal(createHash('sha256').update(fs.readFileSync(file)).digest('hex'),source.historySha256);
      await check(file,dir,source.case);
    }
  }
  for(let seed=first;seed<first+count;seed++){
    const sub=fs.mkdtempSync(path.join(dir,'h-')),file=path.join(sub,'history.jsonl');
    try {await generate(file,seed);await check(file,sub,seed);}
    catch(error){throw new Error('fixed seed '+seed,{cause:error});}
    finally{fs.rmSync(sub,{recursive:true,force:true});}
  }
  if(!first){
    const {EVENT_TYPES}=await load(oracle,'types');
    assert.deepEqual([...seenTypes].sort(),[...EVENT_TYPES].sort(),'coverage of the H10 event catalog');
    console.log(JSON.stringify({coveredTypes:seenTypes.size}));
  }
  }
}finally{fs.rmSync(dir,{recursive:true,force:true});}
