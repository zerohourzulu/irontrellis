// Port of the retained M24/F-packed135 generator. Create throwaway keys on the assigned VM.
import fs from 'node:fs';import path from 'node:path';import assert from 'node:assert/strict';import crypto from 'node:crypto';
const base=new URL('../../packages/',import.meta.url);
const {createDemoCase}=await import(new URL('mcp-gateway/dist/demo.js',base));const {createGateway}=await import(new URL('mcp-gateway/dist/gateway.js',base));const {acquireHostLease,packAtCloseWithLease,provePackedAtOpen}=await import(new URL('mcp-gateway/dist/operations.js',base));
const core=await import(new URL('core/dist/index.js',base));
const {operationIdentity}=await import(new URL('mcp-gateway/dist/gateway.js',base));
const {deriveNamespace,encodeTrustRoot,encodeAnchorVerifyReport}=await import(new URL('mcp-gateway/dist/anchor-profile/index.js',base));
const {reconcileFencedAdmission}=await import(new URL('mcp-gateway/dist/operations.js',base));
const {stoppingPath}=await import(new URL('mcp-gateway/dist/stopping-files.js',base));
const dir=path.resolve(process.argv[2]);assert.ok(!fs.existsSync(dir));const f=await createDemoCase(dir,{versionSet:'2.4'});let gateway,lease;const rows=[];
try{
 const template=f.config.operations.find(x=>x.name==='create_incident_ticket');
 const config={...f.config,operations:Array.from({length:6},(_,i)=>({...template,name:'packed_call_'+i,businessKey:'qualification:packed:'+i}))};
 fs.writeFileSync(f.configFile,JSON.stringify(config,null,2)+'\n');
 for(let i=0;i<3;i++){
  lease=acquireHostLease(config.storage);gateway=await createGateway({...config,local:f.local});
  if(gateway.packState)await provePackedAtOpen(f.configFile,lease,gateway.packState);
  const answer=await gateway.run('packed_call_'+i,{title:'Synthetic packed cycle '+i});assert.equal(answer.status,'RESPONSE_RETAINED',JSON.stringify(answer));
  let report;await gateway.close({packAtClose:async withState=>{assert.equal(typeof withState,'function');report=await packAtCloseWithLease(f.configFile,lease,withState);}});gateway=undefined;lease.release();lease=undefined;
  assert.equal(report.committed.length,1);rows.push({cycle:i,operationId:answer.operationId,report});
 }

 function state(){const st=core.openHistoryStore(f.local.historyFile,{inspect:true,witness:false});try{return st.state();}finally{st.close();}}
 function anchor(i){
  const initial=state(),reportDirectory=path.join(dir,'reports-'+i);fs.mkdirSync(reportDirectory,{mode:0o700});
  const manifest={version:'irontrellis-profile-manifest/1',id:core.PRODUCTION_ANCHORING_PROFILE.profileId,domain:initial.genesis.domain,historyId:core.historyIdOfGenesis(initial.events[0]),genesisEventHash:core.eventHash(initial.events[0]),chain:{id:'eip155:42793'},publisher:'0x'+'44'.repeat(20),operatorKeys:[{keyId:'public-test-base-point',scheme:'ed25519',credential:'0x58'+'66'.repeat(31)}],nodes:{evm:{chainId:'eip155:42793',operator:'synthetic-evm'},l1:{chainId:'synthetic-tezos',operator:'synthetic-l1'},ownRollup:null},bodyStore:null,maxL1HeadLag:null,supersedes:null};
  const ns=deriveNamespace(core.canonicalEncode(manifest)),root={version:'irontrellis-profile-trust-root/1',manifest,manifestHash:ns.manifestHash,namespaceId:ns.namespaceId,destination:'0x'+'55'.repeat(20)};
  return {options:{trustRootBytes:encodeTrustRoot(core.canonicalEncode(root)).canonicalText,reportDirectory,stopFile:path.join(dir,'stop-'+i+'.json'),waitMs:0,pollMs:5,async readInstanceImmutables(){return{destination:root.destination,namespaceId:root.namespaceId,publisher:manifest.publisher,chainId:manifest.chain.id,mode:'CONSENSUS_VERIFIED'};}},persist(){const current=state();const report={version:'irontrellis-anchor-verify-report/1',profileId:manifest.id,chainId:manifest.chain.id,statement:{digest:'0x'+'1'.repeat(64),historyId:manifest.historyId,head:{hash:current.head.hash,position:current.head.position}},tx:{hash:'0x'+'2'.repeat(64),l2Block:0,l2BlockHash:'SYNTHETIC'},nodes:{evm:{...manifest.nodes.evm,protocol:'synthetic',softwareCommit:'fixture',headLevel:0},l1:{...manifest.nodes.l1,protocol:'synthetic',softwareCommit:'fixture',headLevel:102},ownRollup:null},finality:{label:'L1_FINAL',mode:'CONSENSUS_VERIFIED',l1Level:100,l1BlockHash:'BKiHLREqU3JkXfzEDYAkmmfX48gBDtYhMrpA98s7Aq4SzbUAB6M',l1BlockTime:1760000000000,operationHash:'oneev3QMfQJd2fEM3zQPdFwwPY1aohkxffttrK8Qrswemnh2nML',refutationResidual:'OPEN',cementedAt:null},sentence:'Synthetic offline fixture; not actual chain finality.',observedAt:0,continuity:{previousReportDigest:null,contradiction:false}};const encoded=encodeAnchorVerifyReport(core.canonicalEncode(report));fs.writeFileSync(path.join(reportDirectory,encoded.reportDigest.slice(2)+'.json'),encoded.canonicalText,{mode:0o600,flag:'wx'});}};
 }
 for(let i=3;i<6;i++){
  const a=anchor(i),name='packed_call_'+i,input={title:'Synthetic special cycle '+i},operationId=operationIdentity(f.local.domain,config.operations[i].businessKey);
  gateway=await createGateway({...config,local:f.local,anchoring:a.options});assert.equal((await gateway.run(name,input)).status,'DELAYED');
  let outcome;
  if(i===3){a.persist();outcome=await gateway.run(name,input);assert.equal(outcome.status,'RESPONSE_RETAINED',JSON.stringify(outcome));}
  else{
   const st=state(),ad=st.intentAdmissions.get(operationId);fs.writeFileSync(stoppingPath(config.storage,operationId),JSON.stringify({version:'irontrellis-mcp-ambiguous/1',operationId,historyId:core.historyIdOfGenesis(st.events[0]),admissionEventId:ad.admissionEventId,admissionHead:ad.admissionHead,reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'}),{mode:0o600,flag:'wx'});
   await gateway.close();gateway=undefined;assert.equal((await reconcileFencedAdmission({configFile:f.configFile,operationId})).status,'AMBIGUOUS_STOP_CLEARED');
   if(i===5){await f.owner.revoke('write');outcome=await reconcileFencedAdmission({configFile:f.configFile,operationId});assert.equal(outcome.status,'NOT_DISPATCHED_AUTHORITY_LAPSED',JSON.stringify(outcome));}
   gateway=await createGateway({...config,local:f.local});
   if(i===4){outcome=await gateway.run(name,input);assert.equal(outcome.status,'RESPONSE_RETAINED',JSON.stringify(outcome));assert.ok(fs.existsSync(path.join(config.storage,operationId.split(':')[1]+'.recovery-used.json')));}
  }
  lease=acquireHostLease(config.storage);let report;await gateway.close({packAtClose:async withState=>{report=await packAtCloseWithLease(f.configFile,lease,withState);}});gateway=undefined;lease.release();lease=undefined;assert.equal(report.committed.length,1);rows.push({cycle:i,operationId,outcome,report});
 }
 const indexes=fs.readdirSync(path.join(config.storage,'packed')).filter(x=>/\.index\.json$/.test(x));assert.equal(indexes.length,6);
 const hashes={};for(const file of [f.local.historyFile,f.local.historyFile+'.head',f.configFile,...indexes.map(n=>path.join(config.storage,'packed',n))])hashes[path.relative(dir,file)]=crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
 fs.writeFileSync(path.join(dir,'fixture-result.json'),JSON.stringify({status:'SIX_REAL_PACK_AT_CLOSE_CYCLES_PENDING_ITEM_AUDIT',node:process.version,rows,indexes,hashes,remaining:['Audit actual segment items and live originals against F-packed requirements'],qualification:'Genuine exactly-once signed Gateway calls, host lease and normal pack-at-close callback; originals retained. Synthetic private test keys stay in internal fixture.'},null,2)+'\n');console.log('Three genuine pack-at-close cycles retained.');
}finally{if(gateway)await gateway.close();lease?.release();f.owner.close();}
