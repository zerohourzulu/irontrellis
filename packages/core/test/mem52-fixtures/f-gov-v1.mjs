// OUT [population=300] [keysPerCounterparty=3]. Core format-2 control signer and admission proposal path.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import * as core from '../../src/index.ts';
import { createOrdinaryReplayState } from '../../src/state.ts';
import { applyEvent } from '../../src/replay.ts';
import { signerFromKeyPair, signControlEvent } from '../../src/signer.ts';
import { encodeLine, encodedHistoryBytes } from '../../src/store.ts';
import { directory, integer, digest, root, sha, manifest, ordinary, summary } from './common.mjs';

const [output, n='300', k='3'] = process.argv.slice(2);
const population = integer(n, 'population', 1);
const keysPerCounterparty = integer(k, 'keys per counterparty', 2, 16);
const budgetCount = Math.min(population, 256); // Format cap, including closed budgets.
const resourceFor = i => 'doc:' + (i % budgetCount);
const dir = directory(output);
const seedFile = 'conformance/v2-g3/histories/budget-v2.jsonl';
const template = JSON.parse(fs.readFileSync(path.join(root, seedFile),'utf8').split('\n')[0]).event;
const key = id => core.keyPairFromPrivateKey('ed25519', id, '0x' + sha('mem52/F-gov/v1/' + id));
const pub = ({keyId, scheme, credential}) => ({keyId, scheme, credential});
const signing = signerFromKeyPair(key('owner:1'));
const domain = {protocol:'irontrellis',version:'2',deploymentId:'mem52-governance'};
const state = createOrdinaryReplayState('irontrellis-event/2');
const positions = {}, stamp = 100;
function append(event) {
  const at = state.events.length, result = applyEvent(state, event);
  assert.equal(result.ok, true, event.type + ' at ' + at + ': ' + result.code + ' ' + result.reason);
  (positions[event.type] ??= []).push(at);
}
const event = (type,data) => ({type, id:'gov:' + state.events.length, timestamp:stamp, data});
const signed = (type,data) => signControlEvent(signing, event(type,data), domain,state.head,state.hashAlgorithm);
const control = async (type,data) => append(await signed(type,data));
const { nextKeyDigests, ...genesis } = template.data;
append(event('DEPLOYMENT_INITIALIZED', {...genesis, domain, ownerKeys:[pub(signing)], ownerPolicy:{threshold:1}}));
await control('PRINCIPAL_CREATED',{principalId:'operations'});
for (let i=0; i<population; i++) {
  const agentId='agent:' + i, roleId='role:' + i;
  await control('AGENT_CREATED',{agentId,principalId:'operations',controllerId:'operator',initialControlEpoch:1});
  await control('ROLE_CREATED',{roleId,principalId:'operations',exclusive:true});
  await control('AGENT_APPOINTED',{agentId,roleId,principalId:'operations',roleTenureId:'tenure:' + i,tenureNumber:1});
  for (const action of ['read','old']) {
    const authorityId = action + ':' + i;
    await control('AUTHORITY_GRANTED',{grant:{kind:'PERMISSION',authorityId,rootAuthorityId:authorityId,independent:true,
      granteeId:agentId,grantorId:'operations',constraints:{actions:[action],resources:[resourceFor(i)],expiresAt:1000000,
        quantitative:false,maxTransactions:4,maxDelegationDepth:0,requiredIntersectionIds:[]}}});
  }
  await control('AUTHORITY_REVOKED',{authorityId:'old:' + i,revokerId:'operations'});
}
const profile = core.approvedAdapterProfileForPolicy(state.genesis.adapterPolicyHash,core.SIMULATED_ADAPTER_ID);
for (let i=0; i<population; i++) {
  const actorId='agent:' + i, sessionId='session:' + i, session=key(sessionId), roleId='role:' + i, roleTenureId='tenure:' + i;
  await control('RUNTIME_SESSION_ADMITTED',{sessionId,agentId:actorId,controllerId:'operator',controlEpoch:1,
    credentialKeyId:session.keyId,credentialPublicKey:session.credential,credentialScheme:'ed25519',expiresAt:1000000});
  await control('COUNTERPARTY_REGISTERED',{counterpartyId:'counterparty:' + i,
    keys:Array.from({length:keysPerCounterparty}, (_,j) => pub(key('cp:' + i + ':' + j)))});
  if (i < budgetCount) await control('BUDGET_DECLARED',{budgetId:'budget:' + i,subjects:{actorIds:null,roleIds:null,actions:['read'],resources:[resourceFor(i)]},
    metric:'amount',period:{kind:'NONE'},amountCap:'1000',countCap:population,perOperationCap:null,notBefore:null,expiresAt:null});
  const intentId='intent:' + i, nonce='nonce:' + i, action='read', resource=resourceFor(i);
  const termsCommitment=core.commitTerms({intentId});
  const fields={intentId,nonce,actorId,action,resource,roleId,roleTenureId,adapterProfile:profile,termsCommitment};
  const binding={runtimeSessionId:sessionId,credentialKeyId:session.keyId,controlEpoch:1};
  const declaration=event('TRANSACTION_INTENT_DECLARED',fields);
  const sign=core.signHashWith(session);
  const head={hash:state.head.hash,position:state.head.position};
  const hash=core.intentDeclarationHash(domain,fields,head,binding,declaration);
  append({...declaration,data:{...fields,declarationAuthorization:{...binding,hash,signature:await sign(hash)}}});
  const request={actorId,action,resource,claimedAt:stamp,termsCommitment};
  const admissionBinding={...binding,roleId,roleTenureId,intentId,nonce};
  const challenge=core.createRuntimeAuthorizationChallenge({domain,request,evaluationTime:stamp,policyVersion:state.genesis.policyVersion,
    historyHead:state.head,binding:admissionBinding});
  const runtimeSignature=await sign(core.hashRuntimeAuthorizationChallenge(challenge,state.hashAlgorithm));
  const proposal=core.proposeIntentAdmissionState(state,{operationVersion:core.INTENT_ADMISSION_VERSION,expectedHistoryHead:state.head,
    admissionEventId:'admission:' + i,domain,policyVersion:state.genesis.policyVersion,request,evaluationTime:stamp,
    binding:{...admissionBinding,runtimeSignature}});
  assert.equal(proposal.status,'PROPOSED',JSON.stringify(proposal));
  append(proposal.admissionEvent);
}
const rotationPosition=state.events.length;
const prefix=encodedHistoryBytes(state.format,state.events);
const rotation={ownerKeys:[pub(key('owner:2'))],ownerPolicy:{threshold:1},nextKeyDigests:[core.ownerKeyDigest(pub(key('owner:3')))]};
const variants = [], files = [];
// Store a single replacement store line per alternative so the large signed prefix is shared.
for (const [name, data] of [
  ['session-credential',{...rotation,ownerKeys:[pub(key('session:0'))]}],
  ['counterparty-credential',{...rotation,ownerKeys:[pub(key('cp:0:0'))]}],
  ['foreign-next-digest',{...rotation,nextKeyDigests:[core.ownerKeyDigest(pub(key('cp:0:0')))]}],
]) {
  const candidate=await signed('OWNER_KEYS_ROTATED',data);
  const rejection=applyEvent(state,candidate);
  assert.equal(rejection.ok,false,name);
  assert.match(rejection.reason,/session|counterparty/i);
  const line=encodeLine(state.format,state.head.hash,candidate,rotationPosition).bytes;
  const file=name+'.line';
  fs.writeFileSync(path.join(dir,file),line);
  files.push(file);
  variants.push({file,replaceFromByte:prefix.length,position:rotationPosition,code:rejection.code,reason:rejection.reason});
}
await control('OWNER_KEYS_ROTATED',rotation);
assert.equal(positions.TRANSACTION_INTENT_ADMITTED.length,population);
const bytes=encodedHistoryBytes(state.format,state.events);
assert.ok(bytes.subarray(0,prefix.length).equals(prefix));
fs.writeFileSync(path.join(dir,'history.jsonl'),bytes);
const expected=summary(ordinary(bytes));
assert.deepEqual(expected,summary(state));
manifest(dir,'F-gov',import.meta.filename,{population,keysPerCounterparty,budgetCount},{[seedFile]:digest(path.join(root,seedFile))},
  {expected,positions,variants,rotationPosition,syntheticKeyDerivation:'Ed25519 seed = SHA256(UTF-8 mem52/F-gov/v1/ concatenated with keyId)'},['history.jsonl',...files]);
