// Generate actual portable rows using the Core signer and ordinary transition function.
// Each requested checkpoint is an independent input for the measured child.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { generateKeyPair } from '../../packages/core/src/crypto/suites.ts';
import { signerFromKeyPair, signControlEvent, attestHead } from '../../packages/core/src/signer.ts';
import { FORMAT2 } from '../../packages/core/src/s1/foundation.ts';
import { applyEvent } from '../../packages/core/src/replay.ts';
import { createOrdinaryReplayState } from '../../packages/core/src/state.ts';
import { rootAt, projectionHeadAt } from '../../packages/core/src/state-records.ts';
const [cold, out, size = '20000', kind = 'roots'] = process.argv.slice(2);
const n = Number(size);
assert.ok(Number.isSafeInteger(n) && n >= 2 && ['roots','roots-updates','signed'].includes(kind));
const template = JSON.parse(fs.readFileSync(cold,'utf8').split('\n',1)[0]);
const pair = generateKeyPair('ed25519','owner:mem52'), signer = signerFromKeyPair(pair);
const genesis = structuredClone(template.event);
genesis.data.ownerKeys = [{keyId:pair.keyId, scheme:pair.scheme, credential:pair.credential}];
const state = createOrdinaryReplayState(FORMAT2);
fs.mkdirSync(out);
const history = fs.openSync(path.join(out,'history.jsonl'),'wx');
const anchors = kind.startsWith('roots') ? fs.openSync(path.join(out,'history.jsonl.anchors'),'wx') : undefined;
const historySha = createHash('sha256'), anchorSha = createHash('sha256');
let previousHash = null;
try {
  for (let position=0; position<n; position++) {
    const data = kind==='roots-updates' ? {
      budgetId:'budget:root-test',subjects:{actorIds:null,roleIds:null,actions:null,resources:null},
      countCap:position,amountCap:null,perOperationCap:null,expiresAt:null,
      ...(position===1?{period:{kind:'NONE'},metric:null,notBefore:null}:{})
    } : {principalId:'principal:'+String(position).padStart(6,'0')};
    const type=kind==='roots-updates'?(position===1?'BUDGET_DECLARED':'BUDGET_UPDATED'):'PRINCIPAL_CREATED';
    const event = position === 0 ? genesis : await signControlEvent(signer,{
      id:'e:'+position,type,timestamp:100+position,data
    }, genesis.data.domain, state.head, 'sha256');
    const result = applyEvent(state,event);
    assert.ok(result.ok,JSON.stringify({position,...(!result.ok?result:{})}));
    const row = JSON.stringify({version:template.version,previousHash,event,recordHash:state.head.hash})+'\n';
    fs.writeFileSync(history,row); historySha.update(row); previousHash=state.head.hash;
    if (anchors !== undefined) {
      const commitment = {stateRoot:rootAt(state,position),projectionHead:projectionHeadAt(state,position)};
      const line = JSON.stringify({attestation:await attestHead(signer,genesis.data.domain,state.head,'sha256',commitment)})+'\n';
      fs.writeFileSync(anchors,line); anchorSha.update(line);
    }
    if ((position+1)%5000===0) console.log(JSON.stringify({generated:position+1}));
  }
  const head = state.head;
  const pin = {version:'irontrellis-pinned-head/1',...head,recordHash:head.hash,pinnedAt:head.canonicalTime,
    attestation:await attestHead(signer,genesis.data.domain,head,'sha256',{stateRoot:rootAt(state,n-1),projectionHead:projectionHeadAt(state,n-1)})};
  fs.writeFileSync(path.join(out,'history.jsonl.head'),JSON.stringify(pin)+'\n');
  const manifest = {events:n,signedEvents:n-1,head:state.head,root:rootAt(state,n-1),historySha256:historySha.digest('hex'),
    ...(anchors === undefined ? {} : {anchorsSha256:anchorSha.digest('hex')})};
  fs.writeFileSync(path.join(out,'manifest.json'),JSON.stringify(manifest,null,2)+'\n');
  console.log(JSON.stringify(manifest));
} finally { fs.closeSync(history);if(anchors!==undefined) fs.closeSync(anchors); }
