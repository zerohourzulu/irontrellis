// MEM-01 Stage 3A, commit "private stage-3A ledger option" (Builder's coding agent, 18 Nov 2026). 3A note 01, R04, R11, R12.
// The gateway's held Core facts owner (the one owner behind snapshot, full verify and inspect) is the only place the
// private stage-3A ledger option is set (Coordinator correction, 18 Nov). Its ledger is shared with the Core facts owner
// and the combined replay; they drop only their lease, so the gateway closes it once, as the outer owner, and the
// recorded disposition follows the route: ELIGIBLE for format-2, INELIGIBLE for the ordinary handoff, FAILED when the
// gateway's own end check fails. A format-2 history refused at k gives the exact INVALID_HISTORY with no attachment.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createLocalDomain,createLocalOwner,openLocalOwner,loadOwnerKeyFile,ownerKeyPathFor,anchorHead,localAnchorLog,anchorsPathFor,TRELLIS_FORMAT,recordHash} from '@ramex-labs/irontrellis';
import {openHistoryStore} from '../../core/dist/store.js';
import {FORMAT1_TEST_TOOLING} from '../../core/dist/internal-format1.js';
import {openGatewayCoreFacts} from '../dist/held-core-facts.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-option-'))));
let tick=1000;const now=()=>++tick;
async function heldHistory(ordinary){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,...(ordinary?{format:TRELLIS_FORMAT,[FORMAT1_TEST_TOOLING]:true,domain:{protocol:'irontrellis',version:'1',deploymentId:'own-case'}}:{domain:createLocalDomain()})};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key,...(ordinary?{readOnlyFormats:false,[FORMAT1_TEST_TOOLING]:true}:{})});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
const open=h=>openGatewayCoreFacts(h,{workParent:temp()},true);

for(const [ordinary,kind,final] of [[false,'FORMAT2','ELIGIBLE'],[true,'ORDINARY','INELIGIBLE']])
test(`3A option at the gateway owner, ${kind} history with anchors: the shared ledger stays open until the gateway closes it, once, as ${final}`,async()=>{
  const h=await heldHistory(ordinary),acquired=open(h);
  assert.equal(acquired.facts.kind,kind);acquired.facts.identity();acquired.facts.capacity();
  assert.equal(acquired.ledger.closeOutcome().disposition,'OPEN','the option is set and no nested owner closed the ledger');
  acquired.close();
  assert.deepEqual({...acquired.ledger.closeOutcome()},{disposition:final,errors:[]});
  acquired.ledger.close();assert.equal(acquired.ledger.closeOutcome().disposition,final,'a repeated close keeps the recorded outcome');
});
test('3A option at the gateway owner: the gateway end check fails at close (history appended): the primary is kept and the ledger closes FAILED',async()=>{
  const h=await heldHistory(false),acquired=open(h);acquired.facts.identity();
  fs.appendFileSync(h,'\n');
  assert.throws(()=>acquired.close(),e=>e.name==='GatewayError'&&e.code==='WALK_CHANGED'&&e.mayHaveCommitted===false);
  assert.equal(acquired.ledger.closeOutcome().disposition,'FAILED');
});
test('3A option at the gateway owner: a format-2 history refused at k, with anchors: exact INVALID_HISTORY at k, no attachment',async()=>{
  const h=await heldHistory(false),k=3,rows=fs.readFileSync(h,'utf8').trim().split('\n').map(l=>JSON.parse(l));
  rows[k].event={...rows[k].event,data:{...rows[k].event.data,bogus:1}};let previous=rows[k-1].recordHash;
  for(let p=k;p<rows.length;p++){rows[p].previousHash=previous;rows[p].recordHash=recordHash(previous,rows[p].event,p);previous=rows[p].recordHash;}
  fs.writeFileSync(h,rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
  assert.throws(()=>open(h),e=>e.code==='INVALID_HISTORY'&&e.detail?.position===k&&e.detail?.code==='EVENT_DATA_INVALID'&&!Object.hasOwn(e,'cleanupErrors'));
});
