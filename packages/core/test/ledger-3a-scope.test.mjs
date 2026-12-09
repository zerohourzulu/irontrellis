// MEM-01 Stage 3A, commit "private stage-3A ledger option" (Builder's coding agent, 18 Nov 2026). 3A note 01, R04;
// Coordinator correction (18 Nov): the option is set only where the CLI owns the ledger (mcp-gateway held-core-facts);
// the Core fallback ledger of history-facts-held-owner stays off.
// G4 negative scope controls, until f20: the public Core adapter (openHistoryFacts) and the session path
// (openSessionLoadedReplay) ran every ledger they create with the option off (UNRECORDED at every sample and close).
// MR-145 (f20, the D7 reversal for library owners) reverses that correction for the library default owners: the Core
// fallback ledgers (history-facts-held-owner, replay-held-combined-owner, entity-runtime) are stage-3A. These rows now pin
// the reversal: every ledger these paths create has the option on (a recorded disposition, never UNRECORDED), and each
// closes with its recorded stage-3A disposition (the format-2 adapter latches at its route and closes ELIGIBLE; the
// ordinary route declines the seal; the sessions are not latched).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {openHistoryFacts} from '../src/history-facts.ts';
import {openSessionLoadedReplay} from '../src/session-loaded-replay.ts';
import {FORMAT1_TEST_TOOLING} from '../src/internal-format1.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {TRELLIS_FORMAT} from '../src/events.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-scope-')));
/** Records the disposition of every ledger at every sample and close: 'UNRECORDED' means the option is off. */
const finals=()=>[...seen.ledgers].map(l=>{assert.equal(l.stage3A,true,'MR-145: a stage-3A ledger');return l.closeOutcome().disposition;});
const report=(name,during,after)=>{if(process.env.IRONTRELLIS_TEST_PRINT_SCOPE==='1')console.log('SCOPE '+JSON.stringify([name,during,after]));};
const seen={ledgers:new Set(),dispositions:new Set(),calls:0};
const P=OwnerMemoryLedger.prototype,originals={sample:P.sample,close:P.close};
for(const m of ['sample','close'])P[m]=function(...a){seen.ledgers.add(this);seen.dispositions.add(this.closeOutcome().disposition);seen.calls++;return originals[m].apply(this,a);};
test.after(()=>{Object.assign(P,originals);});
const watch=()=>{seen.ledgers.clear();seen.dispositions.clear();seen.calls=0;};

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

// Recorded at f20 with IRONTRELLIS_TEST_PRINT_SCOPE=1: OPEN at every sample before close, CLOSING at the close's own sample.
const EXPECTED={'adapter format-2':[['OPEN','CLOSING'],['ELIGIBLE']],'adapter ordinary':[['OPEN','CLOSING'],['INELIGIBLE']],'session format-2':[['OPEN','CLOSING'],['INELIGIBLE']],'session ordinary':[['OPEN','CLOSING'],['INELIGIBLE']]};
const check=(name)=>{const during=[...seen.dispositions],after=finals();report(name,during,after);assert.deepEqual([during,after],EXPECTED[name],name+': the stage-3A dispositions during and after close');};
for(const ordinary of [false,true])test(`G4 scope (MR-145): the public Core adapter (openHistoryFacts) runs on a stage-3A ledger, ${ordinary?'ordinary':'format-2'} history with anchors`,async()=>{
  const h=await heldHistory(ordinary),fd=fs.openSync(h,'r'),afd=fs.openSync(h+'.anchors','r');
  try{
    watch();
    const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:h+'.anchors'},pin:{bytes:fs.readFileSync(h+'.head'),label:h+'.head'}},witness:false});
    facts.identity();facts.capacity();facts.memory();facts.close();
  }finally{fs.closeSync(fd);fs.closeSync(afd);}
  assert.ok(seen.ledgers.size>=1&&seen.calls>=5,'ledgers were used: '+seen.ledgers.size+' ledgers, '+seen.calls+' calls');
  check('adapter '+(ordinary?'ordinary':'format-2'));
});

test('G4 scope (MR-145): the session path (openSessionLoadedReplay) runs on a stage-3A ledger, format-2 history',async()=>{
  const h=await heldHistory(false),fd=fs.openSync(h,'r');
  try{
    watch();
    const opened=openSessionLoadedReplay(fd,{storeOptions:{tempParent:temp()}});assert.equal(opened.kind,'SESSION');
    opened.replay.withRead(state=>state.head);opened.replay.close();
  }finally{fs.closeSync(fd);}
  assert.ok(seen.ledgers.size>=1&&seen.calls>10,'ledgers were used: '+seen.ledgers.size+' ledgers, '+seen.calls+' calls');
  check('session format-2');
});
test('G4 scope (MR-145): the session path (openSessionLoadedReplay) hands an ordinary history off on a stage-3A ledger',async()=>{
  const h=await heldHistory(true),fd=fs.openSync(h,'r');
  try{watch();const opened=openSessionLoadedReplay(fd,{storeOptions:{tempParent:temp()}});assert.equal(opened.kind,'ORDINARY_HANDOFF');}finally{fs.closeSync(fd);}
  assert.ok(seen.calls>0,'the planning ledger was used');
  check('session ordinary');
});
