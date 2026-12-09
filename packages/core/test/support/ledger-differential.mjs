// Test support (MEM-01 Stage 2): the T-LED-02 sequence driver and the observation used by the ledger parity tests. The baseline ledger class (012699c, test/support) and the candidate
// are driven by the same seeded sequences of public calls over shared providers; after every step the outcome (value or
// error) is compared, and at marked steps a full observation of every report. Zero differences pass.
import assert from 'node:assert/strict';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {OwnerMemoryLedger as BaselineLedger} from './owner-memory-ledger-baseline.ts';
import {BackingVersion} from '../../src/backing-version.ts';
import {setLedgerSeamsForTests} from '#test-seams';

// 3A commit 9: the baseline has no counted temporary; it takes the scan's provider as today's ordinary temporary.
// 3B S3a: the baseline's withScratchSlots, written for this test independently of core/slab-pool.ts and kept simple. It
// models the accounting S2 defines for a ledger without the stage-3A option (the whole-run differential's ledger; D40-S2-1
// and S2-3): each scope shows its slots as views of whole 16 KiB slabs, so a slab counts in full while a scope shows one of
// its slots, and the empty reserve is never shown. The model keeps only what decides which slab a slot lands in: one slab
// set per backing line and size class (16 to 2,048 bytes in powers of two); the lowest-addressed slab with a free slot
// first; a new slab (a higher address) when none has one; one empty reserve slab per line and width, and any other slab
// dropped when its last slot goes; at most 64 slabs; above 2,048 bytes, at the cap, or inside a stable read
// frame that would need a new slab, an exact dedicated store; after close, exact dedicated stores. A drop inside a frame
// waits until the frame ends.
const SLAB=16384,WIDTHS=[16,32,64,128,256,512,1024,2048],SLAB_LINES=['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
class SlabModel{
 slabs=[];next=0;pinned=0;deferred=[];reserve=new Map();closed=false;
 #key(slab){return slab.line+'/'+slab.width;}
 take(line,length){
  if(this.closed||length>2048)return {bytes:new Uint8Array(length)};
  const width=WIDTHS.find(w=>w>=Math.max(1,length));
  let slab=this.slabs.filter(s=>s.line===line&&s.width===width&&s.live<SLAB/width).sort((a,b)=>a.address-b.address)[0];
  if(slab===undefined){if(this.slabs.length>=64||this.pinned)return {bytes:new Uint8Array(length)};slab={line,width,address:this.next++,live:0,used:new Set(),store:new Uint8Array(SLAB)};this.slabs.push(slab);}
  if(this.reserve.get(this.#key(slab))===slab)this.reserve.delete(this.#key(slab));
  let at=0;while(slab.used.has(at))at++;slab.used.add(at);
  slab.live++;return {slab,at,bytes:slab.store.subarray(at*width,at*width+length)};
 }
 give(slot){const slab=slot.slab;if(slab===undefined)return;slab.used.delete(slot.at);slab.live--;if(slab.live!==0)return;
  if(this.pinned)this.deferred.push(slab);else this.#empty(slab);}
 #empty(slab){const key=this.#key(slab);if(slab.live!==0||!this.slabs.includes(slab)||this.reserve.get(key)===slab)return;if(!this.reserve.has(key))this.reserve.set(key,slab);else this.slabs.splice(this.slabs.indexOf(slab),1);}
 unpin(){if(--this.pinned!==0)return;const d=this.deferred;this.deferred=[];for(const slab of d)this.#empty(slab);}
}
export class Baseline extends BaselineLedger{registerCounted(n,p,v,l){this.registerVersioned(n,p,v,l);} withCountedProvider(p,_v,op,l){return this.withProvider(p,op,l);} audit(){}
 #slabs=new SlabModel();#dynamic=false;#active=0;#closeDue=false;
 registerDynamic(n,p,l){this.#dynamic=true;return super.registerDynamic(n,p,l);}
 withStableBacking(op){if(this.#dynamic||this.#slabs.pinned)return super.withStableBacking(op);this.#slabs.pinned++;try{return super.withStableBacking(op);}finally{this.#slabs.unpin();}}
 withScratchSlots(text,sources,line,op,then){const slots=[];this.#active++;
  try{const views=sources.map(s=>{const bytes=typeof s==='number'?s:typeof s==='string'?Buffer.from(s,'utf8'):s,slot=this.#slabs.take(line,typeof bytes==='number'?bytes:bytes.length);slots.push(slot);const view=Buffer.from(slot.bytes.buffer,slot.bytes.byteOffset,slot.bytes.byteLength);if(typeof bytes==='number')view.fill(0);else view.set(bytes);return view;});
   // 3B slice-A review M8: with then, a second scope over the same slots, after the first (never nested).
   const result=this.withScratch(text,views,()=>op(views),line);return then===undefined?result:this.withScratch('',views,()=>then(views),line);}
  finally{for(const slot of slots)this.#slabs.give(slot);if(--this.#active===0&&this.#closeDue)this.#slabs.closed=true;}}
 close(){try{return super.close();}finally{if(this.#active===0)this.#slabs.closed=true;else this.#closeDue=true;}}
}
const LINES=['tables','bodiesInMemory','buffers','staging','commandTables','unclassified'];
function rng(seed){let s=seed>>>0||1;return()=>{s^=s<<13;s>>>=0;s^=s>>>17;s^=s<<5;s>>>=0;return s/4294967296;};}
export function outcome(f){try{return {ok:norm(f())};}catch(e){return {err:errShape(e)};}}
function errShape(e){if(e instanceof AggregateError)return {name:'AggregateError',message:e.message,members:e.errors.map(errShape)};return {name:e?.constructor?.name,message:String(e?.message??e)};}
function norm(v){return v===undefined?null:JSON.parse(JSON.stringify(v,(k,x)=>typeof x==='bigint'?String(x):x));}
export function observe(l){return [outcome(()=>l.retainedRepresentationSamples()),outcome(()=>l.residentPopulationBodyBytes()),outcome(()=>l.workFileInputs()),outcome(()=>l.classifiedBacking()),outcome(()=>l.classifiedAllocationSamples()),outcome(()=>l.snapshot())];}

/** A provider shared by both ledgers. kind: 'plain' | 'versioned' | 'counted' | 'dynamic'. Honest: the counter moves on every change. */
class Prov{constructor(kind,r){this.kind=kind;this.r=r;this.bufs=[];this.v=new BackingVersion();this.raw=0;}
 version(){return this.kind==='counted'?this.v.value:this.raw;}
 moved(){if(this.kind==='counted')this.v.bump();else this.raw++;}
 *read(){for(const b of this.bufs)yield b;}
}
function bufOf(r,pool){if(pool.length&&r()<0.5)return pool[Math.floor(r()*pool.length)];const b=new Uint8Array(1+Math.floor(r()*64));pool.push(b);return b;}

export function runSequence(seed,steps,{stepsCandidate}={}){
  const r=rng(seed),pool=[],provs=[],texts=[],reps=[];let names=0;
  if(stepsCandidate)setLedgerSeamsForTests({steps:stepsCandidate});
  const A=new Baseline(),B=new OwnerMemoryLedger();
  if(stepsCandidate)setLedgerSeamsForTests(undefined);
  const both=(label,f)=>{const a=outcome(()=>f(A,'A')),b=outcome(()=>f(B,'B'));assert.deepEqual(b,a,'seed '+seed+' '+label);return a;};
  for(let i=0;i<steps;i++){
    const op=Math.floor(r()*22);
    switch(op){
      case 0:{const kinds=['plain','versioned','counted','dynamic'];const p=new Prov(kinds[Math.floor(r()*4)],r);const name='p'+(names++),line=LINES[Math.floor(r()*6)];provs.push(p);
        both('register '+p.kind,l=>p.kind==='plain'?l.register(name,()=>p.read(),line):p.kind==='dynamic'?l.registerDynamic(name,()=>p.read(),line):p.kind==='counted'?l.registerCounted(name,()=>p.read(),()=>p.version(),line):l.registerVersioned(name,()=>p.read(),()=>p.version(),line));break;}
      case 1:case 2:{if(!provs.length)break;const p=provs[Math.floor(r()*provs.length)];p.bufs.push(bufOf(r,pool));p.moved();break;}
      case 3:{if(!provs.length)break;const p=provs[Math.floor(r()*provs.length)];if(p.bufs.length){p.bufs.splice(Math.floor(r()*p.bufs.length),1);p.moved();}break;}
      case 4:{if(!provs.length)break;const p=provs[Math.floor(r()*provs.length)];if(p.bufs.length>1){p.bufs.reverse();p.moved();}break;}
      case 5:{if(!provs.length)break;const p=provs[Math.floor(r()*provs.length)];if(p.bufs.length){p.bufs[Math.floor(r()*p.bufs.length)]=bufOf(r,pool);p.moved();}break;}
      case 6:both('sample',l=>l.sample());break;
      case 7:{const bs=[];const n=Math.floor(r()*4);for(let j=0;j<n;j++)bs.push(bufOf(r,pool));const line=LINES[Math.floor(r()*6)],text='x'.repeat(Math.floor(r()*20)),thr=r()<0.2,inner=r()<0.4;
        both('withScratch',l=>l.withScratch(text,bs,()=>{if(inner)l.withScratch('',bs.slice(0,1),()=>l.sample(),line);if(thr)throw new Error('op');return 1;},line));break;}
      case 8:{const p=new Prov('plain',r);for(let j=0;j<3;j++)p.bufs.push(bufOf(r,pool));const thr=r()<0.2,pl=LINES[Math.floor(r()*6)];both('withProvider',l=>l.withProvider(()=>p.read(),()=>{l.sample();if(thr)throw new Error('qp');return 2;},pl));break;}
      case 9:both('begin',l=>l.begin());break;
      case 10:{const k='k'+Math.floor(r()*5),buck=['newbornProjection','writtenProjection','logicalDelta','facts','forkCanonicalBody','pinnedRead'][Math.floor(r()*6)];const which=r()<0.5,len=Math.floor(r()*30);if(which)both('track',l=>l.track(buck,k,{a:'y'.repeat(len)}));else both('trackText',l=>l.trackText(buck,k,'z'.repeat(1+len)));break;}
      case 11:both('commit',l=>l.commit());break;
      case 12:{const ref=r()<0.3,rk='k'+Math.floor(r()*5);if(ref)both('refuse',l=>l.refuse());else both('release',l=>l.releaseProjection(rk));break;}
      case 13:{const t={v:Math.floor(r()*100)};texts.push(t);const name='t'+(names++),tl=LINES[Math.floor(r()*6)];both('textBound',l=>l.registerTextBound(name,()=>t.v,tl));break;}
      case 14:if(texts.length){texts[Math.floor(r()*texts.length)].v=Math.floor(r()*1000);}break;
      case 15:{const rp={v:undefined};reps.push(rp);const name='r'+(names++);both('retained',l=>l.registerRetainedRepresentation(name,()=>rp.v));break;}
      case 16:if(reps.length){reps[Math.floor(r()*reps.length)].v={n:'w'.repeat(Math.floor(r()*40))};}break;
      case 17:{const p=provs.length?provs[Math.floor(r()*provs.length)]:undefined,change=r()<0.4,nb=bufOf(r,pool);both('stable',l=>{try{return l.withStableBacking(()=>{if(change&&p){p.bufs.push(nb);p.moved();}return 3;});}finally{if(change&&p){const i=p.bufs.lastIndexOf(nb);if(i>=0){p.bufs.splice(i,1);p.moved();}}}});break;}
      case 18:{const a1=Math.floor(r()*10),a2=Math.floor(r()*1000);both('observeOut',l=>l.observeHistoricalOutput(a1,a2));break;}
      case 19:{const rk2=['authority','budget','genesis'][Math.floor(r()*3)],rd=Math.floor(r()*50);both('resident',l=>l.residentDelta(rk2,rd));break;}
      case 20:both('classifiedBacking',l=>l.classifiedBacking());break;
      case 21:{if(r()<0.1)both('close',l=>l.close());break;}
    }
    if(i%17===0)assert.deepEqual(observe(B),observe(A),'seed '+seed+' observation at step '+i);
  }
  assert.deepEqual(observe(B),observe(A),'seed '+seed+' final observation');
}

