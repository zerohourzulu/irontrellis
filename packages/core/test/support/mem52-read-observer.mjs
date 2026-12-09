// Test-only loader and event-scoped read log. Import and install before loading replay.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {registerHooks} from 'node:module';
import {EngineError} from '../../src/errors.ts';

let frame, config;
const types = new Map();
const counters = {applications:0,hydrations:0,rereads:0};
let last;
const cacheSites = {
  'authority.ts':['MEMO',1], 'authority-evidence.ts':['CONTEXTS',2],
  'owner.ts':['successionMemo',1], 'packed-item-facts.ts':['indexes',1]
};
const loaded = new Set();
const wrapped = new WeakSet();
const add=(bag,name,n=1)=>{bag[name]=(bag[name]??0)+n;};

export const probe = {
  field(name) { if(frame) add(frame.fields,name); },
  state(raw) {
    const view=new Proxy(raw,{get(target,name,receiver) {
      if(frame && (receiver===view || !wrapped.has(receiver)) && typeof name==='string') {
        probe.field(name);
        if(name==='mem52UnsupportedRead')throw new EngineError('READ_UNAVAILABLE','unsupported test field',
          {reason:'PROJECTION_UNSUPPORTED',field:name});
      }
      return Reflect.get(target,name,receiver);
    }});
    wrapped.add(view);
    return view;
  },
  cache(name,key) { if(frame) add(frame.caches,name); return key; },
  eventAt(position) {
    if(frame) add(frame.positions,position===frame.position?'current':position<frame.position?'earlier':'later');
    return position;
  },
  idLookup(id,table,readId,coldReads) {
    if(!frame || frame.position!==config.finalPosition || id!==config.eventId)
      return table.findId(id,readId);
    const confirmations=[];
    const found=table.findId(id,position=>{
      const before=coldReads();
      const actualId=readId(position);
      confirmations.push({position,actualId,coldReads:coldReads()-before});
      return actualId;
    });
    (frame.idLookups??=[]).push({id,found:found??null,confirmations});
    return found;
  },
  coverageWord(key,position,bit,word) {
    if(frame?.position===config.finalPosition && key===config.coverageKey)
      (frame.coverageReads??=[]).push({position,bit,word});
    return word;
  },
  lapseState(key,field,present) {
    if(frame?.position===config.finalPosition && key===config.lapseKey)
      (frame.lapseChecks??=[]).push({key,field,present});
    return present;
  },
  hydrated(kind,key) {
    if(!frame)return;
    add(frame.hydratedKinds,kind);
    if(kind==='intent' && frame.position===config.finalPosition && key===config.consumptionKey)
      (frame.hydratedTargetIntents??=[]).push(key);
  },
  member(name,key,found) {
    if(frame?.position===config.finalPosition && name===config.membership?.namespace && key===config.membership?.key)
      frame.membershipResults.push(found);
    return found;
  },
  apply(state,raw,runtime,operation) {
    if(!runtime)return operation();
    // Counter collection and reporting run outside the field-read window.
    assert.ok(!frame,'nested bounded replay application');
    const position=state.events.length;
    const before=[runtime.hydrationCalls,runtime.eventPayloads.metrics().eventRereads];
    const row={position,type:raw?.type,fields:{},caches:{},positions:{},hydratedKinds:{},membershipResults:[]};
    let outcome='error';
    config.onBegin?.(row);
    frame=row;
    try {
      if(config.trap && position===config.finalPosition)void state.mem52UnsupportedRead;
      const result=operation();
      outcome=result.ok?'accepted':'refused';
      if(!result.ok)row.refusal={code:result.code,reason:result.reason};
      return result;
    } finally {
      frame=undefined;
      row.outcome=outcome;
      row.hydrations=runtime.hydrationCalls-before[0];
      row.rereads=runtime.eventPayloads.metrics().eventRereads-before[1];
      assert.equal(Object.values(row.hydratedKinds).reduce((n,x)=>n+x,0),row.hydrations,'unattributed hydration');
      counters.applications++;
      counters.hydrations+=row.hydrations;
      counters.rereads+=row.rereads;
      const key=row.type+'/'+outcome;
      if(!types.has(key))types.set(key,{applications:0,fields:{},caches:{},positions:{}});
      const total=types.get(key);
      total.applications++;
      for(const group of ['fields','caches','positions'])
        for(const [name,n] of Object.entries(row[group]))add(total[group],name,n);
      last=row;
      config.onApplication?.(row,runtime);
    }
  }
};

export function installReadObserver(options) {
  assert.ok(!config,'install once per reader process');
  config=options;
  const base=new URL('../../src/',import.meta.url);
  const transforms=new Map();
  function patch(name,changes,append=''){
    transforms.set(new URL(name,base).href,source=>{
      for(const [old,replacement,count=1] of changes){
        assert.equal(source.split(old).length-1,count,name+' observer source site changed: '+old);
        source=source.replaceAll(old,replacement);
      }
      return 'import {probe as mem52Reads} from '+JSON.stringify(import.meta.url)+';\n'+source+'\n'+append;
    });
  }
  const stateReads=[
    ['const s = state as MutableReplayState;\n  s.rootLog','const s = mem52Reads.state(state) as MutableReplayState;\n  s.rootLog'],
    ['const view = inheritReplayGeneration(state, Object.create(state, {','const view = inheritReplayGeneration(state, mem52Reads.state(Object.create(state, {'],
    ['}) as MutableReplayState);\n  // This source shadow','})) as MutableReplayState);\n  // This source shadow']
  ];
  if(options.lapseKey!==undefined){
    const alreadyLapsed='s.admissionLapses.has(d.intentId)';
    const consumed='s.intentConsumptions.has(d.intentId)';
    const terminal='s.intentOutcomeStates.get(d.intentId)?.terminal !== undefined';
    const end=') return "admission is already consumed or closed";';
    const observe=(field,test)=>'mem52Reads.lapseState(d.intentId,"'+field+'",'+test+')';
    stateReads.push([
      [alreadyLapsed,consumed,terminal].join(' || ')+end,
      [observe('admissionLapses',alreadyLapsed),observe('intentConsumptions',consumed),
       observe('terminalOutcome',terminal)].join(' || ')+end
    ]);
  }
  patch('state.ts',stateReads);
  patch('replay.ts',[['export const applyEvent = (state:', 'const applyObservedEvent = (state:']],
    'export const applyEvent = (state, raw, ...args) => mem52Reads.apply(state,raw,entityRuntime(state),()=>applyObservedEvent(state,raw,...args));');
  for(const [file,[name,count]] of Object.entries(cacheSites))
    patch(file,[[name+'.get(state)',name+'.get(mem52Reads.cache('+JSON.stringify(file.slice(0,-3)+'.'+name)+',state))',count]]);
  const indexedRead=['Reflect.get(t,p,r):owner.get(at);','Reflect.get(t,p,r):owner.get(mem52Reads.eventAt(at));'];
  patch('indexed-event-backing.ts',[indexedRead]);
  const heldReads=[indexedRead];
  if(options.eventId!==undefined)heldReads.push([
    'return this.table.findId(id,p=>this.get(p)!.id);',
    'return mem52Reads.idLookup(id,this.table,p=>this.get(p)!.id,()=>this.#reads().cold);'
  ]);
  patch('held-event-backing.ts',heldReads);
  const entityReads=[
    ['this.hydrationCalls++;','this.hydrationCalls++;mem52Reads.hydrated(kind,key);',2],
    ['has(key: string) { this.runtime.assertReadableMetadata(); return this.runtime.index.has(this.name, key); }',
     'has(key: string) { this.runtime.assertReadableMetadata(); return mem52Reads.member(this.name,key,this.runtime.index.has(this.name,key)); }']
  ];
  if(options.coverageKey!==undefined){
    const read='this.runtime.eventPayloads.coverageMarksAt(row.position)';
    entityReads.push([read,'mem52Reads.coverageWord(key,row.position,row.bit,'+read+')']);
  }
  patch('entity-runtime.ts',entityReads);
  return registerHooks({load(url,context,nextLoad){
    const transform=transforms.get(url);
    if(!transform)return nextLoad(url,context);
    const source=transform(readFileSync(new URL(url),'utf8'));
    loaded.add(url.slice(base.href.length));
    return {format:'module-typescript',source,shortCircuit:true};
  }});
}

export function readReport(){
  return {counters,byEventTypeAndVerdict:Object.fromEntries(types),last,modules:[...loaded].sort()};
}
