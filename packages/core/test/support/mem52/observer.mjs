// The live owners yield views. No provider version, ledger cache, peak or used-row count
// enters the independent sum. Only a numeric ID escapes each synchronous walk.
import {LEDGER} from '../seams-live.mjs';

export const lines = ['tables', 'bodiesInMemory', 'buffers', 'staging', 'commandTables', 'unclassified'];
const zeros = () => Object.fromEntries(lines.map(k => [k, 0]));
const magnitude = values => Object.values(values).reduce((a,b) => a+b, 0);
const maxInto = (a,b) => { for (const k of lines) a[k] = Math.max(a[k], b[k]); };
export const paged = Object.freeze({bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1});
export const MiB = 2 ** 20;

export function caps(command, c) {
  const tables = 108*c.events + 32*c.migratedPrefixEvents + 32*c.stateRecords +
    144*(c.stateRecords-c.events) + 32*c.indexEntries + 88*c.plannedPositions + 4*MiB;
  return {tables, bodiesInMemory:64*MiB, buffers:30*MiB, staging:3*c.largestBody,
    commandTables:command==='snapshot'?96*c.admissions:command==='inspect'?2*MiB:0, unclassified:0};
}

function eventCounts(rt, position) {
  const compact = rt.store.metrics(), frame = rt.frame.counts(), events = rt.eventPayloads.metrics();
  return {events:position+1, stateRecords:compact.stateRecords, admissions:rt.state.intentAdmissions.size,
    migratedPrefixEvents:rt.shadowHashBacking?.length??0, indexEntries:rt.secondaryAllocationInventory().totals.entries,
    plannedPositions:rt.rootMemo.plannedPositions, largestBody:Math.max(compact.largestBody,rt.eventRecords.largestCanonicalBodyBytes),
    eventCacheLineBytes:events.cachedLineBytes+(events.recordMemoBytes??0), cachedEvents:events.cachedEvents,
    hydratedBodyBytes:frame.hydratedBodyBytes, eventPinnedBodyBytesPeak:frame.eventPinnedBodyBytesPeak,
    retainedUniqueBodyBytes:frame.retainedUniqueBodyBytes, entityBudget:frame.cacheBodyBudgetBytes};
}

export function compareLines(expected, actual) {
  return lines.filter(k => expected[k]!==actual[k]);
}

export function installObserver({emit=()=>{}, dense=true, command='pass', budgets=paged, reserve=()=>[]}={}) {
  const owners=new WeakMap(), ids=new WeakMap();
  let nextId=0, active;
  const old=new Map(), violations=new Map();
  const failure=(what,detail)=>{
    const entry=violations.get(what);
    if(entry)entry.count++;
    else violations.set(what,{count:1,first:detail});
  };
  function install(key, value) {
    const prior=Object.getOwnPropertyDescriptor(LEDGER,key);
    if(prior)throw Error('observer seam already in use: '+key);
    old.set(key,prior);LEDGER[key]=value;
  }
  function walk(read, detail) {
    const unique=new Map(), text=zeros(), bytes=zeros(), stores=[];
    function add(name,line,views,scratch){
      for(const v of views){
        const b=v.buffer;
        let e=unique.get(b);
        if(!e){e={line,source:String(name),scratch};unique.set(b,e);}
        else if(e.scratch===scratch && e.line!==line && line!=='unclassified'){
          if(e.line==='unclassified' && !e.ambiguous)e.line=line;
          else {e.line='unclassified';e.ambiguous=true;}
        }
      }
    }
    read({provider:(name,line,views)=>add(name,line,views,false),
      scope(line,views,units){add('scratch',line,views,true);text[line]+=2*units;},
      text(line,bound){text[line]+=bound;}});
    add('command read reserve','buffers',reserve(),false);
    for(const [b,e] of unique){
      bytes[e.line]+=b.byteLength;
      if(detail){
        if(!ids.has(b))ids.set(b,++nextId);
        stores.push([ids.get(b),e.line,b.byteLength,e.source]);
      }
    }
    const charged={...bytes};
    for(const k of lines)charged[k]+=text[k];
    return {bytes,text,charged,...(detail?{stores}:{})};
  }
  if(budgets)install('budgets',budgets);
  install('buffers',(owner,read)=>{
    const s={owner,read,openingArrayBuffers:process.memoryUsage().arrayBuffers,interval:zeros(),
      peaks:zeros(),samples:0,commits:0};
    owners.set(owner,s);
    if(!dense)return;
    return (reported,withText)=>{
      const value=walk(read,false);
      for(const k of compareLines(value.bytes,reported))failure('buffer-sum/'+k,{commit:s.commits,actual:value.bytes[k],reported:reported[k]});
      for(const k of compareLines(value.charged,withText))failure('text-and-buffers/'+k,{commit:s.commits,actual:value.charged[k],reported:withText[k]});
      maxInto(s.interval,value.charged);maxInto(s.peaks,value.charged);s.samples++;
    };
  });
  function boundary(owner,phase,counts,{gc=false,detail=true}={}){
    const s=owners.get(owner);
    if(!s)throw Error('owner not observed at construction');
    owner.sample();
    // No references to enumerated buffers or temporary Maps survive into forced GC.
    const v=walk(s.read,detail&&!gc);
    // M42 subtracts the ledger's five *current* lines. Retain both totals when a
    // separately held command buffer exposes a coverage gap.
    let ledgerLiveClassD;
    if(gc){
      const reported=owner.classifiedAllocationSamples().bufferAndTextBounds;
      if(reported.unclassified!==0)throw Error('unclassified bytes at GC boundary');
      ledgerLiveClassD=lines.filter(k=>k!=='unclassified').reduce((n,k)=>n+reported[k],0);
      if(typeof global.gc!=='function')throw Error('start Node with --expose-gc');
      global.gc();global.gc();
    }
    const {heapUsed,external,arrayBuffers}=process.memoryUsage();
    const delta=arrayBuffers-s.openingArrayBuffers, live=magnitude(v.charged);
    const row={phase,counts,...v,interval:{...s.interval},peaks:{...s.peaks},samples:s.samples,
      openingArrayBuffers:s.openingArrayBuffers,arrayBuffers,delta,liveClassD:live,
      ...(gc?{gc:true,heapUsed,external,ledgerLiveClassD,remainder:heapUsed+external-ledgerLiveClassD}:{})};
    if(dense){
      const limits=caps(command,counts);row.caps=limits;
      for(const k of lines)if(row.interval[k]>limits[k])failure('cap/'+k,{phase,events:counts.events,value:row.interval[k],cap:limits[k]});
      if(delta>live+8*MiB)failure('arrayBuffers',{phase,events:counts.events,delta,live,cap:live+8*MiB});
    }
    emit(row,owner);
    s.interval={...v.charged};
    return row;
  }
  if(dense)install('commit',(owner,rt,position)=>{
    active=owner;
    const counts=eventCounts(rt,position);
    const row=boundary(owner,'commit',counts);
    const s=owners.get(owner);
    if(position!==s.commits)throw Error('nonconsecutive observed commit '+position);
    s.commits++;
    if(row.charged.staging!==0)failure('commit/staging',{position,bytes:row.charged.staging});
    if(counts.cachedEvents>(budgets?.eventCacheEntries??1024)||counts.eventCacheLineBytes>8*MiB ||
      counts.retainedUniqueBodyBytes>counts.entityBudget+counts.eventPinnedBodyBytesPeak ||
      counts.hydratedBodyBytes>counts.entityBudget+counts.eventPinnedBodyBytesPeak)failure('commit/cache',{position,counts});
  });
  // The gateway completes its lists after acquisition and before source release.
  if(!dense)install('commit',(owner)=>{active=owner;});
  return {boundary, currentOwner:()=>active, failures:()=>Object.fromEntries(violations),
    commits:owner=>owners.get(owner)?.commits, finish(owner,counts,opts){return boundary(owner,'pass-complete',counts,opts);},
    clear(){for(const key of old.keys())delete LEDGER[key];active=undefined;}};
}
