// Test support (MEM-01 Stage 3A, Coordinator sweep, 18 Nov 2026): records every provider a ledger registers and checks that an
// operation keeps each one's enumeration stable. For every provider with a version: when the version did not move, the
// enumeration (store identities, in order) must be identical; an access-only operation must move no version at all.
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
export function recordingLedgerClass(Base=OwnerMemoryLedger){
  return class Recording extends Base{
    providers=new Map();#depth=0;
    #record(kind,name,provider,version){if(this.#depth===0)this.providers.set(name,{kind,provider,version});}
    registerCounted(name,provider,version,...rest){this.#record('counted',name,provider,version);this.#depth++;try{return super.registerCounted(name,provider,version,...rest);}finally{this.#depth--;}}
    registerVersioned(name,provider,version,...rest){this.#record('versioned',name,provider,version);this.#depth++;try{return super.registerVersioned(name,provider,version,...rest);}finally{this.#depth--;}}
    register(name,provider,...rest){this.#record('plain',name,provider,undefined);this.#depth++;try{return super.register(name,provider,...rest);}finally{this.#depth--;}}
    registerDynamic(name,provider,...rest){this.#record('dynamic',name,provider,undefined);this.#depth++;try{return super.registerDynamic(name,provider,...rest);}finally{this.#depth--;}}
  };
}
/** Enumeration order and version of every recorded provider. */
export function enumerations(providers){const out=new Map();for(const [name,p] of providers)out.set(name,{order:[...p.provider()].map(v=>v.buffer),version:p.version?.()});return out;}
/** Throws (STABLE_ORDER_VIOLATION <provider>: <why>) when an operation reordered a provider without moving its version, or
 * (accessOnly) moved a version at all. Returns the names checked. */
export function checkStable(providers,operation,{accessOnly}){
  const before=enumerations(providers);operation();const after=enumerations(providers);const checked=[];
  for(const [name,b] of before){const a=after.get(name);if(a===undefined||b.version===undefined)continue;checked.push(name);
    if(accessOnly&&a.version!==b.version)throw Error('STABLE_ORDER_VIOLATION '+name+': an access-only operation moved the version');
    if(a.version===b.version&&(a.order.length!==b.order.length||a.order.some((x,i)=>x!==b.order[i])))throw Error('STABLE_ORDER_VIOLATION '+name+': the enumeration changed while the version did not');}
  return checked;
}
