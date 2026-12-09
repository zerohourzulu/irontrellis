// MEM-01 T-LED-00d support (Builder, 18 Nov 2026): a process-wide C11 guard. While any versioned reader or enumerator of
// any OwnerMemoryLedger runs, a call of any OwnerMemoryLedger method is recorded as a violation and not forwarded (so a
// violating provider cannot recurse). installC11Guard() patches OwnerMemoryLedger.prototype once per process.
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {backingEpoch,backingEpochGeneration} from '../../src/backing-version.ts';
export const C11={inside:0,entered:0,violations:[]};
let installed=false;
export function installC11Guard(){
  if(installed)return C11;installed=true;const P=OwnerMemoryLedger.prototype;
  const wrapEnumerator=provider=>()=>{C11.inside++;C11.entered++;let it;try{it=provider()[Symbol.iterator]();}finally{C11.inside--;}
    return {[Symbol.iterator](){return this;},next(){C11.inside++;try{return it.next();}finally{C11.inside--;}},return(v){C11.inside++;try{return typeof it.return==='function'?it.return(v):{done:true,value:v};}finally{C11.inside--;}}};};
  // A reader must also leave the process-wide change epoch where it was (3A note 01, question 2).
  const wrapReader=version=>()=>{C11.inside++;C11.entered++;const e=backingEpoch(),g=backingEpochGeneration();try{return version();}finally{C11.inside--;if(backingEpoch()!==e||backingEpochGeneration()!==g)C11.violations.push('epochMovedByReader');}};
  for(const m of Object.getOwnPropertyNames(P)){if(m==='constructor')continue;const d=Object.getOwnPropertyDescriptor(P,m);if(typeof d?.value!=='function')continue;const orig=d.value;
    const wrapped=m==='registerVersioned'
      ?function(name,provider,version,line){if(C11.inside){C11.violations.push(m);return undefined;}return orig.call(this,name,wrapEnumerator(provider),wrapReader(version),line);}
      :function(...a){if(C11.inside){C11.violations.push(m);return undefined;}return orig.apply(this,a);};
    Object.defineProperty(P,m,{...d,value:wrapped});}
  return C11;
}
