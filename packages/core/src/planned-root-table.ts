import type {ContentHash} from './types.ts';
import {dedicatedBuffer} from './staging-buffer.ts';
import {RecordStoreError} from './s1/work-file.ts';
import {BackingVersion} from './backing-version.ts';
const fail=()=>new RecordStoreError('FACTS_UNAVAILABLE');
const valid=(p:number)=>Number.isSafeInteger(p)&&p>=0;
const hash=(h:unknown):h is ContentHash=>typeof h==='string'&&/^0x[0-9a-f]{64}$/.test(h);
const index=(p:PropertyKey)=>typeof p==='string'&&/^(?:0|[1-9][0-9]*)$/.test(p)&&Number(p)<0xffffffff?Number(p):undefined;
/** Sorted 72-byte position/root/projection rows and one validity byte per planned position.
 * Binary search uses the position already in the row; no second lookup table.
 * Two fixed 32-byte head slots are independent of history length. */
export class PlannedRootTable {
readonly writable: ()=>void;
readonly head: ()=>number;

  readonly values:ContentHash[];
  #rows:Buffer;#flags:Buffer;#heads=dedicatedBuffer(64);#count=0;#rootHead=-1;#closed=false;
  readonly #buffersVersion=new BackingVersion();
  /** Exact change counter: the three buffers are fixed at construction and dropped only by close (stage 1). */
  get memoryBackingVersion():number{return this.#buffersVersion.value;}
  readonly plannedPositions:number;
  
 
 
constructor(positions:Float64Array,count:number, writable:()=>void, head:()=>number){this.writable=writable;this.head=head;
    if(!Number.isSafeInteger(count)||count<0||count>positions.length)throw fail();
    this.plannedPositions=count;this.#rows=dedicatedBuffer(count*72);this.#flags=dedicatedBuffer(count);
    for(let i=0;i<count;i++){const p=positions[i]!;if(!valid(p)||(i>0&&p<=positions[i-1]!))throw fail();this.#rows.writeDoubleLE(p,i*72);}
    const owner=this,target:ContentHash[]=[];
    this.values=new Proxy(target,{
      get(t,p,r){if(p==='length')return owner.length;const at=index(p);return at===undefined?Reflect.get(t,p,r):owner.at(at);},
      has(t,p){const at=index(p);return at===undefined?Reflect.has(t,p):at<owner.length;},
      set(_t,p,v){const at=index(p);if(at===owner.length){owner.append(v);return true;}if(p==='length'&&v===owner.length)return true;throw fail();},
      deleteProperty(){throw fail();},defineProperty(){throw fail();},setPrototypeOf(){throw fail();},preventExtensions(){throw fail();},
      ownKeys(){throw fail();},
      getOwnPropertyDescriptor(t,p){if(p==='length')return{value:owner.length,writable:true,enumerable:false,configurable:false};const at=index(p);if(at!==undefined&&at<owner.length)return{value:owner.at(at),writable:true,enumerable:true,configurable:true};return Reflect.getOwnPropertyDescriptor(t,p);}
    });
  }
  #open(){if(this.#closed)throw new RecordStoreError('FACTS_CLOSED');}
  #find(p:number){let lo=0,hi=this.plannedPositions;while(lo<hi){const mid=Math.floor((lo+hi)/2);if(this.#rows.readDoubleLE(mid*72)<p)lo=mid+1;else hi=mid;}return lo<this.plannedPositions&&this.#rows.readDoubleLE(lo*72)===p?lo:-1;}
  hasPlan(p:number){this.#open();return valid(p)&&this.#find(p)>=0;}
  get length(){this.#open();return this.#count;}
  get(p:number):ContentHash|undefined{
    this.#open();if(!valid(p))return undefined;const row=this.#find(p);
    if(row>=0&&(this.#flags[row]!&1)!==0)return `0x${this.#rows.subarray(row*72+8,row*72+40).toString('hex')}`;
    if(p===this.#rootHead&&p===this.head())return `0x${this.#heads.subarray(0,32).toString('hex')}`;
    return undefined;
  }
  set(p:number,h:ContentHash){this.#open();if(!valid(p)||!hash(h)||p!==this.head())throw fail();
    const row=this.#find(p);if(row>=0){this.#rows.write(h.slice(2),row*72+8,32,'hex');this.#flags[row]=this.#flags[row]!|1;}
    this.#heads.write(h.slice(2),0,32,'hex');this.#rootHead=p;
  }
  append(h:ContentHash){this.writable();this.#open();if(!hash(h)||this.#count>=0xffffffff)throw fail();
    const p=this.#count,row=this.#find(p);if(row>=0){this.#rows.write(h.slice(2),row*72+40,32,'hex');this.#flags[row]=this.#flags[row]!|2;}
    this.#heads.write(h.slice(2),32,32,'hex');this.#count++;
  }
  at(p:number):ContentHash|undefined{
    this.#open();if(!valid(p)||p>=this.#count)return undefined;
    if(p===this.#count-1)return `0x${this.#heads.subarray(32,64).toString('hex')}`;
    const row=this.#find(p);if(row<0||(this.#flags[row]!&2)===0)throw fail();
    return `0x${this.#rows.subarray(row*72+40,row*72+72).toString('hex')}`;
  }
  *privateMemoryBuffers(){if(this.#closed)return;yield this.#rows;yield this.#flags;yield this.#heads;}
  *buffers(){yield* this.privateMemoryBuffers();}
  metrics(){return{plannedPositions:this.plannedPositions,hashes:this.#count,rowAllocatedBytes:this.#rows.length,validityAllocatedBytes:this.#flags.length,headAllocatedBytes:this.#heads.length,allocatedBytes:this.#rows.length+this.#flags.length+this.#heads.length,closed:this.#closed};}
  close(){if(this.#closed)return;this.#closed=true;this.#rows=dedicatedBuffer(0);this.#flags=dedicatedBuffer(0);this.#heads=dedicatedBuffer(0);this.#buffersVersion.bump();}
}
