/** Fixed-capacity census lookup. 66 bytes per admission plus <16 bytes of
 * lookup capacity per admission: strictly below SPEC's 96*A table allowance. */
import {dedicatedArray,dedicatedBuffer} from '@ramex-labs/irontrellis/internal-memory/gateway';
const HEX=/^[0-9a-f]{64}$/;
const ROW=66;
export class CensusAdmissions {
 readonly #rows:Buffer;readonly #slots:Uint32Array;readonly #positions:Float64Array|undefined;#count=0;
 readonly capacity:number;
 constructor(capacity:number,trackPositions=false){
  this.capacity=capacity;
  if(!Number.isSafeInteger(capacity)||capacity<0||capacity>1048576)throw Error('CENSUS_ADMISSION_CAPACITY');
  let slots=capacity===0?0:2;while(slots<2*capacity)slots*=2;
  this.#positions=trackPositions?dedicatedArray(Float64Array,capacity).fill(-1):undefined;
  this.#rows=dedicatedBuffer(capacity*ROW);this.#slots=dedicatedArray(Uint32Array,slots);
 }
 get allocatedBytes(){return this.#rows.byteLength+this.#slots.byteLength+(this.#positions?.byteLength??0);}
 memoryBuffers(){return [this.#rows,this.#slots,...(this.#positions?[this.#positions]:[])];}
 setAtAdmission(stem:string,terms:string|undefined,position:number):void{
  if(!this.#positions||!Number.isSafeInteger(position)||position<0)throw Error('CENSUS_ADMISSION_POSITION');
  const existing=this.#row(stem);if(existing>=0&&this.#positions[existing/ROW]!>=position)return;
  this.set(stem,terms);this.#positions[this.#row(stem)/ROW]=position;
 }
 get size(){return this.#count;}
 #position(stem:string):number{
  if(!HEX.test(stem)||this.#slots.length===0)return -1;
  let hash=2166136261;for(let i=0;i<64;i++)hash=Math.imul(hash^stem.charCodeAt(i),16777619);
  let slot=(hash>>>0)&(this.#slots.length-1);
  for(let i=0;i<this.#slots.length;i++,slot=(slot+1)&(this.#slots.length-1)){
   const value=this.#slots[slot]!;if(value===0)return slot;
   const offset=(value-1)*ROW;if(this.#rows.toString('hex',offset,offset+32)===stem)return slot;
  }
  throw Error('CENSUS_ADMISSION_LOOKUP');
 }
 set(stem:string,terms:string|undefined):void{
  if(!HEX.test(stem)||(terms!==undefined&&!HEX.test(terms)))throw Error('CENSUS_ADMISSION_KEY');
  const slot=this.#position(stem);if(slot<0)throw Error('CENSUS_ADMISSION_CAPACITY');
  let encoded=this.#slots[slot]!;
  if(encoded===0){if(this.#count>=this.capacity)throw Error('CENSUS_ADMISSION_CAPACITY');encoded=++this.#count;this.#slots[slot]=encoded;this.#rows.write(stem,(encoded-1)*ROW,32,'hex');}
  const at=(encoded-1)*ROW;this.#rows[at+64]=terms===undefined?0:1;
  if(terms!==undefined)this.#rows.write(terms,at+32,32,'hex');else this.#rows.fill(0,at+32,at+64);
 }
 #row(stem:string):number{const slot=this.#position(stem);return slot<0||this.#slots[slot]===0?-1:(this.#slots[slot]!-1)*ROW;}
 has(stem:string):boolean{return this.#row(stem)>=0;}
 get(stem:string):string|undefined{const at=this.#row(stem);return at<0||this.#rows[at+64]===0?undefined:'request-'+this.#rows.toString('hex',at+32,at+64)+'.json';}
 familyCount(stem:string):number{const at=this.#row(stem);if(at<0)throw Error('CENSUS_ADMISSION_MISSING');return this.#rows[at+65]!;}
 setFamilyCount(stem:string,count:number):void{const at=this.#row(stem);if(at<0||!Number.isInteger(count)||count<0||count>6)throw Error('CENSUS_FAMILY_COUNT');this.#rows[at+65]=count;}
}
