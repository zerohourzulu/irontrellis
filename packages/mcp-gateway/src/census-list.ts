/** The snapshot census's lists of a record directory's entries, packed in owned chunks in insertion order (the plan opens
 * and the copy streams them one decoded entry at a time). A file of the admitted-call family or a barrier record, and a
 * barrier folder, are a tag and the call's 32-byte stem (with the request file's 32-byte terms, or the record's number); any
 * other path is a tag, its kind, a checked length and its UTF-8 bytes, or its UTF-16 code units when UTF-8 would not give
 * back the same string. The first chunk is 1 KiB, the next ones 4 KiB (an entry never spans chunks; a larger entry gets a
 * chunk of its own size), so a list wastes at most one chunk's tail and a few bytes per chunk. The directory list keeps each
 * entry's length after it, so it can also be read backwards. */
import {dedicatedBuffer} from '@ramex-labs/irontrellis/internal-memory/gateway';

const HEX=/^[0-9a-f]{64}$/;
const RESTS=['attempt.json','report.json','stopping.json','recovery-permit.json','recovery-used.json'] as const;
const KINDS=['family','barrier','orphan'] as const;
export type CensusKind=typeof KINDS[number];
const FIRST_CHUNK=1024,CHUNK=4096;
// tags: 1-5 a family file by its fixed rest; 6 the request file (stem, terms); 7 a barrier record (stem, u32 number), 12 one
// whose number fits 16 bits (stem, u16 number);
// 8 a barrier folder (stem); 9 the folder "barriers"; 10 raw UTF-8 (kind, u16 length, bytes); 11 raw UTF-16 (kind, u16 units).
const FAMILY=/^([0-9a-f]{64})\.(.+)$/,REQUEST=/^request-([0-9a-f]{64})\.json$/,BARRIER=/^barriers\/([0-9a-f]{64})\/barrier-(0|[1-9][0-9]*)\.json$/,FOLDER=/^barriers\/([0-9a-f]{64})$/;

class PackedEntries {
 readonly #chunks:Buffer[]=[];#used=0;#count=0;readonly #trailer:boolean;
 constructor(trailer:boolean){this.#trailer=trailer;}
 get length(){return this.#count;}
 /** Bytes of the chunks held (their full capacities). */
 get allocatedBytes(){let n=0;for(const c of this.#chunks)n+=c.length;return n;}
 get chunks(){return this.#chunks.length;}
 /** Room for an entry of size bytes (and its trailer); the returned view is written by the caller. */
 protected reserve(size:number):[Buffer,number]{
  const total=size+(this.#trailer?2:0);if(total>0xffff)throw Error('CENSUS_ENTRY_TOO_LARGE');
  let chunk=this.#chunks.at(-1);
  if(chunk===undefined||this.#used+total>chunk.length){
   const next=Math.max(total,chunk===undefined?FIRST_CHUNK:CHUNK);
   chunk=dedicatedBuffer(next);this.#chunks.push(chunk);this.#used=0;
  }
  const at=this.#used;this.#used+=total;if(this.#trailer)chunk.writeUInt16LE(size,at+size);this.#count++;return [chunk,at];
 }
 /** Each entry as [chunk, offset], in order. */
 protected *entries():Generator<[Buffer,number]>{
  for(let c=0;c<this.#chunks.length;c++){const chunk=this.#chunks[c]!,end=c===this.#chunks.length-1?this.#used:chunk.length;
   for(let at=0;at<end;){if(chunk[at]===0)break;const size=PackedEntries.size(chunk,at);yield [chunk,at];at+=size+(this.#trailer?2:0);}}
 }
 /** Each entry backwards (the directory list only). */
 protected *backwards():Generator<[Buffer,number]>{
  if(!this.#trailer)throw Error('CENSUS_LIST_FORWARD_ONLY');
  for(let c=this.#chunks.length-1;c>=0;c--){const chunk=this.#chunks[c]!;let end=c===this.#chunks.length-1?this.#used:PackedEntries.#filled(chunk);
   while(end>0){const size=chunk.readUInt16LE(end-2),at=end-2-size;yield [chunk,at];end=at;}}
 }
 static #filled(chunk:Buffer):number{let at=0;while(at<chunk.length&&chunk[at]!==0){at+=PackedEntries.size(chunk,at)+2;}return at;}
 static size(chunk:Buffer,at:number):number{
  const tag=chunk[at]!;
  if(tag>=1&&tag<=5)return 33;if(tag===6)return 65;if(tag===7)return 37;if(tag===12)return 35;if(tag===8)return 33;if(tag===9)return 1;
  if(tag===10)return 4+chunk.readUInt16LE(at+2);if(tag===11)return 4+2*chunk.readUInt16LE(at+2);
  throw Error('CENSUS_ENTRY_INVALID');
 }
 protected raw(path:string,kind:number):void{
  const bytes=Buffer.from(path,'utf8');
  if(bytes.toString('utf8')===path){if(bytes.length>0xffff)throw Error('CENSUS_ENTRY_TOO_LARGE');const [c,at]=this.reserve(4+bytes.length);c[at]=10;c[at+1]=kind;c.writeUInt16LE(bytes.length,at+2);bytes.copy(c,at+4);return;}
  if(path.length>0x7fff)throw Error('CENSUS_ENTRY_TOO_LARGE');
  const [c,at]=this.reserve(4+2*path.length);c[at]=11;c[at+1]=kind;c.writeUInt16LE(path.length,at+2);for(let i=0;i<path.length;i++)c.writeUInt16LE(path.charCodeAt(i),at+4+2*i);
 }
 protected static decodeRaw(c:Buffer,at:number):[string,number]{
  const n=c.readUInt16LE(at+2);if(c[at]===10)return [c.toString('utf8',at+4,at+4+n),c[at+1]!];
  let s='';for(let i=0;i<n;i++)s+=String.fromCharCode(c.readUInt16LE(at+4+2*i));return [s,c[at+1]!];
 }
}
/** The census's files: {path, kind} in insertion order. */
export class CensusFileList extends PackedEntries {
 constructor(){super(false);}
 push(path:string,kind:CensusKind):void{
  const k=KINDS.indexOf(kind);if(k<0)throw Error('CENSUS_KIND');
  if(kind==='family'){const m=FAMILY.exec(path);if(m!==null){const rest=m[2]!,fixed=(RESTS as readonly string[]).indexOf(rest),request=REQUEST.exec(rest);
   if(fixed>=0){const [c,at]=this.reserve(33);c[at]=1+fixed;c.write(m[1]!,at+1,32,'hex');return;}
   if(request!==null){const [c,at]=this.reserve(65);c[at]=6;c.write(m[1]!,at+1,32,'hex');c.write(request[1]!,at+33,32,'hex');return;}}}
  if(kind==='barrier'){const m=BARRIER.exec(path),n=m===null?NaN:Number(m[2]);
   if(m!==null&&n<=0xffff){const [c,at]=this.reserve(35);c[at]=12;c.write(m[1]!,at+1,32,'hex');c.writeUInt16LE(n,at+33);return;}
   if(m!==null&&n<=0xffffffff){const [c,at]=this.reserve(37);c[at]=7;c.write(m[1]!,at+1,32,'hex');c.writeUInt32LE(n,at+33);return;}}
  this.raw(path,k);
 }
 static #decode(c:Buffer,at:number):{path:string;kind:CensusKind}{
  const tag=c[at]!;
  if(tag>=1&&tag<=5)return {path:c.toString('hex',at+1,at+33)+'.'+RESTS[tag-1],kind:'family'};
  if(tag===6)return {path:c.toString('hex',at+1,at+33)+'.request-'+c.toString('hex',at+33,at+65)+'.json',kind:'family'};
  if(tag===7)return {path:'barriers/'+c.toString('hex',at+1,at+33)+'/barrier-'+c.readUInt32LE(at+33)+'.json',kind:'barrier'};
  if(tag===12)return {path:'barriers/'+c.toString('hex',at+1,at+33)+'/barrier-'+c.readUInt16LE(at+33)+'.json',kind:'barrier'};
  const [path,kind]=PackedEntries.decodeRaw(c,at);const k=KINDS[kind];if(k===undefined)throw Error('CENSUS_ENTRY_INVALID');return {path,kind:k};
 }
 *[Symbol.iterator]():Generator<{path:string;kind:CensusKind}>{for(const [c,at] of this.entries())yield CensusFileList.#decode(c,at);}
}
/** The census's directories, parents before what they hold; readable backwards too. */
export class CensusDirectoryList extends PackedEntries {
 constructor(){super(true);}
 push(path:string):void{
  if(path==='barriers'){const [c,at]=this.reserve(1);c[at]=9;return;}
  const m=FOLDER.exec(path);if(m!==null){const [c,at]=this.reserve(33);c[at]=8;c.write(m[1]!,at+1,32,'hex');return;}
  this.raw(path,3);
 }
 static #decode(c:Buffer,at:number):string{const tag=c[at]!;if(tag===9)return 'barriers';if(tag===8)return 'barriers/'+c.toString('hex',at+1,at+33);return PackedEntries.decodeRaw(c,at)[0];}
 *[Symbol.iterator]():Generator<string>{for(const [c,at] of this.entries())yield CensusDirectoryList.#decode(c,at);}
 *reversed():Generator<string>{for(const [c,at] of this.backwards())yield CensusDirectoryList.#decode(c,at);}
}
