// Test support (3A fix M12): the aa004ae PendingLogicalRows class of packages/core/src/entity-runtime.ts (lines 98-112 at
// aa004ae), unchanged, over the vendored aa004ae SourceIntentIndex: the oracle of the pending-map model test.
import {SourceIntentIndex} from './source-intent-index.ts';
import type {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
const require = (ok: unknown, code: string): void => { if (!ok) throw new Error(code); };
type PendingLogicalRow={name:string;key:string;present:boolean;wasPresent:boolean;sequence:number};
/** Event delta packets retain insertion order on disk; only the current decoded row is live. */
export class PendingLogicalRows {
 readonly backing:SourceIntentIndex;
 constructor(temp:string,ledger:OwnerMemoryLedger){this.backing=new SourceIntentIndex(temp,ledger,()=>{},()=>{},()=>ledger.refuse());}
 get size(){return this.backing.size;}
 has(key:string){return this.backing.has(key);}
 get(key:string):PendingLogicalRow|undefined{const raw=this.backing.get(key);return raw===undefined?undefined:this.decode(raw);}
 private decode(raw:string):PendingLogicalRow{const row=JSON.parse(raw) as PendingLogicalRow;require(row!==null&&typeof row==='object'&&typeof row.name==='string'&&typeof row.key==='string'&&typeof row.present==='boolean'&&typeof row.wasPresent==='boolean'&&Number.isSafeInteger(row.sequence)&&row.sequence>=-1,'LOGICAL_DELTA_PACKET');return row;}
 set(key:string,row:PendingLogicalRow){this.backing.set(key,JSON.stringify(row));return this;}
 delete(key:string){return this.backing.delete(key);}
 clear(){this.backing.clear();}
 *values():IterableIterator<PendingLogicalRow>{for(const [,raw]of this.backing)yield this.decode(raw);}
 close(){this.backing.close();}
}
