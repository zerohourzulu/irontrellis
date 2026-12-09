import {EngineError} from './errors.ts';
/** Private implementation port, not ReplayState/Facts authentication or a public setter.
 * Backing is bound to canonical authenticated budgetUsage rows and a complete ordered
 * period selector. Historical range rows are transient, not logical-map get/pins.
 */
import type { BudgetUsageRecord } from "./budgets.ts";
type Rec=Readonly<Record<string,unknown>>;
export type BudgetPeriodRow=Readonly<{key:string;record:BudgetUsageRecord}>;
export interface BudgetPeriodBacking {
  readonly size:number;
  /** Actual live selector entries: exactly one per canonical budgetUsage row. */
  readonly selectorEntryCount:number;
  has(key:string):boolean;
  get(key:string):BudgetUsageRecord|undefined;
  /** Complete ascending unique periods in [from,to) for this exact budgetId.
   * Close/release each transient row on next/return/throw. Do not retain the population.
   */
  range(budgetId:string,from:number,to:number):Iterable<BudgetPeriodRow>;
  /** Optional writer stages canonical row + selector + own counters atomically. */
  set?(key:string,record:BudgetUsageRecord):void;
  delete?(key:string):boolean;
  clear?():void;
}
const fail=():never=>{throw new Error("BUDGET_PERIOD_BACKING_INVALID");};
const u53=(n:unknown):n is number=>typeof n==="number"&&Number.isSafeInteger(n)&&n>=0;
function checked(key:string,value:Rec):BudgetUsageRecord {
  if(typeof value!=="object"||value===null||typeof value.budgetId!=="string"||!u53(value.periodIndex)||key!==`${value.budgetId}/${value.periodIndex}`||typeof value.amount!=="string"||!/^(0|[1-9][0-9]*)$/.test(value.amount)||!u53(value.count))fail();
  return value as BudgetUsageRecord;
}
class PeriodRangeUsageView implements Map<string,Rec> {
  readonly [Symbol.toStringTag]="Map";
  readonly #backing:BudgetPeriodBacking;
  constructor(backing:BudgetPeriodBacking){this.#backing=backing;this.#count();}
  static is(value:unknown):value is PeriodRangeUsageView{return typeof value==="object"&&value!==null&&#backing in value;}
  #count():number{const b=this.#backing;if(!u53(b.size)||!u53(b.selectorEntryCount)||b.size!==b.selectorEntryCount)fail();return b.size;}
  get size():number{return this.#count();}
  get selectorEntryCount():number{return this.#count();}
  has(key:string):boolean{return this.#backing.has(key);}
  get(key:string):BudgetUsageRecord|undefined{const r=this.#backing.get(key);return r===undefined?undefined:checked(key,r);}
  set(key:string,value:Rec):this{const r=checked(key,value);if(this.#backing.set===undefined)throw new Error("BUDGET_USAGE_WRITE_UNSUPPORTED");this.#backing.set(key,r);this.#count();return this;}
  delete(key:string):boolean{if(this.#backing.delete===undefined)throw new Error("BUDGET_USAGE_WRITE_UNSUPPORTED");const deleted=this.#backing.delete(key);this.#count();return deleted;}
  clear():void{if(this.#backing.clear===undefined)throw new Error("BUDGET_USAGE_WRITE_UNSUPPORTED");this.#backing.clear();this.#count();}
  *range(budgetId:string,from:number,to:number):IterableIterator<BudgetUsageRecord>{
    if(typeof budgetId!=="string"||!u53(from)||!u53(to)||to<from)fail();
    if(from===to)return;
    let previous:number|undefined;
    for(const row of this.#backing.range(budgetId,from,to)){
      if(typeof row!=="object"||row===null||typeof row.key!=="string")fail();
      const record=checked(row.key,row.record),p=record.periodIndex;
      if(record.budgetId!==budgetId||p<from||p>=to||(previous!==undefined&&p<=previous))fail();
      previous=p;yield record;
    }
  }
  keys():MapIterator<string>{throw new EngineError("READ_UNAVAILABLE","logical field does not support iteration",{reason:"PROJECTION_UNSUPPORTED",field:"budgetUsage"});}
  values():MapIterator<Rec>{throw new EngineError("READ_UNAVAILABLE","logical field does not support iteration",{reason:"PROJECTION_UNSUPPORTED",field:"budgetUsage"});}
  entries():MapIterator<[string,Rec]>{throw new EngineError("READ_UNAVAILABLE","logical field does not support iteration",{reason:"PROJECTION_UNSUPPORTED",field:"budgetUsage"});}
  [Symbol.iterator]():MapIterator<[string,Rec]>{return this.entries();}
  forEach(_callback:(value:Rec,key:string,map:Map<string,Rec>)=>void,_thisArg?:unknown):void{throw new EngineError("READ_UNAVAILABLE","logical field does not support iteration",{reason:"PROJECTION_UNSUPPORTED",field:"budgetUsage"});}
}
/** Factory is private-Core plumbing; brand establishes implementation route only. */
export const createBudgetUsageRangeView=(backing:BudgetPeriodBacking):Map<string,Rec>=>new PeriodRangeUsageView(backing);
export const budgetPeriodRangeRows=(usage:unknown,budgetId:string,from:number,to:number):Iterable<BudgetUsageRecord>|undefined=>
  PeriodRangeUsageView.is(usage)?usage.range(budgetId,from,to):undefined;
export const budgetPeriodSelectorEntries=(usage:unknown):number|undefined=>PeriodRangeUsageView.is(usage)?usage.selectorEntryCount:undefined;
