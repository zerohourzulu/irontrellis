/** Source-private selection: consume every value, retain only the first matching immutable receipt.
 * This preserves ordinary first-set selection and later iterator/read refusals without a population array.
 */
import {entityRuntime} from "./entity-runtime.ts";
import type {ReplayState,ReceiptCommitmentRecord} from "./types.ts";
export function firstReceiptForIntent(state:Pick<ReplayState,"receiptCommitments">,intentId:string):ReceiptCommitmentRecord|undefined{
  const select=()=>{let first:ReceiptCommitmentRecord|undefined;for(const receipt of state.receiptCommitments.values())if(first===undefined&&receipt.intentId===intentId)first=receipt;return first;};
  const owner=entityRuntime(state);return owner!==undefined&&!owner.eventOpen?owner.read(select):select();
}

/** Exact full count plus first record for obligation creation; no matching-record array. */
export function receiptCountAndFirstForIntent(state:Pick<ReplayState,"receiptCommitments">,intentId:string):Readonly<{count:number;first:ReceiptCommitmentRecord|undefined}>{
 const select=()=>{let count=0,first:ReceiptCommitmentRecord|undefined;for(const receipt of state.receiptCommitments.values())if(receipt.intentId===intentId){count++;if(first===undefined)first=receipt;}return Object.freeze({count,first});};
 const owner=entityRuntime(state);return owner!==undefined&&!owner.eventOpen?owner.read(select):select();
}
