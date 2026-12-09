/** Shared captured query inputs for completed-history readers. No filesystem or Gateway dependency. */
import {types} from "node:util";
import {EngineError} from "./errors.ts";
/** Closed own numeric list captured before row projection. Limit counts DISTINCT positions, not occurrences.
 * Retain every requested occurrence and its order for the genuine private consumer's exact echo contract.
 * Caller input/output widths still scale with occurrences; this is not a new total memory bound.
 */
export function capturePositions(input:unknown):readonly number[]{
  if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype)throw new EngineError('INVALID_INPUT');
  const length=Object.getOwnPropertyDescriptor(input,'length');
  if(length===undefined||!Object.hasOwn(length,'value')||!Number.isSafeInteger(length.value)||length.value<0||Reflect.ownKeys(input).length!==length.value+1)throw new EngineError('INVALID_INPUT');
  const captured:number[]=new Array(length.value),distinct=new Set<number>();
  for(let at=0;at<length.value;at++){
    const descriptor=Object.getOwnPropertyDescriptor(input,String(at));
    if(descriptor===undefined||!Object.hasOwn(descriptor,'value')||descriptor.enumerable!==true)throw new EngineError('INVALID_INPUT');
    const position:unknown=descriptor.value;
    if(typeof position!=='number'||!Number.isSafeInteger(position)||position<0||Object.is(position,-0))throw new EngineError('INVALID_INPUT','positions takes unsigned safe positions');
    distinct.add(position);if(distinct.size>4096)throw new EngineError('INVALID_INPUT','positions takes at most 4096 distinct unsigned safe positions');
    Object.defineProperty(captured,String(at),{value:position,writable:true,enumerable:true,configurable:true});
  }
  return Object.freeze(captured);
}

/** Explicit opt-in page proposal v2: 0..64 TOTAL indexed occurrences.
 * Only own length and numeric data slots are input; non-index own extras/symbols are ignored unread.
 * Never enumerate caller keys. Reuse strict scalar capture on a fresh <=64-slot array.
 * Original positions() and its exact closed-array/distinct-value contract remain unchanged.
 */
export function capturePositionPage(input:unknown):readonly number[]{
  if(types.isProxy(input)||!Array.isArray(input)||Object.getPrototypeOf(input)!==Array.prototype)throw new EngineError('INVALID_INPUT','positionsPage takes an own dense list of at most 64 occurrences');
  const length=Object.getOwnPropertyDescriptor(input,'length');
  if(length===undefined||!Object.hasOwn(length,'value')||!Number.isSafeInteger(length.value)||length.value<0||length.value>64)throw new EngineError('INVALID_INPUT','positionsPage takes at most 64 total occurrences');
  const indexed:number[]=[];
  for(let at=0;at<length.value;at++){
    const descriptor=Object.getOwnPropertyDescriptor(input,String(at));
    if(descriptor===undefined||!Object.hasOwn(descriptor,'value')||descriptor.enumerable!==true)throw new EngineError('INVALID_INPUT','positionsPage takes own enumerable numeric data slots');
    Object.defineProperty(indexed,String(at),{value:descriptor.value,enumerable:true});
  }
  return capturePositions(indexed);
}

