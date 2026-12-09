/** Synchronous batch-only draft over a stable ledger. No State/Facts/authentication admission. */
import {MapOverlay} from "./fork-shadow.ts";
import type {CapacityLedger} from "./capacity.ts";
/** Copies one source-fixed lifecycle Set only on its first observation; scalar/immutable quota values stay shared.
 * Base must remain stable for this synchronous trial. No maps, key lists or unobserved Set populations are cloned.
 */
export function forkCapacityLedger(base:CapacityLedger):CapacityLedger {
 return {
  capacityIntents:new MapOverlay(base.capacityIntents,types=>new Set(types)),
  capacityDuties:new MapOverlay(base.capacityDuties),capacityObligations:new MapOverlay(base.capacityObligations),
  capacityDutyQuota:new MapOverlay(base.capacityDutyQuota),lifecycleReserved:base.lifecycleReserved,dutyReserved:base.dutyReserved,
 };
}
