/** Shared source-fixed capacity fields; not admission or a new policy. */
import type {EventType} from "./types.ts";
export const CAPACITY_LIFECYCLE_TYPES:readonly EventType[]=Object.freeze([
 "TRANSACTION_INTENT_ADMITTED","TRANSACTION_INTENT_CONSUMED","TRANSACTION_OUTCOME_RECORDED","RECEIPT_RECORDED",
 "OUTCOME_OBSERVATION_RECORDED","ATTEMPT_DUTY_CREATED","ATTEMPT_DUTY_ASSIGNED","ATTEMPT_DUTY_REVIEW_CLOSED",
 "OBLIGATION_CREATED","OBLIGATION_PERFORMANCE_ASSIGNED","OBLIGATION_STATUS_RECORDED",
]);
export function capacityQuotaValues(dispositions:number,contests:number){return Object.freeze({dispositions:Math.min(dispositions,4),contests:Math.min(contests,2)});}
