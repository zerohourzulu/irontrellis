/** Isolated edition02: ordinary per-entity halves of 44bad state-rebuild.ts.
 * Records/events and related role/termination/cursor/generation inputs are authenticated
 * upstream. Results contain individual nested/index contributions, never whole populations.
 */
import { parseAmountString } from "./canonical.ts";
import { controlEffect, sessionCredential } from "./events.ts";
import { EngineError } from "./errors.ts";
import { reconciliationCursorKey } from "./state-records.ts";
import { relayStorageRecovered, type MutableReplayState } from "./state.ts";
import type { AuthorityGrant, AuthorityRecord, ContentHash, RoleRecord, RoleTenureRecord, RelayStateRecord } from "./types.ts";
import type { EntityRecord as Rec, IntentContext, PositionedEntry } from "./entity-hydration.ts";
type S = MutableReplayState;
type Value<M> = M extends ReadonlyMap<string, infer V> ? V : never;
export type EntityContext = IntentContext & Readonly<{
  timestampAt(position: number): number;
  formatAt(position: number): Parameters<typeof sessionCredential>[1];
}>;
const invalid = (reason: string): EngineError => new EngineError("INVALID_INPUT", `rebuildReplayState: ${reason}`);
const num = (value: unknown, what: string): number => { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw invalid(`${what} must be a U53`); return value; };
const str = (value: unknown, what: string): string => { if (typeof value !== "string") throw invalid(`${what} must be a string`); return value; };
const entry = <V>(key: string, value: V, position: number): PositionedEntry<V> => Object.freeze({ key, value, position });
const byPosition = <T extends Rec>(entries: Iterable<T>): T[] => [...entries].sort((a,b)=>(a.position as number)-(b.position as number));
export function derivePrincipal(r: Rec): PositionedEntry<Value<S["principals"]>> {
  const position=num(r.position,"principal.position");return entry(r.principalId as string,Object.freeze({id:r.principalId as string,creationEventId:r.eventId as string,creationEventPosition:position}),position);
}
/** Exact small reference halves shared with ordinary rebuild; no logical membership inference. */
export const deriveAgentReferences=(r:Rec):Rec=>Object.freeze({eventId:r.eventId,position:r.position,...(r.terminatedEventId===null?{}:{terminatedEventId:r.terminatedEventId,terminatedPosition:r.terminatedPosition})});
export const deriveRoleReferences=(r:Rec):Rec=>Object.freeze({eventId:r.eventId,position:r.position});
export const deriveTenureReferences=(t:Rec,position=num(t.position,"tenure.position")):Rec=>Object.freeze({eventId:t.eventId,position,...(t.endedEventId===null?{}:{endedEventId:t.endedEventId,endedPosition:t.endedPosition})});
export function deriveAgent(r: Rec) {
  const id=r.agentId as string;
  return Object.freeze({entry:entry(id,Object.freeze({id,principalId:r.principalId as string,controllerId:r.controllerId as string,currentControlEpoch:num(r.controlEpoch,"agent.controlEpoch"),terminated:r.status==="TERMINATED"}),r.position as number),
    refs:deriveAgentReferences(r)});
}
/** maxTenureNumber comes from this role's authenticated related-tenure index, not a global cold sort. */
export function deriveRole(r: Rec,maxTenureNumber: number) {
  const id=r.roleId as string;
  return Object.freeze({entry:entry(id,Object.freeze({id,principalId:r.principalId as string,...(r.currentTenureId===null?{}:{currentTenureId:r.currentTenureId as string}),latestTenureNumber:maxTenureNumber}),r.position as number),refs:deriveRoleReferences(r)});
}
export function deriveSuccession(r: Rec) {
  const rule=r.rule as Rec&{ruleId:string;successorAgentId:string};
  return Object.freeze({entry:entry(rule.ruleId,Object.freeze({data:rule as never}),r.position as number),refs:Object.freeze({eventId:r.eventId,position:r.position}),reserved:Object.freeze({agentId:rule.successorAgentId,ruleId:rule.ruleId})});
}
export function deriveTenure(t: Rec, role: RoleRecord|undefined, agentRefs: Rec|undefined, context: EntityContext) {
  const id=t.roleTenureId as string,roleId=t.roleId as string,agentId=t.agentId as string,position=num(t.position,"tenure.position");
  if(role===undefined)throw invalid(`tenure ${id} names an unknown role`);
  const opening=context.eventAt(position,`tenure ${id}`),successionRuleId=opening.type==="AGENT_APPOINTED"?opening.data.successionRuleId as string|undefined:undefined;
  const closed=t.status==="ENDED";let lock:RoleTenureRecord["successionLock"];
  if(agentRefs?.terminatedPosition!==undefined){const termination=context.eventAt(agentRefs.terminatedPosition as number,`agent ${agentId} termination`).data as {agentId:string;principalId:string;successionRuleId:string;roleId:string;roleTenureId:string};if(termination.roleTenureId===id)lock=Object.freeze({agentId:termination.agentId,principalId:termination.principalId,successionRuleId:termination.successionRuleId,roleId:termination.roleId,roleTenureId:termination.roleTenureId});}
  const value:RoleTenureRecord=Object.freeze({id,roleId,agentId,principalId:role.principalId,tenureNumber:num(t.tenureNumber,"tenure.tenureNumber"),...(successionRuleId===undefined?{}:{successionRuleId}),closed,...(lock===undefined?{}:{successionLock:lock})});
  return Object.freeze({entry:entry(id,value,position),refs:deriveTenureReferences(t,position),...(closed?{}:{current:Object.freeze({agentId,tenureId:id})})});
}
export function deriveSession(r: Rec,context: EntityContext) {
  const id=r.sessionId as string,agentId=r.agentId as string,position=num(r.position,"session.position");
  const credential=sessionCredential(context.eventAt(position,`session ${id}`).data,context.formatAt(position));
  const value=Object.freeze({id,agentId,controllerId:r.controllerId as string,controlEpoch:num(r.controlEpoch,"session.controlEpoch"),credentialKeyId:r.credentialKeyId as string,credentialAddressKey:credential.key,credentialScheme:credential.scheme,admissionEventId:r.eventId as string,admissionEventPosition:position,...(r.expiresAt===null?{}:{expiresAt:num(r.expiresAt,"session.expiresAt")})});
  return Object.freeze({entry:entry(id,value,position),credentialKeyId:r.credentialKeyId as string,agentCredential:Object.freeze({agentId,key:credential.key}),agentSession:Object.freeze({agentId,sessionId:id})});
}
export function deriveAuthority(r: Rec,context: EntityContext): PositionedEntry<AuthorityRecord> {
  const position=num(r.position,"authority.position"),written=context.eventAt(position,"authority").data.grant as AuthorityGrant&{constraints:Rec};
  const constraints:Record<string,unknown>={...written.constraints};for(const key of ["maxAmount","maxCumulativeAmount"] as const)if(typeof constraints[key]==="string")constraints[key]=parseAmountString(constraints[key] as string);
  const grant=Object.freeze({...written,constraints:Object.freeze(constraints)}) as AuthorityGrant;
  return entry(grant.authorityId,Object.freeze({grant,grantEventId:r.eventId as string,grantEventPosition:position,...(r.revoked===true?{revocationEventId:r.revocationEventId as string,revocationEventPosition:num(r.revocationPosition,"authority.revocationPosition"),revokerId:r.revokerId as string}:{})}),position);
}
export function deriveNonce(key:string,r: Rec):PositionedEntry<Value<S["nonceRecords"]>> {
  const position=num(r.position,"nonce.position");return entry(key,Object.freeze({actorId:r.actorId as string,nonce:r.nonce as string,intentId:r.intentId as string,position}),position);
}
export function deriveReceipt(r: Rec,context: Pick<EntityContext,"eventAt"|"headAt">) {
  const position=num(r.position,"receipt.position"),event=context.eventAt(position,"receipt");
  const {recordAuthorization:_signed,...receiptData}=event.data as Rec;
  return Object.freeze({entry:entry(r.receiptContentHash as string,Object.freeze({...receiptData,eventId:event.id,eventPosition:position,head:context.headAt(position)}) as Value<S["receiptCommitments"]>,position),intentId:r.intentId as string});
}
export function deriveObligation(r: Rec,context: Pick<EntityContext,"headAt">) {
  const position=num(r.position,"obligation.position"),record=r.record as Rec&{obligationId:string;sourceIntentId:string};
  return Object.freeze({entry:entry(record.obligationId,Object.freeze({record:record as never,status:r.status as string,performanceAssigneeId:r.performanceAssigneeId as string,creationEventId:r.eventId as string,creationEventPosition:position,creationHead:context.headAt(position)}),position),sourceIntent:Object.freeze({intentId:record.sourceIntentId,obligationId:record.obligationId}),
    ...(r.assignmentEventId!==null||r.statusEventId!==null?{refs:Object.freeze({...(r.assignmentEventId===null?{}:{assignmentEventId:r.assignmentEventId,assignmentPosition:r.assignmentPosition}),...(r.statusEventId===null?{}:{statusEventId:r.statusEventId,statusPosition:r.statusPosition})})}:{})});
}
export function deriveDuty(r: Rec,context: Pick<EntityContext,"eventAt"|"headAt"|"timestampAt">) {
  const position=num(r.position,"duty.position"),record=r.record as Rec&{dutyId:string;sourceIntentId:string};
  const assignments=(r.assignments as readonly Rec[]).map(a=>{const at=num(a.position,"duty.assignments[].position"),event=context.eventAt(at,`assignment of ${record.dutyId}`),d=event.data as {fromAgentId:string;toAgentId:string;actorId:string};return Object.freeze({fromAgentId:d.fromAgentId,toAgentId:d.toAgentId,actorId:d.actorId,eventId:event.id,eventPosition:at,assignedAt:event.timestamp});});
  const primary=entry(record.dutyId,Object.freeze({record:record as never,creationEventId:r.eventId as string,creationEventPosition:position,creationActorId:r.creationActorId as string,currentAssigneeId:r.currentAssigneeId as string,assignments:Object.freeze(assignments)}),position);
  const reviews=r.reviews as readonly Rec[];
  const reviewValue=reviews.length===0?undefined:Object.freeze(reviews.map(v=>{const at=num(v.position,"duty.reviews[].position"),event=context.eventAt(at,`review of ${record.dutyId}`),d=event.data as {actorId:string;observationEventIds:readonly string[];summaryDigest:ContentHash};return Object.freeze({dutyId:record.dutyId,actorId:d.actorId,observationEventIds:d.observationEventIds,summaryDigest:d.summaryDigest,eventId:event.id,eventPosition:at,reviewedAt:event.timestamp});}));
  const policy=r.policy as Rec|null|undefined;let policyValue:Value<S["attemptDutyPolicies"]>|undefined;
  if(policy!==null&&policy!==undefined){const at=num(policy.position,"duty.policy.position"),prior=policy.priorHead as Rec,priorPosition=num(prior?.position,"duty.policy.priorHead.position");if(priorPosition!==at-1)throw invalid(`duty.policy.priorHead of ${record.dutyId} is not the head before the activation`);const event=context.eventAt(at,`activation of ${record.dutyId}`);if(event.type!=="ATTEMPT_DUTY_POLICY_ACTIVATED"||event.id!==policy.eventId)throw invalid(`duty.policy of ${record.dutyId} does not reference its activation event`);
    policyValue=Object.freeze({descriptor:(event.data as Rec).descriptor as never,descriptorHash:str(policy.descriptorHash,"duty.policy.descriptorHash") as ContentHash,activationAuthorityId:str(policy.activationAuthorityId,"duty.policy.activationAuthorityId"),actorId:str(policy.actorId,"duty.policy.actorId"),eventId:event.id,eventPosition:at,activatedAt:num(policy.activatedAt,"duty.policy.activatedAt"),priorHead:Object.freeze({hash:str(prior.hash,"duty.policy.priorHead.hash") as ContentHash,position:priorPosition,canonicalTime:context.timestampAt(priorPosition)}),dispositionCount:num(policy.dispositionCount,"duty.policy.dispositionCount"),contestCount:num(policy.contestCount,"duty.policy.contestCount")});}
  const dispositions=r.dispositions as readonly Rec[]|null|undefined;
  const dispositionValue=dispositions===null||dispositions===undefined||dispositions.length===0?undefined:Object.freeze(byPosition(dispositions).map(d=>Object.freeze({eventId:str(d.eventId,"duty.dispositions[].eventId"),position:num(d.position,"duty.dispositions[].position"),type:str(d.type,"duty.dispositions[].type") as "ATTEMPT_DUTY_DISPOSITION_RECORDED"|"ATTEMPT_DUTY_CONTEST_RECORDED",findingHash:str(d.findingHash,"duty.dispositions[].findingHash") as ContentHash})));
  return Object.freeze({entry:primary,sourceIntent:Object.freeze({intentId:record.sourceIntentId,dutyId:record.dutyId}),...(reviewValue===undefined?{}:{reviews:entry(record.dutyId,reviewValue,num(reviews[0]!.position,"duty.reviews[].position"))}),...(policyValue===undefined?{}:{policy:entry(record.dutyId,policyValue,policyValue.eventPosition)}),...(dispositionValue===undefined?{}:{dispositions:entry(record.dutyId,dispositionValue,dispositionValue[0]!.position)})});
}
export const deriveCounterparty=(r:Rec,firstSetPosition?:number)=>stored(r.counterpartyId as string,r,firstSetPosition);
export const deriveRefusal=(r:Rec)=>Object.freeze({entry:entry(r.refusalId as string,r,r.position as number),latestCandidate:Object.freeze({actorId:r.actorId as string,refusalId:r.refusalId as string})});
export const deriveEffect=(r:Rec)=>Object.freeze({entry:entry(r.effectId as string,r,r.position as number),intentId:r.intentId as string});
export const deriveRateBatch=(r:Rec)=>entry(r.batchId as string,r,r.position as number);
/** One relay and one possible membership; original predicate reused, never a whole-open-set build. */
export function deriveRelay(key:string,r:Rec,consumed:boolean,generation:Rec|undefined) {
  const chain=r as RelayStateRecord;
  const membership=consumed||chain.status==="EXPIRED"||chain.status==="CANCELLED"?undefined:relayStorageRecovered(chain,generation===undefined?undefined:{storageId:generation.storageId as string,retired:generation.retired===true,recoveryHeadPosition:generation.recoveryHeadPosition as number})?"recovered":"open";
  return Object.freeze({entry:entry(key,chain,chain.intentPosition),...(membership===undefined?{}:{membership})});
}
/** Each observation contributes cursor membership in observation order; first occurrence wins. */
export function deriveReconciliationObservation(r:Rec,cursor:Rec|undefined) {
  const source=r.source as Readonly<{streamId:string;eventRef:string;eventDigest:string}>,position=num(r.position,"observation.position");
  const key=reconciliationCursorKey(str(r.reconcilerAgentId,"observation.reconcilerAgentId"),source.streamId);
  if(cursor===undefined)throw invalid(`an observation without its reconciliation-cursor ${key}`);
  return Object.freeze({entry:entry(r.observationId as string,r,position),source,match:r.match as {result?:unknown;position?:unknown},cursor:entry(key,cursor,position)});
}

/** A mutable-record timestamp is not original first-set order. Inject the record-store
 * joined position; absent port remains explicit, never fall back to latest r.position. */
const stored = (key:string,r:Rec,firstSetPosition?:number) => Object.freeze({key,value:r,...(firstSetPosition===undefined?{order:"FIRST_SET_INDEX_REQUIRED" as const}:{order:"FIRST_SET_POSITION" as const,position:num(firstSetPosition,"entity.firstSetPosition")})});
export function deriveAnchor(r:Rec) {
  const head=r.head as {hash:ContentHash;position:number;canonicalTime:number},position=num(r.position,"anchor.position");
  return Object.freeze({position,value:Object.freeze({head:Object.freeze({hash:head.hash,position:head.position,canonicalTime:head.canonicalTime}),anchor:r.anchor as string,eventId:r.eventId as string,eventPosition:position})});
}
export function deriveWitnessBinding(r:Rec,context:EntityContext) {
  const position=num(r.boundAtPosition,"witnessBinding.boundAtPosition"),event=context.eventAt(position,"witness binding");
  const named=(controlEffect(event.data).witnesses as readonly Rec[]).find(w=>w.verifierKey===r.verifierKey);
  if(named===undefined)throw invalid(`witness binding ${r.verifierKey as string} is not in the event at ${position}`);
  const registration=named.registration as (Rec&{index:number})|undefined;
  return Object.freeze({position,value:Object.freeze({url:named.url as string,verifierKey:r.verifierKey as string,...(named.name===undefined?{}:{name:named.name as string}),...(named.allowInsecureHttp===true?{allowInsecureHttp:true as const}:{}),...(registration===undefined?{}:{registration:Object.freeze({receipt:registration as never,index:registration.index})}),eventId:event.id,eventPosition:position})});
}
export function deriveWitnessPolicy(r:Rec|undefined) {
  if(r===undefined)return undefined;const value=r.policy as Rec;
  return Object.freeze({value:Object.freeze({quorum:value.quorum as number,requireOnOpen:value.requireOnOpen as boolean,maxUnwitnessedEvents:value.maxUnwitnessedEvents as number}),position:num(r.position,"witnessPolicy.position")});
}
export const deriveStorageGeneration=(r:Rec,firstSetPosition?:number)=>stored(r.storageId as string,r,firstSetPosition);
export const deriveStorageSlot=(r:Rec,firstSetPosition?:number)=>stored(r.slot as string,r,firstSetPosition);
export const deriveRecordRetention=(r:Rec,firstSetPosition?:number)=>stored(`${r.storageId as string}@${r.effectivePosition as number}`,r,firstSetPosition);
export const deriveOverrideDisposition=(r:Rec,firstSetPosition?:number)=>Object.freeze({entry:stored(r.intentId as string,r,firstSetPosition),coverage:Object.freeze({path:r.path as string,eventIds:r.coveredEventIds as readonly string[]})});
export const deriveAdmissionLapse=(r:Rec,firstSetPosition?:number)=>stored(r.intentId as string,r,firstSetPosition);
export const deriveRelayPolicy=(r:Rec|undefined)=>r as S["relayPolicy"];
export const deriveHistoryVersion=(r:Rec|undefined)=>r as S["historyVersion"];
