import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

// Continue fixture-gen158 through the ordinary Core writers. Fresh keys stay with the generator.
export async function addInspectDuties(f, core) {
  const until = Date.now()+3600000;
  const names=['NO_POLICY','OPEN','COMPLETED_UNDER_POLICY','CONTESTED','ESCALATED','NEEDS_REVIEW'];
  const resource='document:incident', ids=names.map((_,i)=>'di:'+i), intents=names.map((_,i)=>'job:di:'+i);
  await f.owner.grant({id:'audit-jobs',to:'worker',actions:['inspect-audit'],resources:[resource],expiresAt:until});
  await f.owner.grant({id:'audit-duties',to:'worker',actions:['CREATE_ATTEMPT_DUTY'],resources:[resource,...intents,...ids],expiresAt:until});
  const profile=core.approvedAdapterProfileForPolicy(f.owner.exportHistory()[0].data.adapterPolicyHash,core.REMOTE_SERVICE_REPORT_ADAPTER_ID);
  const adapter={adapterProfile:profile,async submit(submission){
    const {identity}=core.admittedSubmissionIdentity(submission);
    const acknowledgment=core.createRemoteServiceReportAcknowledgment(identity,core.commitTerms({report:identity.idempotencyKey}));
    return {status:'SUBMITTED',idempotencyKey:identity.idempotencyKey,submissionFingerprint:identity.submissionFingerprint,
      evidence:core.adapterAcknowledgmentEvidence(identity,acknowledgment),acknowledgment};
  },reconcile(){throw Error('fresh synthetic call expected');}};
  const exec=core.openLocalExecution(f.local,adapter,'REMOTE_REPORT');
  const recorder=core.openLocalAttemptRecorder(f.local);
  const duties=core.openLocalDutyPolicy({...f.local,attester:{session:f.local.session,signHash:f.local.signHash}});
  const dg=c=>({algorithm:'sha256',value:'0x'+c.repeat(64)});
  for(const [i,view] of names.entries()) {
    const duty=ids[i],intent=intents[i];
    const op={id:intent,intentId:intent,action:'inspect-audit',resource,role:'analyst',tenure:'shift:1',termsCommitment:core.commitTerms({duty})};
    const issued=await exec.run(op);
    assert.equal(issued.invocation?.status,'SUBMITTED',JSON.stringify(issued));
    await recorder.createDuty({id:duty,intent,description:'Synthetic inspection',deadline:until});
    if(view==='NO_POLICY') continue;
    const selection=duties.describe({duty,incidentSourceDigest:dg('a'),attesterRole:'analyst'});
    const authority='activate:'+i;
    await f.owner.grant({id:authority,to:'worker',actions:[selection.activationAction],resources:[selection.activationResource],expiresAt:until});
    await duties.activate({id:'policy:'+i,descriptor:selection.descriptor,activationAuthority:authority});
    if(view==='OPEN') continue;
    const finding='find:'+i,disposition='dispose:'+i;
    await f.owner.grant({id:finding,to:'worker',actions:['ATTEST_DUTY_FINDING'],resources:['duty:'+selection.descriptorHash],expiresAt:until});
    await f.owner.grant({id:disposition,to:'worker',actions:['RECORD_DUTY_DISPOSITION'],resources:['duty:'+selection.descriptorHash],expiresAt:until});
    const checklist=Object.fromEntries(['SOURCE_REVIEWED','HISTORY_REVIEWED','FINDING_RECORDED','CONTROL_REVIEWED'].map(k=>[k,{state:'SATISFIED',reason:'Synthetic review.'}]));
    const escalated=view==='ESCALATED';
    if(escalated)checklist.SOURCE_REVIEWED.state='UNAVAILABLE';
    const command='report:'+i;
    const done=await duties.dispose({id:command,duty,disposition:escalated?'ESCALATED':'COMPLETED_UNDER_POLICY',checklist,
      reportDigest:dg('b'),nextStep:escalated?'Review the synthetic incident.':null,attestationAuthority:finding,dispositionAuthority:disposition});
    if(view==='CONTESTED') await duties.contest({id:'contest:'+i,duty,targetDispositionId:done.eventId,
      reason:'Synthetic contested finding.',reportDigest:dg('c'),attestationAuthority:finding,dispositionAuthority:disposition});
    if(view==='NEEDS_REVIEW') {
      const receipt=await exec.recordReceipt(op);
      assert.equal(receipt.recording?.status,'ADMITTED',JSON.stringify({status:receipt.status,recording:receipt.recording?.status}));
    }
    assert.equal(duties.inspect(duty).policy.dutyDisposition,view);
  }
  fs.writeFileSync(path.join(f.config.storage,'b'.repeat(64)+'.stopping.json'),'{}',{mode:0o600,flag:'wx'});
  console.log(JSON.stringify({historySha:createHash('sha256').update(fs.readFileSync(f.local.historyFile)).digest('hex'),views:names}));
}
