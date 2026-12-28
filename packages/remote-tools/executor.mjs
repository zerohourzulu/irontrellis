import {createHash} from 'node:crypto';
import * as core from '@ramex-labs/irontrellis/adapter';
import {openConfiguredEventStore} from '@ramex-labs/irontrellis/adapter';
import {openLocalExecution} from '@ramex-labs/irontrellis/adapter';
import {record,identifier,requireCondition} from '@ramex-labs/irontrellis/adapter';
import {confirmed} from './validation.mjs';

/** Trusted application factory. Model arguments cannot select identity or client. */
export function createCooperativeExecutor({local,client,registry,role,tenure}) {
  requireCondition(local.additionalPolicy === undefined, "UNSUPPORTED_ADDITIONAL_POLICY");
  const store=openConfiguredEventStore(local);
  // The remote-report tuple of the history's edition: renamed under E7–E9 (format 2.1), the original otherwise.
  const profile=core.remoteServiceReportProfileFor(store.state().genesis.adapterPolicyHash);
  role=identifier(role);tenure=identifier(tenure);
  const select=input=>{
    const value=record(input,['operationId','businessKey','tool','arguments']);
    const selected=registry.capture({intentId:identifier(value.operationId),businessKey:value.businessKey,
      tool:value.tool,arguments:value.arguments,contractId:registry.contractId});
    return {...selected,op:{id:selected.wire.intentId,intentId:selected.wire.intentId,action:selected.action,resource:selected.resource,role,tenure,termsCommitment:selected.termsCommitment,...selected.quantities}};
  };
  const retained=new Map();
  // Why a run stopped before anything was dispatched, in plain words; the recorded adapter outcome is unchanged.
  const diagnostics=new Map();
  // Neutral: REQUIRE_OWNER is one possible cause; a clock or history conflict gives the same refusal.
  const CHECKPOINT_REFUSED='The destination refused the checkpoint before anything was dispatched. One possible cause is a destination that requires an owner-attested head (REQUIRE_OWNER): give the executor the owner signer, or use COORDINATOR_AUTHENTICATED. A clock or history conflict also refuses it.';
  const TRANSFER_BUSY='The destination still holds the unfinished transfer of another host program (TRANSFER_CONFLICT) and refused this one before anything was applied. If no other host is at work, restart the destination: that drops the unfinished transfer.';
  const DESTINATION_FULL='The destination holds as many operations as it takes in its lifetime and refused this one before anything was applied (CAPACITY_EXHAUSTED). Go on with a new destination in an empty directory. If this operation was to close an access, the access is still open: stop the destination program to close it.';
  const adapterFor=selected=>{
    const unknown=i=>({status:'OUTCOME_UNKNOWN',idempotencyKey:i.idempotencyKey,submissionFingerprint:i.submissionFingerprint});
    const lost=(i,error,ending)=>{
      const reason=error?.name==='TimeoutError'?error.message
        :error?.message==='fetch failed'?'The destination could not be reached, or the connection broke off: its program may have stopped.'
        :closed&&error?.code==='READ_UNAVAILABLE'?'This executor is closed.':undefined;
      if(reason!==undefined)diagnostics.set(i.intentId,reason+' '+ending);
      return unknown(i);
    };
    const convert=(reply,i,status)=>{
      const report=reply.result;
      if(report.state!=='APPLIED') {
        requireCondition(report.key === undefined || report.key === i.idempotencyKey, "REPORT_MISMATCH");
        retained.set(i.intentId,reply);
        return unknown(i);
      }
      requireCondition(report.key===i.idempotencyKey&&report.fingerprint===i.submissionFingerprint&&report.intentId===i.intentId&&
        report.tool===selected.wire.tool&&report.businessKey===selected.wire.businessKey&&report.contractId===registry.contractId,'REPORT_MISMATCH');
      retained.set(i.intentId,reply);
      const digest='0x'+createHash('sha256').update(core.canonicalEncode(report)).digest('hex');
      const acknowledgment=core.createRemoteServiceReportAcknowledgment(i,digest);
      const evidence=core.adapterAcknowledgmentEvidence(i,acknowledgment);
      return {status,idempotencyKey:i.idempotencyKey,submissionFingerprint:i.submissionFingerprint,
        acknowledgment,...(status==='RETRY'?{retainedEvidence:evidence}:{evidence})};
    };
    return {adapterProfile:profile,
      async submit(submission) {
        const i=core.deriveAdapterIdentity(submission);let committing=false;
        try {
          const checkpoint=await client.checkpointHistory(store);
          if(checkpoint.result.state!=='CHECKPOINTED'){
            if(checkpoint.result.code==='CHECKPOINT_CONFLICT')diagnostics.set(i.intentId,CHECKPOINT_REFUSED);
            if(checkpoint.result.code==='TRANSFER_CONFLICT')diagnostics.set(i.intentId,TRANSFER_BUSY);
            return unknown(i);
          }
          const prepared=await client.prepare(selected.wire);
          if(prepared.result.state==='APPLIED')return convert(prepared,i,'RETRY');
          if(prepared.result.code==='CAPACITY_EXHAUSTED')diagnostics.set(i.intentId,DESTINATION_FULL);
          if(prepared.result.state!=='PENDING')return convert(prepared,i,'RETRY');
          committing=true;
          return convert(await client.commit(i.idempotencyKey),i,'SUBMITTED');
        } catch(error) {return lost(i,error,committing?'The operation may have been applied: look it up with createCooperativeRecovery.'
          :'This run asked for no commit, so it applied nothing. The operation ID is used up; the README says how to go on.');}
      },
      async reconcile(submission) {
        const i=core.deriveAdapterIdentity(submission);
        try {const known=convert(await client.status(i.idempotencyKey),i,'RETRY');if(known.status==='RETRY')diagnostics.delete(i.intentId);return known;}
        catch(error) {return lost(i,error,'Whether the operation was applied is not known.');}
      },
    };
  };
  // One operation at a time: another one's checkpoint between this one's prepare and commit would refuse this commit.
  let turn=Promise.resolve(),closed=false;
  const inTurn=work=>{const done=turn.then(work);turn=done.catch(()=>{});return done;};
  return Object.freeze({
    close(){closed=true;store.close();},
    async run(input) {
      const selected=select(input);
      return inTurn(()=>execute(selected));
    },
    // Publishing a checkpoint is an owner/application action, not an agent tool.
    checkpoint(){return inTurn(async()=>{await confirmed(store);return client.checkpointHistory(store);});},
  });
  async function execute(selected) {
    await confirmed(store); // before the admission: the checkpoint reads this store, and a refusal there leaves an admitted job unsent
    const execution=await openLocalExecution(local,adapterFor(selected),'REMOTE_REPORT').run(selected.op);
    const diagnostic=diagnostics.get(selected.wire.intentId);
    return Object.freeze({execution,serviceReport:retained.get(selected.wire.intentId)??null,
      externalOutcome:'NOT_PROVEN',revocationBoundary:'DESTINATION_ACKNOWLEDGED_CHECKPOINT',...(diagnostic===undefined?{}:{diagnostic})});
  }
}
