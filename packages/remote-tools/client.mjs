import {createHistoryTransfer} from '@ramex-labs/irontrellis/adapter';
import { randomBytes } from 'node:crypto';
import { capture, textId, hashId, encodeTransport, decodeTransport, canonicalDigest, signRequest, verifyResponse, MAX_WIRE_BYTES, publicKeyIdentity } from './wire.mjs';

/** Trusted application client. Transport failure never authorizes another effect. */
export function createCooperativeClient({url,serviceId,coordinatorPrivateKey,servicePublicKey,timeoutMs=10000}) {
  const endpoint=new URL(url);
  if(endpoint.protocol!=='http:'||endpoint.hostname!=='127.0.0.1'||!endpoint.port||endpoint.pathname!=='/'||
      endpoint.username||endpoint.password||endpoint.search||endpoint.hash)throw Error('LOOPBACK_URL_REQUIRED');
  textId(serviceId);publicKeyIdentity(servicePublicKey);publicKeyIdentity(coordinatorPrivateKey);
  if(coordinatorPrivateKey.type!=='private'||servicePublicKey.type!=='public')throw Error('INVALID_KEY_ROLE');
  if(!Number.isSafeInteger(timeoutMs)||timeoutMs<20||timeoutMs>10000)throw Error('INVALID_TIMEOUT');
  const inspectResponse=(envelope,expectedDigest)=>{
    hashId(expectedDigest);
    const stable=capture(envelope);
    const body=verifyResponse(stable,servicePublicKey,{serviceId,requestDigest:expectedDigest});
    return capture({sequence:body.sequence,result:body.result,receipt:stable});
  };
  const call=async(operation,payload)=>{
    const body=capture({version:'continuity-cooperative-request/1',serviceId,nonce:randomBytes(32).toString('hex'),operation,payload});
    const envelope=signRequest(body,coordinatorPrivateKey),expectedDigest=canonicalDigest(body);
    // Synchronous history replay can outlive an idle pooled socket. This local
    // profile opens a fresh connection per signed request; it never auto-retries.
    const parts=[];let length=0;
    try{
      const response=await fetch(endpoint.origin+'/cooperative',{method:'POST',headers:{'content-type':'application/json',connection:'close'},
        body:encodeTransport(envelope),redirect:'manual',signal:AbortSignal.timeout(timeoutMs)});
      if(response.status!==200){await response.body?.cancel();throw Error('TRANSPORT_UNAVAILABLE');}
      for await(const chunk of response.body??[]){length+=chunk.length;if(length>MAX_WIRE_BYTES)throw Error('RESPONSE_LIMIT');parts.push(chunk);}
    }catch(error){
      if(error?.name!=='TimeoutError')throw error;
      throw Object.assign(new Error(`The destination did not answer ${operation} within ${timeoutMs} ms (the client's timeoutMs).`,{cause:error}),{name:'TimeoutError',code:'REQUEST_TIMEOUT'});
    }
    return inspectResponse(decodeTransport(Buffer.concat(parts)),expectedDigest);
  };
  const steps={
    checkpointBegin:(manifest,transferId)=>call('checkpoint-begin',{manifest,transferId}),
    checkpointChunk:(transferId,index,bytes)=>call('checkpoint-chunk',{transferId,index,bytes}),
    checkpointCommit:transferId=>call('checkpoint-commit',{transferId}),
    abortCheckpointTransfer:transferId=>call('checkpoint-abort',{transferId}),
  };
  // The destination holds one unfinished transfer and refuses every other one (TRANSFER_CONFLICT). So this client sends one
  // at a time, and withdraws a transfer that did not finish: at once, or before the next one if the connection is down.
  let unfinished=null,turn=Promise.resolve();
  const withdraw=async abort=>{
    if(unfinished===null)return;
    const {result}=await abort(unfinished);
    if(result.state==='CHECKPOINT_ABORTED'||result.code==='TRANSFER_CONFLICT')unfinished=null; // the conflict: it isn't active
  };
  const transferHistory=async(history,{checkpointBegin,checkpointChunk,checkpointCommit,abortCheckpointTransfer})=>{
    const transfer=createHistoryTransfer(history), {transferId}=transfer;
    await withdraw(abortCheckpointTransfer);
    try{
      unfinished=transferId;
      let reply=await checkpointBegin(transfer.manifest,transferId);
      if(reply.result.state!=='CHECKPOINT_STAGED'){unfinished=null;return reply;}
      for(let index=0;index<transfer.chunks.length;index++){
        reply=await checkpointChunk(transferId,index,transfer.chunks[index]);
        if(reply.result.state!=='CHECKPOINT_CHUNKED')return reply;
      }
      reply=await checkpointCommit(transferId);
      if(reply.result.state==='CHECKPOINTED')unfinished=null;
      return reply;
    }finally{try{await withdraw(abortCheckpointTransfer);}catch{/* before the next transfer */}}
  };
  return Object.freeze({
    ...steps,
    // The gateway passes its own four steps, which check the caller's access around each request.
    checkpointHistory(history,guarded=steps){
      const sent=turn.then(()=>transferHistory(history,guarded));
      turn=sent.catch(()=>{});
      return sent;
    },
    prepare:operation=>call('prepare',{operation}),
    commit:key=>call('commit',{key}),
    status:key=>call('status',{key}),
    cancel:key=>call('cancel',{key}),
    inspectResponse,
  });
}
