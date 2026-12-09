// FABLE-REVIEW-01 H2 follow-up (MR-212): the cooperative gateway's locked() (run, recover, cancel, observe) takes the dispatch
// state from its job. A refusal before the operation's request is sent (invalid arguments; a denied observation) keeps
// "Nothing was dispatched." and its normal step. A refusal after the request was sent (here: the inspect grant is revoked
// while the service commits, so the run's final inspection refuses INSPECTION_DENIED after the effect is applied) says the
// call reached the upstream tool, marks dispatchPerformed, and never invites the same call again. Build first: pnpm -r build.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {setup} from '../../remote-tools/test/helpers.mjs';
import {lossyRelay} from './cooperative-test-relay.mjs';
import {createCooperativeGateway} from '../dist/cooperative.mjs';
async function fixture(t){
 const f=await setup(t,{}),relay=await lossyRelay(f.destination.url),storage=join(f.dir,'gateway');mkdirSync(storage,{mode:0o700});
 const tool=f.registry.tools[0];await f.owner.grant({id:'inspect',to:'bea',actions:['inspect-operation'],resources:[tool.resource],expiresAt:500});
 const config={local:f.local,storage,registry:{serviceId:f.registry.serviceId,account:f.registry.account,tools:f.registry.tools},destination:{url:relay.url,serviceId:f.serviceId,coordinatorPrivateKey:f.coordinator.privateKey,servicePublicKey:f.provider.publicKey},operations:[{name:'job',tool:tool.id,businessKey:'synthetic:1',role:'operator',tenure:'shift:1'}]};
 const gateways=[];t.after(async()=>{for(const g of gateways)await g.close();await relay.close()});
 return {...f,relay,async open(){const g=await createCooperativeGateway(config);gateways.push(g);return g}};
}

test('H2 control: a cooperative refusal before dispatch (INVALID_ARGUMENTS) keeps "Nothing was dispatched." and its own step',async t=>{
 const f=await fixture(t),g=await f.open();
 const r=await g.run('job',{title:5});
 assert.equal(r.reason,'INVALID_ARGUMENTS',JSON.stringify(r));
 assert.equal(r.outcome,'Nothing was dispatched.',JSON.stringify(r));
 assert.match(r.nextStep,/Correct the call's arguments/,JSON.stringify(r));
 assert.equal(f.relay.counts.prepare+f.relay.counts.commit,0,'nothing reached the service');
 const o=await g.observe('job');
 assert.equal(o.outcome,'Nothing was dispatched.',JSON.stringify(o));
});

test('H2: a cooperative refusal after the request was sent says it reached the upstream tool and never invites a repeat',async t=>{
 const f=await fixture(t),g=await f.open();
 f.relay.behavior.after=async operation=>{if(operation==='commit')await f.owner.revoke('inspect')};
 const r=await g.run('job',{title:'Synthetic gateway job'});
 assert.equal(f.relay.counts.commit,1,'the commit reached the service');
 assert.equal(f.destination.inspect().effects.length,1,'the effect is applied');
 assert.equal(r.status,'REFUSED',JSON.stringify(r));
 assert.doesNotMatch(String(r.outcome),/Nothing/i,'the outcome may not say that nothing was dispatched: '+JSON.stringify(r));
 assert.match(String(r.outcome),/reached the upstream tool/,JSON.stringify(r));
 assert.match(String(r.nextStep),/^Do not repeat/,JSON.stringify(r));
 assert.equal(r.dispatchPerformed,true,JSON.stringify(r));
});

// MR-218 item 2 (the Coordinator): where recover, or a repeated run of an admitted job, says the call may have been committed
// (UNKNOWN: an earlier attempt may have reached the service), the same text says how to check it, with this gateway's own
// read-only tools, and that check answers: irontrellis_status (gateway.status) gives the last authenticated report, and
// irontrellis_recover asks the service again without sending the job again. Here the service cannot be asked (the relay drops
// the status lookup), so recover and the repeated run refuse after the job was admitted and applied.
test('MR-218: recover and a repeated run of an admitted job that may have been committed say how to check it, and the check answers',async t=>{
 const f=await fixture(t),g=await f.open(),args={title:'Synthetic gateway job'};
 assert.equal((await g.run('job',args)).serviceState,'APPLIED');
 f.relay.behavior.dropBefore='status';
 const CHECK='An earlier attempt of this job may have been committed. To check, call irontrellis_status with {"job":"job"}: serviceState "APPLIED" means it took effect, and serviceState null means no authenticated report is held yet; irontrellis_recover with the same argument asks the service again and never sends the job again.';
 for(const [label,call] of [['recover',()=>g.recover('job')],['repeated run',()=>g.run('job',args)]]){
  const r=await call();
  assert.equal(r.status,'REFUSED',label+': '+JSON.stringify(r));
  assert.equal(r.outcome,CHECK,label+': '+JSON.stringify(r));
  assert.doesNotMatch(JSON.stringify(r),/\/|irontrellis-mcp-ops|irontrellis verify/,label+': no path and no operator command');
 }
 // The check named there answers: irontrellis_status reads the admission and the retained authenticated report.
 const s=g.status('job');
 assert.deepEqual([s.status,s.serviceState],['RESPONSE_RETAINED','APPLIED'],JSON.stringify(s));
 f.relay.behavior.dropBefore=undefined;
 assert.equal((await g.recover('job')).serviceState,'APPLIED','irontrellis_recover answers once the service can be asked');
 assert.equal(f.destination.inspect().effects.length,1,'the job was never sent again');
 assert.equal(f.relay.counts.commit,1);
});
