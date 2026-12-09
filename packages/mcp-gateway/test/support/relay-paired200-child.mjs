// Test-only generated child program; importing this module performs no Gateway work.
// MR-366: the kill marker (reachedFile) is reopened for reading AND writing before its fsync: Windows refuses to flush a
// handle opened read-only (EPERM), which threw before process.kill was reached. 'r+' opens the existing file without
// creating or truncating it, and the flush is valid on every platform.
// MR-351 row 03: a child told to kill itself also writes an EXIT row from its 'exit' handler. A kill runs no JavaScript (SIGKILL
// on POSIX, TerminateProcess on Windows), so only another end leaves that row: an exception after the marker, process.exit, or
// a run past the kill point. On Windows a kill and an uncaught exception both end with status 1; the row tells them apart.
export function childSource() {
  return `
import {readFileSync,writeFileSync,existsSync,openSync,writeSync,fsyncSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {canonicalEncode,openHistoryStore} from ${JSON.stringify(new URL('../../../core/dist/index.js', import.meta.url).href)};
import {createGateway} from ${JSON.stringify(new URL('../../dist/gateway.js', import.meta.url).href)};
import {loadGatewayConfig} from ${JSON.stringify(new URL('../../dist/config.js', import.meta.url).href)};
import {dispatchPaths} from ${JSON.stringify(new URL('../../dist/dispatch-files.js', import.meta.url).href)};
import {encodeAnchorVerifyReport} from ${JSON.stringify(new URL('../../dist/anchor-profile/index.js', import.meta.url).href)};
import {H2_TRACE,STORE_CUT,setH2AwaitHook} from ${JSON.stringify(new URL('../../../core/test/support/seams-live.mjs', import.meta.url).href)};
const p=JSON.parse(readFileSync(0,'utf8')),loaded=loadGatewayConfig(p.configFile),fd=openSync(p.traceFile,'wx',0o600);
const hash=b=>createHash('sha256').update(b).digest('hex');
const rawState=()=>{const b=readFileSync(loaded.options.local.historyFile),last=JSON.parse(b.toString('utf8').trimEnd().split('\\n').at(-1));
 return {history:{present:true,bytes:b.length,sha256:hash(b)},lastEvent:{id:last.event.id,type:last.event.type,...(Object.hasOwn(last.event.data,'intentId')?{intentId:last.event.data.intentId}:{}),...(Object.hasOwn(last.event.data,'kind')?{kind:last.event.data.kind}:{})},
 providerCount:existsSync(p.callsFile)?readFileSync(p.callsFile,'utf8').trim().split('\\n').filter(Boolean).map(line=>JSON.parse(line)).filter(r=>r.arguments.title===p.args.title).length:0,
 attemptPresent:existsSync(dispatchPaths(loaded.options.storage,p.intentId).attempt),resources:{memory:process.memoryUsage(),usage:process.resourceUsage()}};};
const note=(eventType,value)=>{writeSync(fd,JSON.stringify({eventType,...value})+'\\n');};
if(p.kill)process.on('exit',code=>{try{note('EXIT',{code});fsyncSync(fd);}catch{}});
let armedState;
const kill=(kind,value)=>{const reached={arm:p.arm,label:p.label,mapping:p.mapping,kind,...value,...rawState(),armedState};
 note('REACHED',reached);fsyncSync(fd);writeFileSync(p.reachedFile,JSON.stringify(reached)+'\\n',{mode:0o600,flag:'wx'});
 const receipt=openSync(p.reachedFile,'r+');fsyncSync(receipt);process.kill(process.pid,'SIGKILL');};
const old=H2_TRACE.record;H2_TRACE.record=e=>{old(e);note('TRACE',e);if(p.kill&&p.mapping.mode==='MARK'&&e.kind===p.mapping.name)kill('MARK',{name:e.kind});};
setH2AwaitHook(name=>{
 if(p.kill&&((p.mapping.mode==='AWAIT'&&name===p.mapping.name)||(p.mapping.mode==='AWAIT_PREFIX'&&name.startsWith(p.mapping.name))))kill('AWAIT',{name});
 if(p.kill&&p.mapping.mode==='CUT'&&name===p.mapping.armAt){
  armedState=rawState();note('ARMED',{name,mapping:p.mapping,...armedState});
  STORE_CUT.hook=cut=>{if(cut===p.mapping.cut)kill('CUT',{name:cut,armedAt:name});};
 }
 if(name==='gateway/await-018'){
  const store=openHistoryStore(loaded.options.local.historyFile,{inspect:true,witness:false});let h;try{h=store.state().head;}finally{store.close();}
  const report={...p.report,statement:{...p.report.statement,head:{hash:h.hash,position:h.position}}};
  const b=encodeAnchorVerifyReport(canonicalEncode(report)),path=join(p.anchoring.reportDirectory,b.reportDigest.slice(2)+'.json');
  if(existsSync(path)){if(readFileSync(path,'utf8')!==b.canonicalText)throw new Error('REPORT_CUSTODY_MISMATCH');}
  else writeFileSync(path,b.canonicalText,{mode:0o600,flag:'wx'});
 }
});
const {relay:_relay,...base}=loaded.options;
const anchoring={...p.anchoring,async readInstanceImmutables(){return p.immutables;}};
const g=await createGateway({...base,local:{...base.local,now:()=>Math.max(Date.now(),p.floor)},anchoring,...(p.enabled?{relay:{expiresAfterMs:60000}}:{})});
const answer=await g.run(p.name,p.args);await g.close();note('CHILD_RESOURCES',{memory:process.memoryUsage(),usage:process.resourceUsage()});fsyncSync(fd);
if(p.kill)throw new Error('PLANNED_CHECKPOINT_NOT_REACHED '+JSON.stringify(answer));
process.stdout.write(JSON.stringify(answer)+'\\n');
`;
}

