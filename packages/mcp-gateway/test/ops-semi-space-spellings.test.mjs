// MEM-01 3B, focused re-check of slice A (VERIFY-3B-SLICE-A-01, additional observation; Coordinator 20261120T013635Z
// item 2; D42), Builder, 20 Nov 2026. On the direct operator route, -max_semi_space_size=0016 reported youngGenerationBound
// "operator:0016" while V8 printed 16, and an empty value reported "operator:" while V8 (on macOS) refused it ("out of bounds")
// and printed its default 0. Now the readout is the number V8 uses, read as V8 reads a size_t flag: the last value it accepts,
// in V8's form; a refused value (negative, past the signed 64-bit range, and on macOS and the BSDs an empty one) keeps the one
// before it. On Linux V8 stores an empty value as 0 (glibc's strtoll leaves errno at 0; the 3B gate's full run, 21 Nov 2026). Each run adds
// --print-flag-values to the command's own node options and compares the readout with V8's value in the last process image.
// The growth flag's spellings (already read as V8 reads an int flag) are kept as controls.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_EXECVE = process.platform === "win32" && "needs process.execve to restart the command in place (heap and young-generation flags); Windows has none, so the command runs without them (docs/PLATFORMS.md)";

const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const MARKER='IRONTRELLIS_OPS_YOUNG_GENERATION',GROWTH_MARKER='IRONTRELLIS_OPS_OLD_GENERATION_GROWTH';
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'ops-semi-spell-'))));
const work=temp(),ENTRY=path.join(work,'entry.mjs');
// The entry records each process image (not a preload: a preload would stop the re-exec), then runs the ops CLI.
fs.writeFileSync(ENTRY,`import fs from 'node:fs';
if(process.env.OSS_OUT)fs.appendFileSync(process.env.OSS_OUT,JSON.stringify({pid:process.pid,execArgv:process.execArgv})+'\\n');
await import(${JSON.stringify(pathToFileURL(OPS).href)});
`);
const clean=()=>Object.fromEntries(Object.entries(process.env).filter(([k])=>k!==MARKER&&k!==GROWTH_MARKER&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_OPTIONS'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('OSS_')));
/** The command with the operator's node options and --print-flag-values: its exit, images, result, and V8's values in the
 * last image (the one that ran the command). */
function run(args,{node=[],env={}}={}){
  const dir=temp(),out=path.join(dir,'images.jsonl'),stdoutFile=path.join(dir,'stdout.txt');fs.writeFileSync(out,'');
  // stdout goes to a file, not a pipe. V8 writes its flag dump through C stdio; on gate1 under load (21 Nov 2026, 7 CPU
  // burners), part of the dumps on a pipe was lost and the result started on a cut flag line ("--no-enab{"). A file keeps every
  // byte in order. The result is cut out of stdout by its text (the last "{" followed by a newline and an indented key, up to
  // the closing "}" at the start of a line), and V8's values are read from what is left.
  const fd=fs.openSync(stdoutFile,'w');let r;
  try{r=spawnSync(process.execPath,[...node,'--print-flag-values',ENTRY,...args],{encoding:'utf8',timeout:60000,maxBuffer:64*1024*1024,stdio:['ignore',fd,'pipe'],env:{...clean(),OSS_OUT:out,...env}});}
  finally{fs.closeSync(fd);}
  const stdout=fs.readFileSync(stdoutFile,'utf8'),j=stdout.lastIndexOf('{\n  "'),e=j<0?-1:stdout.indexOf('\n}',j);
  const json=j>=0&&e>=0?stdout.slice(j,e+2):undefined,lines=(json===undefined?stdout:stdout.slice(0,j)+stdout.slice(e+2)).split('\n');
  const last=name=>{let v;for(const l of lines){const m=new RegExp('^--'+name+'=(-?\\d+)$').exec(l);if(m)v=m[1];}return v;};
  const count=name=>lines.filter(l=>new RegExp('^--'+name+'=').test(l)).length;
  return {...r,stdout,images:fs.readFileSync(out,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l)),
    result:json===undefined?undefined:JSON.parse(json),v8:{semi:last('max-semi-space-size'),growth:last('heap-growing-percent')},
    dumps:{semi:count('max-semi-space-size'),growth:count('heap-growing-percent')}};
}
/** The number a readout names: "applied:<n>", "operator:<n>" or "...; V8 uses <n>"; undefined for a readout naming none. */
const named=readout=>(/^(?:applied|operator):(.*)$/s.exec(readout)??/; V8 uses (-?\d+)$/.exec(readout))?.[1];
/** D42: a readout that names a value names the one V8 uses in the command's own image. */
function assertTrue(label,r){
  assert.equal(r.status,0,label+': exit '+r.status+' '+r.stderr);assert.ok(r.result,label+': a result');
  assert.deepEqual(r.dumps,{semi:r.images.length,growth:r.images.length},label+': V8 printed both values once per process image, so the last ones are the image that ran the command');
  assert.ok(r.v8.semi!==undefined&&r.v8.growth!==undefined,label+': V8 printed its values');
  const untrue=[];
  for(const [key,readout,v8,flag] of [['youngGenerationBound',r.result.youngGenerationBound,r.v8.semi,'max-semi-space-size'],['oldGenerationGrowth',r.result.oldGenerationGrowth,r.v8.growth,'heap-growing-percent']]){
    if(named(readout)===undefined){assert.match(readout,/^not applied:/,label+': '+key+' names no value only when it says why');continue;}
    if(named(readout)!==v8)untrue.push(key+' "'+readout+'" but V8 uses '+flag+'='+v8);
  }
  assert.deepEqual(untrue,[],label+': '+untrue.join('; '));
}
const OVERRIDES=(names,v)=>'not applied:'+names+' overrides it; V8 uses '+v;
let fixture;
async function caseOnce(){
  if(fixture)return fixture;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);try{f.owner?.close();}catch{/* closed */}
  const snap=path.join(root,'snap'),s=spawnSync(process.execPath,[OPS,'snapshot','--config',f.configFile,'--directory',snap],{encoding:'utf8',env:clean()});assert.equal(s.status,0,s.stderr);
  return fixture={root,configFile:f.configFile,snap};
}


const SEMI=text=>'--max-semi-space-size='+text;
/** V8's value for an empty --max-semi-space-size= after an earlier 16: V8 refuses the empty text, keeping 16, where libc's
 * strtoll sets errno when it reads no digits (macOS and the BSDs), and stores 0 where it does not (glibc, musl: gate1, Linux). */
const EMPTY_AFTER_16=['darwin','freebsd','openbsd'].includes(process.platform)?'16':'0';
const CASES=[[['-max_semi_space_size=0016'],'16'],[[SEMI('')],'0'],[[SEMI('0016')],'16'],[[SEMI(' 16')],'16'],[[SEMI('+16')],'16'],[[SEMI('\t16')],'16'],
  [[SEMI('00')],'0'],[[SEMI('-0')],'0'],[[SEMI('-1')],'0'],[[SEMI('9223372036854775807')],'9223372036854775807'],[[SEMI('9223372036854775808')],'0'],[[SEMI('18446744073709551615')],'0'],
  [[SEMI('16'),SEMI('')],EMPTY_AFTER_16],[['-max_semi_space_size=16',SEMI('-5')],'16'],[[SEMI('16'),SEMI('9223372036854775808')],'16'],[[SEMI('16'),SEMI('-0')],'0']];

test('observation: -max_semi_space_size=0016 reads "operator:16" and an empty value "operator:0", the values V8 uses, on the direct operator route',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  const untrue=[];
  for(const [node,expected] of [[['-max_semi_space_size=0016'],'16'],[['-max_semi_space_size='],'0']]){
    const label=node.join(' '),r=run(args,{node,env:{UV_THREADPOOL_SIZE:'4'}});
    assert.equal(r.status,0,label+': '+r.stderr);assert.equal(r.images.length,1,label+': semi-space and pool given, no restart');
    assert.equal(r.v8.semi,expected,label+': V8 uses '+expected);
    if(r.result.youngGenerationBound!=='operator:'+expected)untrue.push(label+': youngGenerationBound "'+r.result.youngGenerationBound+'" but V8 uses max-semi-space-size='+r.v8.semi);
  }
  assert.deepEqual(untrue,[],untrue.join('; '));
});
test('observation: every spelling of a semi-space value reads as V8 reads it (leading zeros, sign, whitespace, empty, negative, overflow, an earlier value kept), on both routes',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const [node,expected] of CASES){
    for(const [route,opts] of [['re-exec',{node}],['early return',{node,env:{UV_THREADPOOL_SIZE:'4'}}]]){
      const label=JSON.stringify(node)+', '+route,r=run(args,opts);assertTrue(label,r);
      assert.equal(r.v8.semi,expected,label+': V8 uses '+expected);assert.equal(r.result.youngGenerationBound,'operator:'+expected,label);
    }
  }
});
test('observation: a value given in NODE_OPTIONS reads as V8 reads it too, and so does an empty command-line value after it (kept on macOS, 0 on Linux)',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const [nodeOptions,node,expected] of [['--max-semi-space-size=0016',[],'16'],['"--max-semi-space-size=+0016"',[],'16'],['--max-semi-space-size=16',[SEMI('')],EMPTY_AFTER_16],['--max-semi-space-size=',[],'0']]){
    const label=JSON.stringify(nodeOptions)+' '+node.join(' '),r=run(args,{node,env:{NODE_OPTIONS:nodeOptions}});assertTrue(label,r);
    assert.equal(r.images.length,2,label+': the CLI restarts for the pool and passes NODE_OPTIONS on');
    assert.equal(r.result.youngGenerationBound,'operator:'+expected,label);
  }
});
test('observation controls: the growth flag\'s spellings still read as V8 reads an int flag (leading zeros, empty after a value, overflow)',{ skip: WIN_SKIP_EXECVE }, async()=>{
  const c=await caseOnce(),args=['verify','--directory',c.snap];
  for(const [node,expected] of [[['--heap-growing-percent=0045'],'45'],[['-heap_growing_percent=45','--heap-growing-percent='],'0'],[['--heap-growing-percent=4294967326'],'30'],[['--heap-growing-percent=\t45'],'45']]){
    const label=node.join(' '),r=run(args,{node});assertTrue(label,r);
    assert.equal(r.v8.growth,expected,label+': V8 uses '+expected);assert.equal(r.result.oldGenerationGrowth,'operator:'+expected,label);
  }
});
