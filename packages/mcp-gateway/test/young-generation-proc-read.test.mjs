// MEM-01 3B slice-A review Medium 6 (Coordinator ruling), Builder's implementer, 19 Nov 2026. On Linux the ops CLI reads
// /proc/self/environ to see NODE_OPTIONS as the process started. It used readFileSync, which for a file of unknown size (proc
// files report size 0) reads into internal scratch chunks and concatenates them: the returned Buffer was zeroed, but another
// copy of the other environment entries stayed in the scratch range of the shared buffer pool. Now the read goes into the
// CLI's own buffers, every one of them is zeroed on every return and failure, and no string is made from any entry except
// the NODE_OPTIONS value. This test runs the real module in a child that (through its entry, before the module loads) reports
// Linux and serves /proc/self/environ from a FIFO (unknown size, as proc is), with unrelated synthetic markers; after the read,
// the entire backing store of every buffer the read used must be zero and hold no marker.
// Since 0bf57a14 (25 Nov 2026) the read opens /proc/self/environ with O_NONBLOCK (core's blocking-open scan). A proc file never
// blocks and always has its data, but the FIFO stand-in opened nonblocking returns EAGAIN or end-of-file before its writer has
// written, which read as "unverifiable" on Linux. So the entry opens the stand-in blocking (the module's flags are dropped for
// it only); the stand-in still reports an unknown size, as proc does (Builder, the M6 Linux red at heap-b-01).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {tracked} from './support/tmp.mjs';

const MODULE=new URL('../dist/young-generation.js',import.meta.url).href;
const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'yg-proc-read-'))));
const work=temp(),ENTRY=path.join(work,'entry.mjs');
const CANARY='SYNTHETIC_CANARY_7f3a9c';
// The entry: platform "linux"; /proc/self/environ opened (openSync) or read whole (readFileSync) from OPR_SOURCE; every Buffer
// that fs.readSync fills from that descriptor and every Buffer readFileSync returns for it is kept, to be inspected after the
// module has loaded (other files' reads are not watched).
// OPR_FAIL_AFTER=n makes the read after n successful reads fail (EIO).
fs.writeFileSync(ENTRY,`import fs from 'node:fs';import {syncBuiltinESMExports} from 'node:module';
Object.defineProperty(process,'platform',{value:'linux',configurable:true,enumerable:true});
const seen=[],source=process.env.OPR_SOURCE,failAfter=process.env.OPR_FAIL_AFTER===undefined?Infinity:Number(process.env.OPR_FAIL_AFTER);let reads=0;
const {openSync,readSync,readFileSync}=fs;
const environFds=new Set();
fs.openSync=function(p,...rest){const fd=p==='/proc/self/environ'?openSync.call(this,source,'r'):openSync.call(this,p,...rest);if(p==='/proc/self/environ')environFds.add(fd);return fd;};
fs.readSync=function(fd,buffer,...rest){if(!environFds.has(fd))return readSync.call(this,fd,buffer,...rest);if(++reads>failAfter)throw Object.assign(new Error('EIO: synthetic read failure'),{code:'EIO'});if(Buffer.isBuffer(buffer))seen.push(buffer);return readSync.call(this,fd,buffer,...rest);};
fs.readFileSync=function(p,...rest){const out=readFileSync.call(this,p==='/proc/self/environ'?source:p,...rest);if(p==='/proc/self/environ'&&Buffer.isBuffer(out))seen.push(out);return out;};
syncBuiltinESMExports();
const m=await import(${JSON.stringify(MODULE)});
const marker=Buffer.from(${JSON.stringify(CANARY)});
const stores=[...new Set(seen.map(b=>b.buffer))];
process.stdout.write(JSON.stringify({readout:m.youngGenerationBound(),buffers:seen.length,stores:stores.length,
  storesZero:stores.every(s=>new Uint8Array(s).every(x=>x===0)),marker:stores.some(s=>Buffer.from(s).indexOf(marker)>=0)}));
`);
/** Runs the module with /proc/self/environ served from a FIFO holding entries (an array of strings, NUL-separated). */
async function readThrough(entries,{failAfter}={}){
  const dir=temp(),fifo=path.join(dir,'environ'),body=path.join(dir,'body');
  fs.writeFileSync(body,Buffer.from(entries.map(e=>e+'\0').join(''),'utf8'));
  assert.equal(spawnSync('mkfifo',[fifo]).status,0,'mkfifo');
  const writer=spawn('sh',['-c','cat "$1" > "$2"','sh',body,fifo],{stdio:'ignore'});const wrote=new Promise(r=>writer.on('close',r));
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>k!=='NODE_OPTIONS'&&k!=='UV_THREADPOOL_SIZE'&&k!=='NODE_TEST_CONTEXT'&&!k.startsWith('IRONTRELLIS_OPS_')));
  const r=spawnSync(process.execPath,[ENTRY],{encoding:'utf8',timeout:60000,env:{...env,OPR_SOURCE:fifo,...(failAfter===undefined?{}:{OPR_FAIL_AFTER:String(failAfter)})}});
  if(r.status!==0)writer.kill();await wrote;
  assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout);
}
const filler=n=>'OTHER_'+n+'='+CANARY+'_'+'x'.repeat(200);
const OPTIONS='NODE_OPTIONS=--max-semi-space-size=32';
const POSIX={skip:process.platform==='win32'?'FIFOs and mkfifo are POSIX':false};

test('M6: the NODE_OPTIONS entry is found first, last, after other entries crossing the first read chunk, or absent; every work buffer is zero afterwards and holds no other entry',POSIX,async()=>{
  const many=Array.from({length:400},(_,i)=>filler(i)); // about 90 KB: the key lies past the first 64 KiB
  const cases=[['first',[OPTIONS,filler(1),filler(2)],'operator:32'],['last',[filler(1),filler(2),OPTIONS],'operator:32'],
    ['past the first chunk',[...many,OPTIONS,filler(9)],'operator:32'],['absent',[filler(1),filler(2)],'not applied:not started by the ops CLI'],
    ['a lookalike name only',['XNODE_OPTIONS=--max-semi-space-size=64',filler(1)],'not applied:not started by the ops CLI']];
  for(const [label,entries,expected] of cases){
    const x=await readThrough(entries);
    assert.equal(x.readout,expected,label+': readout');assert.ok(x.buffers>0,label+': the read was observed');
    assert.equal(x.marker,false,label+': no other entry survives in any work buffer\'s backing store');assert.equal(x.storesZero,true,label+': every work buffer is zero');
  }
});
test('M6: a read that fails after a successful chunk returns "unverifiable" handling (no value) and still leaves every work buffer zero',POSIX,async()=>{
  const x=await readThrough([filler(1),filler(2),OPTIONS],{failAfter:1});
  assert.equal(x.readout,'not applied:not started by the ops CLI','no NODE_OPTIONS value is taken from a failed read');
  assert.equal(x.marker,false);assert.equal(x.storesZero,true);
});
