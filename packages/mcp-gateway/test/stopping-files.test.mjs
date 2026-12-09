// Private marker storage controls; gateway dispatch is exercised separately.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {clearRecordedStopping,createStopping,ensureBoundStopping,readStopping,stoppingExists,stoppingPath} from '../dist/stopping-files.js';
import {dispatchPaths, liveAttempt} from '../dist/dispatch-files.js';
import { tracked } from "./support/tmp.mjs";
const WIN_SKIP_SYMLINK = process.platform === "win32" && "creates a symbolic link; on Windows that needs administrator rights or developer mode";
const WIN_SKIP_DIRSYNC = process.platform === "win32" && "injects a failing directory fsync; Windows has none (the product skips it there)";
// f21 round 3: Windows has no directory fsync (NTFS journals directory changes; the product skips it there).
const DIR_FSYNC = process.platform !== "win32";
const h=n=>'0x'+n.repeat(64), operationId='mcp:'+('a'.repeat(64));
const record={version:'irontrellis-mcp-stopping/2',operationId,historyId:h('1'),admissionEventId:'admission:1',
 admissionHead:{hash:h('2'),position:12,canonicalTime:100},lapses:[{cause:'REVOKED',authorityId:'grant:1'}]};
function fixture(t){const dir=fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(),'it-stopping-'))));t.after(()=>{if(!process.env.IRONTRELLIS_RETAIN_TEST_FIXTURES)fs.rmSync(dir,{recursive:true,force:true});});return dir;}

test('STOPPING is durable, blocks by presence and is idempotent only for identical bound facts',t=>{
 const dir=fixture(t), events=[], open=fs.openSync, sync=fs.fsyncSync, close=fs.closeSync, fds=new Map();
 fs.openSync=function(path,...args){const fd=open(path,...args);fds.set(fd,String(path));return fd;};
 fs.fsyncSync=function(fd){events.push(fds.get(fd));return sync(fd);};fs.closeSync=function(fd){fds.delete(fd);return close(fd);};syncBuiltinESMExports();
 t.after(()=>{fs.openSync=open;fs.fsyncSync=sync;fs.closeSync=close;syncBuiltinESMExports();});
 assert.equal(stoppingExists(dir,operationId),false);assert.deepEqual(createStopping(dir,record, liveAttempt(dir)),record);
 assert.deepEqual(events,[stoppingPath(dir,operationId),...(DIR_FSYNC?[dir]:[])]);assert.equal(stoppingExists(dir,operationId),true);
 const before=fs.readFileSync(stoppingPath(dir,operationId));assert.deepEqual(createStopping(dir,record, liveAttempt(dir)),record);
 assert.throws(()=>createStopping(dir,{...record,lapses:[{cause:'EXPIRED',authorityId:'grant:1'}]}, liveAttempt(dir)),e=>e.code==='ADMISSION_MISMATCH');
 assert.deepEqual(fs.readFileSync(stoppingPath(dir,operationId)),before);
});

test('an existing attempt refuses STOPPING creation',t=>{
 const dir=fixture(t);fs.writeFileSync(dispatchPaths(dir,operationId).attempt,'{}',{mode:0o600});
 assert.throws(()=>createStopping(dir,record, liveAttempt(dir)),e=>e.code==='DISPATCH_STARTED');assert.equal(stoppingExists(dir,operationId),false);
});

test('a dangling attempt symlink is present and blocks owner stop creation or cleanup',{ skip: WIN_SKIP_SYMLINK }, t=>{
 const dir=fixture(t),attempt=dispatchPaths(dir,operationId).attempt;
 fs.symlinkSync(join(dir,'missing-target'),attempt);
 assert.throws(()=>ensureBoundStopping(dir,record, liveAttempt(dir)),e=>e.code==='DISPATCH_STARTED');
 assert.equal(stoppingExists(dir,operationId),false);
 fs.unlinkSync(attempt);createStopping(dir,record, liveAttempt(dir));fs.symlinkSync(join(dir,'missing-target'),attempt);
 assert.throws(()=>clearRecordedStopping(dir,record, liveAttempt(dir)),e=>e.code==='DISPATCH_STARTED');
 assert.equal(stoppingExists(dir,operationId),true);
});

test('owner reconciliation preserves an earlier marker when new lapse facts appear',t=>{
 const dir=fixture(t);createStopping(dir,record, liveAttempt(dir));
 assert.deepEqual(readStopping(dir,operationId),record);
 const later={...record,lapses:[...record.lapses,{cause:'FENCED'}]};
 assert.deepEqual(ensureBoundStopping(dir,later, liveAttempt(dir)),record);
 assert.throws(()=>ensureBoundStopping(dir,{...later,admissionEventId:'admission:other'}, liveAttempt(dir)),e=>e.code==='ADMISSION_MISMATCH');
 fs.writeFileSync(dispatchPaths(dir,operationId).attempt,'{}',{mode:0o600});
 assert.throws(()=>ensureBoundStopping(dir,later, liveAttempt(dir)),e=>e.code==='DISPATCH_STARTED');
});

test('closure cleanup requires the exact marker and refuses an existing attempt',t=>{
 const dir=fixture(t),path=stoppingPath(dir,operationId);createStopping(dir,record, liveAttempt(dir));
 assert.throws(()=>clearRecordedStopping(dir,{...record,admissionEventId:'admission:other'}, liveAttempt(dir)),e=>e.code==='ADMISSION_MISMATCH');
 assert.equal(stoppingExists(dir,operationId),true);
 const attempt=dispatchPaths(dir,operationId).attempt;fs.writeFileSync(attempt,'{}',{mode:0o600});
 assert.throws(()=>clearRecordedStopping(dir,record, liveAttempt(dir)),e=>e.code==='DISPATCH_STARTED');
 assert.equal(stoppingExists(dir,operationId),true);fs.unlinkSync(attempt);
 const events=[],open=fs.openSync,sync=fs.fsyncSync,close=fs.closeSync,fds=new Map();
 fs.openSync=function(name,...args){const fd=open(name,...args);fds.set(fd,String(name));return fd;};
 fs.fsyncSync=function(fd){events.push(fds.get(fd));return sync(fd);};
 fs.closeSync=function(fd){fds.delete(fd);return close(fd);};syncBuiltinESMExports();
 t.after(()=>{fs.openSync=open;fs.fsyncSync=sync;fs.closeSync=close;syncBuiltinESMExports();});
 clearRecordedStopping(dir,record, liveAttempt(dir));assert.equal(fs.existsSync(path),false);assert.deepEqual(events,DIR_FSYNC?[dir]:[]);
});

test('a directory sync failure after cleanup is reported as an uncertain cleanup',{ skip: WIN_SKIP_DIRSYNC }, t=>{
 const dir=fixture(t);createStopping(dir,record, liveAttempt(dir));
 const open=fs.openSync,sync=fs.fsyncSync,close=fs.closeSync,fds=new Map();let fired=false;
 fs.openSync=function(path,...args){const fd=open(path,...args);fds.set(fd,String(path));return fd;};
 fs.fsyncSync=function(fd){if(!fired&&fds.get(fd)===dir){fired=true;throw Object.assign(new Error('synthetic directory sync failure'),{code:'EIO'});}return sync(fd);};
 fs.closeSync=function(fd){fds.delete(fd);return close(fd);};syncBuiltinESMExports();
 t.after(()=>{fs.openSync=open;fs.fsyncSync=sync;fs.closeSync=close;syncBuiltinESMExports();});
 assert.throws(()=>clearRecordedStopping(dir,record, liveAttempt(dir)),e=>e.code==='EIO');
 assert.equal(fired,true);assert.equal(stoppingExists(dir,operationId),false,'unlink may have happened before the sync failed');
});

test('malformed and symbolic-link markers remain present and are never replaced',{ skip: WIN_SKIP_SYMLINK }, t=>{
 for(const variant of ['malformed','symlink']){
  const dir=fixture(t),path=stoppingPath(dir,operationId);
  if(variant==='malformed')fs.writeFileSync(path,'{',{mode:0o600});else fs.symlinkSync(join(dir,'missing'),path);
  assert.equal(stoppingExists(dir,operationId),true);assert.throws(()=>createStopping(dir,record, liveAttempt(dir)),e=>e.code===(variant==='malformed'?'INVALID_JSON':'ELOOP'));
  assert.equal(stoppingExists(dir,operationId),true);
 }
});

for(const stage of ['file','directory'])for(const retry of ['create','ensure'])test(`failed ${stage} fsync leaves marker as a stop on ${retry} retry`,{skip:stage==='directory'&&WIN_SKIP_DIRSYNC},t=>{
 const dir=fixture(t), open=fs.openSync, sync=fs.fsyncSync, close=fs.closeSync, fds=new Map();let fired=false;
 fs.openSync=function(path,...args){const fd=open(path,...args);fds.set(fd,String(path));return fd;};
 fs.fsyncSync=function(fd){const path=fds.get(fd);if(!fired&&path===(stage==='file'?stoppingPath(dir,operationId):dir)){fired=true;throw Object.assign(new Error('injected fsync failure'),{code:'EIO'});}return sync(fd);};
 fs.closeSync=function(fd){fds.delete(fd);return close(fd);};syncBuiltinESMExports();
 t.after(()=>{fs.openSync=open;fs.fsyncSync=sync;fs.closeSync=close;syncBuiltinESMExports();});
 assert.throws(()=>createStopping(dir,record, liveAttempt(dir)),e=>e.code==='EIO');assert.equal(fired,true);assert.equal(stoppingExists(dir,operationId),true);
 fs.fsyncSync=function(fd){if(fds.get(fd)===(stage==='file'?stoppingPath(dir,operationId):dir))throw Object.assign(new Error('persistent sync failure'),{code:'EIO'});return sync(fd);};syncBuiltinESMExports();
 const retryStop=()=>retry==='create'?createStopping(dir,record, liveAttempt(dir)):ensureBoundStopping(dir,record, liveAttempt(dir));
 assert.throws(retryStop,e=>e.code==='EIO');
 assert.equal(stoppingExists(dir,operationId),true,'a failed retry must leave dispatch stopped');
 const retried=[];
 fs.fsyncSync=function(fd){retried.push(fds.get(fd));return sync(fd);};syncBuiltinESMExports();
 assert.deepEqual(retryStop(),record);
 assert.deepEqual(retried,[stoppingPath(dir,operationId),...(DIR_FSYNC?[dir]:[])], 'retry must sync the retained file and its directory');
});

test('STOPPING bindings use Core identifiers, including the UTF-8 byte limit',t=>{
 const dir=fixture(t),max='é'.repeat(128),bound={...record,lapses:[{cause:'REVOKED',authorityId:max}]};
 assert.equal(createStopping(dir,bound, liveAttempt(dir)).lapses[0].authorityId,max);
 const other=fixture(t);assert.throws(()=>createStopping(other,{...record,lapses:[{cause:'REVOKED',authorityId:max+'x'}]}, liveAttempt(other)),e=>e.code==='ADMISSION_MISMATCH');
 assert.equal(stoppingExists(other,operationId),false);
});

test('multiple ordered authority lapses and OTHER are retained; duplicates are refused',t=>{
 const dir=fixture(t),multi={...record,lapses:[{cause:'EXPIRED',authorityId:'a'},{cause:'REVOKED',authorityId:'b'},{cause:'OTHER',code:'PROHIBITED'}]};
 assert.deepEqual(createStopping(dir,multi, liveAttempt(dir)),multi);
 const other=fixture(t), duplicate={...record,lapses:[{cause:'REVOKED',authorityId:'a'},{cause:'REVOKED',authorityId:'a'}]};
 assert.throws(()=>createStopping(other,duplicate, liveAttempt(other)),e=>e.code==='ADMISSION_MISMATCH');
 assert.equal(stoppingExists(other,operationId),false);
});

test('ambiguous stop carries no fabricated lapse and excludes attempts until exact cleanup',async t=>{
 const {createAmbiguousStop,readAmbiguousStop,clearAmbiguousStop,readAnyStop}=await import('../dist/stopping-files.js');
 const dir=fixture(t), {lapses,...binding}=record, ambiguous={...binding,version:'irontrellis-mcp-ambiguous/1',reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'};
 assert.deepEqual(createAmbiguousStop(dir,ambiguous, liveAttempt(dir)),ambiguous);assert.equal(stoppingExists(dir,operationId),true);
 assert.deepEqual(readAnyStop(dir,operationId),ambiguous);assert.equal(Object.hasOwn(readAmbiguousStop(dir,operationId),'lapses'),false);
 assert.throws(()=>createAmbiguousStop(dir,{...ambiguous,lapses}, liveAttempt(dir)),e=>e.code==='INVALID_INPUT'||e.code==='ADMISSION_MISMATCH');
 fs.writeFileSync(dispatchPaths(dir,operationId).attempt,'{}',{mode:0o600});assert.throws(()=>clearAmbiguousStop(dir,ambiguous, liveAttempt(dir)),e=>e.code==='DISPATCH_STARTED');
 fs.rmSync(dispatchPaths(dir,operationId).attempt);clearAmbiguousStop(dir,ambiguous, liveAttempt(dir));assert.equal(stoppingExists(dir,operationId),false);
});

for (const stage of ['file','directory']) test(`ambiguous marker retry re-syncs after ${stage} fsync failure`,{skip:stage==='directory'&&WIN_SKIP_DIRSYNC},async t=>{
 const {createAmbiguousStop}=await import('../dist/stopping-files.js');
 const dir=fixture(t),{lapses,...binding}=record,ambiguous={...binding,version:'irontrellis-mcp-ambiguous/1',reason:'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE'};
 const open=fs.openSync,sync=fs.fsyncSync,close=fs.closeSync,fds=new Map();let fired=false;
 fs.openSync=function(path,...args){const fd=open(path,...args);fds.set(fd,String(path));return fd;};
 fs.closeSync=function(fd){fds.delete(fd);return close(fd);};
 fs.fsyncSync=function(fd){if(!fired&&fds.get(fd)===(stage==='file'?stoppingPath(dir,operationId):dir)){fired=true;throw Object.assign(new Error('injected sync failure'),{code:'EIO'});}return sync(fd);};syncBuiltinESMExports();
 try {
  assert.throws(()=>createAmbiguousStop(dir,ambiguous, liveAttempt(dir)),e=>e.code==='EIO');assert.equal(fired,true);assert.equal(stoppingExists(dir,operationId),true);
  const retried=[];fs.fsyncSync=function(fd){retried.push(fds.get(fd));return sync(fd);};syncBuiltinESMExports();
  assert.deepEqual(createAmbiguousStop(dir,ambiguous, liveAttempt(dir)),ambiguous);assert.deepEqual(retried,[stoppingPath(dir,operationId),...(DIR_FSYNC?[dir]:[])]);
 } finally {fs.openSync=open;fs.fsyncSync=sync;fs.closeSync=close;syncBuiltinESMExports();}
});
