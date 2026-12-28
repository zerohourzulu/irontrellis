// MR-212 (L11): the two-hop TLS tests skip for a missing openssl only on Windows. On Linux and macOS a machine without
// openssl runs them and they go red (as before f21), so the gate cannot pass with the 8 tests silently skipped.
// The two-hop file runs in a child process with an empty PATH (no openssl), and its TAP output is read.
import "../../../scripts/test-runner-only.mjs"; import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
// This file sits in test/ (not src/), so its child launch stays out of the gateway src spawn allowlist (T-SPAWN-00).
const TWOHOP=join(dirname(fileURLToPath(import.meta.url)),'..','src','http-twohop-test.test.mjs');
test('L11: without openssl on PATH, on Linux and macOS the 8 two-hop TLS tests run and fail on the missing openssl; none is skipped',{skip:process.platform==='win32'&&'the skip for a missing openssl applies on Windows by design',timeout:300000},()=>{
 const dir=mkdtempSync(join(tmpdir(),'twohop-skip-')),bin=join(dir,'bin'),tmp=join(dir,'tmp');
 try{
  mkdirSync(bin);mkdirSync(tmp);
  const env={...process.env,PATH:bin,TMPDIR:tmp,TMP:tmp,TEMP:tmp};delete env.NODE_TEST_CONTEXT;
  const r=spawnSync(process.execPath,['--test','--test-reporter=tap','--test-concurrency=1',TWOHOP],{env,encoding:'utf8',timeout:240000});
  assert.equal(r.error,undefined,String(r.error));
  const out=r.stdout+r.stderr,count=name=>Number(new RegExp('^# '+name+' (\\d+)$','m').exec(out)?.[1]);
  assert.equal(out.includes('needs the openssl program on PATH'),false,'no two-hop test may be skipped for a missing openssl outside Windows');
  assert.equal(count('skipped')||count('skip')||0,0,'skipped tests: '+out.slice(-1500));
  assert.equal(count('tests'),8,out.slice(-1500));
  assert.equal(count('fail'),8,'each of the 8 goes red without openssl: '+out.slice(-1500));
  assert.match(out,/openssl/i,'the failures name the missing openssl');
  assert.notEqual(r.status,0);
 }finally{rmSync(dir,{recursive:true,force:true});}
});
