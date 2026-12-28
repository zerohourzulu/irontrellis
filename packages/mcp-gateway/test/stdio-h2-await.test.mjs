import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { ProtectedStdioTransport } from '../src/stdio.ts';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';

const child = `require('node:readline').createInterface({input:process.stdin}).on('line',l=>{const m=JSON.parse(l);process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:m.id,result:{}})+'\\n')})`;
function fixture(t) {
  const transport = new ProtectedStdioTransport({id:'synthetic-h2-rate',command:process.execPath,args:['-e',child]});
  const messages = [];
  transport.onmessage = m => messages.push(m);
  t.after(async () => { setH2AwaitHook(undefined); await transport.close(); });
  h2Trace.length = 0;
  return { transport, messages };
}
// Sweep row (SWEEP-WALL-CLOCK.md, high): these tests check the ORDER of the transport's named awaits against a real child
// (`node -e` above), not their speed. AWAIT_BOUND_MS only stops a hung await; it is a duration of the machine (a slow shared
// runner starting the child), not a product promise. It used to be 300 ms.
const AWAIT_BOUND_MS = 10_000;
async function bounded(p) {
  let timer;
  try { return await Promise.race([p,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error(`AWAIT_DID_NOT_SETTLE within AWAIT_BOUND_MS (${AWAIT_BOUND_MS} ms)`)),AWAIT_BOUND_MS);})]); }
  finally { clearTimeout(timer); }
}
// Sweep row (SWEEP-WALL-CLOCK.md, high): until() waits for an observation (an await entered, the real child's echo arriving).
// OBSERVATION_BOUND_MS only stops a wait that never ends; it is a duration of the machine (a slow shared runner), not a product
// promise. It used to be 300 ms, which included the child's Node start-up before its echo.
const OBSERVATION_BOUND_MS = 10_000;
async function until(predicate) {
  const deadline = Date.now() + OBSERVATION_BOUND_MS;
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error(`OBSERVATION_TIMEOUT: not seen within OBSERVATION_BOUND_MS (${OBSERVATION_BOUND_MS} ms)`);
    await delay(2);
  }
}

test('spawn await remains observable and settles after an asynchronous injection', async t => {
  const { transport } = fixture(t);
  setH2AwaitHook(async name => { if(name === 'stdio/await-001')await delay(30); });
  await bounded(transport.start());
  assert.deepEqual(h2Trace.filter(x=>x.kind==='AWAIT').map(x=>x.name),['stdio/await-001']);
});

test('write await injection finishes before request bytes reach the real child', async t => {
  const { transport, messages } = fixture(t);
  await transport.start();
  let release, entered = false;
  const hold = new Promise(resolve => {release=resolve;});
  t.after(()=>release());
  setH2AwaitHook(name=>{if(name==='stdio/await-002'){entered=true;return hold;}});
  const sending=transport.send({jsonrpc:'2.0',id:1,method:'echo'});
  await until(()=>entered);await delay(20);assert.equal(messages.length,0);
  release();await bounded(sending);await until(()=>messages.length===1);
  assert.equal(messages[0].id,1);
});

test('close waits on its named injection then settles from the existing child-exit promise', async t => {
  const { transport } = fixture(t);await transport.start();
  let release, entered=false, settled=false;
  const hold=new Promise(resolve=>{release=resolve;});t.after(()=>release());
  setH2AwaitHook(name=>{if(name==='stdio/await-003'){entered=true;return hold;}});
  const closing=transport.close().then(()=>{settled=true;});
  await until(()=>entered);await delay(20);assert.equal(settled,false);
  release();await bounded(closing);assert.equal(settled,true);
  assert.ok(h2Trace.some(x=>x.name==='stdio/await-003'));
});


test('failed spawn preserves ENOENT after an asynchronous injection without an unhandled rejection', async t => {
  const transport = new ProtectedStdioTransport({id:'synthetic-missing-child',command:'/__irontrellis_synthetic_missing_executable__',args:[]});
  t.after(async()=>{setH2AwaitHook(undefined);await transport.close();});
  setH2AwaitHook(async name=>{if(name==='stdio/await-001')await delay(30);});
  await assert.rejects(bounded(transport.start()),error=>error.code==='ENOENT');
});
