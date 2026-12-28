// GATEWAY-RATE-01, the two bounds (the Coordinator's ruling on Astra's review 20261110T132934Z). The send-admission quota
// (a request takes its reply's slot before it is written) and the raw arrival cap (every received frame counts at arrival).
// Astra's five review controls, adapted to this tree (her finding is now a regression: it must trip at the 1,025th arrival),
// and a contrast: the same 2,048 replies once the first 1,024 have aged out of the window all pass.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { ProtectedStdioTransport, UpstreamFrameWindow } from "../dist/stdio.js";

const child = `
const held = [];
const reply = id => process.stdout.write(JSON.stringify({jsonrpc:'2.0',id,result:{}})+'\\n');
require('node:readline').createInterface({input:process.stdin}).on('line', line => {
  const m = JSON.parse(line);
  if(m.method === 'hold') held.push(m.id);
  else if(m.method === 'echo') reply(m.id);
  else if(m.method === 'notifications/release') for(const id of held.splice(0)) reply(id);
  else if(m.method === 'notifications/repeat') reply(m.params.id);
  else if(m.method === 'notifications/flood') for(let i=0;i<m.params.count;i++)
    process.stdout.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/message',params:{i}})+'\\n');
});`;

async function fixture(t, options, clock = () => 0) {
  const transport = new ProtectedStdioTransport({ id: "synthetic-review", command: process.execPath, args: ["-e", child] }, options);
  const messages = [], errors = [], waiting = new Set();
  const update = () => { for (const check of [...waiting]) check(); };
  transport.onmessage = (message) => { messages.push({ message, at: clock() }); update(); };
  transport.onerror = (error) => { errors.push(error); update(); };
  transport.onclose = update;
  t.after(() => transport.close());
  await transport.start();
  const until = (predicate) => new Promise((resolve, reject) => {
    let timer;
    const check = () => { if (!predicate()) return; waiting.delete(check); clearTimeout(timer); resolve(); };
    timer = setTimeout(() => { waiting.delete(check); reject(new Error("TEST_RESPONSE_TIMEOUT")); }, 5000);
    waiting.add(check); check();
  });
  return { transport, messages, errors, until,
    request: (id, method = "echo") => transport.send({ jsonrpc: "2.0", id, method }),
    notify: (method, params = {}) => transport.send({ jsonrpc: "2.0", method: `notifications/${method}`, params }) };
}

test("Astra's control: an exhausted send quota refuses before the next request is written", { timeout: 10000 }, async (t) => {
  const f = await fixture(t, { maxFrames: 2, windowMs: 1000, now: () => 0 });
  await f.request(1, "hold"); await f.request(2, "hold");
  await assert.rejects(f.request(3, "hold"), (error) => error.code === "UPSTREAM_RATE_LIMIT" && error.reason === "BEFORE_DISPATCH");
  await f.notify("release"); await f.until(() => f.messages.length === 2);
  assert.deepEqual(f.messages.map((row) => row.message.id), [1, 2]); assert.deepEqual(f.errors, []);
});

test("Astra's control: unsolicited output still closes on the named frame rate", { timeout: 10000 }, async (t) => {
  const f = await fixture(t, { maxFrames: 2, windowMs: 1000, now: () => 0 });
  await f.notify("flood", { count: 3 }); await f.until(() => f.errors.length > 0);
  assert.equal(f.messages.length, 2); assert.equal(f.errors[0].code, "UPSTREAM_RATE_LIMIT");
});

test("Astra's control: a repeated reply id consumes fresh quota after its first reply", { timeout: 10000 }, async (t) => {
  const f = await fixture(t, { maxFrames: 2, windowMs: 1000, now: () => 0 });
  await f.request(1); await f.until(() => f.messages.length === 1);
  await f.notify("repeat", { id: 1 }); await f.until(() => f.messages.length === 2);
  await f.notify("repeat", { id: 1 }); await f.until(() => f.errors.length > 0);
  assert.equal(f.messages.length, 2); assert.equal(f.errors[0].code, "UPSTREAM_RATE_LIMIT");
});

test("Astra's control: sharing the window preserves the send quota across connections", { timeout: 10000 }, async (t) => {
  const window = new UpstreamFrameWindow({ maxFrames: 1, windowMs: 1000, now: () => 0 });
  const first = await fixture(t, { window }); await first.request(1); await first.until(() => first.messages.length === 1);
  await first.transport.close();
  const second = await fixture(t, { window });
  await assert.rejects(second.request(2), (error) => error.code === "UPSTREAM_RATE_LIMIT" && error.reason === "BEFORE_DISPATCH");
});

/** Astra's finding: 1,024 held requests at 0, their replies at 1,000 ms, then at `secondAt` ms another 1,024 echo requests. */
async function delayedReplies(t, secondAt) {
  let clock = 0;
  const f = await fixture(t, { now: () => clock }, () => clock);
  for (let id = 0; id < 1024; id++) await f.request(id, "hold");
  clock = 1000; await f.notify("release"); await f.until(() => f.messages.length === 1024);
  clock = secondAt;
  for (let id = 1024; id < 2048; id++) { try { await f.request(id); } catch { break; } }
  await f.until(() => f.messages.length === 2048 || f.errors.length > 0);
  return f;
}

test("regression (Astra's finding): 2,048 arrivals within 59 s trip the raw arrival cap at the 1,025th", { timeout: 20000 }, async (t) => {
  const f = await delayedReplies(t, 60000);
  assert.equal(f.messages.length, 1024, "exactly 1,024 frames are delivered; the 1,025th arrival within 60 s closes the connection");
  assert.equal(f.errors[0]?.code, "UPSTREAM_RATE_LIMIT");
  assert.equal(f.errors[0]?.reason, "AFTER_DISPATCH");
});

test("contrast: the same 2,048 replies once the first 1,024 have left the window all arrive", { timeout: 20000 }, async (t) => {
  const f = await delayedReplies(t, 61000);
  assert.equal(f.messages.length, 2048);
  assert.deepEqual(f.errors, []);
});
