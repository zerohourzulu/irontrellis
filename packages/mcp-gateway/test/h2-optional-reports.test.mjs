// Configured optional reporting is a separate coverage slice from the default
// first-dispatch path. Extra auxiliary validations are reported, not hidden.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPair, signHashWith, envelopeSigningHash, openHistoryStore } from '@ramex-labs/irontrellis';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { tracked } from './support/tmp.mjs';

async function fixture(t, kind, budgeted = false) {
  const root = tracked(mkdtempSync(join(tmpdir(), 'h2-optional-reports-')));
  const f = await createDemoCase(join(root, 'case'), { mode: 'per-call', recordCalls: true });
  const vendor = kind === 'receipt' ? generateKeyPair('ed25519', 'vendor:1') : undefined;
  if (vendor) await f.owner.registerCounterparty({ counterpartyId: 'vendor', keys: [{ keyId: 'vendor:1', scheme: 'ed25519', credential: vendor.credential }] });
  const report = kind === 'receipt' ? {} : kind === 'effect' ? { effect: { metric: 'tickets', unit: 'ticket', amount: '1' } } : { refusal: { code: 'QUEUE_CLOSED' } };
  writeFileSync(join(f.directory, 'tickets.control.json'), JSON.stringify({ ...(kind === 'refusal' ? { error: true } : {}), report: { irontrellis: report } }));
  const tools = f.config.tools.map(tool => ({ ...tool, records: [kind] }));
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const local = budgeted ? { ...f.local, refusalPolicy: { coalesceMs: 0, maxPerMinute: 6, recordBudgetMs: 1 } } : f.local;
  const connectorSigner = budgeted ? { session: f.connectorSigner.session, async signHash(hash) { await held; return f.connectorSigner.signHash(hash); } } : f.connectorSigner;
  const gateway = await createGateway({ ...f.config, local, connectorSigner, tools });
  t.after(async () => { setH2AwaitHook(undefined); release(); await gateway.close().catch(() => {}); f.owner.close(); rmSync(root, { recursive: true, force: true }); });
  // A synthetic counterparty signs the actual just-admitted operation, before
  // the real local upstream receives its call. Yield first so V1 unlocks; this
  // fixture only changes the upstream response control file, never history.
  const beforeAwait = name => {
    if (!vendor || name !== 'upstream/await-004') return;
    return (async () => {
      await Promise.resolve();
      const store = openHistoryStore(f.local.historyFile); let body;
      try {
        const state = store.state(), [intentId, declaration] = [...state.intentDeclarations].at(-1);
        body = { version: 'irontrellis-counterparty-receipt/2', historyId: state.eventHistoryHashes[0], counterpartyId: 'vendor', keyId: 'vendor:1', logicalId: intentId,
          intentDigest: declaration.declarationDigest, payloadDigest: '0x' + 'cd'.repeat(32), amount: '1', outcome: 'DELIVERED', observedAt: Date.now(), previousReceiptDigest: null };
      } finally { store.close(); }
      const envelope = { ...body, signature: await signHashWith(vendor)(envelopeSigningHash(body)) };
      writeFileSync(join(f.directory, 'tickets.control.json'), JSON.stringify({ report: { irontrellis: { counterpartyReceipt: envelope } } }));
    })();
  };
  return { ...f, local, gateway, beforeAwait, release };
}
const tickets = f => readdirSync(f.directory).filter(name => /^ticket-\d+\.json$/.test(name)).length;
const calls = f => f.gateway.run('create_incident_ticket', { title: 'configured optional report' });

for (const kind of ['effect', 'refusal', 'receipt']) test(`H2 optional ${kind}: post-outcome recording awaits cannot append after tamper`, async t => {
  const f = await fixture(t, kind); h2Trace.length = 0;
  setH2AwaitHook(f.beforeAwait);
  const control = await calls(f);
  const key = kind === 'effect' ? 'effect' : kind === 'receipt' ? 'counterpartyReceipt' : 'upstreamRefusal';
  assert.equal(control.status, 'FORWARDED'); assert.ok(control[key], JSON.stringify(control)); assert.equal(control[key].recorded, true, JSON.stringify(control));
  const trace = h2Trace.slice(), outcome = trace.findIndex(e => e.kind === 'OUTCOME_APPEND'); assert.ok(outcome >= 0);
  const counts = new Map();
  const boundaries = trace.flatMap((entry, index) => {
    if (entry.kind !== 'AWAIT') return [];
    const occurrence = (counts.get(entry.name) ?? 0) + 1; counts.set(entry.name, occurrence);
    return index > outcome ? [{ name: entry.name, occurrence }] : [];
  });
  assert.ok(boundaries.some(e => e.name === 'gateway/await-020'));
  assert.ok(boundaries.some(e => e.name.startsWith('records/')));
  assert.ok(boundaries.some(e => e.name === 'execution/guardedSigner/signHash:1'));
  console.log(JSON.stringify({ kind, postOutcomeAwaitOccurrences: boundaries, validations: trace.filter(e => e.kind === 'VALIDATE').map(e => e.name) }));
  for (const boundary of boundaries) for (const mutation of ['same-size-prefix', 'torn-tail', 'head']) {
    await t.test(`${boundary.name}#${boundary.occurrence} ${mutation}`, async sub => {
      const sample = await fixture(sub, kind); let visits = 0, injected = false, bytesAfter, recordAlreadyPresent;
      setH2AwaitHook(name => {
        const preparation = sample.beforeAwait(name);
        if (name !== boundary.name || ++visits !== boundary.occurrence) return preparation;
        injected = true; const path = sample.local.historyFile;
        const recordType = kind === 'effect' ? 'EFFECT_RECORDED' : kind === 'receipt' ? 'COUNTERPARTY_RECEIPT_RECORDED' : 'REQUEST_REFUSED';
        recordAlreadyPresent = readFileSync(path, 'utf8').includes(`"type":"${recordType}"`);
        if (mutation === 'same-size-prefix') {
          // Normalize and capture the mutation boundary's timestamp, then
          // preserve that exact size/mtime across the old-line modification.
          const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
          const before = statSync(path, { bigint: true }), bytes = readFileSync(path);
          const at = bytes.indexOf(Buffer.from('"worker"')); assert.ok(at >= 0); bytes[at + 1] ^= 1;
          writeFileSync(path, bytes); utimesSync(path, second, second);
          const after = statSync(path, { bigint: true }); assert.equal(after.size, before.size); assert.equal(after.mtimeNs, before.mtimeNs);
        } else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
        else writeFileSync(path + '.head', '{malformed\n');
        bytesAfter = readFileSync(path);
      });
      const result = await calls(sample);
      await sample.gateway.close(); // also drains a write which outlives its response budget
      assert.equal(injected, true, 'the exact observed post-outcome boundary must be reached');
      assert.equal(tickets(sample), 1, 'one real upstream effect preceded the optional-report mutation');
      assert.deepEqual(readFileSync(sample.local.historyFile), bytesAfter, 'no later trusted history append after mutation');
      // A report already appended before this injection remains historical
      // evidence. The control is no NEW append after the changed bytes; it is
      // not a claim that an earlier valid append is retroactively cancelled.
      assert.equal(result[key]?.recorded, recordAlreadyPresent, JSON.stringify(result));
      console.log(JSON.stringify({ kind, boundary, mutation, status: result.status, canonicalDisposition: result.canonicalDisposition, optionalReport: result[key], recordAlreadyPresent }));
    });
  }
});

for (const kind of ['effect', 'refusal', 'receipt']) for (const mutation of ['none', 'same-size-prefix', 'torn-tail', 'head']) {
  test(`H2 optional ${kind}: deadline keeps late writer owned through close, ${mutation}`, async t => {
    const f = await fixture(t, kind, true); setH2AwaitHook(f.beforeAwait);
    const result = await calls(f), key = kind === 'effect' ? 'effect' : kind === 'receipt' ? 'counterpartyReceipt' : 'upstreamRefusal';
    assert.equal(result.status, 'FORWARDED'); assert.deepEqual(result[key], { recorded: false, reason: 'RECORD_DEADLINE' });
    const path = f.local.historyFile;
    if (mutation === 'same-size-prefix') {
      const second = Math.floor(statSync(path).mtimeMs / 1000); utimesSync(path, second, second);
      const before = statSync(path, { bigint: true }), bytes = readFileSync(path), at = bytes.indexOf(Buffer.from('"worker"')); assert.ok(at >= 0);
      bytes[at + 1] ^= 1; writeFileSync(path, bytes); utimesSync(path, second, second);
      assert.equal(statSync(path, { bigint: true }).mtimeNs, before.mtimeNs); assert.equal(statSync(path, { bigint: true }).size, before.size);
    } else if (mutation === 'torn-tail') writeFileSync(path, Buffer.concat([readFileSync(path), Buffer.from('{"unfinished":')]));
    else if (mutation === 'head') writeFileSync(path + '.head', '{malformed\n');
    const bytesAfter = readFileSync(path); let closed = false;
    const closing = f.gateway.close(); closing.then(() => { closed = true; });
    await new Promise(resolve => setImmediate(resolve)); const premature = closed;
    f.release(); await closing;
    assert.equal(premature, false, 'gateway close retains a connector signer after its response budget');
    assert.equal(tickets(f), 1);
    const recordType = kind === 'effect' ? 'EFFECT_RECORDED' : kind === 'receipt' ? 'COUNTERPARTY_RECEIPT_RECORDED' : 'REQUEST_REFUSED';
    if (mutation === 'none') assert.ok(readFileSync(path, 'utf8').includes(`"type":"${recordType}"`), 'late valid report is recorded before close completes');
    else assert.deepEqual(readFileSync(path), bytesAfter, 'late invalid report cannot append after the caller has its deadline response');
  });
}
