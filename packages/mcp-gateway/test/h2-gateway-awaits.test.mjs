import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDemoCase } from '../dist/demo.js';
import { createGateway } from '../dist/gateway.js';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { tracked } from './support/tmp.mjs';

async function fixture(t) {
  const root = tracked(mkdtempSync(join(tmpdir(), 'h2-gateway-await-')));
  const f = await createDemoCase(join(root, 'case'), { mode: 'per-call', recordCalls: true });
  const gateway = await createGateway({ ...f.config, local: f.local });
  t.after(async () => { setH2AwaitHook(undefined); await gateway.close().catch(() => {}); rmSync(root, { recursive: true, force: true }); });
  return { ...f, gateway };
}
const tickets = f => readdirSync(f.directory).filter(name => /^ticket-\d+\.json$/.test(name));

test('H2 gateway await trace: unanchored named boundaries preserve V1/V2 and the synchronous durable start', async t => {
  const f = await fixture(t); h2Trace.length = 0;
  assert.equal((await f.gateway.run('create_incident_ticket', { title: 'trace-control' })).status, 'FORWARDED');
  const trace = h2Trace.slice(), validations = trace.map((entry, index) => ({ ...entry, index })).filter(entry => entry.kind === 'VALIDATE');
  assert.deepEqual(validations.map(entry => entry.name), ['V1', 'V2']);
  for (const [start, kind] of [[validations[0].index, 'DISPATCH_START'], [validations[1].index, 'OUTCOME_APPEND']]) {
    const end = trace.findIndex(entry => entry.kind === kind); assert.ok(end > start);
    assert.ok(trace.slice(start, end).every(entry => !['AWAIT', 'UNLOCK'].includes(entry.kind)));
  }
  const counts = new Map(), outcome = trace.findIndex(entry => entry.kind === 'OUTCOME_APPEND');
  const boundaries = trace.map((entry, index) => ({ ...entry, index })).filter(entry => entry.kind === 'AWAIT' && /^(gateway|upstream|stdio|records|anchor-barrier)\//.test(entry.name)).map(entry => {
    const occurrence = (counts.get(entry.name) ?? 0) + 1; counts.set(entry.name, occurrence);
    return { name: entry.name, occurrence, afterOutcomeAppend: entry.index > outcome };
  });
  assert.ok(boundaries.some(entry => entry.name.startsWith('gateway/')));
  assert.ok(boundaries.some(entry => entry.name.startsWith('upstream/')));
  assert.ok(boundaries.some(entry => entry.name.startsWith('stdio/')));
  console.log(JSON.stringify({ gatewayNamedAwaitOccurrences: boundaries }));
  assert.equal(boundaries.some(entry => entry.afterOutcomeAppend), false,
    'an empty optional-report list must not add a post-settlement await');
  // This incremental matrix covers this unanchored default-recording fixture.
  // Configured extra reporting and remote witness paths need separate review.
  for (const boundary of boundaries) for (const mutation of ['same-size-prefix', 'torn-tail', 'head']) {
    await t.test(`${boundary.name}#${boundary.occurrence}: ${mutation}`, async sub => {
      const sample = await fixture(sub), beforeTickets = tickets(sample); let visits = 0, injected = false, bytesAfter;
      setH2AwaitHook(name => {
        if (name !== boundary.name || ++visits !== boundary.occurrence) return;
        injected = true;
        if (mutation === 'same-size-prefix') {
          const old = statSync(sample.local.historyFile), bytes = readFileSync(sample.local.historyFile);
          const at = bytes.indexOf(Buffer.from('"worker"')); assert.ok(at >= 0); bytes[at + 1] ^= 1;
          writeFileSync(sample.local.historyFile, bytes); utimesSync(sample.local.historyFile, old.atime, old.mtime);
        } else if (mutation === 'torn-tail') writeFileSync(sample.local.historyFile, Buffer.concat([readFileSync(sample.local.historyFile), Buffer.from('{"unfinished":')]));
        else writeFileSync(sample.local.historyFile + '.head', '{malformed\n');
        bytesAfter = readFileSync(sample.local.historyFile);
      });
      const result = await sample.gateway.run('create_incident_ticket', { title: 'await-tamper' });
      assert.equal(injected, true, 'the exact observed gateway-origin await occurrence was reached');
      assert.deepEqual(readFileSync(sample.local.historyFile), bytesAfter, 'no history append follows the tamper');
      const dispatched = tickets(sample).length > beforeTickets.length;
      if (dispatched) assert.equal(result.canonicalDisposition, 'OUTCOME_UNKNOWN', JSON.stringify(result));
      else assert.notEqual(result.status, 'FORWARDED', JSON.stringify(result));
    });
  }
});
