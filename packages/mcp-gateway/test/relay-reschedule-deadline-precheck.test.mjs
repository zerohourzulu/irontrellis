// Accepted E10 plus §6.7 step9: deadline/UNCHANGED precede full-chain refusal.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { createHash } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { openRelayOperator } from '@ramex-labs/irontrellis/adapter';
import { relayReschedule } from '../dist/operations.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
test('E10 Gateway: seq250 reschedule preserves deadline-invalid and UNCHANGED before FULL', { timeout: 90_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'e10-command-precheck' }), operator = await f.installOperator();
  const out = process.env.RELAY_E10_GATEWAY_EVIDENCE ?? join(f.directory, 'e10-command-evidence'); mkdirSync(out, { recursive: true });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'E10-command-precheck' });
  const now = Math.max(Date.now(), f.state().head.canonicalTime) + 1; f.local.now = () => now;
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  const handle = await openRelayOperator({ ...f.local, session: operator.session, credential: operator.pair.credential,
    signHash: operator.signHash, storageBinding: f.binding() }, { dispatchNotStarted: f.hostDispatchNotStarted });
  const observation = { scope: 'Native public reschedule deadline/full precheck only; no VM/whole relay claim.', cases: [] };
  const descriptor = Object.getOwnPropertyDescriptor(crypto, 'sign'); let signs = 0;
  try {
    for (let seq = 1; seq <= 250; seq++) await handle.record({ intentId: f.operationId, kind: 'RESCHEDULED', commandId: `fill:${seq}`, reason: 'E10-fill', expiresAt: now + 120_000 + seq });
    await handle.close();
    const before = f.historyBytes(), chain = f.state().relays.get(f.operationId);
    observation.chain = chain; observation.beforeSHA256 = sha(before); observation.now = now;
    writeFileSync(join(out, 'before-commands.history.jsonl'), before);
    assert.equal(chain.seq, 250); assert.equal(chain.status, 'PENDING');
    crypto.sign = function (...args) { signs++; return descriptor.value.apply(this, args); }; syncBuiltinESMExports();
    for (const [label, expiresAt, status, reason] of [
      ['same-current-deadline', chain.expiresAt, 'UNCHANGED', undefined],
      ['past-deadline', now, 'REFUSED', 'RELAY_DEADLINE_INVALID'],
      ['beyond-30days', now + 2_592_000_001, 'REFUSED', 'RELAY_DEADLINE_INVALID'],
      ['valid-new-deadline', chain.expiresAt + 1000, 'REFUSED', 'RELAY_CHAIN_FULL'],
    ]) {
      const result = await relayReschedule({ configFile: f.configFile, operationId: f.operationId, commandId: `E10:${label}`,
        operatorSession: operator.session, operatorKey: operator.keyFile, expiresAt, now: () => now });
      observation.cases.push({ label, expiresAt, expected: { status, ...(reason === undefined ? {} : { reason }) }, result,
        signs, historyUnchanged: f.historyBytes().equals(before), attemptPresent: existsSync(f.paths().attempt), providerCalls: f.countCalls() });
    }
    for (const item of observation.cases) {
      assert.equal(item.result.status, item.expected.status, item.label);
      assert.equal(item.result.reason, item.expected.reason, item.label);
      assert.equal(item.result.written, false); assert.equal(item.signs, 0); assert.equal(item.historyUnchanged, true);
      assert.equal(item.attemptPresent, false); assert.equal(item.providerCalls, 0);
    }
  } finally {
    Object.defineProperty(crypto, 'sign', descriptor); syncBuiltinESMExports(); observation.nativeSignRestored = crypto.sign === descriptor.value;
    await handle.close(); await gateway.close(); observation.afterSHA256 = sha(f.historyBytes());
    writeFileSync(join(out, 'after-commands.history.jsonl'), f.historyBytes());
    const provider = join(f.directory, 'case', 'tickets.calls.jsonl'); writeFileSync(join(out, 'provider.calls.jsonl'), existsSync(provider) ? readFileSync(provider) : Buffer.alloc(0));
    writeFileSync(join(out, 'OBSERVATION-01.json'), JSON.stringify(observation, null, 2) + '\n');
    t.diagnostic(JSON.stringify({ cases: observation.cases.map(({ result, ...item }) => ({ ...item, result: { status: result.status, reason: result.reason, written: result.written } })), nativeSignRestored: observation.nativeSignRestored }));
  }
});
