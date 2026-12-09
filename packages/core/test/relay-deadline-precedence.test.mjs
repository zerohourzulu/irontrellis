// Accepted ledger06 E10: authentic full-chain writer/replay refusal precedence.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createRelayFixture } from './support/relay-fixture.mjs';
import { openRelayOperator } from '../src/store.ts';
import { replay } from '../src/index.ts';
import { IronTrellisError } from '../src/input.ts';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('E10 RCR-CORE-02: signed seq250 RESCHEDULED writer and replay prefer DEADLINE to FULL', { timeout: 90_000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('deadline-full'), intentId = seeded.intentId;
  const out = process.env.RELAY_E10_EVIDENCE ?? join(f.directory, 'e10-evidence'); mkdirSync(out, { recursive: true });
  const observation = { scope: 'Accepted E10 native authentic writer/replay corner only; no VM/global claim.', cases: [] };
  let signs = 0, hostCalls = 0;
  const operator = await openRelayOperator({ ...f.local, ...f.operatorSigner, storageBinding: f.storageBinding,
    signHash(hash) { signs++; return f.operatorSigner.signHash(hash); } }, { dispatchNotStarted() { hostCalls++; return true; } });
  try {
    for (let seq = 1; seq <= 250; seq++) await operator.record({ intentId, kind: 'RESCHEDULED', commandId: `fill:${seq}`, reason: 'E10-fill', expiresAt: f.clock.now() + 120_000 + seq });
    const chain = f.state().relays.get(intentId), prefix = f.events(), before = f.historyBytes(), initialSigns = signs, initialHosts = hostCalls;
    observation.chain = chain; observation.prefixRecords = prefix.length; observation.prefixSHA256 = sha(before);
    observation.fill = { actualRescheduledRows: prefix.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === intentId && event.data.kind === 'RESCHEDULED').length, signs, hostCalls };
    writeFileSync(join(out, 'full-signed-prefix.history.jsonl'), before);
    writeFileSync(join(out, 'full-prefix.events.json'), JSON.stringify(prefix) + '\n');
    assert.equal(chain.seq, 250); assert.equal(chain.status, 'PENDING'); assert.equal(observation.fill.actualRescheduledRows, 250);
    for (const [label, expiresAt, expected] of [
      ['same-deadline-and-full', chain.expiresAt, 'RELAY_DEADLINE'],
      ['past-deadline-and-full', f.clock.now(), 'RELAY_DEADLINE'],
      ['valid-deadline-and-full', chain.expiresAt + 1000, 'RELAY_CHAIN_FULL'],
    ]) {
      const input = { intentId, kind: 'RESCHEDULED', commandId: `E10:${label}`, reason: 'E10-precedence', expiresAt };
      let error;
      try { await operator.record(input); } catch (caught) { error = caught; }
      const vector = await f.signedCompensation(input, { events: prefix });
      const replayed = replay([...prefix, vector]);
      const item = { label, expected, input, authenticWriterError: error instanceof IronTrellisError,
        writer: error === undefined ? null : { code: error.code, mayHaveCommitted: error.mayHaveCommitted, ...(Object.hasOwn(error, 'detail') ? { detail: error.detail } : {}) },
        replay: { status: replayed.status, ...(Object.hasOwn(replayed, 'position') ? { position: replayed.position } : {}), ...(Object.hasOwn(replayed, 'code') ? { code: replayed.code } : {}), ...(Object.hasOwn(replayed, 'reason') ? { reason: replayed.reason } : {}) },
        writerSignsDelta: signs - initialSigns, hostCallsDelta: hostCalls - initialHosts, historyUnchanged: f.historyBytes().equals(before), vector };
      observation.cases.push(item);
    }
    for (const item of observation.cases) {
      assert.equal(item.authenticWriterError, true);
      assert.equal(item.writer.code, 'TRANSITION_REJECTED'); assert.equal(item.writer.mayHaveCommitted, false);
      assert.equal(item.writer.detail.reason, item.expected, item.label);
      assert.equal(item.replay.status, 'REJECTED'); assert.equal(item.replay.position, prefix.length);
      assert.ok(item.replay.code === item.expected || item.replay.reason.startsWith(item.expected + ':'), JSON.stringify(item.replay));
      assert.equal(item.writerSignsDelta, 0); assert.equal(item.hostCallsDelta, 0); assert.equal(item.historyUnchanged, true);
    }
  } finally {
    await operator.close(); observation.finalSHA256 = sha(f.historyBytes());
    writeFileSync(join(out, 'after-refusals.history.jsonl'), f.historyBytes());
    writeFileSync(join(out, 'OBSERVATION-01.json'), JSON.stringify(observation, null, 2) + '\n');
    t.diagnostic(JSON.stringify({ fill: observation.fill, cases: observation.cases.map(({ vector, ...item }) => item), prefixSHA256: observation.prefixSHA256, finalSHA256: observation.finalSHA256 }));
  }
});
