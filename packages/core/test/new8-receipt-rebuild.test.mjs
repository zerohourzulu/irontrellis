import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import * as core from '../src/index.ts';
import { rebuildReplayState } from '../src/state-rebuild.ts';
import { counterpartyEnvelopeAmount, receiptByDigest, recordCounterpartyEnvelope } from '../src/state.ts';
import { envelopeDigest } from '../src/session-auth.ts';
import * as histories from './helpers/format2-histories.mjs';

test('receipt indexes match signed prefix replay and rebuild at each history position', async t => {
  const dir = histories.tempDir();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { events } = await histories.e2History(dir);
  assert.ok(events.some(e => e.type === 'COUNTERPARTY_RECEIPT_RECORDED'));
  for (let k = 0; k < events.length; k++) {
    const prefix = core.replay(events.slice(0, k + 1));
    assert.equal(prefix.status, 'ACCEPTED');
    const records = core.stateRecordsOf(prefix.state).map(({kind, key, record}) => ({kind, key, record}));
    const rebuilt = rebuildReplayState(records, events);
    const retained = new Set(events.slice(0, k + 1).filter(e => e.type === 'COUNTERPARTY_RECEIPT_RECORDED').map(e => envelopeDigest(e.data.envelope)));
    for (const event of events.slice(k + 1).filter(e => e.type === 'COUNTERPARTY_RECEIPT_RECORDED')) {
      const digest = envelopeDigest(event.data.envelope);
      if (!retained.has(digest)) assert.equal(receiptByDigest(rebuilt, digest), undefined, `future receipt at prefix ${k}`);
    }
    for (const event of events.slice(0, k + 1)) {
      if (event.type !== 'COUNTERPARTY_RECEIPT_RECORDED') continue;
      const { intentId, envelope } = event.data;
      const digest = envelopeDigest(envelope);
      // Match the old reverse history scan if a digest occurs more than once.
      const latest = events.slice(0, k + 1).findLast(e => e.type === 'COUNTERPARTY_RECEIPT_RECORDED' && envelopeDigest(e.data.envelope) === digest);
      for (const state of [prefix.state, rebuilt]) {
        assert.deepEqual(receiptByDigest(state, digest), { intentId: latest.data.intentId, eventId: latest.id });
        assert.equal(counterpartyEnvelopeAmount(state, intentId, envelope.counterpartyId, digest), envelope.amount);
      }
    }
  }
  const original = core.replay(events).state;
  const fork = core.forkReplayState(original);
  const digest = `0x${'e'.repeat(64)}`;
  assert.equal(receiptByDigest(original, digest), undefined);
  recordCounterpartyEnvelope(fork, 'intent:fork', 'cp:fork', digest, '9', 'event:fork');
  assert.deepEqual(receiptByDigest(fork, digest), { intentId: 'intent:fork', eventId: 'event:fork' });
  assert.equal(receiptByDigest(original, digest), undefined, 'fork must not mutate source indexes');
});
