// E-09 deterministic component controls: Core/writer sequences are stubs, while
// the Gateway binding, Core classifier and R2 decision are real. These rows do
// not establish production reachability of the empty-reread sequence.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { IronTrellisError } from '@ramex-labs/irontrellis';
import { RELAY_CODES } from '@ramex-labs/irontrellis/adapter';
import { createRelayBinding } from '../dist/outbox-relay.js';
import { tracked } from './support/tmp.mjs';

const context = Object.freeze({ intentId: 'component:e09', admissionEventId: 'admission:e09' });
const storageId = `0x${'a'.repeat(64)}`;
const cases = [
  { name: 'chain present on collision reread continues to the real held-chain R2 decision',
    actions: ['EXISTS_PRESENT'], reason: 'RELAY_HELD', writes: 1 },
  { name: 'empty collision reread restarts R1 and the next attempt stabilizes before R2',
    actions: ['EXISTS_EMPTY', 'COMMIT'], reason: 'RELAY_HELD', writes: 2 },
  { name: 'three empty collision rereads end as RELAY_STATE_CHANGED',
    actions: ['EXISTS_EMPTY', 'EXISTS_EMPTY', 'EXISTS_EMPTY'], reason: 'RELAY_STATE_CHANGED', writes: 3 },
  { name: 'history movement and empty collision rereads share three total attempts',
    actions: ['MOVED', 'EXISTS_EMPTY', 'EXISTS_EMPTY'], reason: 'RELAY_STATE_CHANGED', writes: 3 },
];

for (const row of cases) {
  test(`E09 component: ${row.name}`, async t => {
    const storage = tracked(mkdtempSync(join(tmpdir(), 'e09-component-')));
    t.after(() => rmSync(storage, { recursive: true, force: true }));
    const trace = [];
    let chain, writes = 0, currentChecks = 0, operationAcquisitions = 0;
    // This registration/held-chain component never needs a retained CURRENT
    // answer. Supply the required operation capability, and fail if it is read.
    const operation = Object.freeze({ read() { assert.fail('E09 registration/R2 must not read retained evidence'); } });
    const heldChain = Object.freeze({ intentId: context.intentId, admissionEventId: context.admissionEventId,
      storageId, anchoredPosition: 1, status: 'PENDING', held: true, expiresAt: 60_000, storageRecovered: false });
    const writer = {
      async recordRelayIntent(request) {
        assert.deepEqual(request, { intentId: context.intentId, target: 'anchor:component', expiresAt: 61_000 });
        const action = row.actions[writes++]; trace.push(`write:${action}`);
        assert.ok(action, 'the binding must not exceed the supplied total-attempt budget');
        if (action === 'MOVED') throw new IronTrellisError('HISTORY_CONFLICT', false);
        if (action === 'COMMIT') { chain = heldChain; return { eventId: 'row:e09' }; }
        if (action === 'EXISTS_PRESENT') chain = heldChain;
        throw new IronTrellisError('TRANSITION_REJECTED', false, undefined, { reason: 'RELAY_CHAIN_EXISTS' });
      },
      async recordRelayResult() { assert.fail('these registration/R2 controls never anchor'); },
      async recordRelayExpired() { assert.fail('these registration/R2 controls never expire'); },
    };
    const core = {
      withCurrentVersionGate(work) { work(true); },
      facts() { return { initialRelay: { policy: { connectorSessionId: 'component:connector' } } }; },
      recording() { return { connector: writer }; },
      operationFacts(intentId) {
        assert.equal(intentId, context.intentId); trace.push(`facts:${chain === undefined ? 'absent' : 'held'}`);
        // The initial no-chain preflight keeps the independent sweep outside
        // this component. A held chain supplies R2's matching generation.
        return { intentId, admission: { admissionEventId: context.admissionEventId }, ...(chain === undefined ? {} : {
          relay: chain, storageGeneration: { record: { storageId, retired: false, recoveryHeadPosition: 0 } },
        }) };
      },
      inspectRelayLog() { assert.fail('this component exercises registration, not the independent sweep'); },
    };
    const binding = createRelayBinding({ core, connectorSession: 'component:connector', expiresAfterMs: 60_000,
      target: 'anchor:component', now: () => 1000, anchorPositions: () => [],
      host: { historyFile: join(storage, 'unused-history.jsonl'), storage, binding: { id: storageId, slot: 'component' }, algorithm: 'sha256',
        readRecord(intentId) {
          assert.equal(intentId, context.intentId); operationAcquisitions++;
          return operation;
        } } });
    const result = await binding.begin(context, writer, () => { currentChecks++; trace.push('assertCurrent'); });
    console.log(JSON.stringify({ scope: 'STUBBED_COMPONENT_NOT_PRODUCTION_REACHABILITY', case: row.name, result, writes, currentChecks, trace }));
    assert.deepEqual(result, { reason: row.reason });
    assert.equal(operationAcquisitions, 1, 'one enclosing operation is acquired before registration');
    assert.equal(writes, row.writes); assert.equal(currentChecks, row.writes, 'each R1 retry checks current authority again');
    assert.ok(!JSON.stringify(result).includes('RELAY_CHAIN_EXISTS'));
    assert.ok(!binding.describe(result.reason).message.includes('RELAY_CHAIN_EXISTS'));
    for (const table of Object.values(RELAY_CODES)) assert.equal(Object.hasOwn(table, 'RELAY_CHAIN_EXISTS'), false);
    if (row.actions.includes('EXISTS_EMPTY')) {
      const collision = trace.indexOf('write:EXISTS_EMPTY');
      assert.equal(trace[collision + 1], 'facts:absent', 'collision reread precedes a new R1 attempt');
      if (row.reason === 'RELAY_HELD') assert.equal(trace[collision + 2], 'assertCurrent');
    }
  });
}
