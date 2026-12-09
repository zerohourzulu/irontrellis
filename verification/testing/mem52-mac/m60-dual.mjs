// m60-dual02 over the retained gateway case. The same view consumes both rows.
import assert from 'node:assert/strict';
import {packedCase} from './packed.mjs';
import {factsView, stateView} from '../../../packages/mcp-gateway/src/verify-family.ts';
import {projectRelayHostFacts} from '../../../packages/core/src/record-read-facts.ts';
import {defaultReplayHooks} from '../../../packages/core/src/replay.ts';
import {loadBytes} from '../../../packages/core/src/store.ts';
const data = value => JSON.parse(JSON.stringify(value));
packedCase(process.argv[2], ({facts, history, binding}) => {
  const loaded = loadBytes(history, defaultReplayHooks);
  assert.equal(loaded.error, undefined);
  const state = loaded.state, reference = stateView(state, binding.slot);
  let count = 0;
  for (const operationId of state.intentAdmissions.keys()) {
    const selector = {operationId, packedItem:null};
    const relay = projectRelayHostFacts(state, undefined, binding, selector).recordRead.operation;
    const batch = facts.recordReads([selector]);
    assert.ok(facts.issued(batch));
    const operator = batch.rows[0].operation;
    assert.deepEqual(data(operator), data(relay));
    for (const row of [operator, relay]) {
      const view = factsView(row, undefined, reference.algorithm);
      for (const key of ['admissionEventId','admissionEventPosition','admissionHead']) {
        assert.deepEqual(data(view.admission(operationId)[key]), data(reference.admission(operationId)[key]));
      }
      for (const key of ['idempotencyKey','submissionFingerprint']) {
        assert.equal(view.admission(operationId).adapterIdentity[key], reference.admission(operationId).adapterIdentity[key]);
      }
      assert.deepEqual(data(view.final(operationId)), data(reference.final(operationId)));
      assert.equal(view.termsCommitment(operationId), reference.termsCommitment(operationId));
    }
    count++;
  }
  assert.ok(count > 0);
  console.log({pairedRows:count});
});
