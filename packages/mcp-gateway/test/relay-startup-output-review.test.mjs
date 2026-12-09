// Cross-model GW03: real startup refusals, fixed wording, no write or send.
import test from 'node:test';
import assert from 'node:assert/strict';
import { relayStorageFixture } from './support/relay-storage-fixture.mjs';

const cases = [
  ['version', 'RELAY_VERSION_REQUIRED', 'The relay needs a history at version set 2.4.', 'Upgrade the history: irontrellis upgrade --to 2.4.'],
  ['policy', 'RELAY_POLICY_REQUIRED', 'The history has no relay policy, so no relay record can be written.', 'The owner sets one: setRelayPolicy with the connector session and an operator session.'],
  ['signer', 'RELAY_SIGNER', 'The session given is not the one the relay policy names for this kind of record. Nothing was signed.', 'Use the session the policy names, or have the owner set a new policy.'],
];
for (const [kind, code, message, nextStep] of cases) {
  test(`GW03: ${code} has its startup prerequisite and remedy`, async t => {
    const f = await relayStorageFixture(t, { label: `gw03-${kind}`, ...(kind === 'version' ? { versionSet: '2.3' } : {}) });
    if (kind === 'signer') await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'gw03:startup' });
    let signs = 0;
    const connectorSigner = { session: kind === 'signer' ? f.local.session : f.connectorSigner.session,
      signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } };
    const before = f.historyBytes();
    await assert.rejects(f.open({ relay: {}, connectorSigner }), error => {
      assert.equal(error.code, code); assert.equal(error.detail, `${message} ${nextStep}`);
      assert.doesNotMatch(error.detail, /refused this write/); return true;
    });
    assert.equal(signs, 0); assert.equal(f.countCalls(), 0); assert.deepEqual(f.historyBytes(), before);
  });
}
