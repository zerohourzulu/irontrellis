// A-179.6 administrative supplement. This script uses only the published conformance
// identities and an isolated local simulation with witness services disabled.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as core from '../../packages/core/dist/index.js';
import { signerFromKeyPair } from '../../packages/core/dist/signer.js';
import { hashCanonical } from '../../packages/core/dist/hash.js';
import {
  administrativeTransitionEffect, createAdministrativePolicyProof,
  deriveAdministrativeRequirements, validateAdministrativeTransition,
} from '../../packages/core/dist/authority.js';

assert.ok(process.argv.length === 2 || (process.argv.length === 3 && process.argv[2] === '--check'));
assert.equal(core.challengeProfile(), 'g3');
const check = process.argv[2] === '--check';
const text = (v) => JSON.stringify(v, null, 1) + '\n';
const plain = (v) => JSON.parse(JSON.stringify(v));
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const domain = { protocol: 'irontrellis', version: '2', deploymentId: 'irontrellis-conformance-v2' };
// Public test-only Ed25519 identities from the regenerated suite.
const identity = (id, n) => core.keyPairFromPrivateKey('ed25519', id, '0x' + n.toString(16).padStart(64, '0'));
const agent = identity('key:bea', 0x2101);

async function atBound(dir, horizon) {
  let clock = 100;
  let sequence = 0;
  const config = {
    historyFile: join(dir, 'bound-' + horizon + '.jsonl'), domain, owner: 'operations', controller: 'operator',
    now: () => clock, ids: () => 'admin-horizon:' + (++sequence),
    signer: signerFromKeyPair(identity('owner:1', 0x1001)),
    nextSigner: signerFromKeyPair(identity('owner:2', 0x1102)),
    versionSet: '2.0', witness: false, sessionTimeHorizonMs: horizon,
  };
  const owner = await core.createLocalOwner(config);
  try {
    for (const id of ['bea', 'alex']) await owner.createAgent({ id });
    await owner.createRole({ id: 'reviewer' });
    await owner.declareSuccession({ id: 'handover', from: 'bea', to: 'alex', role: 'reviewer' });
    await owner.appoint({ agent: 'bea', role: 'reviewer', tenure: 'shift:1', number: 1, succession: 'handover' });
    await owner.admitRuntime({ session: 'session:bea', agent: 'bea', epoch: 1, key: 'key:bea', credential: agent.credential, expiresAt: 1000 });
    await owner.grant({ id: 'pay', to: 'bea', actions: ['pay'], resources: ['vendor'], expiresAt: 900 });
    await owner.grant({ id: 'collect', to: 'bea', actions: ['OBLIGATE'], resources: ['vendor'], expiresAt: 900 });
    await owner.grant({ id: 'review', to: 'alex', actions: ['record-collection-disposition'], resources: ['duty:42'], expiresAt: 900 });
    const session = { ...config, session: 'session:bea', signHash: core.signHashWith(agent) };
    const op = { id: 'op:1', action: 'pay', resource: 'vendor', role: 'reviewer', tenure: 'shift:1', termsCommitment: core.commitTerms({ invoice: 1 }) };
    const sim = core.openLocalSimulation(session);
    clock = 102;
    assert.equal((await sim.run(op)).status, 'SIMULATION_RESULT');
    clock = 103;
    assert.equal((await sim.recordReceipt(op)).recording.status, 'ADMITTED');
    clock = 100 + horizon;
    await core.openLocalRuntime(session).obligate({
      id: 'duty:42', operation: op.id, description: 'Review.', deadline: 800, succession: 'handover', reviewAuthority: 'review',
    });
    const events = plain(owner.exportHistory());
    assert.equal(events.at(-1).type, 'OBLIGATION_CREATED');
    assert.equal(events.at(-1).timestamp, clock);
    return events;
  } finally {
    owner.close();
  }
}

// Construct only the last event of an in-memory replay fixture. The writer's
// pre-signing T3 refusal is separately tested in session-time-horizon.test.mjs.
// At the bound, this construction must reproduce the ordinary writer exactly.
async function fixtureEvent(prefix, template, timestamp) {
  const before = core.replay(prefix);
  assert.equal(before.status, 'ACCEPTED');
  const { state } = before;
  const event = { ...template, timestamp };
  const requirements = deriveAdministrativeRequirements(state, event);
  assert.ok(requirements);
  const authorityProof = createAdministrativePolicyProof(state, requirements, timestamp);
  assert.ok(authorityProof);
  const challenge = {
    ...template.data.administrativeAuthorization.challenge,
    request: requirements.request, evaluationTime: timestamp,
    transitionEffectHash: hashCanonical(administrativeTransitionEffect(event), state.hashAlgorithm),
    authorityProofHash: hashCanonical(authorityProof, state.hashAlgorithm),
  };
  const runtimeSignature = await core.signHashWith(agent)(hashCanonical(challenge, state.hashAlgorithm));
  const administrativeAuthorization = { challenge, authorityProof, runtimeSignature };
  const result = plain({ ...event, data: { ...event.data, administrativeAuthorization } });
  const auth = validateAdministrativeTransition(state, result, prefix.length);
  assert.equal(auth.ok, true, auth.reason);
  return result;
}

function vector(suffix, purpose, events, accepted) {
  const answer = core.replay(events);
  assert.equal(answer.status, accepted ? 'ACCEPTED' : 'REJECTED');
  if (!accepted) {
    assert.equal(answer.code, 'TRANSITION_INVALID');
    assert.equal(answer.position, events.length - 1);
    assert.equal(answer.reason, 'time: a session-signed event may not pass the session time horizon');
  }
  return {
    id: 'replay/v2r/session-time-horizon/' + suffix, kind: 'replay', topic: 'session-time-horizon', purpose,
    input: { operationVersion: core.REPLAY_VERSION }, events,
    expect: {
      status: answer.status, head: accepted ? answer.head : null, code: accepted ? null : answer.code,
      stateRoot: accepted ? answer.stateRoot : null, projectionHead: accepted ? (answer.projectionHead ?? null) : null,
    },
    ...(accepted ? {} : { rejection: { code: answer.code, position: answer.position } }),
  };
}

const dir = mkdtempSync(join(tmpdir(), 'it-admin-horizon-'));
try {
  const at = await atBound(dir, 3);
  const wider = await atBound(dir, 4);
  const prefix = at.slice(0, -1);
  assert.deepEqual(await fixtureEvent(prefix, at.at(-1), 103), at.at(-1));
  assert.deepEqual(await fixtureEvent(wider.slice(0, -1), wider.at(-1), 104), wider.at(-1));
  const late = [...prefix, await fixtureEvent(prefix, at.at(-1), 104)];
  const vectors = [
    vector('accepts-administrative-at-the-bound', 'An obligation at 103 equals owner time 100 plus 3 ms.', at, true),
    vector('rejects-administrative-past-the-bound', 'T3 refuses the same obligation at 104, one millisecond past the horizon.', late, false),
    vector('accepts-administrative-at-the-wider-bound', 'With a 4 ms horizon the writer and replay accept the obligation at 104.', wider, true),
  ];
  const payload = text(vectors);
  const manifest = {
    schemaVersion: 'irontrellis-conformance/2', suite: 'v2-admin-horizon', challengeProfile: 'g3',
    protocol: 'irontrellis', format: 'irontrellis-event/2', engineDerived: true,
    vectorsSha256: digest(payload), counts: { replay: vectors.length, total: vectors.length },
    vectors: vectors.map((v) => ({ id: v.id, kind: v.kind, topic: v.topic, purpose: v.purpose, sha256: digest(JSON.stringify(v)) })),
  };
  for (const [name, contents] of [['vectors.json', payload], ['MANIFEST.json', text(manifest)]]) {
    const url = new URL(name, import.meta.url);
    if (check) assert.ok(readFileSync(url, 'utf8') === contents, name + ' differs from the generated file');
    else writeFileSync(url, contents);
  }
  console.log(check ? 'Matched all three vectors and manifest.' : 'Wrote three vectors and manifest.');
} finally {
  rmSync(dir, { recursive: true, force: true });
}
