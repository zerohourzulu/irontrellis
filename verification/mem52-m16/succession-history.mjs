// Generate MR-79's signed read-bound fixture with the public format-2 writers.
// The caller provides a fresh, private output directory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {
  createLocalOwner, openLocalSimulation, openLocalRuntime, commitTerms,
  keyPairFromPrivateKey, signHashWith, replay,
} from '../../packages/core/dist/index.js';
import {signerFromKeyPair} from '../../packages/core/dist/signer.js';

const directory = process.argv[2], historyFile = join(directory, 'history.jsonl');
const key = (id, n) => keyPairFromPrivateKey('ed25519', id, '0x' + n.toString(16).padStart(64, '0'));
let sequence = 0;
const config = {
  historyFile, versionSet: '2.0', owner: 'operations', controller: 'operator', witness: false,
  domain: {protocol: 'irontrellis', version: '2', deploymentId: 'mr79'},
  now: () => 100, ids: () => 'generated:' + ++sequence,
  signer: signerFromKeyPair(key('owner', 1)), nextSigner: signerFromKeyPair(key('next', 2)),
};
const owner = await createLocalOwner(config);
const ids = Array.from({length: 32}, (_, i) => 'obligation:' + i);
async function setup(i) {
  await owner.createAgent({id: 'old:' + i});
  await owner.createAgent({id: 'new:' + i});
  await owner.createRole({id: 'role:' + i});
  await owner.declareSuccession({id: 'rule:' + i, from: 'old:' + i, to: 'new:' + i, role: 'role:' + i});
  await owner.appoint({agent: 'old:' + i, role: 'role:' + i, tenure: 'from:' + i, number: 1, succession: 'rule:' + i});
}
function succeed(i) {
  return owner.succeed({id: 'succession:' + i, rule: 'rule:' + i, fromAgent: 'old:' + i, fromTenure: 'from:' + i,
    toAgent: 'new:' + i, toTenure: 'to:' + i, role: 'role:' + i, number: 2});
}
const successors = [];
for (let team = 0; team < 2; team++) {
  await setup(team);
  const sessions = {};
  for (const [offset, member] of ['old', 'new'].entries()) {
    const session = member + ':' + team, pair = key('key:' + session, 3 + 2 * team + offset);
    await owner.admitRuntime({session, agent: session, epoch: 1, key: pair.keyId, credential: pair.credential, expiresAt: 1000});
    sessions[member] = {...config, session, signHash: signHashWith(pair)};
  }
  const duties = ids.filter((_, i) => i % 2 === team);
  await owner.grant({id: 'collect:' + team, to: 'old:' + team, actions: ['read', 'OBLIGATE'], resources: ['incident'], expiresAt: 800});
  await owner.grant({id: 'review:' + team, to: 'new:' + team, actions: ['record-collection-disposition'], resources: duties, expiresAt: 800});
  await owner.grant({id: 'assign:' + team, to: 'new:' + team, actions: ['ASSIGN_PERFORMANCE'], resources: duties, expiresAt: 800});
  const sim = openLocalSimulation(sessions.old), original = openLocalRuntime(sessions.old);
  for (const id of duties) {
    const op = {id: 'op:' + id, intentId: 'job:' + id, action: 'read', resource: 'incident', role: 'role:' + team,
      tenure: 'from:' + team, termsCommitment: commitTerms({id})};
    assert.equal((await sim.run(op)).invocation.status, 'SUBMITTED');
    assert.equal((await sim.recordReceipt(op)).recording.status, 'ADMITTED');
    await original.obligate({id, operation: op.intentId, description: 'Review the signed receipt.', deadline: 700,
      succession: 'rule:' + team, reviewAuthority: 'review:' + team});
  }
  await succeed(team);
  successors.push(openLocalRuntime(sessions.new));
}
for (let i = 2; i < 42; i++) {
  await setup(i);
  await succeed(i);
}
// No intervening decision consumes these memo changes.
for (let i = 0; i < 80; i++) {
  const id = 'extra:' + i;
  await owner.grant({id, to: 'old:1', actions: ['observe'], resources: ['resource:' + i], expiresAt: 800});
  await owner.revoke(id);
}
for (const [i, id] of ids.entries()) await successors[i % 2].assign({id, obligation: id});
const bytes = readFileSync(historyFile);
const events = bytes.toString().trimEnd().split('\n').map(line => JSON.parse(line).event);
const result = replay(events);
assert.equal(result.status, 'ACCEPTED', result.reason);
const {state} = result;
const manifest = {sha256: createHash('sha256').update(bytes).digest('hex'),
  expected: {head: state.head, root: state.stateRoots.at(-1), records: state.stateRecords.size},
  events: events.length, counts: {}};
for (const {type} of events) manifest.counts[type] = (manifest.counts[type] ?? 0) + 1;
assert.equal(manifest.counts.OBLIGATION_PERFORMANCE_ASSIGNED, ids.length);
assert.equal(manifest.counts.AGENT_TERMINATED, 42);
assert.equal(manifest.counts.ROLE_TRANSFERRED, 42);
assert.equal(manifest.counts.AUTHORITY_REVOKED, 80);
writeFileSync(join(directory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
console.log(JSON.stringify(manifest));
