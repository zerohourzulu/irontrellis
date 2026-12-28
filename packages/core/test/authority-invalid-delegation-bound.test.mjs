// MR-58 (FINDING-DE-01, P4): an INVALID_DELEGATION denial checks decisionEvidenceLength before it builds decisionEvidence. Over
// MAX_RESULT_EVIDENCE (4,096) the answer is the one boundedResult gave before, INDETERMINATE OUTPUT_LIMIT_EXCEEDED, and the
// history-sized list is never built; at the cap the full list is built and returned as before. No accepted history reaches this
// denial (replay keeps the corpus valid), so the test plants the finding's test-only corpus fault: an orphan usage entry makes
// validateCorpus return INVALID_DELEGATION. decisionEvidence calls are counted through an in-memory, test-only instrumentation.
// At Q the over-cap case built the list (1 call), so the call-count assertion fails there; the answers are equal at both heads.
import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {registerHooks} from 'node:module';
import {test} from 'node:test';

const calls = globalThis.__mr58DecisionEvidence = {count: 0};
const target = new URL('../src/authority-evidence.ts', import.meta.url).href;
registerHooks({load(url, context, next) {
  const loaded = next(url, context);
  if (url !== target) return loaded;
  const source = Buffer.from(loaded.source).toString(), site = /(export function decisionEvidence\(ctx: EvidenceContext\)[^{]*\{)/g;
  assert.equal([...source.matchAll(site)].length, 1, 'decisionEvidence is defined once');
  return {...loaded, source: source.replace(site, '$1 globalThis.__mr58DecisionEvidence.count++;')};
}});

test('MR-58: INVALID_DELEGATION over the evidence cap answers OUTPUT_LIMIT_EXCEEDED without building the evidence list; at the cap it builds it', async () => {
  const core = await import('../src/index.ts');
  const {createOrdinaryReplayState} = await import('../src/state.ts');
  const {applyEvent} = await import('../src/replay.ts');
  const {signerFromKeyPair, signControlEvent} = await import('../src/signer.ts');
  const {authorizeState, evidenceFor} = await import('../src/authority.ts');
  const {MAX_RESULT_EVIDENCE, decisionEvidenceLength} = await import('../src/authority-evidence.ts');
  const template = JSON.parse(readFileSync(new URL('../../../conformance/v2-g3/histories/budget-v2.jsonl', import.meta.url), 'utf8').split('\n')[0]).event;
  const owner = signerFromKeyPair(core.keyPairFromPrivateKey('ed25519', 'owner:1', '0x' + createHash('sha256').update('mr58/owner:1').digest('hex')));
  const domain = {protocol: 'irontrellis', version: '2', deploymentId: 'mr58'};
  const state = createOrdinaryReplayState('irontrellis-event/2');
  const append = (event) => { const result = applyEvent(state, event); assert.equal(result.ok, true, event.type); };
  const event = (type, data) => ({type, id: 'mr58:' + state.events.length, timestamp: 100, data});
  const control = async (type, data) => append(await signControlEvent(owner, event(type, data), domain, state.head, state.hashAlgorithm));
  const {nextKeyDigests, ...genesis} = template.data;
  append(event('DEPLOYMENT_INITIALIZED', {...genesis, domain, ownerKeys: [{keyId: owner.keyId, scheme: owner.scheme, credential: owner.credential}], ownerPolicy: {threshold: 1}}));
  await control('PRINCIPAL_CREATED', {principalId: 'operations'});
  for (let i = 0; i < MAX_RESULT_EVIDENCE - 2; i++) await control('AGENT_CREATED', {agentId: 'agent:' + i, principalId: 'operations', controllerId: 'operator', initialControlEpoch: 1});
  const ask = () => {
    state.authorityUsage.set('orphan', Object.freeze({authorityId: 'orphan', admittedTransactionCount: 0, admittedCumulativeAmount: 0n}));
    try {
      calls.count = 0;
      const length = decisionEvidenceLength(evidenceFor(state));
      const result = authorizeState(state, {expectedHistoryHead: state.head, domain: state.genesis.domain, policyVersion: state.genesis.policyVersion,
        rootRecognitionPolicy: state.genesis.rootRecognitionPolicy, request: {actorId: 'agent:0', action: 'read', resource: 'doc:0', claimedAt: 100},
        evaluationTime: state.head.canonicalTime, consequential: false});
      return {length, result, built: calls.count};
    } finally { state.authorityUsage.delete('orphan'); }
  };
  const atCap = ask();
  assert.equal(atCap.length, MAX_RESULT_EVIDENCE, 'positive control: exactly at the cap');
  assert.equal(atCap.result.decision, 'DENY');
  assert.deepEqual(atCap.result.failures.map((f) => [f.code, f.evidence.length]), [['INVALID_DELEGATION', MAX_RESULT_EVIDENCE]]);
  assert.equal(atCap.built, 1, 'at the cap the evidence list is built, as before');
  await control('AGENT_CREATED', {agentId: 'agent:over', principalId: 'operations', controllerId: 'operator', initialControlEpoch: 1});
  const over = ask();
  assert.equal(over.length, MAX_RESULT_EVIDENCE + 1);
  assert.equal(over.result.decision, 'INDETERMINATE');
  assert.equal(over.result.code, 'OUTPUT_LIMIT_EXCEEDED', 'the same answer boundedResult gave');
  assert.equal(over.built, 0, 'over the cap the history-sized list is not built');
});
