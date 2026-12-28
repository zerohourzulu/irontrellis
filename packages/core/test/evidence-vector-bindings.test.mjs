import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { replay, applyEvent, forkReplayState } from '../src/replay.ts';
import { forkReplayStatePrivate } from '../src/state.ts';
import { evidenceFor } from '../src/authority.ts';
import { createEvidenceContext, evidenceContextFor, agentLifecycleEvidence,
  sessionLifecycleEvidence, tenureLifecycleEvidence, intentDecisionEvidence,
  narrowedDecisionEvidence, decisionEvidence, collidingEventEvidence } from '../src/authority-evidence.ts';

const editions = ['v1', 'v2', 'v2-g3', 'v2-regenerated', 'v2-renamed-literals',
  'v2-owner-policy', 'v2-human-attestation', 'v2-version-set-2-4'];

// Derive queries from fixture values, including values not introduced until a
// later prefix. These exercise actual bindings rather than fixed test names.
function selectors(events) {
  const actors = new Set(['absent-actor']), sessions = new Set(['absent-session']);
  const roles = new Set(['absent-role']), tenures = new Set(['absent-tenure']);
  const intents = [], ids = events.map(e => e.id);
  const add = (set, value) => { if (typeof value === 'string') set.add(value); };
  for (const e of events) {
    const d = e.data ?? {}, proof = d.authorizationProof ?? {}, request = proof.request ?? {};
    add(actors, d.agentId); add(actors, d.actorId); add(actors, request.actorId);
    add(sessions, d.sessionId); add(sessions, d.runtimeSessionId); add(roles, d.roleId);
    for (const t of [d.roleTenureId, d.fromRoleTenureId, d.toRoleTenureId]) add(tenures, t);
    if (e.type === 'TRANSACTION_INTENT_DECLARED') intents.push([d.actorId, d.intentId, d.nonce]);
    if (e.type === 'TRANSACTION_INTENT_ADMITTED') intents.push([request.actorId, d.intentId, proof.nonce]);
  }
  return { actors: [...actors], sessions: [...sessions], roles: [...roles], tenures: [...tenures], intents, ids };
}

function observations(ctx, q) {
  const result = [decisionEvidence(ctx)];
  for (const limit of [undefined, 1, 4]) {
    for (const actor of q.actors) {
      result.push(agentLifecycleEvidence(ctx, actor, limit), intentDecisionEvidence(ctx, actor, undefined, undefined, limit));
      for (const session of q.sessions) result.push(sessionLifecycleEvidence(ctx, actor, session, limit));
    }
    for (const role of q.roles) for (const tenure of q.tenures) result.push(tenureLifecycleEvidence(ctx, role, tenure, limit));
    for (const [actor, intent, nonce] of q.intents) {
      if (typeof actor !== 'string') continue;
      result.push(intentDecisionEvidence(ctx, actor, intent, nonce, limit));
      for (const role of q.roles) result.push(narrowedDecisionEvidence(ctx, actor, [0], {
        runtimeSessionId: q.sessions.at(-1), roleId: role, roleTenureId: q.tenures.at(-1), intentId: intent, nonce,
      }, limit));
    }
  }
  for (const id of q.ids) result.push(collidingEventEvidence(ctx, id));
  return result;
}

test('successor index matches full rebuild with actual conformance binding selectors at every accepted prefix', () => {
  const root = join(import.meta.dirname, '../../../conformance');
  const totals = { files: 0, acceptedPrefixes: 0, completeHistories: 0, firstRejectedGenesis: 0,
    firstRejectedSuffix: 0, forkSuccessors: 0, ownerRotations: 0, authorityRevocations: 0, intentEvents: 0, sessionEvents: 0 };
  const perEdition = {}, rejectedFixtures = [], completedMigrationPrefixes = [];
  for (const edition of editions) {
    const dir = join(root, edition, 'histories'), names = readdirSync(dir).filter(n => n.endsWith('.json')).sort();
    assert.ok(names.length > 0, `${edition}: missing fixture census`);
    perEdition[edition] = { files: names.length, acceptedPrefixes: 0 };
    for (const name of names) {
      totals.files++;
      const events = JSON.parse(readFileSync(join(dir, name), 'utf8'));
      assert.ok(Array.isArray(events) && events.length > 0, `${edition}/${name}: event array required`);
      const q = selectors(events);
      let first = 1, initial = replay(events.slice(0, first));
      // A migrated genesis is intentionally incomplete until its migration
      // prefix finishes. Start at its first accepted prefix rather than
      // silently omitting the entire migrated history.
      while (initial.status !== 'ACCEPTED' && initial.code === 'TRANSITION_INVALID' &&
          initial.reason === 'migrated prefix incomplete' && first < events.length) {
        initial = replay(events.slice(0, ++first));
      }
      if (first > 1 && initial.status === 'ACCEPTED') completedMigrationPrefixes.push({ edition, name, firstAcceptedEventCount: first });
      if (initial.status !== 'ACCEPTED') {
        totals.firstRejectedGenesis++;
        rejectedFixtures.push({ edition, name, stage: 'genesis', verdict: initial });
        continue;
      }
      const state = initial.state;
      const compare = (s, label) => {
        const rebuilt = observations(createEvidenceContext(s), q);
        assert.deepEqual(observations(evidenceContextFor(s), q), rebuilt, label);
        assert.deepEqual(observations(evidenceFor(s), q), rebuilt, `${label}: authority memo`);
      };
      let complete = true;
      for (let n = first; n <= events.length; n++) {
        if (n > first) {
          const verdict = applyEvent(state, events[n - 1]);
          if (!verdict.ok) {
            totals.firstRejectedSuffix++; complete = false;
            rejectedFixtures.push({ edition, name, stage: 'suffix', position: n - 1, verdict });
            compare(state, `${edition}/${name}: rejected suffix`); break;
          }
        }
        totals.acceptedPrefixes++; perEdition[edition].acceptedPrefixes++;
        const type = events[n - 1].type;
        if (type === 'OWNER_KEYS_ROTATED') totals.ownerRotations++;
        if (type === 'AUTHORITY_REVOKED') totals.authorityRevocations++;
        if (type === 'TRANSACTION_INTENT_DECLARED' || type === 'TRANSACTION_INTENT_ADMITTED') totals.intentEvents++;
        if (type === 'RUNTIME_SESSION_ADMITTED') totals.sessionEvents++;
        compare(state, `${edition}/${name}:${n}`);
        for (const fork of [forkReplayState(state), forkReplayStatePrivate(state)]) {
          if (fork === undefined) continue;
          compare(fork, `${edition}/${name}:${n}: fork`);
          if (n < events.length && applyEvent(fork, events[n]).ok) {
            totals.forkSuccessors++; compare(fork, `${edition}/${name}:${n}: successor`);
          }
          compare(state, `${edition}/${name}:${n}: unchanged parent`);
        }
      }
      if (complete) totals.completeHistories++;
    }
  }
  assert.ok(totals.acceptedPrefixes > 500);
  for (const key of ['ownerRotations', 'authorityRevocations', 'intentEvents', 'sessionEvents']) assert.ok(totals[key] > 0, key);
  assert.ok(completedMigrationPrefixes.length > 0, 'completed migrated histories exercised');
  console.log(JSON.stringify({ actualBindingVectorDifferential: totals, perEdition, rejectedFixtures, completedMigrationPrefixes }));
});
