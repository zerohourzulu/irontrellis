// MR-411 #7, MR-413 sites 2 to 6 on the relay fixture: a witness read that expires inside an entry after its renewal.
// The seam's clocks move 1001 ms at the entry's pooled prefix check (store #checkPooledPrefix ends with the witness reload and
// opened(), which reads them again: witness-session #processCovers). Each site renews once for its operation
// (writer-wait renewOnceAfterEntryExpiry) and makes the entry again; a second expiry after that renewal keeps today's refusal.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as SEAMS from '#test-seams';
import { HISTORY_READS, setH2AwaitHook } from '#test-seams';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createRelayFixture, hooksWith } from './support/relay-fixture.mjs';
import { startFakeWitness } from './helpers/fake-witness.mjs';

const HELPER_RENEWAL = /renewOnceAfterEntryExpiry/;
/** A signature as it can be written: its bytes, hex and base64 (and base64url). */
const encodings = value => { if (typeof value === 'string') return [value, value.replace(/^0x/, '')].filter(s => s.length > 8); const bytes = Buffer.from(value); return [bytes.toString('hex'), bytes.toString('base64'), bytes.toString('base64url')].filter(s => s.length > 8); };
const filesUnder = dir => readdirSync(dir).flatMap(name => { const path = join(dir, name); return statSync(path).isDirectory() ? filesUnder(path) : [path]; });
function seamClock(t) {
  let offset = 0;
  SEAMS.setWitnessClockForTests({ mono: () => performance.now() + offset, wall: () => Date.now() + offset, learned() {} });
  t.after(() => SEAMS.setWitnessClockForTests(undefined));
  return { pass(ms) { offset += ms; } };
}
/** plan: [{ after, at }]: the stall lands at the first store entry `at` once `after` was seen: an await name, 'sign' (the connector's signer
 * returned) or 'renewal' (the helper's renewal, for the second stall). */
function entryStalls(t, clock, plan) {
  const s = { stalls: 0, armed: false, renews: 0, allRenews: 0, trace: [], on: true, arm(what) { if (plan[s.stalls]?.after === what) { s.armed = true; s.trace.push('<<armed ' + what + '>>'); } } };
  t.after(() => { delete HISTORY_READS.beginEntry; setH2AwaitHook(undefined); });
  assert.deepEqual(Reflect.ownKeys(HISTORY_READS), []);
  Object.defineProperty(HISTORY_READS, 'beginEntry', { configurable: true, enumerable: true, value(m) {
    if (!s.on) return undefined;
    if (s.trace.length < 300 && !/#syncFile|#tailIntact|readRange|witnessState\b/.test(m.entry)) s.trace.push(m.entry);
    const next = plan[s.stalls];
    if (next !== undefined && s.armed && m.entry === next.at) { s.stalls += 1; s.armed = false; clock.pass(1001); s.trace.push('<<stall ' + s.stalls + '>>'); }
    return undefined; } });
  s.hook = name => {
    if (!s.on) return;
    s.trace.push('await:' + name);
    s.arm(name);
    if (s.stalls > 0 && name === 'witness/renew-read') { s.allRenews += 1; if (HELPER_RENEWAL.test(new Error().stack ?? '')) { s.renews += 1; s.arm('renewal'); } }
  };
  s.stop = () => { s.on = false; delete HISTORY_READS.beginEntry; };
  return s;
}
async function fixture(t, name) {
  const witness = await startFakeWitness({ name, seed: 41301 });
  t.after(() => witness.close());
  const policy = { witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }], quorum: 1, mode: 'sync', maxUnwitnessedEvents: 1000, requireOnOpen: true, cacheMs: 0 };
  const signs = { count: 0, values: [], onSign: undefined };
  const f = await createRelayFixture(t, { witness: policy, async connectorSignHash(hash, sign) { signs.count += 1; const signature = await sign(hash); signs.values.push(signature); signs.onSign?.(); return signature; } });
  return { f, signs };
}

const rowKind = event => event.data.kind ?? event.type;
const RECORD = 'execution/gatewaySharedCoreForStore/queuedRecording/work:1', STEP = 'execution/gatewaySharedCoreForStore/relayStep/work:1', POOLED = 'store/#checkPooledPrefix/entry';

// Sites 4 and 5 (execution queuedRecording; the connector's recordRelayExpired): the write's first entry after the recording's
// renewal (site 4), and its entry after the signature, whose renewal is recordingSign's (site 5). The write starts again: a
// signature made before the refused entry was never appended, so it is discarded (the signer is asked twice) and one row is written.
for (const [site, plan, signs] of [
  ['site 4 recording', [{ after: RECORD, at: POOLED }], 1],
  ['site 4 recording, second expiry', [{ after: RECORD, at: POOLED }, { after: 'renewal', at: POOLED }], 0],
  ['site 5 recordingSign', [{ after: 'sign', at: POOLED }], 2],
  // The second expiry lands at the restarted write's first entry, before it signs again: one signature, never appended.
  ['site 5 recordingSign, second expiry', [{ after: 'sign', at: POOLED }, { after: 'renewal', at: POOLED }], 1],
]) {
  const contrast = plan.length === 2;
  test(`MR-413 ${site}: a witness read that expires inside the write's entry after its renewal ${contrast ? 'is renewed once; the second expiry is refused NOT_CHECKED, nothing written' : 'is renewed once; one row is written'}`, { timeout: 60000 }, async t => {
    const clock = seamClock(t);
    const { f, signs: signer } = await fixture(t, 'mr413-' + site.replaceAll(/[ ,]+/g, '-'));
    const queued = await f.seedOverdue('mr413-queued');
    const shared = await f.openShared();
    t.after(() => shared.close().catch(() => {}));
    const before = f.rows(queued.intentId).length;
    const s = entryStalls(t, clock, plan); setH2AwaitHook(name => { s.hook(name); return undefined; });
    signer.count = 0; signer.values.length = 0; signer.onSign = () => s.arm('sign');
    let out, error;
    try { out = await shared.recording().connector.recordRelayExpired({ intentId: queued.intentId }); } catch (caught) { error = caught; }
    setH2AwaitHook(undefined); s.stop(); signer.onSign = undefined;
    const added = f.rows(queued.intentId).slice(before);
    console.log(JSON.stringify({ mr413: site, stalls: s.stalls, renews: s.renews, allRenews: s.allRenews, signs: signer.count, out: out?.eventId, error: error && { code: error.code, reason: error.detail?.reason }, added: added.map(({ event }) => rowKind(event)), trace: s.trace }));
    assert.equal(s.stalls, plan.length, 'every planned stall landed');
    if (!contrast) {
      assert.equal(error, undefined, String(error));
      assert.deepEqual(added.map(({ event }) => event.id), [out.eventId], 'exactly one row, the one answered');
      assert.equal(rowKind(added[0].event), 'EXPIRED');
    } else {
      assert.equal(error?.code, 'WITNESS_UNAVAILABLE', String(error)); assert.equal(error?.detail?.reason, 'NOT_CHECKED');
      assert.deepEqual(added, [], 'nothing written');
    }
    assert.equal(signer.count, signs, 'signer calls: ' + signer.count);
    if (signs === 2) {
      // MR-414: the discarded first signature appears nowhere: not in the history, any file of the fixture (the spool and side
      // files included) or the answer; the second one is the recorded row's.
      const [discarded, kept] = signer.values.map(encodings);
      const answer = JSON.stringify(out ?? null);
      for (const form of discarded) {
        assert.equal(f.historyBytes().includes(form), false, 'not in the history');
        assert.equal(filesUnder(f.directory).some(path => readFileSync(path).includes(form)), false, 'in no file of the fixture');
        assert.equal(answer.includes(form), false, 'not in the answer');
      }
      if (!contrast) assert.ok(kept.some(form => f.historyBytes().includes(form)), 'the second signature is the recorded one');
    }
    assert.equal(s.renews, 1, 'exactly one renewal by the helper');
  });
}

// Site 6 (execution relayStep: a relay step inside a run's dispatch hook): the step's first entry after its renewal.
for (const [site, plan] of [
  ['site 6 relayStep', [{ after: STEP, at: POOLED }]],
  ['site 6 relayStep, second expiry', [{ after: STEP, at: POOLED }, { after: 'renewal', at: POOLED }]],
]) {
  const contrast = plan.length === 2;
  test(`MR-413 ${site}: a witness read that expires inside the step's entry after its renewal ${contrast ? 'is renewed once; the second expiry refuses the step, nothing written' : 'is renewed once; the step writes once'}`, { timeout: 60000 }, async t => {
    const clock = seamClock(t);
    const { f } = await fixture(t, 'mr413-' + site.replaceAll(/[ ,]+/g, '-'));
    const shared = await f.openShared();
    t.after(() => shared.close().catch(() => {}));
    const op = f.operation('mr413-step');
    let s, stepError, stepped;
    const r = await shared.run(op, f.adapter(), hooksWith(async (_c, relay) => {
      s = entryStalls(t, clock, plan); setH2AwaitHook(name => { s.hook(name); return undefined; });
      try { stepped = await relay.recordRelayIntent(f.intentInput(op.intentId)); } catch (caught) { stepError = caught; }
      setH2AwaitHook(undefined); s.stop();
      return { status: 'READY' };
    }));
    const intents = f.rows(op.intentId).filter(({ event }) => rowKind(event) === 'RELAY_INTENT_RECORDED');
    console.log(JSON.stringify({ mr413: site, stalls: s?.stalls, renews: s?.renews, allRenews: s?.allRenews, run: r.invocation?.status ?? r.status, stepped: stepped?.eventId, stepError: stepError && { code: stepError.code, reason: stepError.detail?.reason }, intents: intents.length, trace: s?.trace }));
    assert.equal(s.stalls, plan.length, 'every planned stall landed');
    if (!contrast) {
      assert.equal(stepError, undefined, String(stepError));
      assert.deepEqual(intents.map(({ event }) => event.id), [stepped.eventId], 'the step wrote exactly once');
    } else {
      assert.equal(stepError?.code, 'WITNESS_UNAVAILABLE', String(stepError)); assert.equal(stepError?.detail?.reason, 'NOT_CHECKED');
      assert.equal(intents.length, 0, 'nothing written');
    }
    assert.equal(s.renews, 1, 'exactly one renewal by the helper');
  });
}
