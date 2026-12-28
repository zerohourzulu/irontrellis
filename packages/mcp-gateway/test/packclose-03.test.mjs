// PCQ-200-01 structural return (Coordinator 111359Z item 2b, 121321Z; Astra-Sec 111902Z, Astra-Review 115107Z): the one
// successive-observation expiry sweep. For each scenario the unbudgeted run's close-budget checkpoints are recorded through
// the live CLOSE_BUDGET seam and must equal the expected list below, in order (removing any one checkpoint changes it). Then,
// for every N, a fresh copy of the scenario runs with only observation N expired:
//   - outside a mandatory unit: the run returns the close deferral with the stage expected for N, no later checkpoint is
//     observed, and no directory listing, history-event pass or admission pass starts after N (watched independently of the
//     checkpoints); a following `pack` (no budget) then finishes with exactly the unbudgeted run's packed/ names;
//   - inside a mandatory unit (an admitted publication, a recovery commit, a conversion): forcing changes nothing; the run
//     finishes exactly as the unbudgeted one.
// The scenarios between them reach every conditional branch the reviewers named on this path: recovery temporaries, a
// pending index with no segment, a committed index whose segment is gone, an uncommitted segment committed on recovery, an
// unproven committed pair, a used recovery permit, a barriers/ folder, skipped admissions (packed, held and non-call ids),
// and the publication read-back. The real close path through packAtCloseWithLease (storage generation, its publication proof,
// the barrier index with a legacy conversion) is swept in packclose-01 (12).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PACK_STEPS } from '#test-seams';
import { packStorage, provePackedPairs } from '../dist/pack.js';
import { indexName, parseIndex, pendingIndexName, segmentName } from '../dist/pack-format.js';
import { encodeRecord } from '../dist/pack-records.js';
import { tracked } from './support/tmp.mjs';
import { GENERATION, H, HISTORY, OP, SLOT, STORAGE_ID, contextFor, stateFor, stemOf, storageWithFamilies } from './support/pack-fixture.mjs';
import { observe, watch } from './support/close-sweep.mjs';

const WORKER = fileURLToPath(new URL('./pack-crash-worker.mjs', import.meta.url));
const BUDGET = { deadline: 1e15, budgetMs: 1200 };                  // never reached by the clock: only the forced observation expires
const names = (dir) => (existsSync(dir) ? readdirSync(dir).sort() : []);
const SKIPPED = 'other:' + 'b'.repeat(64);                          // an admission that is not a call: skipped by selection

/** A fresh scenario: its storage, packed/ and state. */
function base(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'pack-sweep-'))));
  t.after(() => { rmSync(root, { recursive: true, force: true }); delete PACK_STEPS.after; });
  const { storage, digest } = storageWithFamilies(root);
  return { root, storage, digest, packed: join(storage, 'packed') };
}
const usedPermit = { version: 'irontrellis-mcp-recovery-permit/1', operationId: OP, historyId: HISTORY, admissionEventId: 'event:admit1',
  admissionHead: { hash: H('2'), position: 2, canonicalTime: 1000 }, approvedHead: { hash: H('5'), position: 5, canonicalTime: 1000 }, generation: H('7'), expiresAt: 9e12 };
const withSkipped = (s) => ({ ...s, intentAdmissions: new Map([...s.intentAdmissions, [SKIPPED, { ...s.intentAdmissions.get(OP), intentId: SKIPPED }]]) });

const SCENARIOS = {
  /** Selection and publication: a used permit, an (empty) barriers/ folder for OP, a non-call admission; both calls packed in one batch. */
  select(t) {
    const c = base(t);
    writeFileSync(join(c.storage, `${stemOf(OP)}.recovery-used.json`), JSON.stringify(usedPermit), { mode: 0o600 });
    mkdirSync(join(c.storage, 'barriers', stemOf(OP)), { recursive: true, mode: 0o700 }); chmodSync(join(c.storage, 'barriers'), 0o700);
    return { ...c, state: () => withSkipped(stateFor(c.digest)) };
  },
  /**
   * Recovery: seg 1 committed (OP) with its segment then removed (missing evidence); seg 2 (LAPSED) left by a crash right after
   * its pending index was linked (a temporary, a segment and a pending index: committed on recovery); a pending index 3 with
   * no segment (removed). Selection then skips every admission (missing, packed, not a call).
   */
  recover(t) {
    const c = base(t);
    packStorage(contextFor(c.storage, stateFor(c.digest, { lapseLater: true })));          // seg 1: OP only
    const r = spawnSync(process.execPath, [WORKER, c.storage, c.digest, 'pending-linked'], { encoding: 'utf8' });
    assert.equal(r.status, 77, r.stderr);                                                   // seg 2: LAPSED, crashed before its commit
    rmSync(join(c.packed, segmentName(1)));
    writeFileSync(join(c.packed, pendingIndexName(3)), '{}', { mode: 0o600 });
    return { ...c, state: () => withSkipped(stateFor(c.digest)) };
  },
  /**
   * Agreement and proofs: seg 1 committed and proven under this lease (the proven-pair loop and proof reuse), with a binding
   * high-water record and a removal intent for seg 1 (every agreement pass). Selection skips every admission.
   */
  agreement(t) {
    const c = base(t), state = stateFor(c.digest), registry = {};
    packStorage(contextFor(c.storage, state));
    const indexBytes = readFileSync(join(c.packed, indexName(1))), index = parseIndex(indexBytes);
    const head = { position: 6, hash: state.eventHistoryHashes[6] }, sha = (b) => '0x' + createHash('sha256').update(b).digest('hex');
    const put = (name, bytes) => writeFileSync(join(c.packed, name), bytes, { mode: 0o600 });
    put('high-water.json', encodeRecord('high-water', { version: 'irontrellis-mcp-high-water/1', historyId: HISTORY, slot: SLOT, segments: 1, head, generationId: GENERATION }));
    put('seg-00000001.removal-1.json', encodeRecord('removal-intent', { version: 'irontrellis-mcp-removal-intent/1', seq: 1, round: 1, historyId: HISTORY, slot: SLOT, storageId: STORAGE_ID,
      generationId: GENERATION, segment: { storageId: STORAGE_ID, segmentSha256: index.segmentSha256, indexSha256: sha(indexBytes) }, head, operations: 2, members: 4 }));
    assert.deepEqual(provePackedPairs({ ...contextFor(c.storage, state), registry }), { proven: 1 });
    return { ...c, registry, state: () => withSkipped(stateFor(c.digest)) };
  },
};

// The expected checkpoints of each scenario's unbudgeted run, in order, grouped by the deferral stage a stop there must report
// (BEFORE_BATCH with the selected count not yet published). MANDATORY: inside the admitted publication (never a stop).
const NS = ['namespace', 'namespace.dense', 'namespace.dense.scan', 'namespace.sort', 'namespace.stat'];
const ITEM_OP = ['item', 'barrier-index.fallback', 'barrier-folder', 'item.permit', 'item.retention'], ITEM_LAPSED = ['item', 'barrier-index.fallback', 'item.retention'];
const EXPECTED = {
  select: [
    ['BEFORE_RECOVERY', ['recover']],
    ['DURING_RECOVERY', [...NS, 'recover.temporaries', 'recover.group', 'root-index', 'root-index.group', 'recover.sort']],
    ['BEFORE_SELECTION', [...NS, 'namespace.links', 'agreement', 'pairs', 'pairs.join', 'pairs.seqs', 'proven', 'missing-merge', 'census', 'census.root', 'census.barriers',
      'root-index', 'root-index.group', 'admissions', 'admissions.sort']],
    ['DURING_SELECTION', ['admission', ...ITEM_OP, 'admission', ...ITEM_LAPSED, 'admission']],
    [['BEFORE_BATCH', 2], ['next-seq', 'encode.item', 'encode.batch', 'encode.item', 'encode.batch', 'publish']],
    ['MANDATORY', ['decode', 'root-index', 'root-index.group', 'item.holds', ...ITEM_OP, 'item.holds', ...ITEM_LAPSED]],
  ],
  recover: [
    ['BEFORE_RECOVERY', ['recover']],
    ['DURING_RECOVERY', [...NS, 'recover.temporaries', ...NS, 'recover.group', 'root-index', 'root-index.group', 'recover.sort',
      'recover.sequence', 'recover.sequence', 'decode', 'item.holds', ...ITEM_LAPSED, 'recover.sequence']],
    ['BEFORE_SELECTION', [...NS, 'namespace.links', 'agreement', 'pairs', 'pairs.join', 'pairs.seqs', 'proven', 'pair', 'pair', 'decode', 'missing-merge', 'census', 'census.root',
      'root-index', 'root-index.group', 'admissions', 'admissions.sort']],
    ['DURING_SELECTION', ['admission', 'admission', 'admission']],
    [['BEFORE_BATCH', 0], ['next-seq']],
  ],
  agreement: [
    ['BEFORE_RECOVERY', ['recover']],
    ['DURING_RECOVERY', [...NS, 'recover.temporaries', 'recover.group', 'root-index', 'root-index.group', 'recover.sort', 'recover.sequence']],
    ['BEFORE_SELECTION', [...NS, 'namespace.links', 'agreement', 'agreement.read', 'agreement.indexes', 'agreement.receipts', 'agreement.rounds', 'agreement.rounds.groups', 'agreement.generation', 'agreement.binding', 'agreement.binding.validate',
      'pairs', 'pairs.join', 'pairs.seqs', 'proven', 'pair', 'missing-merge', 'census', 'census.root', 'root-index', 'root-index.group', 'admissions', 'admissions.sort']],
    ['DURING_SELECTION', ['admission', 'admission', 'admission']],
    [['BEFORE_BATCH', 0], ['next-seq']],
  ],
};
/** One row per expected observation: its id, whether it is mandatory, and the deferral a stop there reports. */
const rows = (name) => EXPECTED[name].flatMap(([stage, ids]) => ids.map((id) => ({ id, mandatory: stage === 'MANDATORY',
  deferred: stage === 'MANDATORY' ? undefined : Array.isArray(stage)
    ? { reason: 'CLOSE_BUDGET', stage: stage[0], budgetMs: 1200, itemsKnown: true, items: stage[1] }
    : { reason: 'CLOSE_BUDGET', stage, budgetMs: 1200, itemsKnown: false } })));

/** Run one scenario at close with observation `at` (or none) forced past the deadline; the watch starts at the forced one. */
function run(t, name, at) {
  const c = SCENARIOS[name](t);
  let expired = () => false;
  const w = watch(t, () => expired()), seen = observe(t, (i) => i === at);
  expired = () => seen.expiredAt() !== undefined;
  const report = packStorage({ ...contextFor(c.storage, w.state(c.state())), ...(c.registry ? { registry: c.registry } : {}), ...BUDGET });
  seen.stop(); w.stop();
  return { c, report, seen: seen.seen, after: w.after };
}

for (const name of Object.keys(SCENARIOS)) {
  test(`PCQ-200-01 sweep, ${name}: the unbudgeted close observes exactly the expected checkpoints in order; a stop at each one (N = 1..all) starts nothing after it and defers with its stage; a mandatory one never stops`, { timeout: 120_000 }, (t) => {
    const expected = rows(name), baseline = run(t, name, -1);
    assert.equal(baseline.report.deferred, undefined, 'the unbudgeted close finishes');
    assert.deepEqual(baseline.seen.map((s) => [s.id, s.mandatory]), expected.map((r) => [r.id, r.mandatory]), 'the checkpoints, in order');
    const finalNames = names(baseline.c.packed);
    for (const [n, row] of expected.entries()) {
      const label = `${name} N=${n + 1} (${row.id}${row.mandatory ? ', mandatory' : ''})`;
      const r = run(t, name, n);
      if (row.mandatory) {
        assert.equal(r.report.deferred, undefined, `${label}: a mandatory unit does not stop`);
        assert.deepEqual([r.report.committed.length, names(r.c.packed)], [baseline.report.committed.length, finalNames], `${label}: the run finishes as unbudgeted`);
        continue;
      }
      assert.deepEqual(r.report.deferred, row.deferred, `${label}: the deferral`);
      assert.deepEqual(r.seen.filter((s) => s.afterExpiry).map((s) => s.id), [], `${label}: no checkpoint after the stop`);
      assert.deepEqual(r.after, [], `${label}: no listing, history-event pass or admission pass after the stop`);
      assert.equal(r.report.committed.length, 0, `${label}: nothing published at or after the stop`);
      // `pack` (no budget) then finishes what the close left: the same packed/ as the unbudgeted run.
      packStorage({ ...contextFor(r.c.storage, r.c.state()), ...(r.c.registry ? { registry: r.c.registry } : {}) });
      assert.deepEqual(names(r.c.packed), finalNames, `${label}: pack then finishes`);
    }
  });
}

test('PCQ-200-01 structural: one deadline mechanism. The built pack units read no clock of their own; only close-budget.js reads performance.now()', () => {
  // The code only: comments may name the clock.
  const dist = (f) => readFileSync(fileURLToPath(new URL(`../dist/${f}`, import.meta.url)), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  for (const f of ['operations.js', 'operations-case.js', 'operations-seam.js', 'operations-heap.js', 'operations-relay.js', 'operations-lease.js', 'operations-reconcile.js', 'operations-recovery.js', 'operations-revoke.js', 'operations-inspect.js', 'operations-snapshot.js', 'pack.js', 'packed-namespace.js', 'storage-census.js', 'dispatch-files.js', 'storage-generation.js']) assert.doesNotMatch(dist(f), /performance\.now/, f);
  assert.equal(dist('close-budget.js').match(/performance\.now\(\)/g)?.length, 1);
  assert.doesNotMatch(dist('operations-pack.js').replace(/deadline: performance\.now\(\) \+ budgetMs/, ''), /performance\.now/, 'operations-pack.js sets the deadline once, at the host callback entry (B3-E-06), and checks nothing itself');
});

// ---------------------------------------------------------------- the real close path
// PCQ-200-01 structural, rows (5) and (6): the same sweep through a real gateway's close (packAtCloseWithLease on its own open
// store): the units before packStorage (the storage generation check and its publication proof, the barrier index, its
// grouping, one legacy stem whose interrupted conversion lists its existing folder, and the union with the gateway's own
// index), then packStorage's, whose own stops are swept above. Each stop before packStorage defers BEFORE_RECOVERY, with
// nothing listed after it during the pack, nothing packed, and the legacy stem either untouched or wholly converted.
import { setup as gatewaySetup } from './fixtures.mjs';
import { createGateway } from '../dist/gateway.js';
import { readGatewayConfig, loadGatewayConfig } from '../dist/config.js';
import { acquireHostLease, packAtCloseWithLease } from '../dist/operations.js';
const LEGACY = 'e'.repeat(64);
/** One recorded call through a real gateway, then (optionally) one interrupted legacy conversion planted, or the side files removed. */
async function realCase(t, plant) {
  const directory = tracked(mkdtempSync(join(tmpdir(), 'pack-sweep-real-')));
  const fixture = await gatewaySetup(join(directory, 'case'));
  t.after(async () => { await fixture.owner?.close?.(); rmSync(directory, { recursive: true, force: true }); });
  const cfg = readGatewayConfig(fixture.configFile), lease = acquireHostLease(cfg.storage);
  const gateway = await createGateway(loadGatewayConfig(fixture.configFile).options);
  assert.equal((await gateway.run('create_incident_ticket', { title: 'sweep' })).status, 'RESPONSE_RETAINED');
  if (plant === 'legacy') {
    // A legacy root name whose conversion a crash interrupted: barriers/<stem>/barrier-0.json is already the same file.
    writeFileSync(join(cfg.storage, `${LEGACY}.barrier.json`), '{}', { mode: 0o600 });
    mkdirSync(join(cfg.storage, 'barriers', LEGACY), { recursive: true, mode: 0o700 }); chmodSync(join(cfg.storage, 'barriers'), 0o700);
    linkSync(join(cfg.storage, `${LEGACY}.barrier.json`), join(cfg.storage, 'barriers', LEGACY, 'barrier-0.json'));
  }
  if (plant === 'unpublished') {
    rmSync(join(cfg.storage, 'irontrellis-storage-generation.json'));
    for (const n of readdirSync(fixture.directory)) if (n.startsWith('history.jsonl.attempt-storage-')) rmSync(join(fixture.directory, n));
  }
  return { cfg, close: async (during = () => () => {}) => {
    let report, refusal;
    try {
      await gateway.close({ packAtClose: async (withPackState) => {
        const end = during();
        try { report = await packAtCloseWithLease(fixture.configFile, lease, withPackState); } catch (e) { refusal = e; } finally { end(); }
      } });
    } finally { lease.release(); }
    return { report, refusal };
  } };
}
const PRE_PACK = ['storage-generation', 'barrier-index', 'barrier-index.group', 'barrier-index.stem', 'barrier-folder', 'barrier-index.union', 'recover'];
const REAL_REST = [...NS, 'recover.temporaries', 'recover.group', 'root-index', 'root-index.group', 'recover.sort', ...NS, 'namespace.links', 'agreement', 'pairs', 'pairs.join', 'pairs.seqs',
  'proven', 'missing-merge', 'census', 'census.root', 'census.barriers', 'root-index', 'root-index.group', 'admissions', 'admissions.sort', 'admission', 'item', 'item.retention',
  'next-seq', 'encode.item', 'encode.batch', 'publish'];
const REAL_MANDATORY = ['decode', 'root-index', 'root-index.group', 'item.holds', 'item', 'item.retention'];
const DEFER_BEFORE_RECOVERY = { reason: 'CLOSE_BUDGET', stage: 'BEFORE_RECOVERY', budgetMs: 1200, itemsKnown: false };
const legacyState = (storage) => [existsSync(join(storage, `${LEGACY}.barrier.json`)), existsSync(join(storage, 'barriers', LEGACY, 'barrier-0.json'))];
test('PCQ-200-01 sweep, real close (5): the close path\'s checkpoints in order through a real gateway; a stop at each unit before packStorage defers before recovery with nothing started after it; a legacy conversion is never left half done', { timeout: 300_000 }, async (t) => {
  const base = await realCase(t, 'legacy'), all = observe(t), r0 = await base.close();
  all.stop();
  assert.deepEqual([r0.refusal, r0.report?.deferred, r0.report?.committed.length], [undefined, undefined, 1]);
  assert.deepEqual(all.seen.map((s) => [s.id, s.mandatory]), [...[...PRE_PACK, ...REAL_REST].map((id) => [id, false]), ...REAL_MANDATORY.map((id) => [id, true])], 'the checkpoints, in order');
  assert.deepEqual(legacyState(base.cfg.storage), [false, true], 'the interrupted conversion finished');
  for (const [n, id] of PRE_PACK.entries()) {
    const c = await realCase(t, 'legacy');
    let expired = () => false, w;
    const seen = observe(t, (i) => i === n);
    expired = () => seen.expiredAt() !== undefined;
    const r = await c.close(() => { w = watch(t, () => expired()); return () => w.stop(); });
    seen.stop();
    const label = `real N=${n + 1} (${id})`;
    assert.deepEqual([r.refusal?.code, r.report?.deferred], [undefined, DEFER_BEFORE_RECOVERY], `${label}: the deferral`);
    assert.deepEqual(seen.seen.filter((s) => s.afterExpiry).map((s) => s.id), [], `${label}: no checkpoint after the stop`);
    assert.deepEqual(w.after, [], `${label}: nothing listed during the pack after the stop`);
    assert.equal(existsSync(join(c.cfg.storage, 'packed', indexName(1))), false, `${label}: nothing packed`);
    assert.deepEqual(legacyState(c.cfg.storage), n <= PRE_PACK.indexOf('barrier-folder') ? [true, true] : [false, true], `${label}: the conversion is untouched or whole`);
  }
});
test('PCQ-200-01 sweep, real close (6): the storage generation publication proof (Astra-Review G1, Astra-Sec A4) is its own unit: unforced the close refuses as before; a stop at it, or at the check before it, defers before recovery and never guesses the refusal', { timeout: 120_000 }, async (t) => {
  const base = await realCase(t, 'unpublished'), all = observe(t), r0 = await base.close();
  all.stop();
  assert.deepEqual([r0.refusal?.code, r0.refusal?.reason, r0.report], ['STORAGE_UNAVAILABLE', 'GENERATION_MISMATCH', undefined]);
  assert.deepEqual(all.seen.map((s) => s.id), ['storage-generation', 'storage-generation.proof']);
  for (const [n, id] of ['storage-generation', 'storage-generation.proof'].entries()) {
    const c = await realCase(t, 'unpublished'), seen = observe(t, (i) => i === n), r = await c.close();
    seen.stop();
    assert.deepEqual([r.refusal?.code, r.report?.deferred], [undefined, DEFER_BEFORE_RECOVERY], `real N=${n + 1} (${id})`);
    assert.deepEqual(seen.seen.filter((s) => s.afterExpiry).map((s) => s.id), [], `real N=${n + 1} (${id}): no checkpoint after the stop`);
  }
});

// ---------------------------------------------------------------- the map (PCQ-200-01-DEADLINE-PATH-02)
import { CHECKPOINTS, OTHERWISE, REVIEWER_UNITS } from './support/close-path-units.mjs';
test('PCQ-200-01 map: every checkpoint in the source is mapped, at exactly its declared call sites, and observed by a sweep; every unit id of both complete lists is covered by a checkpoint or named otherwise', () => {
  const src = fileURLToPath(new URL('../src/', import.meta.url)), sites = new Map();
  for (const f of readdirSync(src).filter((n) => n.endsWith('.ts'))) {
    for (const m of readFileSync(join(src, f), 'utf8').matchAll(/closeBudgetCheckpoint\("([^"]+)"\)/g)) sites.set(m[1], [...(sites.get(m[1]) ?? []), f]);
  }
  assert.deepEqual([...sites.keys()].sort(), Object.keys(CHECKPOINTS).sort(), 'the source checkpoints are exactly the mapped ones');
  for (const [id, files] of sites) assert.deepEqual(files, Array(CHECKPOINTS[id].callSites ?? 1).fill(CHECKPOINTS[id].file), `${id}: exact declared call sites in ${CHECKPOINTS[id].file}`);
  const swept = new Set([...Object.values(EXPECTED).flatMap((groups) => groups.flatMap(([, ids]) => ids)), ...PRE_PACK, ...REAL_REST, ...REAL_MANDATORY, 'storage-generation.proof']);
  assert.deepEqual(Object.keys(CHECKPOINTS).filter((id) => !swept.has(id)), [], 'every checkpoint is observed by a sweep');
  const covered = new Set(Object.values(CHECKPOINTS).flatMap((c) => c.units));
  assert.deepEqual(REVIEWER_UNITS.filter((u) => !covered.has(u) && OTHERWISE[u] === undefined), [], 'every listed unit is covered');
  assert.deepEqual([...covered, ...Object.keys(OTHERWISE)].filter((u) => !REVIEWER_UNITS.includes(u)), [], 'no unit id outside the two lists');
  assert.deepEqual([REVIEWER_UNITS.filter((u) => u.startsWith('R:')).length, REVIEWER_UNITS.filter((u) => u.startsWith('S:')).length], [37, 38], 'Astra-Review 37 units (C1-C4, G1, B1-B4, R1-R5, N1-N4, P1, A1-A5, J1, D1, X1-X2, H1-H3, S1-S3, Q1-Q2, U1), Astra-Sec 38 (A1-A4, B1-B4, C1-C9, D1-D9, E1-E6, F1-F6)');
});

// MEM adds a separate page-fed admission owner; its census entry must stop before allocation/read.
test('PCQ-200-01 MEM facts census: expiry precedes identity, pages and tree reads', async t => {
  const { storageCensusFromFacts } = await import('../dist/storage-census.js');
  const { withCloseBudget, CloseBudgetExpired } = await import('../dist/close-budget.js');
  const starts = [];
  const tree = { children() { starts.push('tree'); return []; }, other() {} };
  const facts = { identity() { starts.push('identity'); return { admissions: 0 }; }, admittedCalls() { starts.push('page'); return { rows: [], next: null }; } };
  const ledger = { withProvider(provider, run) { starts.push('ledger'); return run(); } };
  const observed = observe(t, () => true);
  assert.throws(() => withCloseBudget(1e15, () => storageCensusFromFacts(tree, facts, ledger, [], false)), CloseBudgetExpired);
  assert.deepEqual(starts, []);
  assert.deepEqual(observed.seen.map(s => s.id), ['census']);
  observed.stop();
});
