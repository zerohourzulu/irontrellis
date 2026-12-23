// Run the ordinary interfaces available in both revisions on the same Linux fixtures.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [row, tree] = process.argv.slice(2);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const cases = row === 'M05' ? ['fixture-packed135', 'fixture-orphan'] :
  ['fixture-packed135', 'fixture-gen158', 'fadapters-E5', 'fadapters-E6', 'fadapters-E8', 'fadapters-E9'];
assert(['M05', 'M63', 'M65'].includes(row));

if (!tree) {
  const results = [];
  for (const side of ['old', 'repo']) {
    const argv = ['--conditions=irontrellis-test', fileURLToPath(import.meta.url), row, side];
    const child = spawnSync(process.execPath, argv, {
      encoding: 'utf8', env: { ...process.env, IRONTRELLIS_TEST_RUN: 'with-test-seams-v1' },
    });
    console.log(JSON.stringify({side, argv, exit: child.status, stdout: child.stdout, stderr: child.stderr}));
    assert.ifError(child.error);
    assert.equal(child.status, 0);
    results.push(JSON.parse(child.stdout));
  }
  const [older, current] = results;
  if (row === 'M63') {
    assert.equal(older.historySha, current.historySha);
    assert.equal(older.commonPrefix.status, 'ACCEPTED');
    assert.deepEqual(older.commonPrefix, current.commonPrefix);
    assert.equal(current.full.status, 'ACCEPTED');
    assert.equal(older.hasFactsOpener, false);
    assert.equal(current.hasFactsOpener, true);
  } else {
    assert.deepEqual(older, current);
    if (row === 'M65') {
      const retained = JSON.parse(fs.readFileSync('out/M65/linux-adapters/rows-plain/ITEMS.json'));
      const key = r => JSON.stringify([r.case, r.source, r.seq, r.operationId]);
      const ordinary = new Map(older.flatMap(c => c.items.map(r => [key(r), r.verdict])));
      assert.equal(ordinary.size, 34);
      assert.equal(retained.length, 68);
      for (const mode of ['default', 'paged-all']) {
        const rows = retained.filter(r => r.mode === mode);
        assert.deepEqual(new Set(rows.map(key)), new Set(ordinary.keys()));
        for (const item of rows) assert.deepEqual(item.factsVerdict, ordinary.get(key(item)));
      }
    }
  }
  console.log(JSON.stringify({row, compared: row === 'M63' ? 'pre-relay prefix and full replay outcomes' : cases}));
} else {
  const mod = rel => import(pathToFileURL(path.resolve(tree, 'packages', rel)));
  const result = [];
  if (row === 'M63') {
    const bytes = fs.readFileSync('out/M63/linux-relay/strict/history-before.jsonl');
    const events = bytes.toString().trimEnd().split('\n').map(line => JSON.parse(line).event);
    const firstRelay = events.findIndex(event => event.type.startsWith('RELAY_'));
    assert(firstRelay > 0);
    const {replay} = await mod('core/dist/index.js');
    const adapter = await mod('core/dist/adapter.js');
    const observe = rows => {
      const replayed = replay(rows);
      return replayed.status === 'ACCEPTED' ? {status: replayed.status, head: replayed.state.head} : replayed;
    };
    console.log(JSON.stringify({historySha: sha(bytes), firstRelay, events: events.length,
      hasFactsOpener: Object.hasOwn(adapter, 'openHistoryFacts'), commonPrefix: observe(events.slice(0, firstRelay)),
      full: observe(events)}));
  } else {
    const {openHistoryStore} = await mod('core/dist/store.js');
    const {storageCensus, countingTree, LEASE_NAMES} = await mod('mcp-gateway/dist/storage-census.js');
    const {decodeSegment} = await mod('mcp-gateway/dist/pack-format.js');
    const {stateView, verifyItem} = await mod('mcp-gateway/dist/verify-family.js');
    for (const name of cases) {
      const dir = path.resolve('fixtures', name, 'case');
      const history = path.join(dir, 'history.jsonl');
      const store = openHistoryStore(history, {inspect: true, witness: false});
      try {
        const state = store.state();
        const obs = {case: name, historySha: sha(fs.readFileSync(history)), head: state.head};
        if (row === 'M05') {
          obs.census = storageCensus(countingTree(path.join(dir, 'records')), state, LEASE_NAMES, true);
          obs.admissions = [...state.intentAdmissions].map(([id, a]) => ({
            id, position: a.admissionEventPosition, terms: state.intentDeclarations.get(id)?.data.termsCommitment ?? null,
          })).sort((a, b) => Buffer.compare(Buffer.from(a.id), Buffer.from(b.id)));
        } else {
          const historyId = state.eventHistoryHashes[0];
          const slot = JSON.parse(fs.readFileSync(path.join(dir, 'gateway.json'))).storageSlot;
          const view = stateView(state, slot);
          obs.items = [];
          for (const [source, rel] of [['packed', 'records/packed'], ['probe', 'probes']]) {
            const parent = path.join(dir, rel);
            if (!fs.existsSync(parent)) continue;
            for (const file of fs.readdirSync(parent).filter(f => f.endsWith('.index.json')).sort()) {
              const index = JSON.parse(fs.readFileSync(path.join(parent, file)));
              const bytes = fs.readFileSync(path.join(parent, file.replace('.index.json', '.jsonl')));
              const items = decodeSegment(bytes, index, {seq: index.seq, historyId, storageBound: view.storageBound});
              for (const item of items) obs.items.push({case: name, source, seq: index.seq,
                operationId: item.operationId, verdict: verifyItem(view, historyId, item)});
            }
          }
        }
        result.push(obs);
      } finally { store.close(); }
    }
    console.log(JSON.stringify(result));
  }
}
