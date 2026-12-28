// AT-M09 (MEM52 rulings MR-53a, P2): the whole-state rebuild (rebuildReplayState) derives authority usage and budget usage
// through the same functions the bounded hydration uses, deriveUsage and deriveBudgetUsage (entity-hydration.ts), as it already
// does for nonces with deriveNonce. The test counts the calls with an in-memory, test-only instrumentation of
// entity-hydration.ts (one counter line per function; nothing on disk changes) and checks the rebuilt state against a full replay.
// At Q the rebuild built both inline (state-rebuild.ts:228, :342): 0 calls, so this test fails there.
import "../../../scripts/test-runner-only.mjs"; import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {rmSync} from 'node:fs';
import {test} from 'node:test';

const counts = globalThis.__atM09Derive = {usage: 0, budgetUsage: 0};
const target = new URL('../src/entity-hydration.ts', import.meta.url).href;
registerHooks({load(url, context, next) {
  const loaded = next(url, context);
  if (url !== target) return loaded;
  let source = Buffer.from(loaded.source).toString();
  for (const [name, key] of [['deriveUsage', 'usage'], ['deriveBudgetUsage', 'budgetUsage']]) {
    const site = new RegExp('(export function ' + name + '\\([^)]*\\)[^{]*\\{)', 'g');
    assert.equal([...source.matchAll(site)].length, 1, name + ' is defined once');
    source = source.replace(site, '$1 globalThis.__atM09Derive.' + key + '++;');
  }
  return {...loaded, source};
}});

test('AT-M09: rebuildReplayState calls deriveUsage for every usage record and deriveBudgetUsage for every budgetUsage record', async (t) => {
  const histories = await import('./helpers/format2-histories.mjs');
  const core = await import('../src/index.ts');
  const {rebuildReplayState} = await import('../src/state-rebuild.ts');
  const dir = histories.tempDir();
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const {events} = await histories.richHistory(dir);
  const full = core.replay(events);
  assert.equal(full.status, 'ACCEPTED');
  const records = core.stateRecordsOf(full.state);
  const usage = records.filter((r) => r.kind === 'usage').length, budgetUsage = records.filter((r) => r.kind === 'budgetUsage').length;
  assert.ok(usage > 0 && budgetUsage > 0, `the history has both kinds (usage ${usage}, budgetUsage ${budgetUsage})`);
  counts.usage = 0; counts.budgetUsage = 0;
  const rebuilt = rebuildReplayState(records, events);
  t.diagnostic(JSON.stringify({usageRecords: usage, budgetUsageRecords: budgetUsage, ...counts}));
  assert.equal(counts.usage, usage, 'deriveUsage once per usage record');
  assert.equal(counts.budgetUsage, budgetUsage, 'deriveBudgetUsage once per budgetUsage record');
  assert.equal(core.stateRootOf(rebuilt).root, core.stateRootOf(full.state).root, 'the same state root as a full replay');
  // The same entries as a full replay (the rebuild inserts in record order, the replay in event order, as before P2).
  const sorted = (map) => [...map].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  assert.deepEqual(sorted(rebuilt.usageCounters), sorted(full.state.usageCounters));
  assert.deepEqual(sorted(rebuilt.budgetUsage), sorted(full.state.budgetUsage));
});
