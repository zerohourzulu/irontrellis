import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setup } from './fixtures.mjs';
import { inspectCase } from '../dist/operations.js';
import { inspectCase as ordinaryInspect } from './support/operations.baseline.ts';

// The comparator stays executable from test support; it is not a product export.
test('relocated ordinary comparator retains common fields and declared scope differences', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'r5-comparator-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const fixture = await setup(join(root, 'case'));
  const location = { historyFile: fixture.local.historyFile, storage: fixture.config.storage };
  const bounded = inspectCase(location), ordinary = ordinaryInspect(location);
  // These differences already exist in baseline 633e8ab409; this move does not
  // claim full bounded/ordinary report equality or remove those distinctions.
  assert.equal(bounded.inspectionScope, 'GLOBAL');
  assert.equal(Object.hasOwn(ordinary, 'inspectionScope'), false);
  assert.equal(bounded.limits.recordEntries, null);
  assert.equal(ordinary.limits.recordEntries, 4096);
  const common = ({ memory, inspectionScope, limits: { recordEntries, ...limits }, ...result }) => ({ ...result, limits });
  assert.deepEqual(common(bounded), common(ordinary));
});
