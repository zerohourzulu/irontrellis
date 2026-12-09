import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { registerHooks } from 'node:module';
import assert from 'node:assert/strict';
const [tree, historyFile, storage, backing, budget, mode, contrast] = process.argv.slice(2);
process.env.AT_M06_TREE = path.resolve(tree);
if (backing!=='oracle') await import('./m06-backing-hook.mjs');
const ctrl = globalThis[Symbol.for('irontrellis.at-m06')];
const mod = rel => import(pathToFileURL(path.resolve(tree,'packages',rel)).href);
let hits=0;
if (contrast==='omit-receipts') registerHooks({load(url, ctx, next) {
  const r=next(url,ctx);
  if (url!==pathToFileURL(path.resolve(tree,'packages/core/dist/duty-policy.js')).href) return r;
  const s=String(r.source), mark='SOURCE_TYPES.has(e.type) && d.intentId === sourceIntentId';
  assert.equal(s.split(mark).length,2);
  globalThis.mem52Omit=e=>{if(e.type==='RECEIPT_RECORDED'){hits++;return false;}return true;};
  return {...r,source:s.replace(mark,'('+mark+' && globalThis.mem52Omit(e))')};
}});
const { storeCounters, resetStoreCountersForTests, setCapacityLimitsForTests } = await mod('core/test/support/seams-live.mjs');
const inspect = backing==='oracle'?(await mod('mcp-gateway/dist/operations.js')).inspectCase:
  (await mod('mcp-gateway/dist/inspect-owned.js')).inspectCaseWithOwnedFacts;
if (mode==='FULL' || mode==='RESERVED') {
  const extra=mode==='FULL'?0:1;
  setCapacityLimitsForTests({maxFileBytes:fs.statSync(historyFile).size+extra,reservedFileBytes:extra});
}
resetStoreCountersForTests();
ctrl?.set({ armed: true, backing, paged: budget === 'paged-all' });
try {
  const report = inspect({ historyFile, storage });
  console.log(JSON.stringify(report));
} finally {
  fs.writeFileSync(2, JSON.stringify({ backing, budget, counters: storeCounters, hook: ctrl?.counts, patched:ctrl?.patched, receiptsOmitted:hits }) + '\n');
}
