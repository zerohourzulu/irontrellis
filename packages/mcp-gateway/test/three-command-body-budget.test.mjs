// D12 (RULINGS-05 item 5; Builder, 18 Nov 2026): snapshot, verify and inspect open their facts with a 16 MiB record-body
// budget unless an explicit bodyBudgetBytes is given. Core's own default (64 MiB) is unchanged for every other caller.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {THREE_COMMAND_BODY_BUDGET_BYTES} from '../dist/held-core-facts.js';
const here=path.dirname(fileURLToPath(import.meta.url));
test('D12: the three-command body budget is 16 MiB and is the default at the only facts call of openGatewayCoreFacts',()=>{
  assert.equal(THREE_COMMAND_BODY_BUDGET_BYTES,16*1024*1024);
  const src=fs.readFileSync(path.join(here,'../src/held-core-facts.ts'),'utf8');
  const calls=src.match(/openHeldHistoryFacts\(/g)??[];assert.equal(calls.length,1,'one facts call site');
  assert.ok(/storeOptions:\{tempParent:options\.workParent,bodyBudgetBytes:options\.bodyBudgetBytes\?\?THREE_COMMAND_BODY_BUDGET_BYTES,/.test(src),'the facts call passes the 16 MiB default; an explicit option wins');
});
test('D12: Core keeps its own 64 MiB default for every other caller',()=>{
  const store=fs.readFileSync(path.join(here,'../../core/src/s1/compact-record-store.ts'),'utf8'),rt=fs.readFileSync(path.join(here,'../../core/src/entity-runtime.ts'),'utf8');
  assert.ok(/options\.bodyBudgetBytes \?\? 64 \* 1024 \*\* 2/.test(store));assert.ok(/bodyBudgetBytes: options\.bodyBudgetBytes\?\?64\*1024\*\*2/.test(rt));
});
