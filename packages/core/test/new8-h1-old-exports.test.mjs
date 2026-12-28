// Old-view fixtures generated from 4f96165 on conformance/v2-g3/histories/budget-v2.json.
// This pins both old-view verification and the earlier referenced-body positions.
import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { exportView, verifyExportView } from '../src/export-view.ts';

const oldViews=JSON.parse(readFileSync(join(import.meta.dirname,'fixtures','new8-h1-old-export-views.json'),'utf8'));
const history=JSON.parse(readFileSync(join(import.meta.dirname,'..','..','..','conformance','v2-g3','histories','budget-v2.json'),'utf8'));

test('previous export views verify without widening their referenced bodies', () => {
 for(const [i,from] of [2,30].entries()) {
  const oldView=oldViews[i];
  const verdict=verifyExportView(oldView);
  assert.equal(verdict.ok,true,`old export ${from}..39: ${JSON.stringify(verdict)}`);
  const newView=exportView(history,{fromPosition:from,toPosition:39,include:{fromRecords:true,toRecords:true,referencedEvents:true}});
  assert.deepEqual(newView.referencedEvents.map(e=>e.position),oldView.referencedEvents.map(e=>e.position),`disclosure ${from}..39`);
 }
});

test('old OTHER closure view ignores unrelated post-admission budget but requires historical budget', () => {
 const view=JSON.parse(readFileSync(join(import.meta.dirname,'fixtures','new8-h1-old-other-unrelated-view.json'),'utf8'));
 assert.equal(view.referencedEvents.some(ref=>ref.position===10),false,'unrelated later budget is not disclosed');
 assert.equal(verifyExportView(view).ok,true,'old signed closure view remains readable');
 view.referencedEvents=view.referencedEvents.filter(ref=>ref.position!==7);
 const verdict=verifyExportView(view);
 assert.equal(verdict.ok,false);
 assert.ok(verdict.missingPositions?.includes(7),'required admission-time budget remains a dependency');
});

test('every referenced body in the synthetic OTHER closure view is enforced', () => {
 const events=JSON.parse(readFileSync(join(import.meta.dirname,'fixtures','new8-h1-other-unrelated-history.json'),'utf8'));
 const view=exportView(events,{fromPosition:11,toPosition:12,include:{fromRecords:true,toRecords:true,referencedEvents:true}});
 assert.equal(verifyExportView(view).ok,true);
 assert.ok(view.referencedEvents.some(ref=>ref.position===7),'historical budget is included');
 for(const ref of view.referencedEvents){
  const altered=JSON.parse(JSON.stringify(view));
  altered.referencedEvents=altered.referencedEvents.filter(entry=>entry.position!==ref.position);
  const result=verifyExportView(altered);
  assert.equal(result.ok,false,`missing body ${ref.position} must be refused`);
  assert.ok(result.missingPositions?.includes(ref.position),`missing position ${ref.position} must be identified`);
 }
});
