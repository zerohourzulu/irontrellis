// AT-M22 items (c), (c2), (d), (d2), (e) on the bounded pass, with the ordinary open beside each, and their controls.
// Usage: node [--import mutant-loader.mjs] bounded-checks.mjs TREE FIXTURES WORK OUT.json [default|paged-all]
//   FIXTURES  the bundle's fixtures folder (inputs/ and generated/), read only; WORK an empty private folder
// The bounded pass is core's openHeldHistoryFacts (the gateway's entry, @ramex-labs/irontrellis/internal-memory/gateway),
// given the history and its companions as descriptors and bytes. The ordinary open is openHistoryStore on a private copy.
import fs from 'node:fs';import path from 'node:path';
const [TREE, FIX, WORK, OUTFILE, BUDGET = 'default'] = process.argv.slice(2);
if (!['default', 'paged-all'].includes(BUDGET)) throw new Error('budget must be default or paged-all');
// paged-all: every body, entity and event cache budget at its floor (the same options as the AT-M01 port)
const storeOptions = BUDGET === 'paged-all' ? {bodyBudgetBytes: 0, entityCacheBudgetBytes: 0, eventCacheEntries: 1} : undefined;
import {openHeldHistoryFacts} from '../../../src/history-facts-held-owner.ts';
import {OwnerMemoryLedger} from '../../../src/owner-memory-ledger.ts';
import {installObserver} from './observer.mjs';
let breachCases=0;
import {openHistoryStore} from '../../../src/store.ts';
const inp = (...p) => path.join(FIX, 'inputs', ...p), gen = (...p) => path.join(FIX, 'generated', ...p);
const FP = {history: inp('fpacked/case/history.jsonl'), pin: inp('fpacked/case/history.jsonl.head')};
const FM = {history: inp('fmaps05/history.jsonl'), pin: inp('fmaps05/history.jsonl.head')};
const PIN = {code: 'ATTESTED_STATE_ROOT_MISMATCH', reason: 'PIN'}, LOG = {code: 'ATTESTED_STATE_ROOT_MISMATCH', reason: 'ANCHOR_LOG'};
const cases = [
  {id: 'c', fixture: 'F-packed', ...FP, pin: gen('fpacked/pins/c-wrong-root.head'), expect: PIN},
  {id: 'c2', fixture: 'F-packed', ...FP, pin: gen('fpacked/pins/c2-wrong-projection.head'), expect: PIN},
  {id: 'd', fixture: 'F-packed', ...FP, anchors: gen('fpacked/anchors/d-wrong-root.anchors'), expect: LOG},
  {id: 'd2', fixture: 'F-packed', ...FP, anchors: gen('fpacked/anchors/d2-wrong-projection.anchors'), expect: LOG},
  {id: 'e', fixture: 'F-packed', ...FP, history: gen('fpacked/checkpoint/e-wrong-root.history.jsonl'), expect: {code: 'INVALID_HISTORY', detail: {position: 31, code: 'STATE_ROOT_MISMATCH'}}},
  {id: 'c2', fixture: 'F-maps', ...FM, pin: gen('fmaps/pins/c2-wrong-projection.head'), expect: PIN},
  {id: 'd2', fixture: 'F-maps', ...FM, anchors: gen('fmaps/anchors/d2-wrong-projection.anchors'), expect: LOG},
  {id: 'c', fixture: 'F-maps', ...FM, pin: gen('fmaps/pins/c-wrong-root.head'), expect: PIN},
  {id: 'd', fixture: 'F-maps', ...FM, anchors: gen('fmaps/anchors/d-wrong-root.anchors'), expect: LOG},
  // controls: the same files with the right values accepted on the format-2 bounded route
  {id: 'control-original', fixture: 'F-packed', ...FP, expect: 'ACCEPT', head: 30},
  {id: 'control-resigned-pin', fixture: 'F-packed', ...FP, pin: gen('fpacked/pins/control-resigned.head'), expect: 'ACCEPT', head: 30},
  {id: 'control-right-anchor', fixture: 'F-packed', ...FP, anchors: gen('fpacked/anchors/control-right.anchors'), expect: 'ACCEPT', head: 30},
  {id: 'control-right-checkpoint', fixture: 'F-packed', ...FP, history: gen('fpacked/checkpoint/control-right-root.history.jsonl'), expect: 'ACCEPT', head: 31},
  {id: 'control-original', fixture: 'F-maps', ...FM, expect: 'ACCEPT', head: 152},
  {id: 'control-resigned-pin', fixture: 'F-maps', ...FM, pin: gen('fmaps/pins/control-resigned.head'), expect: 'ACCEPT', head: 152},
  {id: 'control-right-anchor', fixture: 'F-maps', ...FM, anchors: gen('fmaps/anchors/control-right.anchors'), expect: 'ACCEPT', head: 152},
];
const errorOf = (e) => ({code: e?.code ?? null, reason: e?.detail?.reason ?? null, detail: e?.detail === undefined ? null : JSON.parse(JSON.stringify(e.detail, (_k, v) => typeof v === 'bigint' ? v.toString() : v)), message: String(e?.message ?? e).slice(0, 400)});
function bounded(c) {
  const work = fs.mkdtempSync(path.join(WORK, 'bounded-')); const fds = [];
  const ob=installObserver({emit:row=>fs.writeSync(1,JSON.stringify({fixture:c.fixture,id:c.id,...row})+'\n')});
  const ledger=new OwnerMemoryLedger({stage3A:true});
  try {
    const fd = fs.openSync(c.history, 'r'); fds.push(fd);
    const companions = {pin: {bytes: fs.readFileSync(c.pin), label: 'history.jsonl.head'}};
    if (c.anchors) { const afd = fs.openSync(c.anchors, 'r'); fds.push(afd); companions.anchors = {fd: afd, size: fs.fstatSync(afd).size, label: 'history.jsonl.anchors'}; }
    let facts;
    try {
      facts = openHeldHistoryFacts({history: {fd, size: fs.fstatSync(fd).size}, companions, witness: false}, {memoryLedger:ledger,workParent: work, ...(storeOptions === undefined ? {} : {storeOptions})});
      const id = facts.identity();
      return {outcome: 'ACCEPTED', kind: facts.kind, head: id.head?.position ?? null, loadedBy: id.loadedBy ?? null, pinnedHeadStatus: id.pinnedHeadStatus ?? null};
    } catch (e) { return {outcome: 'REFUSED', ...errorOf(e)}; }
    finally { try { facts?.close(); } catch {} }
   } finally {
    const violations=ob.failures();if(Object.keys(violations).some(k=>k!=='arrayBuffers'))breachCases++;
    console.log(JSON.stringify({fixture:c.fixture,id:c.id,commits:ob.commits(ledger),violations}));
    try{ledger.close();}finally{ob.clear();}
    for (const fd of fds) fs.closeSync(fd); fs.rmSync(work, {recursive: true, force: true}); }
}
function ordinary(c) {
  const dir = fs.mkdtempSync(path.join(WORK, 'ordinary-'));
  try {
    const h = path.join(dir, 'history.jsonl');
    fs.copyFileSync(c.history, h); fs.copyFileSync(c.pin, h + '.head'); if (c.anchors) fs.copyFileSync(c.anchors, h + '.anchors');
    let store;
    try { store = openHistoryStore(h, {witness: false}); const s = store.state(); return {outcome: 'ACCEPTED', head: s.head.position, loadedBy: store.loadedBy?.() ?? null}; }
    catch (e) { return {outcome: 'REFUSED', ...errorOf(e)}; }
    finally { try { store?.close(); } catch {} }
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
}
const matches = (r, expect) => expect === 'ACCEPT' ? r.outcome === 'ACCEPTED'
  : r.outcome === 'REFUSED' && r.code === expect.code && (expect.reason === undefined || r.reason === expect.reason) &&
    (expect.detail === undefined || Object.entries(expect.detail).every(([k, v]) => r.detail?.[k] === v));
const rows = [];
for (const c of cases) {
  const b = bounded(c), o = ordinary(c);
  const row = {id: c.id, fixture: c.fixture, expect: c.expect, bounded: b, ordinary: o,
    boundedAsExpected: matches(b, c.expect) && (c.expect !== 'ACCEPT' || (b.kind === 'FORMAT2' && b.head === c.head)),
    ordinaryAsExpected: matches(o, c.expect),
    sameCodeAsOrdinary: b.outcome === o.outcome && b.code === o.code && b.reason === o.reason};
  rows.push(row); console.log(JSON.stringify({id: c.id, fixture: c.fixture, bounded: b.outcome, code: b.code, reason: b.reason, kind: b.kind, ok: row.boundedAsExpected}));
}
fs.writeFileSync(OUTFILE, JSON.stringify({mutant: process.env.AT_M22_MUTANT ?? 'none', budget: BUDGET, rows, loader: globalThis.__AT_M22_MUTANT_REPORT__ ?? null}, null, 2) + '\n');

if(breachCases||rows.some(r=>!r.boundedAsExpected||!r.ordinaryAsExpected||!r.sameCodeAsOrdinary))process.exitCode=1;
