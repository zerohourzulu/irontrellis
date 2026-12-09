// AT-M06 test-only instrumentation hook. Lives only in the qualification bundle, never in the repository; loaded with
// --import into the driver processes. It patches three of Core's built files in memory, at load time, through
// module.registerHooks (the bytes on disk are never changed). Each anchor must occur exactly once in the file it patches;
// with AT_M06_HOOK_EXPECT set, each file's original and patched sha256 must equal the recorded values (HOOK-EXPECT.json).
// Nothing it adds does anything until a driver arms it: every inserted line first reads
// globalThis[Symbol.for('irontrellis.at-m06')].armed, which is false when the hook loads.
//   backing 'ordinary'  FACTS_BACKING.ordinary of the MEM-01 spec (03 §3.11 and the seams table): a format-2 history is
//                       read by the ordinary-state backing (Core's full ordinary replay, openOrdinaryFacts), the oracle of
//                       the parity cases. H9b has no such seam; this hook is that seam, and nothing else.
//   paged true          Astra's small-parity238 paged-all budget (paged-loader.mjs): bodyBudgetBytes 0,
//                       entityCacheBudgetBytes 0, eventCacheEntries 1 on every held facts open.
//   admissionDelta n    the AT-M06 contrast: a mutant facts source that reports n admissions fewer (identity.admissions);
//   dropAdmission id    with it, the same source leaves that admitted operation out of its admittedCalls pages, so the
//                       source reports one admission fewer consistently (count and list), on both backings.
//   counts              boundedPasses (each bounded format-2 pass Core opens), heldFormat2Owners, ordinaryHeldReplays,
//                       factsBackingOrdinary, pagedOverrides. H9b's STORE_COUNTERS has no boundedPasses; this is its
//                       substitute. fullReplays is Core's own counter (live test seams), not this hook's.
import {registerHooks} from 'node:module';import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';import {pathToFileURL} from 'node:url';
const KEY=Symbol.for('irontrellis.at-m06');
const ctrl={armed:false,backing:'bounded',paged:false,admissionDelta:0,dropAdmission:undefined,counts:Object.create(null),patched:[],
 count(name){if(this.armed===true)this.counts[name]=(this.counts[name]??0)+1;},
 reset(){for(const k of Object.keys(this.counts))delete this.counts[k];},
 set(o){Object.assign(this,o);}};
if(globalThis[KEY]!==undefined)throw Error('AT-M06 hook loaded twice');
Object.defineProperty(globalThis,KEY,{value:ctrl,enumerable:false,configurable:false,writable:false});
const tree=process.env.AT_M06_TREE;if(!tree)throw Error('AT_M06_TREE is not set');
const G="globalThis[Symbol.for('irontrellis.at-m06')]";
const ARMED=G+'?.armed === true';
const ORD='('+ARMED+' && '+G+".backing === 'ordinary')";
const ARMEDQ='('+ARMED+')';
export const PATCHES={
 'packages/core/dist/history-facts-held-owner.js':[
  ['export function openHeldHistoryFacts(input, options, acquisition = {}) {\n',
   'export function openHeldHistoryFacts(input, options, acquisition = {}) {\n    if ('+ARMED+' && '+G+'.paged === true) { options = { ...options, storeOptions: { ...options.storeOptions, bodyBudgetBytes: 0, entityCacheBudgetBytes: 0, eventCacheEntries: 1 } }; '+G+".count('pagedOverrides'); }\n"],
  ['        const opened = openPreparedFactsReplay(captured.history.fd,',
   '        if '+ORD+' { '+G+".count('factsBackingOrdinary'); ledger.declineSeal(); const ordinaryInput = captured; close(); return openOrdinaryFacts(ordinaryInput, stable, acquisition); }\n        const opened = openPreparedFactsReplay(captured.history.fd,"],
  ['        replay = opened.session;\n','        replay = opened.session;\n        '+G+"?.count('heldFormat2Owners');\n"],
  ['admissions: state.intentAdmissions.size, format: state.format, versionSet: historyVersionSetOf(state)',
   'admissions: state.intentAdmissions.size - ('+ARMED+' ? '+G+'.admissionDelta : 0), format: state.format, versionSet: historyVersionSetOf(state)'],
  ['            admittedCalls: queries.admittedCalls, capacity: queries.capacity,',
   '            admittedCalls: (input) => { const page = queries.admittedCalls(input), d = '+ARMEDQ+' ? '+G+'.dropAdmission : undefined; return d === undefined ? page : Object.freeze({ ...page, rows: Object.freeze(page.rows.filter((r) => r.operationId !== d)) }); }, capacity: queries.capacity,'],
  ['        admittedCalls(input) { guard(); return owner.admittedCalls(input); },',
   '        admittedCalls(input) { guard(); const page = owner.admittedCalls(input), d = '+ARMEDQ+' ? '+G+'.dropAdmission : undefined; return d === undefined ? page : Object.freeze({ ...page, rows: Object.freeze(page.rows.filter((r) => r.operationId !== d)) }); },'],
  ['const { contract, ...data } = owner.experimentalIdentity(); return Object.freeze(',
   'const { contract, ...data } = owner.experimentalIdentity(); if ('+ARMED+' && '+G+'.admissionDelta !== 0) data.admissions -= '+G+'.admissionDelta; return Object.freeze('],
 ],
 'packages/core/dist/ordinary-held-replay.js':[
  ['export function openOrdinaryHeldReplay(fd, inputs) {\n','export function openOrdinaryHeldReplay(fd, inputs) {\n    '+G+"?.count('ordinaryHeldReplays');\n"],
  ["onLine() { throw new EngineError('INVALID_INPUT', 'ordinary held owner only accepts read-only history formats'); }",
   "onLine() { if "+ORD+" return; throw new EngineError('INVALID_INPUT', 'ordinary held owner only accepts read-only history formats'); }"],
  ["    if (scan.disposition !== 'ORDINARY')\n","    if (scan.disposition !== 'ORDINARY' && !("+ORD+" && scan.disposition === 'FORMAT2'))\n"],
 ],
 'packages/core/dist/combined-replay-session.js':[
  ["    return Object.freeze({ kind: 'FORMAT2', session });\n","    "+G+"?.count('boundedPasses');\n    return Object.freeze({ kind: 'FORMAT2', session });\n"],
 ],
};
const sha=s=>createHash('sha256').update(s).digest('hex');
export function patchText(rel,code){let out=code;for(const [from,to] of PATCHES[rel]){const n=out.split(from).length-1;if(n!==1)throw Error('AT-M06 hook: anchor found '+n+' times in '+rel+': '+from.slice(0,60));out=out.replace(from,()=>to);}return out;}
const real=fs.realpathSync(tree);const targets=new Map(Object.keys(PATCHES).map(rel=>[pathToFileURL(path.join(real,rel)).href,rel]));
const expect=process.env.AT_M06_HOOK_EXPECT?JSON.parse(fs.readFileSync(process.env.AT_M06_HOOK_EXPECT,'utf8')):undefined;
registerHooks({load(url,context,next){const r=next(url,context);const rel=targets.get(url);if(rel===undefined)return r;
 const code=typeof r.source==='string'?r.source:Buffer.from(r.source).toString('utf8');const patched=patchText(rel,code);
 const row={file:rel,originalSha256:sha(code),patchedSha256:sha(patched)};
 if(expect!==undefined){const e=expect[rel];if(!e||e.originalSha256!==row.originalSha256||e.patchedSha256!==row.patchedSha256)throw Error('AT-M06 hook: '+rel+' is not the file HOOK.diff was made against ('+row.originalSha256+')');}
 ctrl.patched.push(row);return {...r,source:patched};}});
