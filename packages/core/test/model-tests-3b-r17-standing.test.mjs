// MEM-01 3B commit 16 (3B-IMPL-NOTE-01 row 3B-R17, "Standing"; RULINGS-07 F1: a seeded model test per trusted-memory
// structure, a standing gate for 3B and 3C with the seed in the receipt). Builder (Claude), 20 Nov 2026. The register
// below names each trusted-memory structure's model test. This row keeps them standing:
//  REGISTER  every registered file is a test file of this package's ordinary suite (the package test glob); a drawn seed
//            is read from its own replay variable, printed (a TAP diagnostic or a log line with the seed) and carried by
//            the failure messages ("seed " + the seed); fixed seeds are in the test names and a failure prints them.
//  UNIQUE    every IRONTRELLIS_TEST_*_SEED variable a Core test reads belongs to exactly one registered file, so setting
//            one replays one model and no other (a new seeded model must be registered here).
//  SIZES     the sizes the plan fixes: the slab pool model at 64 seeds of 20,000 operations, the page class at 64 seeds;
//            the counter table at its product size (more names than COUNTER_ROWS); the record-store model past one
//            4,096-row segment.
// Red on the parent (b2d4e6e9): two variables were shared (IRONTRELLIS_TEST_R09_SEED by the index levers and the resident
// keys; IRONTRELLIS_TEST_R10_SEED by the canonical membership and the resident spill), and the record-store tripwire model
// and the known-root memo model did not exist.
// MEM-01 3C-2 (3B-NOTES-02 2026-11-20T23:35Z, c16 Q4: owed to 3C): the event-record memo's model is registered (red on the
// parent 873f1319: the file did not exist).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {COUNTER_ROWS} from '../src/counter-tier.ts';

const HERE=path.dirname(fileURLToPath(import.meta.url)),PACKAGE=path.dirname(HERE);
/** structure: the trusted-memory structure; file: its model test; seeds: the replay variables of its drawn seeds;
 * fixed: a model run over fixed seeds named in its test names. */
const REGISTER=[
  {structure:'pending logical map',file:'ledger-3a-pending-map.test.mjs',seeds:['IRONTRELLIS_TEST_F1_SEED','IRONTRELLIS_TEST_F1_SPILL_SEED']},
  {structure:'resident rows: source-intent and logical index',file:'entity-runtime-3b-r08-resident.test.mjs',seeds:['IRONTRELLIS_TEST_R08_SEED']},
  {structure:'resident keys',file:'entity-runtime-3b-r08-resident-keys.test.mjs',seeds:['IRONTRELLIS_TEST_R08_KEYS_SEED']},
  {structure:'spilled resident pages',file:'entity-runtime-3b-r08-resident-spill.test.mjs',seeds:['IRONTRELLIS_TEST_R08_SPILL_SEED']},
  {structure:'record-store key and extent caches',file:'record-store-3b-r07-cache.test.mjs',seeds:['IRONTRELLIS_TEST_R11_SEED']},
  {structure:'record-store order, row reuse and the verified-root order check',file:'record-store-3b-r17-tripwire.test.mjs',seeds:['IRONTRELLIS_TEST_R17_SEED']},
  {structure:'canonical membership',file:'canonical-3b-r10-membership.test.mjs',seeds:['IRONTRELLIS_TEST_R10_SEED']},
  {structure:'record-store dirty rows, incremental order check and fold cache (f17)',file:'record-store-f17-dirty-roots.test.mjs',seeds:['IRONTRELLIS_TEST_F17_SEED']},
  {structure:'known-root memo',file:'known-root-memo-3b-r17-model.test.mjs',seeds:['IRONTRELLIS_TEST_ROOT_MEMO_SEED']},
  {structure:'counter tier',file:'counter-3b-r04-model.test.mjs',seeds:['IRONTRELLIS_TEST_R04_SEED']},
  {structure:'order key',file:'entity-runtime-3b-r06-order-key.test.mjs',seeds:['IRONTRELLIS_TEST_R06_SEED']},
  {structure:'index pages: 8-byte selector hashes and right-edge fill',file:'index-3b-r09-levers.test.mjs',seeds:['IRONTRELLIS_TEST_R09_SEED']},
  {structure:'ledger totals',file:'ledger-3b-r14-arithmetic.test.mjs',seeds:['IRONTRELLIS_TEST_R14_SEED']},
  {structure:'event-record memo',file:'held-3c-2-memo-model.test.mjs',seeds:['IRONTRELLIS_TEST_3C2_MEMO_SEED']},
  {structure:'slab pool',file:'slab-pool-model.test.mjs',fixed:true},
  {structure:'page chunk pool',file:'slab-page-model.test.mjs',fixed:true},
];
const source=file=>fs.readFileSync(path.join(HERE,file),'utf8');
const testFiles=dir=>fs.readdirSync(dir,{withFileTypes:true}).flatMap(e=>e.isDirectory()?testFiles(path.join(dir,e.name)):/\.m?js$/.test(e.name)?[path.join(dir,e.name)]:[]);

test('REGISTER: each registered model test is in the ordinary suite, reads its replay variable, prints its seed and fails with it',()=>{
  const script=JSON.parse(fs.readFileSync(path.join(PACKAGE,'package.json'),'utf8')).scripts.test;
  assert.match(script,/"test\/\*\*\/\*\.test\.mjs"/,'the package test script runs every test/**/*.test.mjs file');
  for(const m of REGISTER){
    assert.ok(fs.existsSync(path.join(HERE,m.file))&&m.file.endsWith('.test.mjs'),m.structure+': '+m.file+' is a test file of the ordinary suite');
    const text=source(m.file);
    if(m.fixed){
      assert.ok(/test\([^\n]*seed=/.test(text),m.structure+': the fixed seed is in each test name');
      assert.ok(/reproduce seed=/.test(text),m.structure+': a failure prints the seed, step and operation');continue;}
    for(const v of m.seeds)assert.ok(text.includes('process.env.'+v),m.structure+': the seed is read from '+v);
    assert.ok(/(diagnostic|console\.log)\([^\n]*seed/i.test(text),m.structure+': the seed is printed (TAP diagnostic or log line)');
    assert.ok(/seed '\s*\+\s*\(?\w/.test(text),m.structure+': failure messages carry the seed');
  }
});

test('UNIQUE: every seed variable a Core test reads belongs to one registered model test, and to no other file',()=>{
  const readers=new Map();
  for(const f of testFiles(HERE)){if(path.basename(f)===path.basename(fileURLToPath(import.meta.url)))continue;
    for(const v of new Set(fs.readFileSync(f,'utf8').match(/IRONTRELLIS_TEST_[A-Z0-9_]*SEED\b/g)??[]))readers.set(v,[...(readers.get(v)??[]),path.relative(HERE,f)]);}
  const registered=new Map(REGISTER.flatMap(m=>(m.seeds??[]).map(v=>[v,m.file])));
  for(const [v,files] of readers){
    assert.ok(registered.has(v),v+' (read by '+files.join(', ')+') is not registered: register its model test here');
    assert.deepEqual(files,[registered.get(v)],v+' is read by one file only, its model test (replaying one model changes no other)');}
  for(const [v,file] of registered)assert.ok(readers.has(v),v+' is read by '+file);
});

test('SIZES: the model sizes the plan fixes are the ones run',()=>{
  const pool=source('slab-pool-model.test.mjs'),pages=source('slab-page-model.test.mjs');
  assert.ok(/stepsPerSeed = 20000/.test(pool),'slab pool: 20,000 operations per seed');assert.ok(/seed <= 64; seed\+\+\) \{\s*\n[^\n]*\n\s*test\(/.test(pool),'slab pool: 64 seeds, one test each');
  assert.ok(/SEEDS = 64/.test(pages),'page class: 64 seeds');assert.ok(/seed <= SEEDS; seed\+\+/.test(pages),'page class: one test per seed');
  const counter=source('counter-3b-r04-model.test.mjs'),names=Number(/Array\.from\(\{length:(\d+)\}/.exec(counter)?.[1]);
  assert.equal(COUNTER_ROWS,4096,'the counter table holds 4,096 names');
  assert.ok(names>COUNTER_ROWS&&/new CounterTier\(temp\(\),l\)/.test(counter),'the counter model runs the product table size with more names ('+names+') than it holds');
  const store=source('record-store-3b-r17-tripwire.test.mjs'),keys=Number(/const KEYS=(\d+)/.exec(store)?.[1]);
  assert.ok(keys>4096,'the record-store model draws from more keys ('+keys+') than one 4,096-row segment');
  assert.ok(/model\.size>4096/.test(store),'and asserts more rows than one segment were live');
});
