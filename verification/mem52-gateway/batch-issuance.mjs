// node --expose-gc batch-issuance.mjs BUILT_TREE FIXTURE COUNT [--hold-first]
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createContext, Script } from 'node:vm';

const [tree, fixture, count, control] = process.argv.slice(2);
const expected = Number(count);
assert.ok(Number.isSafeInteger(expected) && expected >= 2);
assert.ok(control === undefined || control === '--hold-first');
const product = name => pathToFileURL(resolve(tree, 'packages', name)).href;

// V8 keeps a WeakRef target alive until the next job checkpoint. The verifier
// is synchronous. Drain an empty, separate microtask queue before forcing GC.
const context = createContext({}, {microtaskMode: 'afterEvaluate'});
const checkpoint = new Script('0');
const held = [];
let previous, previousRow, issued = 0;
globalThis.observeBatchIssuance = batch => {
  assert.equal(batch.pass.batch, ++issued);
  assert.equal(batch.rows.length, 1);
  if (previous) {
    checkpoint.runInContext(context);
    global.gc();
    const liveBatches = 1 + Number(previous.deref() !== undefined);
    const previousRowAlive = previousRow.deref() !== undefined;
    if (liveBatches !== 1 || previousRowAlive)
      console.log(JSON.stringify({issued, liveBatches, previousRowAlive}));
    assert.equal(liveBatches, 1, 'only the newly issued batch may be live');
    assert.equal(previousRowAlive, false, 'the preceding row must also be released');
  }
  if (control && issued === 1) held.push(batch);
  previous = new WeakRef(batch);
  previousRow = new WeakRef(batch.rows[0]);
  if (issued % 1000 === 0) console.log(JSON.stringify({issued, liveBatches: 1}));
};

const issuer = product('core/dist/history-facts-queries.js');
registerHooks({load(url, context, next) {
  const result = next(url, context);
  if (url !== issuer) return result;
  const source = String(result.source), needle = 'issued.add(batch);';
  assert.equal(source.split(needle).length, 2);
  return {...result, source: source.replace(needle, needle + 'globalThis.observeBatchIssuance(batch);')};
}});

let operations;
if (existsSync(join(fixture, 'snapshot.jsonl'))) {
  const {verifySnapshot} = await import(product('mcp-gateway/dist/operations.js'));
  operations = verifySnapshot(resolve(fixture)).packedOperations;
} else {
  // The review's portable six-item fixture has the signed history, binding
  // and packed files needed by the real semantic pass.
  const {withCommandBufferAccounting} = await import(product('mcp-gateway/dist/command-buffer-accounting.js'));
  const {withOwnedSnapshotFacts} = await import(product('mcp-gateway/dist/snapshot-verification-owner.js'));
  const {openSnapshotRoot, closeSnapshotRoot, verifyPackedFacts2} = await import(product('mcp-gateway/dist/snapshot2.js'));
  const binding = JSON.parse(readFileSync(join(fixture, 'binding.json')));
  const directory = resolve(fixture, 'records/packed'), files = new Map();
  for (const name of readdirSync(directory)) {
    const bytes = readFileSync(join(directory, name));
    files.set('records/packed/' + name, {bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex')});
  }
  operations = withCommandBufferAccounting(() => withOwnedSnapshotFacts(resolve(fixture, 'history.jsonl'), facts => {
    const packed = openSnapshotRoot(directory);
    try { return verifyPackedFacts2(packed, files, facts, binding.slot); }
    finally { closeSnapshotRoot(packed); }
  }, {storageBinding: binding})).operations;
}
assert.equal(issued, expected);
assert.equal(operations, expected);
assert.equal(held.length, 0);
console.log(JSON.stringify({operations, issuancesChecked: issued, maximumLiveBatches: 1}));
