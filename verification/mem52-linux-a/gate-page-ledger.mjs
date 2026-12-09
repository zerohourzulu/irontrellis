// Sample Package C's registered backings around each real inspect page visit.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { createRequire, registerHooks } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [historyFile, storage, observerSource, size] = process.argv.slice(2);
const pkg = pathToFileURL(path.resolve('repo/packages') + '/');
const sha = text => createHash('sha256').update(text).digest('hex');
const ts = createRequire(path.resolve('repo/package.json'))('typescript');
const emit = input => ts.transpileModule(input, {fileName: 'owner-memory-ledger.ts', compilerOptions: {
  target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.ESNext, rewriteRelativeImportExtensions: true,
  verbatimModuleSyntax: true, inlineSources: true, sourceMap: true,
}}).outputText;
const baseline = fs.readFileSync('repo/packages/core/src/owner-memory-ledger.ts', 'utf8');
const instrumented = fs.readFileSync(observerSource, 'utf8');
assert.equal(sha(instrumented), '69c84ba92cde97b284cf476bddc0a35250b7c6d054d98ef87e49e3cc64876175');
const target = new URL('core/dist/owner-memory-ledger.js', pkg).href;
let loads = 0;
registerHooks({load(url, context, next) {
  const module = next(url, context);
  if (url !== target) return module;
  assert.equal(sha(emit(baseline)), sha(module.source));
  loads++;
  return {...module, source: emit(instrumented)};
}});
const {LEDGER} = await import(new URL('core/test/support/seams-live.mjs', pkg));
const {OwnerMemoryLedger} = await import(target);
const {InspectNamePages, TABLE_BYTES} = await import(new URL('mcp-gateway/dist/inspect-page.js', pkg));
const {inspectCaseWithOwnedFacts} = await import(new URL('mcp-gateway/dist/inspect-owned.js', pkg));
const readers = new WeakMap();
const ids = new WeakMap();
let nextId = 0;
LEDGER.buffers = (owner, read) => { readers.set(owner, read); };
function inventory(read) {
  const stores = new Map();
  function record(line, views) {
    for (const {buffer} of views) {
      if (!ids.has(buffer)) ids.set(buffer, ++nextId);
      stores.set(ids.get(buffer), {line, bytes: buffer.byteLength});
    }
  }
  read({provider: (_name, line, views) => record(line, views), scope: record, text() {}});
  return stores;
}
let active, tableId, scopes = 0, visits = 0;
const originalProvider = OwnerMemoryLedger.prototype.withProvider;
OwnerMemoryLedger.prototype.withProvider = function(provider, operation, line) {
  if (line !== 'commandTables') return originalProvider.call(this, provider, operation, line);
  const read = readers.get(this);
  assert.equal(typeof read, 'function');
  assert.equal(active, undefined);
  active = {read, before: inventory(read)};
  scopes++;
  try { return originalProvider.call(this, provider, operation, line); }
  finally { active = undefined; }
};
function sample() {
  assert(active);
  const current = inventory(active.read);
  const added = [...current].filter(([id]) => !active.before.has(id));
  assert.equal(added.length, 1);
  const [[id, charge]] = added;
  assert.deepEqual(charge, {line: 'commandTables', bytes: TABLE_BYTES});
  const commandBytes = [...current.values()].filter(v => v.line === 'commandTables').reduce((n, v) => n + v.bytes, 0);
  assert(commandBytes <= 2 * 1024 * 1024);
  tableId ??= id;
  assert.equal(id, tableId);
  return {id, commandBytes, addedBackings: added.length};
}
const originalConsume = InspectNamePages.prototype.consume;
InspectNamePages.prototype.consume = function(entries, visit) {
  return originalConsume.call(this, entries, page => {
    const before = sample();
    const result = visit(page);
    console.log(JSON.stringify({page: ++visits, entries: page.length, before, after: sample()}));
    return result;
  });
};
try {
  const report = inspectCaseWithOwnedFacts({historyFile: path.resolve(historyFile), storage: path.resolve(storage)});
  assert.equal(report.recordFiles, Number(size) + 1);
  assert.equal(report.memory.commandListEntries, Number(size) + 4);
  assert.equal(loads, 1);
  assert.equal(scopes, 1);
  assert(visits > 0);
  console.log(JSON.stringify({visits, tableId, countedNames: report.memory.commandListEntries, seamSourceSha256: sha(instrumented)}));
} finally {
  InspectNamePages.prototype.consume = originalConsume;
  OwnerMemoryLedger.prototype.withProvider = originalProvider;
  delete LEDGER.buffers;
}
