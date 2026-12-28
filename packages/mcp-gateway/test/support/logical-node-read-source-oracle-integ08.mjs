import {evaluateStoreSupplement} from './logical-store-supplement18.mjs';
/** The source pin of the E05 tests, edition integ08: which source the logical-read tests were reviewed on.
 * It checks 84 files by exact bytes, 66 of them as the reviewed context, two added diagnostic modules, 40 selected owner records and the
 * whole CLI record, the shape of hook-record-ids.ts, the text of the declarations that carry the hook-write rule, 22 virtual edits that
 * the reader rules must refuse and ten more that a named check must refuse. It is source only: no claim about the whole program, about
 * run time, or that E05 is accepted.
 * It keeps integ07 alone beside it: the inputs and the closure that differ from it are listed in the data (rebinding) and compared with it
 * here. The editions before that are out of the tree; the data lists them with their hashes and a commit that holds them (history).
 * For the next edition: keep this pair as the earlier one, list the rows that moved, and take integ07 out.
 */
import { lstatSync, readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { virtualNegatives, parse, declarationsOf, observeWork, astRecord, noAcquisition }
  from './logical-node-read-legacy-access-final44b-v1.mjs';
import { evaluateCurrentOwnerClosure } from './logical-node-read-owner-closure-final44b-v2.mjs';
const DATA_SHA256 = 'fed1d37bd69ab6f92750e7b7f64a67a6c3e42a32122e40a984e85a2eb4ffa0e1';
const sha = v => createHash('sha256').update(v).digest('hex');
const blob = v => createHash('sha1').update(`blob ${v.length}\0`).update(v).digest('hex');
const need = (ok, label) => { if (!ok) throw new Error(`E05 final44bad candidate: ${label}`); };
const OUTBOX = 'packages/mcp-gateway/src/outbox-relay.ts';
const STAGING = 'packages/core/src/staging-buffer.ts', BRIDGE = 'packages/core/src/internal-memory-gateway.ts', MEMORY = '@ramex-labs/irontrellis/internal-memory/gateway';
const DIAGNOSTICS = ['packages/core/src/before-invoke-failure.ts', 'packages/mcp-gateway/src/before-invoke-failure.ts'];
const REFUSAL = 'packages/core/src/refusal-shape.ts';
const IMPORT = 'import { readdirSync } from "node:fs";';
const MUTANT_IMPORT = 'import { readdirSync, readFileSync } from "node:fs";';
const THUNK = '  return observeRelayHost("relayDispatchNotStarted", intentId, host.historyFile, () => {\n';
const MUTANT_THUNK = THUNK + '    readFileSync(host.historyFile);\n';

function replaceOnce(source, before, after) {
  const offset = source.indexOf(before);
  need(offset !== -1 && offset === source.lastIndexOf(before), 'unique raw-H transform anchor');
  return source.slice(0, offset) + after + source.slice(offset + before.length);
}

// The legacy helper retains its historical file hashes. The current control makes the same two edits.
export function rawReadMutantOf(source) {
  const pin = loadData().rawH;
  // MR-308 (audit L1): the input contract as before: the exact pinned baseline TEXT (a Buffer is refused).
  need(typeof source === 'string' && sha(source) === pin.baselineSha256, 'exact raw-H baseline');
  const mutant = replaceOnce(replaceOnce(source, IMPORT, MUTANT_IMPORT), THUNK, MUTANT_THUNK);
  need(sha(mutant) === pin.mutantSha256 && Buffer.byteLength(mutant) === pin.mutantBytes, 'exact raw-H mutant');
  return mutant;
}

function normalizedRawVariant(ts, source) {
  // MR-308 (audit L1): the checks of the final44b normalizer, restored: the exact mutant bytes first, then the AST.
  need(typeof source === 'string' && sha(source) === loadData().rawH.mutantSha256, 'unknown raw-read bytes');
  const baseline = replaceOnce(replaceOnce(source, MUTANT_IMPORT, IMPORT), MUTANT_THUNK, THUNK);
  need(rawReadMutantOf(baseline) === source, 'raw-H variant has unrelated changes');
  const file = parse(ts, OUTBOX, source);
  const work = observeWork(ts, declarationsOf(ts, file).get('relayDispatchNotStarted'), 'relayDispatchNotStarted', 'host.historyFile');
  const first = work.body.statements[0];
  const call = first !== undefined && ts.isExpressionStatement(first) ? first.expression : undefined;
  need(call !== undefined && ts.isCallExpression(call) && ts.isIdentifier(call.expression) && call.expression.text === 'readFileSync' &&
    call.arguments.length === 1 && call.arguments[0].getText(file) === 'host.historyFile',
    'raw read must be standalone discarded first target-H statement');
  // An actual (not type-only) named import of readFileSync from node:fs, under its own name.
  const imported = file.statements.some((s) => ts.isImportDeclaration(s) && !s.importClause?.isTypeOnly &&
    ts.isStringLiteral(s.moduleSpecifier) && s.moduleSpecifier.text === 'node:fs' && s.importClause?.namedBindings !== undefined &&
    ts.isNamedImports(s.importClause.namedBindings) && s.importClause.namedBindings.elements.some((e) => !e.isTypeOnly && e.name.text === 'readFileSync' && (e.propertyName === undefined || e.propertyName.text === 'readFileSync')));
  need(imported, 'raw read imports readFileSync from node:fs');
  return baseline;
}
function loadData() {
  const bytes = readFileSync(new URL('./logical-node-read-source-data-integ08.json', import.meta.url));
  need(sha(bytes) === DATA_SHA256, 'exact reviewed source-data bytes');
  const data = JSON.parse(bytes);
  need(data.schema === 'e05-mem-assembly-source-data/integ08' && data.acceptedE05Binding === false &&
       data.productSourceBasis.kind === 'git-commit' && data.productSourceBasis.gitHead === '9571c9624f269402a26aaf751434cfc8dcb9b249' && data.productSourceBasis.gitTree === '8ea033eb3b6d9a156ff7ae171c99a28eb0615ea2', 'explicit product/context identity');
  return data;
}
export function assertCurrentReaderSource({ rootURL, variant = 'baseline' }) {
  need(rootURL instanceof URL && rootURL.protocol === 'file:' && rootURL.pathname.endsWith('/'), 'local checkout root');
  need(variant === 'baseline' || variant === 'raw-read', 'only declared source variants');
  const data = loadData();
  for (const pin of data.rebinding.preservedFiles) {
    const bytes = readFileSync(new URL(pin.path, rootURL));
    need(bytes.length === pin.bytes && sha(bytes) === pin.sha256 && blob(bytes) === pin.gitBlob, `preserved prior binding ${pin.path}`);
  }
  const candidateFiles = data.candidateCodeFiles.map(pin => {
    const value = readFileSync(new URL(pin.path, rootURL));
    need(value.length === pin.bytes && sha(value) === pin.sha256 && blob(value) === pin.gitBlob, `candidate helper ${pin.path}`);
    return { ...pin, sourceVerified: true };
  });
  const require = createRequire(new URL('packages/mcp-gateway/package.json', rootURL));
  const compilerPath = require.resolve('typescript');
  need(sha(readFileSync(compilerPath)) === data.typescriptSha256, 'exact TypeScript library');
  const ts = require('typescript'); need(ts.version === '5.9.3', 'exact TypeScript version');
  need(data.rawContext.length === 66 && new Set(data.rawContext.map(r => r.path)).size === 66, 'the exact context files');
  const supplemental = data.currentSelections.beforeInvokeSelections;
  need(data.rawBeforeInvoke.length === 2 && supplemental.length === 2 &&
       DIAGNOSTICS.every((path, i) => data.rawBeforeInvoke[i].path === path && supplemental[i].path === path &&
         supplemental[i].all === true && supplemental[i].names.length === 0 && !data.rawContext.some(r => r.path === path) &&
         !data.currentSelections.proposedSelections.some(r => r.path === path)), 'exact two additional diagnostic modules, all declarations');
  need(data.rawContext.filter(r => r.path === HARNESS).length === 1 && !data.currentSelections.proposedSelections.some(r => r.path === HARNESS), 'the test harness is one context file and no selected owner');
  const nativeErrorBytes = readFileSync(new URL(data.nativeErrorSource.path, rootURL));
  need(nativeErrorBytes.length === data.nativeErrorSource.bytes && sha(nativeErrorBytes) === data.nativeErrorSource.sha256 && blob(nativeErrorBytes) === data.nativeErrorSource.gitBlob, 'exact reviewed pure EngineError source');
  // integ02: the owner closure's one callee outside the 60-file context, bound by exact bytes and its reviewed shape.
  need(Array.isArray(data.gateCalleeSources) && data.gateCalleeSources.length === 1 && data.gateCalleeSources[0].path === STAGING &&
       data.gateCalleeSources[0].names.join('|') === 'dedicatedRead|dedicatedBytes|stagingBuffer', 'exact gate callee source set');
  const callee = data.gateCalleeSources[0], calleeBytes = readFileSync(new URL(callee.path, rootURL));
  need(calleeBytes.length === callee.bytes && sha(calleeBytes) === callee.sha256 && blob(calleeBytes) === callee.gitBlob, 'exact reviewed gate callee source ' + callee.path);
  const calleeFile = ts.createSourceFile(STAGING, calleeBytes.toString('utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const calleeImports = calleeFile.statements.filter(ts.isImportDeclaration).map(n => (n.importClause?.isTypeOnly ? 'type ' : '') + n.moduleSpecifier.text + ':' +
    (n.importClause?.namedBindings && ts.isNamedImports(n.importClause.namedBindings) ? n.importClause.namedBindings.elements.map(e => e.name.text).join(',') : '*'));
  need(calleeImports.join('|') === 'type node:crypto:Hash|#test-seams:ALLOCATION_ORIGINS|./seam-read.ts:ownSeam|type ./owner-memory-ledger.ts:OwnerMemoryLedger,SlotLine', 'gate callee imports only its test seam, seam-read and one type');
  const calleeDynamic = []; const visit = n => { if ((ts.isCallExpression(n) || ts.isNewExpression(n)) && (n.expression.kind === ts.SyntaxKind.ImportKeyword ||
    ['eval', 'require', 'Function'].includes(n.expression.getText(calleeFile)))) calleeDynamic.push(n.getText(calleeFile)); ts.forEachChild(n, visit); }; visit(calleeFile);
  need(calleeDynamic.length === 0 && callee.names.every(name => calleeFile.statements.some(n => ts.isFunctionDeclaration(n) && n.name?.text === name &&
    n.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))), 'gate callee: exported functions, no dynamic form');
  // B25 uses a separate diagnostic dependency. The staging-buffer rule stays exclusive to the original records.
  const diagnostic = data.diagnosticCallees;
  need(diagnostic.sources.length === 2 && diagnostic.sources[0].path === REFUSAL && diagnostic.sources[1].path === BRIDGE,
       'exact diagnostic implementation and bridge');
  const [, bridgeText] = diagnostic.sources.map(pin => {
    const bytes = readFileSync(new URL(pin.path, rootURL));
    need(bytes.length === pin.bytes && sha(bytes) === pin.sha256 && blob(bytes) === pin.gitBlob, 'diagnostic source ' + pin.path);
    return bytes.toString('utf8');
  });
  const bridge = ts.createSourceFile(BRIDGE, bridgeText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  need(bridge.statements.filter(n => ts.isExportDeclaration(n) && !n.isTypeOnly && n.moduleSpecifier?.text === './refusal-shape.ts' &&
    n.exportClause && ts.isNamedExports(n.exportClause) && n.exportClause.elements.some(e => !e.isTypeOnly && !e.propertyName &&
      e.name.text === 'refusalShape')).length === 1, 'diagnostic bridge reexports refusalShape directly');
  const reexports = bridge.statements.filter(n => ts.isExportDeclaration(n) && n.exportClause && ts.isNamedExports(n.exportClause) &&
    n.exportClause.elements.some(e => callee.names.includes(e.name.text)));
  need(reexports.length === 1 && !reexports[0].isTypeOnly && reexports[0].moduleSpecifier?.text === './staging-buffer.ts' &&
    callee.names.every(name => reexports[0].exportClause.elements.some(e => e.name.text === name && e.propertyName === undefined)), 'gate callees reach the Gateway only from the pinned staging-buffer source');
  const files = [], texts = new Map();
  for (const base of [...data.rawContext, ...data.rawBeforeInvoke]) {
    const bytes = readFileSync(new URL(base.path, rootURL));
    const isRaw = variant === 'raw-read' && base.path === OUTBOX;
    need(bytes.length === (isRaw ? data.rawH.mutantBytes : base.bytes) &&
         sha(bytes) === (isRaw ? data.rawH.mutantSha256 : base.sha256), `raw source ${base.path}`);
    if (!isRaw) need(blob(bytes) === base.gitBlob, `source blob ${base.path}`);
    let value = bytes.toString('utf8'); need(Buffer.from(value).equals(bytes), `exact UTF8 ${base.path}`);
    if (isRaw) value = normalizedRawVariant(ts, value);
    texts.set(base.path, value);
    files.push({ path: base.path, expectedContextPin: base, actualSha256: sha(bytes), actualGitBlob: blob(bytes), actualBytes: bytes.length,
      sourceVerified: true, pinScope: 'byte/blob context only; copiedMode in a base pin describes the prior frozen kit, not current stat',
      productBaseSha256: base.sha256, variant: isRaw ? 'raw-read' : 'baseline' });
  }
  need(files.find(r => r.path === OUTBOX).productBaseSha256 === data.rawH.baselineSha256 &&
       files.find(r => r.path === 'packages/mcp-gateway/test/support/logical-node-read-observer-v2.mjs').actualSha256 === data.observerSha256,
       'exact raw-H baseline and unchanged Node observer');
  need(JSON.parse(texts.get('packages/core/package.json')).exports?.['./internal-memory/gateway']?.default === './dist/internal-memory-gateway.js', 'pinned Core package maps the bridge to its own build');
  need(sha(readFileSync(new URL('./logical-store-supplement18.mjs',import.meta.url))) === 'f3ea604135f75492c2904c5dee3846f6a6636c6a2220e01072763f6955cc6a52', 'exact Store supplement helper');
  const storeSupplement=evaluateStoreSupplement(ts,texts.get('packages/core/src/store.ts'));
  need(storeSupplement.sourceSha256 === 'df79c16e1bdf6a25444df98ee68572707548b07bf9c8138b99473486b7611084', 'exact inspected Store supplement source');
  const originalTexts = new Map(data.rawContext.map(r => [r.path, texts.get(r.path)]));
  const { semantic, records: owners, executable } = evaluateCurrentOwnerClosure(ts, originalTexts, data.currentSelections);
  const additions = supplemental.map(s => astRecord(ts, s.path, texts.get(s.path), s));
  need(additions.every(r => r.declarations.length > 0 && r.declarations.every(d => d.dynamicForms.length === 0)),
       'no dynamic form in diagnostic declarations');
  const records = [...owners, ...additions];
  const reference = data.currentClosureReference;
  const currentOwnerClosureSha256 = sha(JSON.stringify({ records, executable }));
  need(records.length === reference.records && records.reduce((n,r) => n+r.declarations.length,0) === reference.declarationEntries &&
       executable.length === reference.executableModules && executable.reduce((n,r) => n+r.statements.length,0) === reference.CLIStatements,
       'exact current 40 owners plus two diagnostic modules and whole CLI');
  need(currentOwnerClosureSha256 === reference.sha256, 'separately named current owner-closure fingerprint');
  const usesOfMemory = rows => rows.flatMap(r => r.declarations.flatMap(d => d.importedIdentifierUses
    .filter(u => u.module.startsWith('@ramex-labs/irontrellis/internal-memory/')).map(u => r.path + ':' + d.name + ':' + u.module + '#' + u.imported)));
  const memoryUses = usesOfMemory(owners);
  const diagnosticUses = usesOfMemory(additions);
  need(diagnosticUses.length === 1 && diagnosticUses[0] === DIAGNOSTICS[1] + ':diagnostic:' + MEMORY + '#refusalShape' &&
       diagnostic.closureUses.length === 1 && diagnostic.closureUses[0] === diagnosticUses[0], 'single diagnostic bridge use');
  need(memoryUses.every(u => u.includes(':' + MEMORY + '#') && (callee.names.includes(u.split('#')[1]) || data.otherMemoryUses.some(o => o.use === u))) &&
       data.otherMemoryUses.every(o => memoryUses.includes(o.use) && data.rawContext.some(r => r.path === o.source) && bridge.statements.some(n => ts.isExportDeclaration(n) && !n.isTypeOnly && 'packages/core/src/' + n.moduleSpecifier?.text.slice(2) === o.source &&
         n.exportClause && ts.isNamedExports(n.exportClause) && n.exportClause.elements.some(e => !e.isTypeOnly && !e.propertyName && e.name.text === o.use.split('#')[1]))) &&
       memoryUses.join('|') === callee.closureUses.join('|'), 'gate declarations reach internal memory only through the pinned staging-buffer functions and the listed other uses');
  const semanticNegatives = virtualNegatives(ts, originalTexts);
  need(semanticNegatives.length === data.semanticVirtualNegativesExpected && semanticNegatives.length === 22 &&
       semanticNegatives.every(r => r.semanticRejected === true && r.productWrittenOrExecuted === false), 'preserved13 plus8 and nonallowlisted-import denial outcomes');
  const laterChecks = currentAdditions(ts, data, rootURL, texts, owners, storeSupplement, variant);
  return { sourceOraclePassed: true, acceptedE05Binding: false, candidateOnly: true,
    storeSupplement, bindingEdition: 'E05-MEM-integ08-pending-review', variant, laterChecks,
    productSourceBasis: data.productSourceBasis, sourcePinKind: 'explicit-context-plus-two-diagnostics',
    diagnosticCallees: { sources: diagnostic.sources, closureUses: diagnosticUses },
    files, candidateFiles, gateCallee: { path: callee.path, sha256: callee.sha256, names: callee.names, closureUses: memoryUses },
    currentOwnerClosure: { referenceSha256: reference.sha256, actualSha256: currentOwnerClosureSha256,
      ownModuleRecords: records.length, declarationEntries: reference.declarationEntries,
      executableModuleRecords: executable.length, CLIStatements: reference.CLIStatements,
      hashKind: reference.hashKind, sourceOnly: true },
    bindings: { compilerVersion: ts.version, semanticProofs: semantic.preserved.proofs,
      qualifications: semantic.preserved.qualifications, addedOwnerChecks: semantic.addedOwnerChecks,
      callbackWorkAllowlistAdded: false, runtimeSpanProof: false, acceptedFingerprintRewrite: false },
    selectedDeclarations: records, executable, semanticNegatives,
    ...(variant === 'raw-read' ? { expectedMutantSourceSha256: data.rawH.mutantSha256,
      declaredRawRead: { module: OUTBOX, sourceSha256: data.rawH.mutantSha256,
        placement: 'original standalone discarded first target-H readFileSync inside nested actual host thunk; original transform/normalization unchanged' } } : {}) };
}

// ---- The checks first added in integ06 (MR-579, MR-580, MR-581; FABLE-REVIEW-E05-SCOPE-01 sections B to G; FABLE-REVIEW-M5-02 E05
// conditions 2 to 5; FABLE-REVIEW-INTEG06-01 findings 1 to 4, 6 and 7): all direct inputs by exact bytes and in their working-tree form,
// hook-record-ids.ts, the public entries, the path of the new-write rule, who may pass the hook-write origin, and ten more controls.
const CORE = 'packages/core/src/';
const HOOK_IDS = CORE + 'hook-record-ids.ts', OWNER = CORE + 'owner.ts', STORE = CORE + 'store.ts', MIGRATE = CORE + 'migrate.ts', STATE = CORE + 'state.ts';
const REPLAY = CORE + 'replay.ts', OPERATOR_RECORDS = CORE + 'operator-records.ts', EVENTS = CORE + 'events.ts', REBUILD = CORE + 'state-rebuild.ts', INDEX = CORE + 'index.ts';
const SESSION_WRITES = CORE + 'session-writes.ts', DOCTOR = 'packages/cli/src/doctor.ts', HARNESS = 'packages/mcp-gateway/test/e05-merged-source-v2.test.mjs';
const EXTRA_INPUTS = [CORE + 'hook-account-settings.ts', HOOK_IDS, EVENTS, REBUILD, REPLAY, OPERATOR_RECORDS, DOCTOR];
const HOOK_CALLS = ['reservedHookId', 'compactHookId', 'hookCreationId', 'usedHookId', 'validHookNames', 'hookWriteFailure', 'isGeneratedHookWrite', 'applyForAppend'];
const A3_CALLS = [
  [HOOK_IDS, ['validHookNames', 'validHookNames']],
  [MIGRATE, ['verifiedTranscriptions.get', 'applyEvent', 'applyEvent', 'applyEvent', 'verifiedTranscriptions.set', 'createHistoryStore', 'verifiedTranscriptions.delete']],
  [STORE, ['applyEvent', 'applyStoreWrite', 'migrationEnds.get', 'applyEvent', 'applyForAppend', 'isGeneratedHookWrite', 'transcribedPrefixEnd', 'migrationEnds.set', 'migrationEnds.delete']],
];
const ADDED_CONTEXT = ['packages/mcp-gateway/src/operations-relay.ts', 'packages/mcp-gateway/src/operations-lease.ts', 'packages/mcp-gateway/src/operations-pack.ts', 'packages/mcp-gateway/src/operations-case.ts', 'packages/mcp-gateway/src/operations-seam.ts', 'packages/mcp-gateway/src/gateway-public-error.ts'];
const PUBLIC_ENTRIES = [INDEX, CORE + 'local.ts', CORE + 'store-public.ts'];
const PRIVATE_NAMES = ['hook-record-ids', 'isGeneratedHookWrite', 'transcribedPrefixEnd', 'applyForAppend'];
const PRIVATE_MODULES = ['./hook-record-ids.ts', './owner.ts', './replay.ts', './migrate.ts', './store.ts'];
// The path of the new-write rule beyond applyStoreWrite: every declaration an appended event passes through, and the two ends of the migration mark.
const RULE_PATH = [[REPLAY, 'applyForAppend'], [REPLAY, 'applyWithOrigin'], [REPLAY, 'applyEventBody'], [REPLAY, 'applyChecked'], [MIGRATE, 'transcribedPrefixEnd'], [STORE, 'createHistoryStore']];
const FALLBACK = 'return applyForAppend(state, raw, hooks, isGeneratedHookWrite(raw) ? "generated" : "ordinary");';
const MIGRATED_PREFIX = 'end !== undefined && position <= end && state.shadow?.until === end && state.genesis.migratedFrom?.position === end';
// The added controls, in their own list. The 22 historical controls above are not renumbered and not merged with these.
// name, file, exact anchor, replacement, the named guard that must refuse it, whether the byte pins take part.
const ADDED_NEGATIVES = [
  ['hook-ids-fs-import', HOOK_IDS, 'import { createHash } from "node:crypto";', 'import { createHash } from "node:crypto";\nimport "node:fs";', 'hook-record-ids-imports', false],
  ['hook-ids-one-byte', HOOK_IDS, 'id.startsWith("grant-sha256:")', 'id.startsWith("grant-sha256;")', 'hook-record-ids-bytes', true],
  ['attach-extra-hook-use', OWNER, 'hookCreationId(roleTenureId), hookWrite);', 'hookCreationId(reservedHookId(roleTenureId) ? roleTenureId : roleTenureId), hookWrite);', 'hook-uses', false],
  ['store-append-fallback', STORE, '    ' + FALLBACK + '\n', '    return applyEvent(state, raw, hooks);\n', 'store-append-fallback', false],
  ['generated-origin-check', OWNER, '  if (origin === hookWrite) generatedWrites.add(signed);\n', '  generatedWrites.add(signed);\n', 'generated-origin-check', false],
  // Revision 2. Each weakens the rule somewhere the five above do not look, and must be refused with the whole-file pins left out.
  ['internal-writes-default-hook-origin', OWNER, '  const write = async (type: EventType, data: Readonly<Record<string, unknown>>, id?: string, origin?: typeof hookWrite)',
    '  const write = async (type: EventType, data: Readonly<Record<string, unknown>>, id?: string, origin: typeof hookWrite = hookWrite)', 'generated-origin-check', false],
  ['replay-ordinary-only', REPLAY, '  if (origin !== undefined) {\n', '  if (origin === "ordinary") {\n', 'store-append-fallback', false],
  ['replay-drops-origin', REPLAY, '  applyWithOrigin(state, raw, hooks, {}, origin);\n', '  applyWithOrigin(state, raw, hooks, {});\n', 'store-append-fallback', false],
  ['store-marks-every-genesis', STORE, '    const end = transcribedPrefixEnd(genesis);\n', '    const end = transcribedPrefixEnd(genesis) ?? events.length;\n', 'store-append-fallback', false],
  ['migrate-prefix-batch-length', MIGRATE, '  return verifiedTranscriptions.get(batch);\n', '  return verifiedTranscriptions.get(batch) ?? batch.length;\n', 'store-append-fallback', false],
];
const want = (ok, tag, label) => { if (!ok) throw new Error('E05 integ08[' + tag + ']: ' + label); };
const parsed = new Map();
function sourceFile(ts, path, text) {
  let known = parsed.get(path); if (known === undefined) parsed.set(path, known = new Map());
  if (!known.has(text)) { if (known.size > 3) known.clear(); known.set(text, ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true)); }
  return known.get(text);
}
function findAll(ts, node, accept) { const out = []; const walk = n => { if (accept(n)) out.push(n); ts.forEachChild(n, walk); }; walk(node); return out; }
function definition(ts, file, name, tag) {
  const found = file.statements.filter(s => s.name?.text === name || s.declarationList?.declarations.some(d => d.name?.text === name));
  want(found.length === 1, tag, 'one top-level declaration named ' + name);
  return found[0];
}

// One pass over the added scope. text(path) gives the checked text of a file and bytes(path) its bytes. A control replaces one
// file's text and runs the same pass. With bytePins false the whole-file pins are left out, so that the named guard must refuse.
function currentCheck(ts, data, text, bytes, bytePins, variant) {
  const reviewed = data.additions, file = path => sourceFile(ts, path, text(path));
  if (bytePins) {
    const hookPin = reviewed.directInputs.find(r => r.path === HOOK_IDS), hookBytes = bytes(HOOK_IDS);
    want(hookPin !== undefined && hookBytes.length === hookPin.bytes && sha(hookBytes) === hookPin.sha256 && blob(hookBytes) === hookPin.gitBlob,
      'hook-record-ids-bytes', 'exact reviewed bytes of ' + HOOK_IDS);
    want(reviewed.directInputs.length === 84 && new Set(reviewed.directInputs.map(r => r.path)).size === 84 &&
      EXTRA_INPUTS.every((path, i) => reviewed.directInputs[77 + i].path === path) && reviewed.directInputs[52].path === HARNESS, 'direct-inputs', 'the 84 direct inputs, the seven later ones last and in order');
    want([...data.rawContext, ...data.rawBeforeInvoke].every((row, i) => isDeepStrictEqual({ ...row, mode: '100644' }, reviewed.directInputs[i])), 'direct-inputs', 'the 66 context rows and the two diagnostic rows are the first 68 direct inputs');
    for (const pin of reviewed.directInputs) {
      if (variant === 'raw-read' && pin.path === OUTBOX) continue; // the declared mutant; its bytes are checked in the context loop
      const value = bytes(pin.path);
      want(value.length === pin.bytes && sha(value) === pin.sha256 && blob(value) === pin.gitBlob, 'direct-inputs', 'exact reviewed bytes of ' + pin.path);
    }
    const update = data.rebinding.changes.find(c => c.after.path === HARNESS), harness = bytes(HARNESS).toString('utf8'), now = 'logical-node-read-source-oracle-integ08.mjs';
    want(harness.split(now).length === 2 && sha(harness.replace(now, 'logical-node-read-source-oracle-integ07.mjs')) === data.rebinding.harnessBeforeImport && sha(harness) === update.after.sha256,
      'harness-import', 'the harness differs from the one of the source commit by the one import of this oracle');
    want(sha(text(STORE)) === reviewed.pins.store && sha(text(MIGRATE)) === reviewed.pins.migrate, 'direct-pins', 'exact reviewed store.ts and migrate.ts');
  }
  want(!text(INDEX).includes('hook-record-ids') && !text(INDEX).includes('isGeneratedHookWrite'), 'index-no-export', 'index.ts names neither the hook identifier module nor the generated-write reader');
  // The other public entries of Core (package exports "./local" and "./store"). They are read, not pinned: no input is added.
  for (const path of PUBLIC_ENTRIES) {
    want(PRIVATE_NAMES.every(name => !text(path).includes(name)), 'public-entries', path + ' names none of ' + PRIVATE_NAMES.join(', '));
    want(file(path).statements.every(s => !(ts.isExportDeclaration(s) && (s.exportClause === undefined || ts.isNamespaceExport(s.exportClause)) && PRIVATE_MODULES.includes(s.moduleSpecifier?.text))),
      'public-entries', path + ' re-exports no whole module among ' + PRIVATE_MODULES.join(', '));
  }
  // FABLE-REVIEW-E05-SCOPE-01 section C: the shape of the new file. It loads with the pure slice, so its top level stays free of host access.
  const hook = file(HOOK_IDS);
  want(isDeepStrictEqual(hook.statements.filter(ts.isImportDeclaration).map(s => s.getText(hook)), reviewed.hookRecordIds.imports),
    'hook-record-ids-imports', 'the import list is exactly the reviewed one (types, createHash, two canonical names)');
  const shape = astRecord(ts, HOOK_IDS, text(HOOK_IDS), { path: HOOK_IDS, all: true });
  want(hook.statements.every(s => ts.isImportDeclaration(s) || ts.isVariableStatement(s) || ts.isFunctionDeclaration(s)) &&
    hook.statements.length === reviewed.hookRecordIds.statements && isDeepStrictEqual(shape.declarations.map(d => d.name), reviewed.hookRecordIds.declarationNames) &&
    shape.declarations.every(d => d.dynamicForms.length === 0), 'hook-record-ids-shape', 'imports and the reviewed declarations only, no dynamic form');
  try { noAcquisition(ts, hook, 'hook-record-ids'); } catch (error) { want(false, 'hook-record-ids-shape', 'no acquisition: ' + error.message); }
  want(sha(JSON.stringify(shape)) === reviewed.hookRecordIds.shapeSha256, 'hook-record-ids-shape', 'exact all-declarations record');
  const importers = Object.fromEntries([OWNER, STORE, MIGRATE, STATE, REPLAY, OPERATOR_RECORDS, EVENTS, REBUILD, INDEX].map(path => [path,
    file(path).statements.filter(s => (ts.isImportDeclaration(s) || ts.isExportDeclaration(s)) && s.moduleSpecifier?.text === './hook-record-ids.ts').map(s => s.getText(file(path)))]));
  want(isDeepStrictEqual(importers, reviewed.hookImporters), 'hook-importers', 'only the reviewed Core modules import or re-export the hook identifier module');
  // FABLE-REVIEW-M5-02 E05 condition 3 (a): outside the verified migration prefix every store write takes the new-write rule.
  const store = file(STORE), fallback = definition(ts, store, 'applyStoreWrite', 'store-append-fallback');
  const plain = findAll(ts, fallback, n => ts.isCallExpression(n) && n.expression.getText(store) === 'applyEvent');
  want(ts.isFunctionDeclaration(fallback) && fallback.body?.statements.at(-1)?.getText(store) === FALLBACK,
    'store-append-fallback', 'the fallback of applyStoreWrite is applyForAppend with the generated-origin test');
  want(plain.length === 1 && ts.isReturnStatement(plain[0].parent) && ts.isIfStatement(plain[0].parent.parent?.parent) &&
    plain[0].parent.parent.parent.expression.getText(store).replace(/\s+/g, ' ') === MIGRATED_PREFIX,
    'store-append-fallback', 'applyEvent is reached only inside the verified migration prefix');
  // This text pin was added by the Builder's generator; it is not one of Astra's four direct pins (data: additions.pinOrigins).
  want(sha(fallback.getText(store)) === reviewed.pins.applyStoreWrite, 'store-append-fallback', 'exact reviewed applyStoreWrite text');
  // The rule itself is in replay.ts, and the migration mark starts in migrate.ts and store.ts. Builder-added text pins (additions.builderPins),
  // so that a weakening there is refused under this guard even without the whole-file pins.
  const replay = file(REPLAY), checkedBody = definition(ts, replay, 'applyChecked', 'store-append-fallback');
  const originRule = findAll(ts, replay, n => ts.isIfStatement(n) && n.expression.getText(replay) === 'origin !== undefined');
  want(originRule.length === 1 && originRule[0].pos >= checkedBody.pos && originRule[0].end <= checkedBody.end && ts.isBlock(originRule[0].parent) && ts.isArrowFunction(originRule[0].parent.parent) &&
    sha(originRule[0].getText(replay)) === reviewed.builderPins.replayOriginRule, 'store-append-fallback', 'applyChecked applies the hook-write rule to every event that carries an origin (exact reviewed statement)');
  for (const [path, name] of RULE_PATH)
    want(sha(definition(ts, file(path), name, 'store-append-fallback').getText(file(path))) === reviewed.builderPins[name], 'store-append-fallback', 'exact reviewed ' + name + ' text in ' + path);
  // Condition 3 (b) and condition 4: the generated mark is set only under the private origin test, and its reader is the reviewed text.
  const owner = file(OWNER), append = definition(ts, owner, 'appendEvent', 'generated-origin-check');
  const marks = name => findAll(ts, append, n => ts.isCallExpression(n) && n.expression.getText(owner) === 'generatedWrites.' + name);
  const underOrigin = call => call.arguments.length === 1 && call.arguments[0].getText(owner) === 'signed' && ts.isExpressionStatement(call.parent) &&
    ts.isIfStatement(call.parent.parent) && call.parent.parent.thenStatement === call.parent && call.parent.parent.elseStatement === undefined &&
    call.parent.parent.expression.getText(owner) === 'origin === hookWrite';
  const [added, removed] = [marks('add'), marks('delete')];
  want(added.length === 1 && underOrigin(added[0]) && removed.length === 1 && underOrigin(removed[0]) &&
    ts.isTryStatement(removed[0].parent.parent.parent?.parent) && removed[0].parent.parent.parent.parent.finallyBlock === removed[0].parent.parent.parent,
    'generated-origin-check', 'the generated mark is set under the origin test and cleared under it in the finally block');
  want(findAll(ts, owner, n => ts.isIdentifier(n) && n.text === 'generatedWrites').length === 4, 'generated-origin-check', 'no other use of the generated mark in owner.ts');
  want(sha(append.getText(owner)) === reviewed.pins.appendEvent, 'generated-origin-check', 'exact reviewed appendEvent text');
  const predicate = definition(ts, owner, 'isGeneratedHookWrite', 'generated-origin-check').getText(owner);
  want(predicate === reviewed.isGeneratedHookWriteText && sha(predicate) === reviewed.pins.isGeneratedHookWrite, 'generated-origin-check', 'exact reviewed isGeneratedHookWrite declaration');
  // Who may pass the origin: only the two reviewed calls, and no write defaults to it.
  const isOrigin = n => ts.isIdentifier(n) && n.text === 'hookWrite';
  want(findAll(ts, owner, n => ts.isParameter(n) && n.initializer !== undefined && findAll(ts, n.initializer, isOrigin).length > 0).length === 0,
    'generated-origin-check', 'no parameter of owner.ts defaults to the hook-write origin');
  const passedAt = findAll(ts, owner, n => ts.isCallExpression(n) && n.arguments.some(isOrigin))
    .map(n => ({ call: n.expression.getText(owner), argument: n.arguments.findIndex(isOrigin), of: n.arguments.length }));
  want(findAll(ts, owner, isOrigin).length === reviewed.hookWriteOrigin.identifiers && isDeepStrictEqual(passedAt, reviewed.hookWriteOrigin.passedAt),
    'generated-origin-check', 'the hook-write origin is named the reviewed number of times and passed only at the reviewed calls');
  // Section F3: the guarded declarations keep the text they had at the previous binding (appendEvent is the one reviewed exception, above).
  for (const row of reviewed.guardedDeclarations)
    want(sha(definition(ts, file(row.path), row.name, 'guarded-declarations').getText(file(row.path))) === row.textSha256, 'guarded-declarations', 'exact text of ' + row.path + '#' + row.name);
  // Section D: every use of the new file from bound code, in the selected owner record and by call site.
  const selection = data.currentSelections.proposedSelections.filter(s => s.path === OWNER);
  want(selection.length === 1, 'hook-uses', 'one owner.ts selection');
  const selected = astRecord(ts, OWNER, text(OWNER), selection[0]).declarations.flatMap(d => d.importedIdentifierUses
    .filter(u => u.module === './hook-record-ids.ts').map(u => d.name + ':' + u.imported));
  want(isDeepStrictEqual(selected, reviewed.ownerSelectedHookUses), 'hook-uses', 'the selected owner.ts declarations use the hook identifier module exactly as reviewed');
  const sites = (paths, accept) => paths.flatMap(path => findAll(ts, file(path), n => ts.isCallExpression(n) && accept(n, file(path))).map(n => ({ path,
    line: file(path).getLineAndCharacterOfPosition(n.getStart(file(path))).line + 1, call: n.expression.getText(file(path)), expression: sha(n.getText(file(path))) })));
  const uses = sites([OWNER, STORE, REPLAY, OPERATOR_RECORDS, EVENTS, REBUILD, STATE], n => ts.isIdentifier(n.expression) && HOOK_CALLS.includes(n.expression.text));
  want(isDeepStrictEqual(uses, reviewed.hookUses), 'hook-uses', 'the hook identifier call sites are exactly the reviewed ones');
  const a3 = A3_CALLS.flatMap(([path, expected]) => {
    const rows = sites([path], (n, f) => expected.includes(n.expression.getText(f)) || /^(verifiedTranscriptions|migrationEnds)\./.test(n.expression.getText(f)));
    want(isDeepStrictEqual(rows.map(r => r.call), expected), 'a3-sites', 'exact call order in ' + path);
    return rows;
  });
  want(isDeepStrictEqual(a3, reviewed.a3Sites), 'a3-sites', 'the 18 reviewed migration and store-write call sites');
  const doctor = sites([DOCTOR], (n, f) => ['openHistoryStore', 'store.state', 'legacyHookIdCount'].includes(n.expression.getText(f)))
    .map(r => ({ line: r.line, call: findAll(ts, file(DOCTOR), n => ts.isCallExpression(n) && sha(n.getText(file(DOCTOR))) === r.expression)[0].getText(file(DOCTOR)) }));
  want(isDeepStrictEqual(doctor, reviewed.doctorCalls), 'doctor-calls', 'the CLI doctor opens the history, reads its state and counts legacy hook identifiers as reviewed');
  return { hookShapeSha256: reviewed.hookRecordIds.shapeSha256, ownerSelectedHookUses: selected, hookUses: uses.length, a3Sites: a3.length, doctorCalls: doctor.length };
}

function currentAdditions(ts, data, rootURL, texts, owners, storeSupplement, variant) {
  const reviewed = data.additions, r = data.rebinding;
  const bytes = path => readFileSync(new URL(path, rootURL));
  const text = path => { if (texts.has(path)) return texts.get(path); const value = bytes(path), s = value.toString('utf8'); want(Buffer.from(s).equals(value), 'direct-inputs', 'exact UTF8 ' + path); return s; };
  // The binding record: the edition before this one is kept beside it, and the rows that differ from it are exactly the listed ones.
  want(r.preservedFiles.length === 2 && r.preservedFiles[0].path.endsWith('logical-node-read-source-data-' + r.priorEdition + '.json') && r.preservedFiles[1].path.endsWith('logical-node-read-source-oracle-' + r.priorEdition + '.mjs'),
    'preserved', 'the data and the oracle of the earlier edition, and no other');
  const priorBytes = bytes(r.preservedFiles[0].path), prior = JSON.parse(priorBytes.toString('utf8'));
  want(sha(priorBytes) === r.preservedFiles[0].sha256, 'preserved', 'exact data of the earlier edition');
  const before = new Map((prior.additions ?? prior.integ06).directInputs.map(({ mode, ...row }) => [row.path, row])), moved = new Map(r.changes.map(c => [c.after.path, c]));
  want(moved.size === r.changes.length && reviewed.directInputs.every(({ mode, ...row }) => { const change = moved.get(row.path), earlier = before.get(row.path);
    if (earlier === undefined) return change === undefined && (r.preservedFiles.some(p => p.path === row.path) || r.added.includes(row.path));
    return change === undefined ? isDeepStrictEqual(row, earlier) : isDeepStrictEqual(change, { before: earlier, after: row }) && !isDeepStrictEqual(row, earlier); }) &&
    r.changes.every(c => reviewed.directInputs.some(row => row.path === c.after.path)),
    'raw-changes', 'read from the data of the earlier edition: exactly the listed direct inputs differ from it, with their recorded earlier values');
  want(r.added.join('|') === ADDED_CONTEXT.join('|') && r.added.every((path, i) => data.rawContext[data.rawContext.length - r.added.length + i].path === path && !before.has(path)), 'raw-changes', 'the files that this edition adds');
  want(isDeepStrictEqual(r.closure, { before: prior.currentClosureReference, after: data.currentClosureReference }), 'closure-delta', 'the owner closure of the earlier edition and of this one are the listed ones');
  // The form of the inputs in the working tree: a regular file, not a link, no execute bit (POSIX). The data's mode is the Git mode 100644.
  for (const pin of reviewed.directInputs) {
    const st = lstatSync(new URL(pin.path, rootURL));
    want(pin.mode === '100644' && st.isFile() && !st.isSymbolicLink() && (process.platform === 'win32' || (st.mode & 0o111) === 0),
      'input-modes', pin.path + ' is a regular file, not a link, with no execute bit');
  }
  const facts = currentCheck(ts, data, text, bytes, true, variant);
  // The Store supplement: the whole file moved (direct pin above); its four protected records must be the reviewed ones, positions included.
  want(storeSupplement.sourceSha256 === reviewed.pins.store && storeSupplement.records.length === 4 &&
    isDeepStrictEqual(storeSupplement.records, reviewed.storeSupplementRecords), 'store-supplement', 'the four protected Store records are exact');
  const platform = owners.filter(row => row.path === CORE + 'platform.ts');
  want(platform.length === 1 && sha(JSON.stringify(platform[0])) === reviewed.platformRecordSha256, 'platform-record', 'exact platform.ts record');
  // Section E: the eight owner.ts declarations of the hook-write rule, by name. The fingerprint above pins every entry; this names these.
  const ownerRows = owners.filter(row => row.path === OWNER);
  want(ownerRows.length === 1, 'closure-delta', 'one owner.ts record');
  for (const row of reviewed.closureDeclarations) {
    const found = ownerRows[0].declarations.filter(d => d.name === row.name);
    want(found.length === 1 && sha(JSON.stringify(found[0])) === row.after, 'closure-delta', row.kind + ' declaration ' + row.name);
  }
  want(reviewed.closureDeclarations.length === 8 && new Set(reviewed.closureDeclarations.map(row => row.name)).size === 8, 'closure-delta', 'eight different declarations are named');
  // Section G: the added controls. Each must be refused by its own named guard, for that reason.
  want(reviewed.addedVirtualNegativesExpected === ADDED_NEGATIVES.length && isDeepStrictEqual(reviewed.addedVirtualNegatives, ADDED_NEGATIVES.map(([name, path, , , guard]) => ({ name, path, guard }))),
    'added-negatives', 'the declared list of added controls');
  const addedNegatives = ADDED_NEGATIVES.map(([name, path, before, after, guard, bytePins]) => {
    const original = text(path); want(original.split(before).length === 2, 'added-negatives', 'one anchor for ' + name);
    const changed = original.replace(before, () => after);
    let failure;
    try { currentCheck(ts, data, p => p === path ? changed : text(p), p => p === path ? Buffer.from(changed) : bytes(p), bytePins, variant); } catch (error) { failure = error; }
    want(failure instanceof Error && failure.message.startsWith('E05 integ08[' + guard + ']: '), 'added-negatives', name + ' missed its named guard ' + guard + ': ' + (failure?.message ?? 'accepted'));
    return { name, path, originalSha256: sha(original), virtualSha256: sha(changed), expectedGuard: guard, actualFailure: failure.message,
      rejected: true, wholeFilePinsTookPart: bytePins, syntaxOnlyVirtualText: true, productWrittenOrExecuted: false };
  });
  const named = Object.fromEntries(reviewed.namedResults.map(name => [name, addedNegatives.filter(row => row.name === name && row.expectedGuard === name && row.rejected).length === 1]));
  want(reviewed.namedResults.join('|') === 'store-append-fallback|generated-origin-check' && Object.values(named).every(Boolean), 'added-negatives', 'the two named results');
  return { directInputs: reviewed.directInputs.length, inputModesChecked: reviewed.directInputs.length, extraInputs: EXTRA_INPUTS, pins: reviewed.pins, builderPins: reviewed.builderPins, publicEntries: PUBLIC_ENTRIES, ...facts, storeRecords: storeSupplement.records.length,
    closureDeclarations: reviewed.closureDeclarations.length, addedNegatives, namedResults: named, historicalNegativesKeptSeparate: true };
}
