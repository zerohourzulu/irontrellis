import {evaluateStoreSupplement} from './logical-store-supplement18.mjs';
/** CURRENT final44bad successor candidate: independent Review required before adoption.
 * Historical1c4f/ce88 and their45raw/25AST domain are preserved, never reinterpreted as current records.
 * 60-file context with a declared harness overlay plus two rc.4 diagnostic modules, old13+8 semantic denials,
 * and separately named reviewed owner closure. No accepted E05/runtime/whole-program claim.
 */
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { virtualNegatives, parse, declarationsOf, observeWork, astRecord }
  from './logical-node-read-legacy-access-final44b-v1.mjs';
import { evaluateCurrentOwnerClosure } from './logical-node-read-owner-closure-final44b-v2.mjs';
const DATA_SHA256 = '5f81325bae2781a77ccabc3690703d62af61cab1522bdfb7c6829edd824e4063';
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
  const bytes = readFileSync(new URL('./logical-node-read-source-data-integ05.json', import.meta.url));
  need(sha(bytes) === DATA_SHA256, 'exact reviewed source-data bytes');
  const data = JSON.parse(bytes);
  need(data.schema === 'e05-mem-assembly-source-data/integ05' && data.acceptedE05Binding === false &&
       data.productSourceBasis.kind === 'git-commit' && data.productSourceBasis.gitHead === '1d9683c6e1cefcd38eba1218d595e0a1ae41a2a0' && data.productSourceBasis.gitTree === '5cfcc629e59eee6deaaaed6770619d37b94c8082', 'explicit product/context identity');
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
  const old = data.legacyDomainPreservedNotRebound;
  need(sha(readFileSync(new URL(old.oraclePath, rootURL))) === old.oracleSha256, 'historical1c4f file preserved');
  const candidateFiles = data.candidateCodeFiles.map(pin => {
    const value = readFileSync(new URL(pin.path, rootURL));
    need(value.length === pin.bytes && sha(value) === pin.sha256 && blob(value) === pin.gitBlob, `candidate helper ${pin.path}`);
    return { ...pin, sourceVerified: true };
  });
  const require = createRequire(new URL('packages/mcp-gateway/package.json', rootURL));
  const compilerPath = require.resolve('typescript');
  need(sha(readFileSync(compilerPath)) === data.typescriptSha256, 'exact TypeScript library');
  const ts = require('typescript'); need(ts.version === '5.9.3', 'exact TypeScript version');
  need(data.rawBase60.length === 60 && new Set(data.rawBase60.map(r => r.path)).size === 60, 'exact60 raw context');
  const supplemental = data.currentSelections.beforeInvokeSelections;
  need(data.rawBeforeInvoke.length === 2 && supplemental.length === 2 &&
       DIAGNOSTICS.every((path, i) => data.rawBeforeInvoke[i].path === path && supplemental[i].path === path &&
         supplemental[i].all === true && supplemental[i].names.length === 0 && !data.rawBase60.some(r => r.path === path) &&
         !data.currentSelections.proposedSelections.some(r => r.path === path)), 'exact two additional diagnostic modules, all declarations');
  const overlay = data.harnessOverlay;
  need(data.rawBase60.filter(r => r.path === overlay.path && r.sha256 === overlay.before.sha256).length === 1 &&
       !data.currentSelections.proposedSelections.some(r => r.path === overlay.path), 'single unselected test-harness overlay only');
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
  for (const base of [...data.rawBase60, ...data.rawBeforeInvoke]) {
    const bytes = readFileSync(new URL(base.path, rootURL));
    const isRaw = variant === 'raw-read' && base.path === OUTBOX;
    const isHarness = base.path === overlay.path;
    const expected = isHarness ? overlay.after : base;
    need(bytes.length === (isRaw ? data.rawH.mutantBytes : expected.bytes) &&
         sha(bytes) === (isRaw ? data.rawH.mutantSha256 : expected.sha256), `raw source ${base.path}`);
    if (!isRaw) need(blob(bytes) === expected.gitBlob, `source blob ${base.path}`);
    let value = bytes.toString('utf8'); need(Buffer.from(value).equals(bytes), `exact UTF8 ${base.path}`);
    if (isRaw) value = normalizedRawVariant(ts, value);
    texts.set(base.path, value);
    files.push({ path: base.path, expectedContextPin: expected, actualSha256: sha(bytes), actualGitBlob: blob(bytes), actualBytes: bytes.length,
      sourceVerified: true, pinScope: 'byte/blob context only; copiedMode in a base pin describes the prior frozen kit, not current stat',
      productBaseSha256: base.sha256, variant: isRaw ? 'raw-read' : isHarness ? 'declared-test-harness-overlay' : 'baseline' });
  }
  need(files.find(r => r.path === OUTBOX).productBaseSha256 === data.rawH.baselineSha256 &&
       files.find(r => r.path === 'packages/mcp-gateway/test/support/logical-node-read-observer-v2.mjs').actualSha256 === data.observerSha256,
       'exact raw-H baseline and unchanged Node observer');
  need(JSON.parse(texts.get('packages/core/package.json')).exports?.['./internal-memory/gateway']?.default === './dist/internal-memory-gateway.js', 'pinned Core package maps the bridge to its own build');
  need(sha(readFileSync(new URL('./logical-store-supplement18.mjs',import.meta.url))) === 'f3ea604135f75492c2904c5dee3846f6a6636c6a2220e01072763f6955cc6a52', 'exact Store supplement helper');
  const storeSupplement=evaluateStoreSupplement(ts,texts.get('packages/core/src/store.ts'));
  need(storeSupplement.sourceSha256 === '35d2daf8b2722d11d4f6346a30419d2ff7d58a0678ee0a6d4b3f75aa5bbad055', 'exact inspected Store supplement source');
  const originalTexts = new Map(data.rawBase60.map(r => [r.path, texts.get(r.path)]));
  const { semantic, records: owners, executable } = evaluateCurrentOwnerClosure(ts, originalTexts, data.currentSelections);
  const additions = supplemental.map(s => astRecord(ts, s.path, texts.get(s.path), s));
  need(additions.every(r => r.declarations.length > 0 && r.declarations.every(d => d.dynamicForms.length === 0)),
       'no dynamic form in diagnostic declarations');
  const records = [...owners, ...additions];
  const reference = data.currentClosureReference;
  const currentOwnerClosureSha256 = sha(JSON.stringify({ records, executable }));
  need(records.length === reference.records && records.reduce((n,r) => n+r.declarations.length,0) === reference.declarationEntries &&
       executable.length === reference.executableModules && executable.reduce((n,r) => n+r.statements.length,0) === reference.CLIStatements,
       'exact current 38 owners plus two diagnostic modules and whole CLI; historical833 reference preserved separately');
  need(currentOwnerClosureSha256 === reference.sha256, 'separately named current owner-closure fingerprint');
  const usesOfMemory = rows => rows.flatMap(r => r.declarations.flatMap(d => d.importedIdentifierUses
    .filter(u => u.module.startsWith('@ramex-labs/irontrellis/internal-memory/')).map(u => r.path + ':' + d.name + ':' + u.module + '#' + u.imported)));
  const memoryUses = usesOfMemory(owners);
  const diagnosticUses = usesOfMemory(additions);
  need(diagnosticUses.length === 1 && diagnosticUses[0] === DIAGNOSTICS[1] + ':diagnostic:' + MEMORY + '#refusalShape' &&
       diagnostic.closureUses.length === 1 && diagnostic.closureUses[0] === diagnosticUses[0], 'single diagnostic bridge use');
  need(memoryUses.every(u => u.includes(':' + MEMORY + '#') && callee.names.includes(u.split('#')[1])) &&
       memoryUses.join('|') === callee.closureUses.join('|'), 'gate declarations reach internal memory only through the pinned staging-buffer functions');
  const semanticNegatives = virtualNegatives(ts, originalTexts);
  need(semanticNegatives.length === data.semanticVirtualNegativesExpected && semanticNegatives.length === 22 &&
       semanticNegatives.every(r => r.semanticRejected === true && r.productWrittenOrExecuted === false), 'preserved13 plus8 and nonallowlisted-import denial outcomes');
  return { sourceOraclePassed: true, acceptedE05Binding: false, candidateOnly: true,
    storeSupplement, bindingEdition: 'E05-MEM-integ05-pending-Astra-review', variant,
    productSourceBasis: data.productSourceBasis, sourcePinKind: 'explicit60-context-with-declared-harness-overlay-plus-two-diagnostics',
    diagnosticCallees: { sources: diagnostic.sources, closureUses: diagnosticUses },
    files, candidateFiles, gateCallee: { path: callee.path, sha256: callee.sha256, names: callee.names, closureUses: memoryUses }, historicalOraclePreserved: { path: old.oraclePath, sha256: old.oracleSha256,
      rawFiles: old.rawSource43.length + old.candidate2.length, ownASTRecords: old.selection25.length,
      recordsOnlyReferenceSha256: old.AST25RecordsOnlySha256, claimedCurrentPass: false },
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
