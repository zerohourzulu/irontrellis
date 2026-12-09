import {evaluateStoreSupplement} from './logical-store-supplement18.mjs';
/** CURRENT final44bad successor candidate: independent Review required before adoption.
 * Historical1c4f/ce88 and their45raw/25AST domain are preserved, never reinterpreted as38+CLI.
 * Exact current60-byte context (one declared test-harness overlay), old13+8 semantic denials,
 * and separately named reviewed owner closure. No accepted E05/runtime/whole-program claim.
 */
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { virtualNegatives, normalizedRawVariant, rawReadMutantOf }
  from './logical-node-read-legacy-access-final44b-v1.mjs';
import { evaluateCurrentOwnerClosure } from './logical-node-read-owner-closure-final44b-v1.mjs';
export { rawReadMutantOf };
const DATA_SHA256 = '7677e92fcf55d3b84618da849c824c22609d54a40d0864e3bcdaf262fe0f30c1';
const sha = v => createHash('sha256').update(v).digest('hex');
const blob = v => createHash('sha1').update(`blob ${v.length}\0`).update(v).digest('hex');
const need = (ok, label) => { if (!ok) throw new Error(`E05 final44bad candidate: ${label}`); };
const OUTBOX = 'packages/mcp-gateway/src/outbox-relay.ts';
function loadData() {
  const bytes = readFileSync(new URL('./logical-node-read-source-data-integ01.json', import.meta.url));
  need(sha(bytes) === DATA_SHA256, 'exact reviewed source-data bytes');
  const data = JSON.parse(bytes);
  need(data.schema === 'e05-mem-assembly-source-data/integ01' && data.acceptedE05Binding === false &&
       data.productSourceBasis.kind === 'git-commit' && data.productSourceBasis.gitHead === '405d45d19ebde87326ea1cd50861b2c4a18d298d' && data.productSourceBasis.gitTree === '63688b8a7ed1f52af249325737e41651fc95414b', 'explicit product/context identity');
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
  const overlay = data.harnessOverlay;
  need(data.rawBase60.filter(r => r.path === overlay.path && r.sha256 === overlay.before.sha256).length === 1 &&
       !data.currentSelections.proposedSelections.some(r => r.path === overlay.path), 'single unselected test-harness overlay only');
  const nativeErrorBytes = readFileSync(new URL(data.nativeErrorSource.path, rootURL));
  need(nativeErrorBytes.length === data.nativeErrorSource.bytes && sha(nativeErrorBytes) === data.nativeErrorSource.sha256 && blob(nativeErrorBytes) === data.nativeErrorSource.gitBlob, 'exact reviewed pure EngineError source');
  const files = [], texts = new Map();
  for (const base of data.rawBase60) {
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
       'unchanged raw-H baseline and Node observer');
  need(sha(readFileSync(new URL('./logical-store-supplement18.mjs',import.meta.url))) === 'f3ea604135f75492c2904c5dee3846f6a6636c6a2220e01072763f6955cc6a52', 'exact Store supplement helper');
  const storeSupplement=evaluateStoreSupplement(ts,texts.get('packages/core/src/store.ts'));
  need(storeSupplement.sourceSha256 === 'bb0085c06a55f04417220d1b1dfc374f77fbd0ef70437156018ec9039c9a2278', 'exact inspected Store supplement source');
  const { semantic, records, executable } = evaluateCurrentOwnerClosure(ts, texts, data.currentSelections);
  const reference = data.currentClosureReference;
  const currentOwnerClosureSha256 = sha(JSON.stringify({ records, executable }));
  need(records.length === reference.records && records.reduce((n,r) => n+r.declarations.length,0) === reference.declarationEntries &&
       executable.length === reference.executableModules && executable.reduce((n,r) => n+r.statements.length,0) === reference.CLIStatements,
       'exact current named38 plus wholeCLI scope; historical833 reference preserved separately');
  need(currentOwnerClosureSha256 === reference.sha256, 'separately named current owner-closure fingerprint');
  const semanticNegatives = virtualNegatives(ts, texts);
  need(semanticNegatives.length === data.semanticVirtualNegativesExpected && semanticNegatives.length === 22 &&
       semanticNegatives.every(r => r.semanticRejected === true && r.productWrittenOrExecuted === false), 'preserved13 plus8 and nonallowlisted-import denial outcomes');
  return { sourceOraclePassed: true, acceptedE05Binding: false, candidateOnly: true,
    storeSupplement, bindingEdition: 'E05-MEM-integ01-pending-Builder-review', variant,
    productSourceBasis: data.productSourceBasis, sourcePinKind: 'explicit60-context-with-one-declared-test-harness-overlay',
    files, candidateFiles, historicalOraclePreserved: { path: old.oraclePath, sha256: old.oracleSha256,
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
