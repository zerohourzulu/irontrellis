/** E05 v2 context01 INTERNAL CANDIDATE; product basis d041 and explicit root context advance. Not an accepted rebind.
 * Product source is read only. No product imports, loader rewrites, writes or
 * runtime QUERY/selector/H2 joins are performed. The old358 edition is frozen.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const SOURCE_TREE = '1905e6a717340644f59d95900457b78387df4b6a';
const PRODUCT_SOURCE_BASIS_TREE = 'd041e0ed75c5501d2d80daf1f20b59a34de65c33';
const OUTBOX_PATH = 'packages/mcp-gateway/src/outbox-relay.ts';
const OUTBOX_BASELINE_SHA256 = '6d3cae65841f998c44c70bcabf29a13c4067909a21121b4233561b241136dfae';
const RAW_MUTANT_SHA256 = '6da884e7952a6e49d7da94a85da536fb789187fdc855a3fc962046fbb9effdef';
const RAW_IMPORT_BEFORE = 'import { readdirSync } from "node:fs";';
const RAW_IMPORT_AFTER = 'import { readdirSync, readFileSync } from "node:fs";';
const RAW_THUNK_ANCHOR = '  return observeRelayHost("relayDispatchNotStarted", intentId, host.historyFile, () => {\n';
const RAW_STATEMENT = '    readFileSync(host.historyFile);\n';
const SOURCE_FILES = [
  {
    "path": "packages/mcp-gateway/src/operations.ts",
    "sha256": "89527f4656d945add38d308be4b5f3e34d5ff706ff349146f793fb43b177c85d",
    "gitBlob": "b4acfd97ed32b2a0a2ae9c91bdcc74dec237e180",
    "bytes": 103055
  },
  {
    "path": "packages/mcp-gateway/src/outbox-relay.ts",
    "sha256": "5242181ebf542ea9a2fcf6147d2a77a2e3a905b6f61c8b10220fd04020827646",
    "gitBlob": "4f289c14c7ffc66362b90b42eef476119fa875d1",
    "bytes": 17611
  },
  {
    "path": "packages/mcp-gateway/src/storage-generation.ts",
    "sha256": "b7c3bdcd521437f3453306a1b0bf51578bd22db9bdd8446f9875cb4aa1859ff2",
    "gitBlob": "680d856eb9859935f964ed4816eb9570861c8523",
    "bytes": 19934
  },
  {
    "path": "packages/mcp-gateway/src/data.ts",
    "sha256": "4a9ebd0c9669e4c8ee202b79319f0f041563cfe1d60cafcba8055f5ebfbead15",
    "gitBlob": "c2aa611a98acbc26e6d8ae8c6d4abf41a87b1b2e",
    "bytes": 17338
  },
  {
    "path": "packages/mcp-gateway/src/dispatch-files.ts",
    "sha256": "4cc30ccf13589685f5545ca3cf71fe96e70f34e1c1d00c22d49b38f0b47bcb91",
    "gitBlob": "d224b054b541d54c58dbec52cd30ffc8e7ebcc8f",
    "bytes": 21096
  },
  {
    "path": "packages/mcp-gateway/src/history-read-observation.ts",
    "sha256": "80ed57d48d8767de2ec68e9e8fd00131364544d80a4a35c98d24fc8ec9d0a514",
    "gitBlob": "692e1faf93ce865e42c0fa5fd41448668828792c",
    "bytes": 2195
  },
  {
    "path": "packages/core/src/history-read-observation.ts",
    "sha256": "63d81f20c21eb8de04b9652938d36829500919d56a79340b29101687e31e9bcd",
    "gitBlob": "86b36c6a6e8d22e51e940aec309baf629b2348ca",
    "bytes": 2443
  },
  {
    "path": "packages/core/test/support/seams-live.mjs",
    "sha256": "2982f49a1ae32576977e95698425916474dc6f0642fbcf9be591000da5776f12",
    "gitBlob": "25322df60371c36fe499b2dde1880512c7aa7d8b",
    "bytes": 12766
  },
  {
    "path": "packages/mcp-gateway/test/relay-host-history-counter.test.mjs",
    "sha256": "fdcdded01b0029f00f76da8aabecfbd5062f5695d4251477e6ad9843cd760058",
    "gitBlob": "64e1c859605d1198f50e8313a95b6b9383a25953",
    "bytes": 15867
  },
  {
    "path": "packages/mcp-gateway/test/relay-host-history-boundary.test.mjs",
    "sha256": "2fab7966e9058fcd88e4d60341f532a9c63ab0dd4cc4cc651c282d2a9cef16ea",
    "gitBlob": "4eb7cb70d5ead6adb7a34afc53afb95bdb93daa1",
    "bytes": 27472
  },
  {
    "path": "packages/mcp-gateway/test/support/relay-storage-fixture.mjs",
    "sha256": "d561134ab084566cb85f36cddd4c0d70a2ce15032f93c98f79764a27337f3098",
    "gitBlob": "0dfdf428cabac574aecd8f54a5d9bbbf22b0fff2",
    "bytes": 13036
  },
  {
    "path": "packages/mcp-gateway/package.json",
    "sha256": "e1e99ca299d58a48446e2ee6789e9f218316b90fa1b2f314e5f8f4f6149ac3a8",
    "gitBlob": "eb38f60ebd2c336cf3799bce66cb389ab5036aee",
    "bytes": 2588
  },
  {
    "path": "packages/mcp-gateway/src/strict-json.ts",
    "sha256": "2170a68499afacf01f84e4df7e1a3c2d9f615922f461a59e1ca73f7118a67fe6",
    "gitBlob": "2993cdd3e079dcf2f6ce4e2e0c0b3c46d83149c3",
    "bytes": 3952
  },
  {
    "path": "packages/core/src/canonical.ts",
    "sha256": "94f0b03f2a4a45193f6ae5ddad7b88634e71889189073139753f595949e99270",
    "gitBlob": "2c870c719108ad3516184f43bac47ca03ca3c24c",
    "bytes": 36600
  },
  {
    "path": "packages/core/src/hash.ts",
    "sha256": "0dbe82df4800e3f2180e8a82fb9fdb04bd159d53f6fced0602490573a9644a87",
    "gitBlob": "ba181f57471d1f7dd76e6b54ea0d0f88443e21b5",
    "bytes": 13401
  },
  {
    "path": "packages/core/src/platform.ts",
    "sha256": "55686a3b7246073d7fddc13527082a4a1883e4cb63b2eabc864b6f7a727b9397",
    "gitBlob": "8a3e27ace9673012cfefdf491d56d80fc71cdc48",
    "bytes": 14013
  },
  {
    "path": "packages/core/src/adapter.ts",
    "sha256": "310b2e336c8f162306f6ce7db5a94ac97bb899f32408f941c3915f6fbda5e02e",
    "gitBlob": "d971ea19b7744ea7e3d9092d85147f12fb43875b",
    "bytes": 4113
  },
  {
    "path": "packages/core/src/index.ts",
    "sha256": "fa36225ec32cf5199f62dd97687be6cfd12711c4f81503056d6cb4e4f9a50d1e",
    "gitBlob": "17db4a00abdd697730db4060e8f4c5ea721ae4dd",
    "bytes": 34141
  },
  {
    "path": "packages/core/package.json",
    "sha256": "2a33f422c265f631d8349c9e862e6c41f2aa1b11fc0106bea12f85bc80c63519",
    "gitBlob": "008d4a47df4c0a935df6d0f977efecf5c1234477",
    "bytes": 2648
  },
  {
    "path": "packages/core/src/crypto/keccak.ts",
    "sha256": "aa233992e517fc113c9914afc44be189888de5b6a910926838e099d77e68d12a",
    "gitBlob": "d3c7e7d56015ad5972276fb09c9f1b0887b0e769",
    "bytes": 6947
  },
  {
    "path": "packages/core/src/store.ts",
    "sha256": "d6ac5c028616ffd196fd05c461a34db231850f54ea2db4d1fff449fda688175a",
    "gitBlob": "f5777e51511986f01b28a7f96585132f6c1772e2",
    "bytes": 200189
  },
  {
    "path": "packages/core/src/snapshot.ts",
    "sha256": "b55839b28df4c89d2cb7b9902d1aebcf972959dd95c3ea830f0eec4fd3ec8645",
    "gitBlob": "57479c0167d616c7bb54efaf6064b6aba4169ff8",
    "bytes": 14168
  },
  {
    "path": "packages/core/src/migrate.ts",
    "sha256": "b2439c20a6848457e86a50fa2625d7fdca1ee9b18998ef95c035be17c5b138b9",
    "gitBlob": "0e96fbd287badba938907f545698f54575812b1d",
    "bytes": 81636
  },
  {
    "path": "packages/mcp-gateway/test/support/seams-live.mjs",
    "sha256": "6d47b5f932ed91c5e393ccbe35455d856a2f37ce45511ce491ccb083945c44a6",
    "gitBlob": "3af1e0fe5958efaec99d3dadedc1d34944c96e05",
    "bytes": 1633
  },
  {
    "path": "packages/core/src/seam-read.ts",
    "sha256": "95afa4977a9cc7fef7b24635df08fb91a6bcaf2f966bf4a64126d4b22a11388a",
    "gitBlob": "e2092d93f340b91191046c082cb5a7e711f0d940",
    "bytes": 647
  },
  {
    "path": "packages/mcp-gateway/src/gateway.ts",
    "sha256": "5b896007f2c1d1340a5378421538147a36cc8ed868c62cb67a8b886e109fd56a",
    "gitBlob": "3d389047672628e267c01fc571f123f018282440",
    "bytes": 133973
  },
  {
    "path": "packages/mcp-gateway/src/retained-request.ts",
    "sha256": "64dd01de63555f7315b9a6c4f809e6f0177f35fc98ea91d8763898db6436806f",
    "gitBlob": "3e94889d4c8542bce2ded3c7835a7a460425b673",
    "bytes": 12892
  },
  {
    "path": "packages/mcp-gateway/src/record-lookup.ts",
    "sha256": "8e71b3d1ee5fb8a4e3833ea9e914d593473512097e1f80fb0939d7bcaaf18ab4",
    "gitBlob": "e49da1100c605943c7b37ed06ac4b74b7affd25e",
    "bytes": 25757
  },
  {
    "path": "packages/mcp-gateway/src/verify-family.ts",
    "sha256": "ec594095e6aed79b5a5566b6c602144b00a2e760cdff45efd3215f46ca1a408d",
    "gitBlob": "171fa4c5dd2656cad0cfda9224fea4ca4e9f4977",
    "bytes": 23288
  },
  {
    "path": "packages/mcp-gateway/src/relay-queue.ts",
    "sha256": "292a61caf8cbdf68f40bbc707158ec162e80559c33ca6ca263f523c06f9b1d7b",
    "gitBlob": "8ea532c0d2c840abb855e3916ab55e0a5a7cef3f",
    "bytes": 10058
  },
  {
    "path": "packages/mcp-gateway/src/stopping-files.ts",
    "sha256": "059b7e54d0d87461c8e8929d695b8d32bfe01b8e77446a975aa88e54b5183f5c",
    "gitBlob": "3ace3d802987d21772ec1f6c978ad202fd7aa924",
    "bytes": 9948
  },
  {
    "path": "packages/mcp-gateway/src/packed-namespace.ts",
    "sha256": "862cba71c2c713ab5cc45cc671546008f6948b5c641cac40769193c9ae7319c2",
    "gitBlob": "0fadd2afed50bef554b5f0dcd9a5aee6dbdab641",
    "bytes": 16119
  },
  {
    "path": "packages/mcp-gateway/src/pack-format.ts",
    "sha256": "3100a935a99716a8abed02a5daf410db92c893cc895c9497625f46978d43d54a",
    "gitBlob": "efb9330906268c253f463fa3d7bdb9ee42a91350",
    "bytes": 18908
  },
  {
    "path": "packages/mcp-gateway/src/storage-census.ts",
    "sha256": "b643bb5a59a3d6c0fd2fc06923aeb77270b00393faf4d4a2b5fdec1ad707df13",
    "gitBlob": "25f9d6fb91ffbbeb25b164a951ca1f4aaaa50fb2",
    "bytes": 7677
  },
  {
    "path": "packages/core/src/record-read-facts.ts",
    "sha256": "afdfeb9d647b857952f543475cd9a77b331f076f81ee0aa92e2f3a3d8227f966",
    "gitBlob": "68b520bd189b21443995871543c93feb3a3304ad",
    "bytes": 11689
  },
  {
    "path": "packages/core/src/execution.ts",
    "sha256": "2d80b410c961a6d42505219668779a4215ddd3f6476c0b445aba44629d226361",
    "gitBlob": "0d702d30e7788e106ade15d933fd041b6fc12050",
    "bytes": 95117
  },
  {
    "path": "packages/core/src/session-writes.ts",
    "sha256": "414053ba9aab5d490b27cef48c52e387a8d66aba37aa5797c01cbc60a3c4be2f",
    "gitBlob": "1184a55481fba3e36f7c41dce0e9e473f72b4e1b",
    "bytes": 59175
  },
  {
    "path": "packages/core/src/relay-operator.ts",
    "sha256": "5fdd9261d1c62a906fc273ac0b427f3e739c94932f669d8d8b72ad1c8607d202",
    "gitBlob": "1d6d8ded50db58a7db9e1777dd8e10ddb05c7e9f",
    "bytes": 8275
  },
  {
    "path": "packages/core/src/packed-item-facts.ts",
    "sha256": "3df66d67af8526cddbb41f924946d8f8e5a63b257cc5bad58584b6c0df581035",
    "gitBlob": "5aef37d78544fc346eeaddc73af254cac0fd17dd",
    "bytes": 10554
  },
  {
    "path": "packages/core/src/state.ts",
    "sha256": "1c1769eecf6619060fa196773340399231d293732665cef814ea9dbff2133b98",
    "gitBlob": "56b14fb00e6324399cb323b7ddbb05b575b1be57",
    "bytes": 179973
  },
  {
    "path": "packages/core/src/types.ts",
    "sha256": "31a59cd3295cc233b73035d237f5ac95f3e1f8e1ad32b2f0847776c5fda471bd",
    "gitBlob": "d3d8794dc0392cd0d2d3adec0f55b55f322fe9a1",
    "bytes": 45085
  },
  {
    "path": "packages/core/src/input.ts",
    "bytes": 12693,
    "sha256": "7a210d35a0c7aeafa61288ab662a9c7e776b449f2496cc42286cf13c1ddbcbd1",
    "gitBlob": "08cc49aa9473c0603654a12bb6779e4715ed807c"
  },
  {
    "path": "packages/core/src/owner.ts",
    "bytes": 456741,
    "sha256": "eccd696a7a7a063cb19ad4fcddcc76f5ab19695dcb3f0b28b47a897448860dd1",
    "gitBlob": "c430b85de4a3bec22db6efc95a9fa5641900f9b3"
  }
];
const SELECTIONS = [
  {
    "path": "packages/mcp-gateway/src/operations.ts",
    "names": [
      "relayHostCheck",
      "relayQueue",
      "relayOperatorDecision",
      "executeRelayOperatorCommand",
      "runRelayOperatorCommand"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/outbox-relay.ts",
    "names": [
      "relayDispatchNotStarted",
      "createRelayBinding",
      "confirmRelayFolder",
      "retainedRelayRequest"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/history-read-observation.ts",
    "names": [
      "observeRelayHost",
      "own"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/storage-generation.ts",
    "names": [
      "checkStorageGeneration",
      "paths",
      "directoryIdentity",
      "readPairFile",
      "validPair",
      "requireVersionSet",
      "recordedGeneration",
      "refuse"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/dispatch-files.ts",
    "names": [
      "readDispatchRequest",
      "dispatchPaths",
      "dispatchStarted",
      "stem"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/data.ts",
    "names": [
      "privateDirectory",
      "readPrivate",
      "openPrivate",
      "privateFileProblem",
      "isPrivateMode",
      "octal",
      "hash",
      "same",
      "data",
      "captureData",
      "check",
      "fail",
      "codeOf",
      "describeError",
      "exact"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/strict-json.ts",
    "names": [
      "parseStrictJson",
      "StrictJsonError"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/canonical.ts",
    "names": [],
    "all": true
  },
  {
    "path": "packages/core/src/hash.ts",
    "names": [
      "hashCanonical",
      "hashBytes",
      "sha256Hex",
      "toContentHash",
      "bytesToHex"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/crypto/keccak.ts",
    "names": [],
    "all": true
  },
  {
    "path": "packages/core/src/platform.ts",
    "names": [
      "ownerOnlyModeEnforced",
      "platformOf"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/record-read-facts.ts",
    "names": [
      "captureRecordReadSelector",
      "recordReadSelectorFor",
      "collectRecordReadFamily",
      "compact",
      "projectRecordReadFacts",
      "projectRelayHostFacts"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/execution.ts",
    "names": [
      "gatewaySharedCoreForStore"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/session-writes.ts",
    "names": [
      "relayWrites"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/relay-operator.ts",
    "names": [
      "relayOperatorForStore"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/packed-item-facts.ts",
    "names": [
      "packedItemFacts",
      "capturePackedItemRequest"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/state.ts",
    "names": [
      "storageGenerationView"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/retained-request.ts",
    "names": [
      "recordReadBudget",
      "selectorData",
      "beginRecordReadOperation",
      "openRetainedRequestReader",
      "readRetainedEvidence",
      "openCompletedHistoryRequestReader"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/record-lookup.ts",
    "names": [
      "openRecordLookup",
      "load",
      "resolveIn",
      "unavailable",
      "readLiveFamily"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/verify-family.ts",
    "names": [
      "factsView",
      "stateView",
      "verifyFamily",
      "verifyItem"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/gateway.ts",
    "names": [
      "openRuntime",
      "recordedExecution",
      "relayBindingFor",
      "relayQueueFor"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/relay-queue.ts",
    "names": [
      "buildRelayQueue",
      "buildRelayQueueInner"
    ],
    "all": false
  },
  {
    "path": "packages/mcp-gateway/src/packed-namespace.ts",
    "names": [
      "loadNamespace",
      "checkAgreement",
      "readHighWater"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/input.ts",
    "names": [
      "captureData",
      "record",
      "identifier",
      "contentHash",
      "time",
      "requireCondition",
      "IronTrellisError",
      "ContinuityError"
    ],
    "all": false
  },
  {
    "path": "packages/core/src/owner.ts",
    "names": [
      "appendEvent",
      "currentState"
    ],
    "all": false
  }
];

const CANDIDATE_INPUTS = [
  {
    "path": "packages/mcp-gateway/test/e05-merged-source-v2.test.mjs",
    "bytes": 34001,
    "sha256": "225640bb9b8bbc8f21feef6dcaa4524b21777f278f5c7f635f21b50a81da23ad",
    "gitBlob": "1deae193d2879e8e5518672281ed4888c61d4283"
  },
  {
    "path": "packages/mcp-gateway/test/support/logical-node-read-observer-v2.mjs",
    "bytes": 26955,
    "sha256": "74e8e0f028a9b18fdb621097d31eb9cf23b528f79e41f0193783e0891efd450c",
    "gitBlob": "de09ef6dbe1305ddaf9ec1c398d93890161cfb39"
  }
];
const CORE = 'packages/core/src/';
const GW = 'packages/mcp-gateway/src/';
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function ensure(ok, message) { if (!ok) throw new Error(`E05 v2 candidate: ${message}`); }
function guard(ok, tag, detail) { ensure(ok, `semantic[${tag}]: ${detail}`); }
function parse(ts, path, text) {
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, path.endsWith('.mjs') ? ts.ScriptKind.JS : ts.ScriptKind.TS);
  ensure(file.parseDiagnostics.length === 0, `parse diagnostics in ${path}`); return file;
}
function walk(ts, node, visit) { visit(node); ts.forEachChild(node, child => walk(ts, child, visit)); }
function find(ts, node, predicate) { const out = []; walk(ts, node, n => { if (predicate(n)) out.push(n); }); return out; }
function one(values, label) { ensure(values.length === 1, `expected one ${label}, found ${values.length}`); return values[0]; }
function location(file, node) {
  const start = node.getStart(file), point = file.getLineAndCharacterOfPosition(start);
  return { start, end: node.end, line: point.line + 1, column: point.character + 1 };
}
function importRows(ts, file) {
  const rows = [];
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    ensure(ts.isStringLiteral(statement.moduleSpecifier), 'nonliteral module specifier');
    const module = statement.moduleSpecifier.text, clause = statement.importClause;
    if (!clause) { rows.push({ module, imported: null, local: null, typeOnly: false, kind: 'side-effect', ...location(file, statement) }); continue; }
    if (clause.name) rows.push({ module, imported: 'default', local: clause.name.text, typeOnly: clause.isTypeOnly, kind: 'default', ...location(file, clause.name) });
    const bindings = clause.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) rows.push({ module, imported: '*', local: bindings.name.text, typeOnly: clause.isTypeOnly, kind: 'namespace', ...location(file, bindings) });
    else if (bindings) for (const specifier of bindings.elements) rows.push({ module, imported: (specifier.propertyName ?? specifier.name).text,
      local: specifier.name.text, typeOnly: clause.isTypeOnly || specifier.isTypeOnly, kind: 'named', ...location(file, specifier) });
  }
  return rows;
}
function declarationsOf(ts, file) {
  const entries = new Map();
  const add = (name, node) => {
    const previous = entries.get(name);
    if (previous) {
      const typeOnly = value => ts.isTypeAliasDeclaration(value) || ts.isInterfaceDeclaration(value);
      // TypeScript has distinct type/value namespaces (e.g. the existing
      // ContinuityError runtime alias plus its type alias). Keep BOTH nodes.
      // The unqualified key resolves runtime value; #type explicitly records
      // the type side and is included in lexical closure alongside that name.
      if (typeOnly(previous) !== typeOnly(node)) {
        const runtime = typeOnly(previous) ? node : previous, type = typeOnly(previous) ? previous : node;
        ensure(!entries.has(name + '#type'), `duplicate merged type namespace ${file.fileName}:${name}`);
        entries.set(name, runtime); entries.set(name + '#type', type); return;
      }
      ensure(ts.isFunctionDeclaration(previous) && ts.isFunctionDeclaration(node) && !(previous.body && node.body), `duplicate declaration ${file.fileName}:${name}`);
      if (previous.body || !node.body) return;
    }
    entries.set(name, node);
  };
  const binding = (name, node) => {
    if (ts.isIdentifier(name)) add(name.text, node);
    else for (const element of name.elements) if (ts.isBindingElement(element)) binding(element.name, node);
  };
  for (const statement of file.statements) {
    if (ts.isVariableStatement(statement)) for (const declaration of statement.declarationList.declarations) binding(declaration.name, declaration);
    else if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isInterfaceDeclaration(statement) ||
      ts.isTypeAliasDeclaration(statement) || ts.isEnumDeclaration(statement)) && statement.name) add(statement.name.text, statement);
  }
  return entries;
}
function astRecord(ts, path, text, selection) {
  const file = parse(ts, path, text), imports = importRows(ts, file), declarations = declarationsOf(ts, file);
  const selected = new Set(selection.all ? declarations.keys() : selection.names);
  for (const name of [...selected]) if (declarations.has(name + '#type')) selected.add(name + '#type');
  const pending = [...selected];
  for (const name of selected) ensure(declarations.has(name), `missing selected declaration ${path}:${name}`);
  for (let index = 0; index < pending.length; index++) walk(ts, declarations.get(pending[index]), node => {
    if (ts.isIdentifier(node)) for (const name of [node.text, node.text + '#type']) {
      if (declarations.has(name) && !selected.has(name)) { selected.add(name); pending.push(name); }
    }
  });
  const byImport = new Map(imports.filter(row => row.local && !row.typeOnly).map(row => [row.local, row])), rows = [];
  for (const [name, declaration] of declarations) {
    if (!selected.has(name)) continue;
    const calls = [], importedIdentifierUses = [], dynamicForms = [];
    walk(ts, declaration, node => {
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const expression = node.expression, direct = ts.isIdentifier(expression) ? expression.text : null, imported = byImport.get(direct);
        calls.push({ kind: ts.isNewExpression(node) ? 'new' : 'call', callee: expression.getText(file), arguments: (node.arguments ?? []).map(arg => arg.getText(file)),
          localDeclarationCandidate: direct && declarations.has(direct) ? direct : null,
          importCandidate: imported ? { module: imported.module, imported: imported.imported, local: imported.local } : null, ...location(file, node) });
        if (expression.kind === ts.SyntaxKind.ImportKeyword || ['require', 'eval', 'Function'].includes(direct)) dynamicForms.push({ expression: node.getText(file), ...location(file, node) });
      }
      if (ts.isIdentifier(node) && byImport.has(node.text)) {
        const binding = byImport.get(node.text); importedIdentifierUses.push({ local: node.text, module: binding.module, imported: binding.imported, ...location(file, node) });
      }
    });
    rows.push({ name, namespace: name.endsWith('#type') || ts.isTypeAliasDeclaration(declaration) || ts.isInterfaceDeclaration(declaration) ? 'type' : ts.isClassDeclaration(declaration) || ts.isEnumDeclaration(declaration) ? 'value-and-type' : 'value', kind: ts.SyntaxKind[declaration.kind], ...location(file, declaration), textSha256: sha256(declaration.getText(file)), calls, importedIdentifierUses, dynamicForms });
  }
  return { path, selection, imports, declarations: rows };
}
function compiler(rootURL) {
  const require = createRequire(new URL('packages/mcp-gateway/package.json', rootURL)); const ts = require('typescript');
  ensure(ts.version === '5.9.3', `expected TypeScript5.9.3, received ${ts.version}`); return ts;
}
function unwrap(ts, node) {
  while (node && (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node))) node = node.expression;
  return node;
}
const text = node => node.getText().replace(/\s+/g, '');
function callee(ts, node) { return text(unwrap(ts, node.expression)); }
function calls(ts, node, name) { return find(ts, node, n => ts.isCallExpression(n) && callee(ts, n) === name); }
function callArgs(node) { return node.arguments.map(text); }
function decl(ts, node, name) { return one(find(ts, node, n => ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name), `variable ${name}`); }
function method(ts, node, name) { return one(find(ts, node, n => ts.isMethodDeclaration(n) && text(n.name) === name), `method ${name}`); }
function fnBody(ts, node) {
  if (ts.isVariableDeclaration(node)) node = unwrap(ts, node.initializer);
  ensure(node && node.body, 'expected executable function body'); return node.body;
}
function property(ts, object, name) {
  object = unwrap(ts, object); ensure(ts.isObjectLiteralExpression(object), 'expected object literal');
  return one(object.properties.filter(p => p.name && text(p.name) === name), `own property ${name}`);
}
function objectKeys(ts, object) {
  object = unwrap(ts, object); ensure(ts.isObjectLiteralExpression(object), 'expected closed object literal');
  return object.properties.map(p => ts.isSpreadAssignment(p) ? '...' + text(p.expression) : text(p.name));
}
function numeric(node, expected) { return node && Number(node.getText().replace(/_/g, '')) === expected; }
const STATE_LENDING_ACQUISITIONS = new Set(['withPackState', 'packState']);
const ACQUISITIONS = new Set([...STATE_LENDING_ACQUISITIONS, 'currentState', 'snapshotOf', 'openStore', 'openHistoryStore', 'openCaseHistory', 'readCaseHistory', 'readState',
  'operationFacts', 'recordReadFacts', 'inspectOperationStatus', 'inspectOperationLocked', 'inspectWitnessedOperation', 'historyHashAt',
  'state', 'renewWitness', 'renewWitnessRead', 'checkWitnesses', 'witnessStatus', 'withExclusiveWriter', 'withCompleteValidation', 'withValidationBoundary', 'signHash']);
function noAcquisition(ts, node, tag, extra = [], allowedExact = []) {
  const denied = new Set([...ACQUISITIONS, ...extra]);
  guard(find(ts, node, n => ts.isAwaitExpression(n)).length === 0, tag, 'await in synchronous/pure boundary');
  // A renamed object binding acquires these capabilities before an aliased call can hide the API name.
  for (const binding of find(ts, node, n => ts.isBindingElement(n) && ts.isObjectBindingPattern(n.parent))) {
    const key = binding.propertyName ?? binding.name;
    const name = ts.isIdentifier(key) || ts.isStringLiteral(key) ? key.text : undefined;
    guard(!STATE_LENDING_ACQUISITIONS.has(name), tag, `state-lending binding ${text(binding)}`);
  }
  for (const access of find(ts, node, n => ts.isPropertyAccessExpression(n))) {
    guard(!denied.has(access.name.text) || allowedExact.includes(text(access)), tag, `acquisition capability ${text(access)}`);
  }
  for (const call of find(ts, node, n => ts.isCallExpression(n))) {
    const expression = unwrap(ts, call.expression), name = ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : undefined;
    guard(!denied.has(name) || allowedExact.includes(callee(ts, call)), tag, `acquisition/escape call ${callee(ts, call)}`);
    guard(expression.kind !== ts.SyntaxKind.ImportKeyword && !['eval', 'Function', 'require'].includes(name), tag, 'dynamic executable form');
    guard(!ts.isElementAccessExpression(expression), tag, 'computed callable needs a new closure review');
  }
}
function requireImport(ts, file, module, local, imported = local) {
  guard(importRows(ts, file).filter(row => !row.typeOnly && row.module === module && row.local === local && row.imported === imported).length === 1,
    'imports', `${file.fileName}:${local} from ${module}`);
}
function requiredExpressions(ts, node, calleeName, expressions, tag) {
  const got = calls(ts, node, calleeName).map(call => text(call.arguments[0]));
  for (const expression of expressions) guard(got.includes(expression), tag, `missing explicit guard ${expression}`);
}
function observeWork(ts, node, label, history) {
  const body = fnBody(ts, node), returned = one(body.statements.filter(ts.isReturnStatement), `${label} return`), call = unwrap(ts, returned.expression);
  guard(ts.isCallExpression(call) && callee(ts, call) === 'observeRelayHost' && call.arguments.length === 4, 'host-observation', `${label} observation`);
  guard(callArgs(call).slice(0, 3).join('|') === `"${label}"|intentId|${history}`, 'host-observation', `${label} identity`);
  const work = call.arguments[3]; guard(ts.isArrowFunction(work) && work.parameters.length === 0, 'host-observation', 'inline no-argument work'); return work;
}
function assertSemanticBindings(ts, texts) {
  const files = new Map([...texts].filter(([path]) => /\.(?:ts|mjs)$/.test(path)).map(([path, source]) => [path, parse(ts, path, source)]));
  const file = path => { const got = files.get(path); ensure(got, `missing semantic input ${path}`); return got; };
  const top = (path, name) => { const got = declarationsOf(ts, file(path)).get(name); ensure(got, `missing ${path}:${name}`); return got; };
  const proofs = [];
  // Package metadata is JSON, not executable TypeScript. Its export/seam
  // aliases still participate in the semantic binding, separately from ASTs.
  const corePackage = JSON.parse(texts.get('packages/core/package.json'));
  const gatewayPackage = JSON.parse(texts.get('packages/mcp-gateway/package.json'));
  guard(corePackage.exports['.'].default === './dist/index.js' && corePackage.exports['./platform'].default === './dist/platform.js' &&
    corePackage.exports['./adapter'].default === './dist/adapter.js', 'package-aliases', 'actual Core dist/adapter/platform exports');
  guard(corePackage.imports['#test-seams']['irontrellis-test'] === './test/support/seams-live.mjs' &&
    gatewayPackage.imports['#test-seams']['irontrellis-test'] === './test/support/seams-live.mjs', 'package-aliases', 'conditional live seam resolution');
  const exportBinding = (path, module, name, imported = name) => {
    const matches = file(path).statements.filter(n => ts.isExportDeclaration(n) && !n.isTypeOnly && n.moduleSpecifier?.text === module &&
      n.exportClause && ts.isNamedExports(n.exportClause) && n.exportClause.elements.some(e => !e.isTypeOnly && e.name.text === name && (e.propertyName ?? e.name).text === imported));
    guard(matches.length === 1, 'package-aliases', `${path}:${name} reexport`);
  };
  exportBinding(CORE + 'index.ts', './canonical.ts', 'captureValue');
  exportBinding(CORE + 'index.ts', './hash.ts', 'hashCanonical');
  exportBinding('packages/mcp-gateway/test/support/seams-live.mjs', '../../../core/test/support/seams-live.mjs', 'HISTORY_READS');
  const liveSeam = top('packages/core/test/support/seams-live.mjs', 'HISTORY_READS');
  guard(ts.isObjectLiteralExpression(liveSeam.initializer) && liveSeam.initializer.properties.length === 0, 'package-aliases', 'live HISTORY_READS initially empty own namespace');
  requireImport(ts, file(CORE + 'history-read-observation.ts'), './seam-read.ts', 'ownSeam');
  requireImport(ts, file(GW + 'history-read-observation.ts'), '#test-seams', 'HISTORY_READS');
  const purePath = CORE + 'record-read-facts.ts', pure = file(purePath);
  noAcquisition(ts, pure, 'core-pure', ['query', 'acquire', 'operationProjection']);
  for (const row of importRows(ts, pure).filter(row => !row.typeOnly)) guard(['node:util', './errors.ts', './input.ts', './packed-item-facts.ts', './state.ts'].includes(row.module), 'core-pure', 'unexpected runtime dependency');
  const hostProjector = top(purePath, 'projectRelayHostFacts'), capture = calls(ts, hostProjector, 'captureData');
  guard(capture.length === 1 && callArgs(capture[0])[0] === 'complete' && numeric(capture[0].arguments[1], 65536) &&
    numeric(capture[0].arguments[2], 4096) && numeric(capture[0].arguments[3], 16) && capture[0].arguments.length === 4,
  'whole-capture', 'one complete65536/4096/16 capture required');
  const returned = find(ts, hostProjector, n => ts.isReturnStatement(n));
  guard(returned.length === 1 && unwrap(ts, returned[0].expression) === capture[0], 'whole-capture', 'raw or alternate return escapes final capture');
  guard(calls(ts, hostProjector, 'projectRecordReadFacts').length === 0 && calls(ts, hostProjector, 'compact').length === 1 &&
    calls(ts, hostProjector, 'collectRecordReadFamily').length === 1, 'whole-capture', 'host must select compact directly without inner General/query capture');
  const complete = unwrap(ts, decl(ts, hostProjector, 'complete').initializer);
  guard(objectKeys(ts, complete).join('|') === 'storage|termsCommitment|recordRead', 'whole-capture', 'closed whole envelope');
  const recordRead = property(ts, complete, 'recordRead').initializer;
  guard(objectKeys(ts, recordRead).join('|') === 'scope|selector|operation' && text(unwrap(ts, property(ts, recordRead, 'scope').initializer)) === '"LOCKED_RELAY_CURRENT"', 'whole-capture', 'scope/selector/operation envelope');
  guard(objectKeys(ts, property(ts, recordRead, 'operation').initializer).join('|') === '...operation|storageGeneration|storageAdmissions', 'whole-capture', 'hardcoded compact operation and mandatory aliases');
  requiredExpressions(ts, hostProjector, 'requireCondition', [
    'binding.id!==undefined', 'operation.admission!==undefined&&operation.declaration!==undefined',
    'storage!==undefined&&operation.storageAdmissions!==undefined',
    'storage.historyId===operation.historyId&&storage.atVersionSet24&&storage.slot===binding.slot',
    'storage.record!==null&&storage.record.storageId===binding.id&&storage.record.slot===binding.slot&&storage.slotStorageId===binding.id',
  ], 'host-identities');
  const compact = top(purePath, 'compact');
  requiredExpressions(ts, compact, 'requireCondition', [
    'family.intentId===selector.operationId&&family.historyId===state.eventHistoryHashes[0]',
    'family.consumption===undefined||family.lapse===undefined',
    'admission!==undefined&&(consumption!==undefined||lapse!==undefined)',
    'echoed!==undefined&&echoed.finalPosition===selector.packedItem.finalPosition',
    '(echoed.permit===undefined)===(selector.packedItem.permit===undefined)',
  ], 'compact-identities');
  guard(calls(ts, compact, 'captureData').length === 0 && !text(compact).includes('asSharedOperationFacts'), 'compact-fields', 'no full General capture/cast');
  const family = top(purePath, 'collectRecordReadFamily');
  requiredExpressions(ts, family, 'requireCondition', ['historyId===undefined||historyId===actualHistoryId'], 'compact-identities');
  guard(calls(ts, family, 'contentHash').some(c => callArgs(c)[0] === 'state.eventHistoryHashes[0]'), 'compact-identities', 'mandatory actual history identity');
  const adapter = file(CORE + 'adapter.ts');
  for (const statement of adapter.statements) if (ts.isExportDeclaration(statement) && statement.moduleSpecifier?.text === './record-read-facts.ts') {
    guard(statement.isTypeOnly === true, 'public-boundary', 'projector/state capability exported at adapter surface');
  }
  guard(text(top(CORE + 'execution.ts', 'RelayDispatchFacts').type) === 'RelayHostFacts', 'public-boundary', 'complete normative Relay type alias');
  proofs.push('pure hardcoded common projector; exact final whole capture; identities/optionality and type-only adapter boundary');
  const inputPath = CORE + 'input.ts', inputCapture = top(inputPath, 'captureData');
  noAcquisition(ts, inputCapture, 'capture-leaf');
  requireImport(ts, file(inputPath), './canonical.ts', 'captureValue');
  for (const [path, names] of [[purePath, ['captureData', 'contentHash', 'identifier', 'record', 'requireCondition', 'time']],
    [CORE + 'execution.ts', ['captureData', 'record', 'identifier']], [CORE + 'relay-operator.ts', ['captureData', 'record', 'identifier']],
    [CORE + 'session-writes.ts', ['captureData', 'record', 'identifier']]]) for (const name of names) requireImport(ts, file(path), './input.ts', name);
  const canonicalCapture = calls(ts, inputCapture, 'captureValue');
  guard(canonicalCapture.length === 1 && callArgs(canonicalCapture[0]).join('|') === 'copied|{maxTotalBytes:maxBytes}' &&
    find(ts, inputCapture, n => ts.isReturnStatement(n) && unwrap(ts, n.expression) === canonicalCapture[0]).length === 1,
    'capture-leaf', 'actual byte-bounded canonical capture implementation, not a raw copy');
  guard(text(decl(ts, inputCapture, 'copied').initializer) === 'copy(input,0)', 'capture-leaf', 'own-data recursive copy precedes canonical capture');
  requiredExpressions(ts, inputCapture, 'requireCondition', ['++nodes<=maxNodes&&depth<=maxDepth',
    'typeofvalue==="object"&&!types.isProxy(value)&&!ancestors.has(value)'], 'capture-leaf');
  const copy = decl(ts, inputCapture, 'copy');
  guard(find(ts, copy, n => ts.isTryStatement(n) && n.finallyBlock && calls(ts, n.finallyBlock, 'ancestors.delete').some(c => callArgs(c)[0] === 'value')).length === 1,
    'capture-leaf', 'active-cycle stack must retire each occurrence so repeated DAG aliases remain valid and charged');
  guard(calls(ts, top(inputPath, 'record'), 'captureData').length === 1, 'capture-leaf', 'closed selectors use actual own-data capture');
  const errorClass = top(inputPath, 'IronTrellisError'), constructor = one(find(ts, errorClass, ts.isConstructorDeclaration), 'Core error constructor');
  guard(text(constructor.parameters[1].name) === 'mayHaveCommitted' && text(constructor.parameters[1].initializer) === 'false', 'capture-leaf', 'Core input errors retain false default');
  const ownerAppend = top(CORE + 'owner.ts', 'appendEvent');
  requireImport(ts, file(CORE + 'session-writes.ts'), './owner.ts', 'appendEvent');
  for (const path of [CORE + 'execution.ts', CORE + 'relay-operator.ts']) requireImport(ts, file(path), './owner.ts', 'currentState');
  const exclusive = one(calls(ts, ownerAppend, 'store.withExclusiveWriter'), 'conditional append writer section'), appendWork = exclusive.arguments[0];
  guard(ts.isArrowFunction(appendWork) && find(ts, appendWork, ts.isAwaitExpression).length === 0, 'append-owner', 'host precondition and append share synchronous writer section');
  const precondition = calls(ts, appendWork, 'lockedPrecondition'), append = calls(ts, appendWork, 'writer.appendAtExpectedHead');
  guard(precondition.length === 1 && append.length === 1 && precondition[0].pos < append[0].pos &&
    callArgs(append[0]).join('|') === 'signed|expectedHead', 'append-owner', 'real locked host precondition must run before conditional append');
  guard(calls(ts, appendWork, 'sameHead').some(c => callArgs(c).join('|') === 'store.state().head|expectedHead'), 'append-owner', 'locked current-head CAS before host');
  proofs.push('actual input/canonical capture alias and cycle/budget leaf; bounded owner writer/CAS/precondition ordering');

  const owner = top(CORE + 'relay-operator.ts', 'relayOperatorForStore'), record = method(ts, owner, 'record');
  const selected = calls(ts, record, 'recordReadSelectorFor'), queued = calls(ts, record, 'queue.then');
  guard(selected.length === 1 && queued.length === 1 && selected[0].pos < queued[0].pos, 'selector-owner', 'operator private selector before queue/SIGN');
  guard(callArgs(selected[0]).join('|') === 'common.intentId|selector', 'selector-owner', 'operator id/selector capture');
  guard(calls(ts, record, 'writes.compensation').some(c => callArgs(c).join('|') === 'normalized|wrappedHost|capturedSelector'), 'selector-owner', 'operator selector forwarded');
  const query = method(ts, owner, 'recordReadFacts');
  guard(calls(ts, query, 'captureRecordReadSelector').length === 1 && calls(ts, query, 'projectRecordReadFacts').length === 1 &&
    calls(ts, query, 'withValidationBoundary').some(c => callArgs(c)[1] === '"QUERY"'), 'outside-query', 'ordinary completed operator QUERY, not LOCKED authority');
  const wrapped = decl(ts, owner, 'wrappedHost'); noAcquisition(ts, wrapped, 'operator-callback');
  guard(calls(ts, wrapped, 'dispatchNotStarted').some(c => callArgs(c).join('|') === 'intentId|facts') && calls(ts, wrapped, 'captureData').length === 0,
    'operator-callback', 'callback gets existing complete capture');
  const writer = top(CORE + 'session-writes.ts', 'relayWrites'), start = decl(ts, writer, 'start');
  guard(calls(ts, start, 'recordReadSelectorFor').length === 1 && calls(ts, start, 'recordReadSelectorFor')[0].pos < calls(ts, start, 'work')[0]?.pos,
    'selector-owner', 'internal factory captures selector before work/SIGN');
  const work = decl(ts, writer, 'work'), lockedDecl = decl(ts, work, 'locked'), conditional = unwrap(ts, lockedDecl.initializer);
  guard(ts.isConditionalExpression(conditional) && ts.isArrowFunction(conditional.whenTrue), 'locked-producer', 'actual compensation locked callback');
  const locked = conditional.whenTrue;
  noAcquisition(ts, locked, 'locked-producer', [], ['store.state']);
  // The current owned-state read is allowed only at this one locked acquisition
  // point; noAcquisition otherwise forbids all state()/Core entry callbacks.
  const stateCalls = calls(ts, locked, 'store.state');
  guard(stateCalls.length === 1, 'locked-producer', 'one existing locked owned-state read');
  const projected = calls(ts, locked, 'projectRelayHostFacts'), delivered = calls(ts, locked, 'hostCheck');
  guard(projected.length === 1 && delivered.length === 1 && projected[0].pos < delivered[0].pos &&
    callArgs(projected[0]).join('|') === 'current|config.historyId|storage|selector' && callArgs(delivered[0]).join('|') === 'input.intentId|facts',
  'locked-producer', 'current final capture before actual host');
  guard(calls(ts, work, 'appendEvent').some(c => callArgs(c).join('|') === 'store|config|latest.state|event|head|false|locked'), 'locked-producer', 'locked guard passed to actual append');
  const shared = top(CORE + 'execution.ts', 'gatewaySharedCoreForStore'), relayHost = decl(ts, shared, 'relayHostCheck');
  noAcquisition(ts, relayHost, 'connector-callback');
  guard(calls(ts, relayHost, 'captureData').length === 0 && calls(ts, relayHost, 'relayDispatchNotStarted').some(c => callArgs(c).join('|') === 'intentId|facts'),
    'connector-callback', 'no replacement/double capture in connector callback');
  const queuedExpired = method(ts, shared, 'recordRelayExpired'), prepared = calls(ts, queuedExpired, 'recordReadSelectorFor');
  guard(prepared.length === 1 && calls(ts, queuedExpired, 'relay().compensation').some(c => callArgs(c)[2] === 'selected'), 'selector-owner', 'queued connector selection forwarded');
  const prepareQueue = decl(ts, shared, 'queuedRecording');
  guard(calls(ts, prepareQueue, 'prepare').length === 1 && calls(ts, prepareQueue, 'prepare')[0].pos < calls(ts, prepareQueue, 'enqueue')[0]?.pos,
    'selector-owner', 'capture occurs before enqueue');
  const step = decl(ts, shared, 'step');
  guard(calls(ts, step, 'recordReadSelectorFor').length === 1 && calls(ts, step, 'recordReadSelectorFor')[0].pos < calls(ts, step, 'chain.then')[0]?.pos,
    'selector-owner', 'run-step capture precedes step-chain/SIGN');
  const relayBodies = decl(ts, shared, 'relayBodies');
  guard(calls(ts, relayBodies, 'writes().compensation').some(c => callArgs(c)[2] === 'selector'), 'selector-owner', 'step selector forwarded');
  proofs.push('operator/queued/step immutable selector ownership and locked current final projector delivery');

  const outer = observeWork(ts, top(GW + 'operations-relay.ts', 'relayHostCheck'), 'relayHostCheck', 'context.historyFile');
  guard(ts.isCallExpression(outer.body) && callee(ts, outer.body) === 'relayDispatchNotStarted' && callArgs(outer.body).join('|') === 'context|intentId|facts',
    'host-outer', 'actual outer host delegates inner reader');
  const inner = observeWork(ts, top(OUTBOX_PATH, 'relayDispatchNotStarted'), 'relayDispatchNotStarted', 'host.historyFile');
  noAcquisition(ts, inner, 'host-inner', ['readRecord', 'acquire']);
  guard(calls(ts, inner, 'host.records.readRelayCurrent').length === 1 && callArgs(calls(ts, inner, 'host.records.readRelayCurrent')[0]).join('|') === 'intentId|facts',
    'host-inner', 'actual nested host uses current central reader');
  guard(inner.body.statements.length === 4 && text(inner.body.statements.at(-1)) === 'return!read.attemptPresent;', 'host-inner', 'request/attempt answer is not a false-zero bypass');
  requireImport(ts, file(OUTBOX_PATH), './history-read-observation.ts', 'observeRelayHost');
  requireImport(ts, file(GW + 'operations-relay.ts'), './outbox-relay.ts', 'relayDispatchNotStarted');
  requireImport(ts, file(GW + 'operations-relay.ts'), './history-read-observation.ts', 'observeRelayHost');
  const retainedPath = GW + 'retained-request.ts', live = top(retainedPath, 'openRetainedRequestReader');
  noAcquisition(ts, live, 'live-reader', ['acquire', 'beginRecordReadOperation']);
  const lookup = one(calls(ts, live, 'openRecordLookup'), 'live RecordLookup constructor'), options = unwrap(ts, lookup.arguments[0]);
  guard(!objectKeys(ts, options).some(k => ['state', 'freshAllowance', 'acquire', 'query', 'core'].includes(k) || k.startsWith('...')), 'live-options', 'live lookup must have no state/acquisition capability');
  const allowance = unwrap(ts, property(ts, options, 'allowance').initializer);
  guard(ts.isArrowFunction(allowance) && allowance.parameters.length === 0 && text(allowance.body) === 'admissions', 'live-allowance', 'only supplied scalar admissions callback is permitted');
  const liveObject = unwrap(ts, decl(ts, live, 'reader').initializer);
  guard(objectKeys(ts, liveObject).join('|') === 'prepare|readCurrent|readRelayCurrent|close', 'live-options', 'closed live reader capability set');
  const current = method(ts, live, 'readCurrent'), relayCurrent = method(ts, live, 'readRelayCurrent');
  noAcquisition(ts, current, 'live-view', ['acquire', 'prepare', 'requestFor', 'beginRecordReadOperation', 'recordReadBudget']);
  noAcquisition(ts, relayCurrent, 'relay-delegation', ['acquire', 'prepare', 'requestFor', 'beginRecordReadOperation', 'recordReadBudget']);
  guard(calls(ts, current, 'factsView').some(c => callArgs(c).join('|') === 'facts|selected|input.algorithm') && calls(ts, current, 'readRetainedEvidence').length === 1,
    'live-view', 'one supplied-facts HistoryView and shared retained family verifier');
  const evidenceCall = calls(ts, current, 'readRetainedEvidence')[0], viewCallback = evidenceCall.arguments[4];
  guard(ts.isArrowFunction(viewCallback) && find(ts, viewCallback, n => ts.isReturnStatement(n)).every(n => text(n.expression) === 'view') &&
    calls(ts, viewCallback, 'same').some(c => callArgs(c).join('|') === 'asked??null|selector.packedItem'), 'live-view', 'callback returns only same captured view after tuple guard');
  guard(calls(ts, relayCurrent, 'reader.readCurrent').some(c => callArgs(c).join('|') === 'selector|operation'), 'relay-delegation', 'complete envelope must reach shared current verifier');
  const relayCapture = calls(ts, relayCurrent, 'captureData');
  guard(relayCapture.length === 1 && callArgs(relayCapture[0])[0] === 'supplied' && numeric(relayCapture[0].arguments[1], 65536) &&
    numeric(relayCapture[0].arguments[2], 4096) && numeric(relayCapture[0].arguments[3], 16), 'relay-delegation', 'receiver checks whole final envelope, not an inner bypass');
  requiredExpressions(ts, relayCurrent, 'check', ['recordRead.scope==="LOCKED_RELAY_CURRENT"',
    'intentId===selector.operationId&&intentId===operation.intentId&&operation.historyId===input.historyId',
    'same(envelope.storage,operation.storageGeneration)', 'same(envelope.termsCommitment,terms??null)'], 'relay-identities');
  const budget = top(retainedPath, 'recordReadBudget'), use = method(ts, budget, 'use');
  requiredExpressions(ts, use, 'check', ['!used'], 'budget-use');
  guard(find(ts, use, n => ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && text(n.left) === 'used' && text(n.right) === 'true').length === 1, 'budget-use', 'successful budget consumption must set used=true');
  guard(find(ts, budget, n => ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && text(n.left) === 'used' && text(n.right) === 'false').length === 0,
    'budget-use', 'budget cannot reset used=false');
  const operation = top(retainedPath, 'beginRecordReadOperation'), discover = decl(ts, operation, 'discover');
  guard(calls(ts, discover, 'budget.use').length === 1 && calls(ts, discover, 'recordReadBudget').length === 0, 'budget-use', 'consume enclosing budget, never fresh budget');
  const read = method(ts, operation, 'read');
  guard(calls(ts, read, 'recordReadBudget').length === 0 && calls(ts, read, 'acquire').length >= 1, 'budget-use', 'outside owner retains immutable selection/budget, with explicit acquisition');
  proofs.push('actual nested host chain; callback-free live reader; supplied view/allowance provenance; one enclosing discovery budget');
  const offline = top(retainedPath, 'openCompletedHistoryRequestReader'), offlineRead = method(ts, offline, 'read');
  const offlineOptions = unwrap(ts, one(calls(ts, offline, 'openRecordLookup'), 'offline RecordLookup constructor').arguments[0]);
  guard(objectKeys(ts, offlineOptions).includes('state') && calls(ts, offlineRead, 'stateView').some(c => callArgs(c).join('|') === 'validatedState|binding.slot'),
    'offline-owner', 'only completed owner supplies full state');
  const clears = find(ts, offlineRead, n => ts.isTryStatement(n) && n.finallyBlock &&
    find(ts, n.finallyBlock, m => ts.isBinaryExpression(m) && text(m) === 'current=undefined').length === 1);
  guard(clears.length === 1 && calls(ts, offlineRead, 'requireStorageGeneration').length === 1, 'offline-clear', 'completed state capability must clear in finally');
  const metadata = top(GW + 'operations-relay.ts', 'relayQueue');
  guard(calls(ts, metadata, 'reader.withExclusiveWriter').length === 1 && calls(ts, metadata, 'records.read').some(c => callArgs(c).join('|') === 'operationId|completedState') &&
    calls(ts, metadata, 'openCompletedHistoryRequestReader').length === 1 && calls(ts, metadata, 'openRetainedRequestReader').length === 0,
    'offline-owner', 'metadata path uses completed owner, never a fake LOCKED facade');
  const gateway = top(GW + 'gateway.ts', 'recordedExecution'), execute = method(ts, gateway, 'execute'), recordBudget = decl(ts, execute, 'recordBudget');
  guard(calls(ts, recordBudget, 'recordReadBudget').length === 1, 'gateway-budget', 'one explicit enclosing budget');
  for (let parent = recordBudget.parent; parent && parent !== execute; parent = parent.parent) {
    guard(!ts.isForStatement(parent) && !ts.isForOfStatement(parent) && !ts.isWhileStatement(parent) && !ts.isDoStatement(parent), 'gateway-budget', 'budget allocated inside retry loop');
  }
  guard(calls(ts, execute, 'recordReadBudget').length === 1 && calls(ts, execute, 'beginRecordReadOperation').some(c => callArgs(c).at(-1) === 'recordBudget'),
    'gateway-budget', 'same budget enters retained operation');
  guard(calls(ts, execute, 'getReport').every(c => callArgs(c).at(-1) === 'recordBudget'), 'gateway-budget', 'report lookup must not reset budget');
  guard(calls(ts, execute, 'relay.begin').some(c => callArgs(c).at(-1) === 'retainedOperation') &&
    calls(ts, execute, 'relay.afterWait').some(c => callArgs(c).at(-1) === 'retainedOperation'), 'gateway-budget', 'begin/afterWait keep same selector owner');
  const binding = top(OUTBOX_PATH, 'createRelayBinding'), sweep = decl(ts, binding, 'sweep');
  guard(calls(ts, binding, 'writer.recordRelayExpired').some(c => callArgs(c).at(-1) === 'retained.selector') &&
    text(sweep).includes('ownOperation'), 'sweep-selector', 'EXPIRED carries exact retained selector and own operation context');
  const decide = top(GW + 'operations-relay.ts', 'relayOperatorDecision'), operate = top(GW + 'operations-relay.ts', 'executeRelayOperatorCommand');
  guard(calls(ts, decide, 'context.readRecord').length === 1 && calls(ts, operate, 'handle.record').some(c => callArgs(c).join('|') === 'input|decision.selector'),
    'operator-preflight', 'prepared selector reaches real operator command');
  const generic = decl(ts, shared, 'operationProjection');
  guard(calls(ts, generic, 'collectRecordReadFamily').length === 1 && calls(ts, generic, 'compact').length === 0 &&
    calls(ts, generic, 'captureData').some(c => numeric(c.arguments[1], 1048576)), 'general-parity', 'broader General projection retains own bound and semantics');
  proofs.push('completed metadata state owner; actual shared enclosing budget/call edges; ordinary General acquisition remains separate');
  return { proofs, qualifications: [
    'Finite selected AST/import/lexical closure plus exact bytes, not whole-program/type-flow reachability.',
    'QUERY/selector/head/discovery owner mapping is source-qualified only: existing Core telemetry does not provide an actual runtime join to H2 sequence.',
    'Supplied-scalar admissions callback is allowed by exact AST/provenance, never a blanket callback or Core reentry exemption.',
    'No protected-unknown attribution relaxation; observer and literal runtime must independently remain fail-closed.',
    'The named producer and actual nested Gateway-host reader slice is source-bound here, including capture leaf and lock/CAS/precondition order. Broader Core/write-policy paths outside those spans are not whole-program closure; no unbound Core acquisition is allowed inside the actual host slice.',
  ] };
}
function virtualNegatives(ts, texts) {
  const changes = [
    ['pure-side-effect-import', CORE + 'record-read-facts.ts', 'import { types } from "node:util";', 'import { types } from "node:util";\nimport "node:fs";', 'core-pure'],
    ['removed-final-capture', CORE + 'record-read-facts.ts', 'return captureData(complete, 65_536, 4096, 16) as RelayHostFacts;', 'return complete as RelayHostFacts;', 'whole-capture'],
    ['widened-final-budget', CORE + 'record-read-facts.ts', 'captureData(complete, 65_536, 4096, 16)', 'captureData(complete, 131_072, 4096, 16)', 'whole-capture'],
    ['projector-core-acquisition', CORE + 'record-read-facts.ts', 'const actualHistoryId = contentHash(state.eventHistoryHashes[0]);', 'currentState(store, config);\n  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);', 'core-pure'],
    ['caller-selector-not-captured', CORE + 'relay-operator.ts', 'const capturedSelector = recordReadSelectorFor(common.intentId, selector);', 'const capturedSelector = selector;', 'selector-owner'],
    ['live-state-capability', GW + 'retained-request.ts', 'slot: binding.slot, lease: false,\n    allowance: () => admissions', 'slot: binding.slot, lease: false, state: () => input.core.state(),\n    allowance: () => admissions', 'live-reader'],
    ['live-allowance-core-acquisition', GW + 'retained-request.ts', 'allowance: () => admissions });', 'allowance: () => input.core.operationFacts("virtual") });', 'live-reader'],
    ['reader-constant-false-absence', GW + 'retained-request.ts', 'return reader.readCurrent(selector, operation);', 'return { request: "CURRENT", attemptPresent: false, source: "LIVE" };', 'relay-delegation'],
    ['budget-not-consumed', GW + 'retained-request.ts', 'used = true;', '/* virtual omitted used=true */', 'budget-use'],
    ['fresh-budget-on-discovery', GW + 'retained-request.ts', 'budget.use();', 'recordReadBudget().use();', 'budget-use'],
    ['offline-state-not-retired', GW + 'retained-request.ts', 'finally { current = undefined; }', 'finally { /* virtual missing retirement */ }', 'offline-clear'],
    ['host-constant-no-start', OUTBOX_PATH, 'return !read.attemptPresent;', 'return true;', 'host-inner'],
    ['capture-leaf-raw-return', CORE + 'input.ts', 'return captureValue(copied, { maxTotalBytes: maxBytes });', 'return copied;', 'capture-leaf'],
    ['append-host-precondition-skipped', CORE + 'owner.ts', 'checked = lockedPrecondition?.();', 'checked = undefined;', 'append-owner'],
    ["pure-withPackState-direct", "packages/core/src/record-read-facts.ts", "  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "  core.withPackState((state) => state);\n  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "core-pure"],
    ["pure-withPackState-destructured-alias", "packages/core/src/record-read-facts.ts", "  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "  const { withPackState: lend } = core; lend((state) => state);\n  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "core-pure"],
    ["pure-packState-direct", "packages/core/src/record-read-facts.ts", "  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "  gateway.packState((state) => state);\n  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "core-pure"],
    ["pure-packState-destructured-alias", "packages/core/src/record-read-facts.ts", "  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "  const { packState: lend } = gateway; lend((state) => state);\n  const actualHistoryId = contentHash(state.eventHistoryHashes[0]);", "core-pure"],
    ["locked-withPackState-direct", "packages/mcp-gateway/src/outbox-relay.ts", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n    host.core.withPackState((state) => state);\n", "host-inner"],
    ["locked-withPackState-destructured-alias", "packages/mcp-gateway/src/outbox-relay.ts", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n    const { withPackState: lend } = host.core; lend((state) => state);\n", "host-inner"],
    ["locked-packState-direct", "packages/mcp-gateway/src/outbox-relay.ts", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n    host.gateway.packState((state) => state);\n", "host-inner"],
    ["locked-packState-destructured-alias", "packages/mcp-gateway/src/outbox-relay.ts", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n", "  return observeRelayHost(\"relayDispatchNotStarted\", intentId, host.historyFile, () => {\n    const { packState: lend } = host.gateway; lend((state) => state);\n", "host-inner"],
  ];
  return changes.map(([name, path, before, after, tag]) => {
    const original = texts.get(path); ensure(original && original.split(before).length === 2, `virtual negative anchor ${name}`);
    const changed = original.replace(before, after), virtual = new Map(texts); virtual.set(path, changed);
    let failure;
    try { assertSemanticBindings(ts, virtual); } catch (error) { failure = error; }
    ensure(failure instanceof Error && failure.message.includes(`semantic[${tag}]`), `virtual negative ${name} missed exact semantic guard ${tag}: ${failure?.message ?? 'accepted'}`);
    return { name, path, originalSha256: sha256(original), virtualSha256: sha256(changed), expectedGuard: tag, actualFailure: failure.message,
      semanticRejected: true, bytePinsAndFixedASTReferenceSkipped: true, syntaxOnlyVirtualText: true, productWrittenOrExecuted: false };
  });
}
function replaceOnce(textValue, before, after, label) {
  ensure(textValue.split(before).length === 2, `${label} must have one exact insertion anchor`); return textValue.replace(before, after);
}
/** Pure text transform, restricted to the independently preregistered benign raw-H contrast. */
export function rawReadMutantOf(sourceText) {
  ensure(typeof sourceText === 'string' && sha256(sourceText) === OUTBOX_BASELINE_SHA256, 'rawReadMutantOf requires exact d041 baseline outbox');
  let result = replaceOnce(sourceText, RAW_IMPORT_BEFORE, RAW_IMPORT_AFTER, 'raw native import');
  result = replaceOnce(result, RAW_THUNK_ANCHOR, RAW_THUNK_ANCHOR + RAW_STATEMENT, 'raw actual thunk');
  ensure(sha256(result) === RAW_MUTANT_SHA256 && Buffer.byteLength(result) === 17669, 'declared raw-H transform digest/bytes changed'); return result;
}
function normalizedRawVariant(ts, value) {
  ensure(sha256(value) === RAW_MUTANT_SHA256, 'unknown raw-read bytes');
  let baseline = replaceOnce(value, RAW_IMPORT_AFTER, RAW_IMPORT_BEFORE, 'raw import removal');
  baseline = replaceOnce(baseline, RAW_THUNK_ANCHOR + RAW_STATEMENT, RAW_THUNK_ANCHOR, 'raw thunk removal');
  ensure(sha256(baseline) === OUTBOX_BASELINE_SHA256 && rawReadMutantOf(baseline) === value, 'raw variant has unrelated changes');
  const rawFile = parse(ts, OUTBOX_PATH, value), fn = declarationsOf(ts, rawFile).get('relayDispatchNotStarted'), work = observeWork(ts, fn, 'relayDispatchNotStarted', 'host.historyFile');
  const first = work.body.statements[0];
  ensure(ts.isExpressionStatement(first) && ts.isCallExpression(first.expression) && callee(ts, first.expression) === 'readFileSync' &&
    callArgs(first.expression).join('|') === 'host.historyFile', 'raw read must be standalone discarded first target-H statement');
  requireImport(ts, rawFile, 'node:fs', 'readFileSync'); return baseline;
}
// Filled only after a coordinated source-oracle inventory pass. Until frozen,
// the candidate fails closed and exposes its exact inventory for review.
const AST_REFERENCE_SHA256 = '06cdf0ee21ab741f3bd239bfca95d2bc17cb8943a0c76dd09893e0a9e86fd65b';
/** Candidate source/semantic gate, not an accepted E05 rebind or a native-read/whole-program claim. */
export function assertCurrentReaderSource({ rootURL, variant = 'baseline' }) {
  ensure(rootURL instanceof URL && rootURL.protocol === 'file:' && rootURL.pathname.endsWith('/'), 'rootURL must name a local checkout directory');
  ensure(variant === 'baseline' || variant === 'raw-read', 'unknown declared source variant');
  const ts = compiler(rootURL), texts = new Map(), files = [];
  const verify = (pin, candidate = false) => {
    const bytes = readFileSync(new URL(pin.path, rootURL)), actualSha256 = sha256(bytes), actualGitBlob = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
    const raw = !candidate && variant === 'raw-read' && pin.path === OUTBOX_PATH;
    ensure(actualSha256 === (raw ? RAW_MUTANT_SHA256 : pin.sha256), `source digest changed: ${pin.path}`);
    if (!raw) ensure(bytes.length === pin.bytes && actualGitBlob === pin.gitBlob, `source bytes/blob changed: ${pin.path}`);
    let value = bytes.toString('utf8'); ensure(Buffer.from(value).equals(bytes), `source not exact UTF8: ${pin.path}`);
    if (raw) value = normalizedRawVariant(ts, value);
    if (!candidate) texts.set(pin.path, value);
    return { ...pin, actualSha256, actualGitBlob, actualBytes: bytes.length, variant: raw ? 'raw-read' : 'baseline', sourceVerified: true };
  };
  for (const pin of SOURCE_FILES) files.push(verify(pin));
  const candidateFiles = CANDIDATE_INPUTS.map(pin => verify(pin, true));
  const semantic = assertSemanticBindings(ts, texts), semanticNegatives = virtualNegatives(ts, texts);
  const records = SELECTIONS.map(selection => astRecord(ts, selection.path, texts.get(selection.path), selection));
  ensure(records.every(r => r.declarations.every(d => d.dynamicForms.length === 0)), 'selected dynamic executable form requires new review');
  const actualAST = sha256(JSON.stringify(records));
  if (actualAST !== AST_REFERENCE_SHA256) {
    const error = new Error(`E05 v2 candidate: fixed AST reference mismatch; actual=${actualAST}; expected=${AST_REFERENCE_SHA256}`);
    error.candidateInventory = { actualAST, records, semantic, semanticNegatives, files, candidateFiles }; throw error;
  }
  return { variant, sourcePin: SOURCE_TREE, sourceTree: SOURCE_TREE, sourcePinKind: 'private-text-tree', candidateOnly: true,
    bindingEdition: 'E05-v2-review-candidate-context01', productSourceBasisTree: PRODUCT_SOURCE_BASIS_TREE, files, candidateFiles,
    bindings: { interpretation: 'Exact fixed source+AST and explicit semantic/virtual-negative checks; finite lexical closure only, no fabricated runtime QUERY/selector/H2 join.',
      compilerVersion: ts.version, astReferenceSha256: AST_REFERENCE_SHA256, modules: records.map(r => ({ path: r.path, imports: r.imports })),
      semanticProofs: semantic.proofs, qualifications: semantic.qualifications,
      declaredRawRead: variant === 'raw-read' ? { module: OUTBOX_PATH, sourceSha256: RAW_MUTANT_SHA256,
        placement: 'first standalone discarded readFileSync(host.historyFile) inside actual nested observeRelayHost thunk', originalBaselineSha256: OUTBOX_BASELINE_SHA256 } : null },
    selectedDeclarations: records.map(r => ({ path: r.path, selection: r.selection, declarations: r.declarations })),
    semanticNegatives, sourceOraclePassed: true, acceptedE05Binding: false,
    ...(variant === 'raw-read' ? { expectedMutantSourceSha256: RAW_MUTANT_SHA256 } : {}) };
}

// Owned c13 source-preparation access only; not an accepted oracle or product export.
export { parse, noAcquisition, declarationsOf, observeWork, astRecord, assertSemanticBindings };

// Final44bad successor access only; historical function bodies/fingerprints remain byte-exact.
export { virtualNegatives, normalizedRawVariant };
