// MR-414 (B2): the E05 owner-closure check's new edition (final44b-v2) for the state loan's renewal rule. On the current sources
// v2 passes and v1 refuses (the MR-413 site 7 retry is a second renewal in the loan, which v1 does not allow). Negative fixtures,
// each refused by v2 for its own reason: a renewal after lending, and the retry without the lent guard. The runtime reentry
// fixture (packclose-01, packclose-reentry-preload.cjs) stays as it is.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { evaluateCurrentOwnerClosure as v1 } from './support/logical-node-read-owner-closure-final44b-v1.mjs';
import { evaluateCurrentOwnerClosure as v2 } from './support/logical-node-read-owner-closure-final44b-v2.mjs';

const ROOT = new URL('../../../', import.meta.url);
const ts = createRequire(new URL('../package.json', import.meta.url))('typescript');
const data = JSON.parse(readFileSync(new URL('./support/logical-node-read-source-data-integ08.json', import.meta.url), 'utf8'));
const EXECUTION = 'packages/core/src/execution.ts';
const GATEWAY = 'packages/mcp-gateway/src/', RELAY = GATEWAY + 'operations-relay.ts';
const selections = data.currentSelections;
// v1 asks for exactly 38 rows: it knew the three command modules as one row, operations.ts.
const COMMANDS = ['relay', 'lease', 'pack'].map(name => GATEWAY + 'operations-' + name + '.ts'), isCommand = row => COMMANDS.includes(row.path);
const forV1 = { ...selections, proposedSelections: [...selections.proposedSelections.filter(row => !isCommand(row)), { path: GATEWAY + 'operations.ts', names: selections.proposedSelections.filter(isCommand).flatMap(row => row.names) }] };
const current = () => new Map(data.rawContext.map(({ path }) => [path, readFileSync(new URL(path, ROOT), 'utf8')]));
const withExecution = (edit) => { const texts = current(); const before = texts.get(EXECUTION), after = edit(before); assert.notEqual(after, before, 'the fixture edit applied'); texts.set(EXECUTION, after); return texts; };
const once = (source, from, to) => { assert.equal(source.split(from).length, 2, 'one anchor: ' + from); return source.replace(from, () => to); };
const refusal = (fn) => { try { fn(); } catch (error) { return error.message; } return undefined; };

test('E05 owner-closure v2 (MR-414): the current sources pass v2; v1 refuses them for the loan\'s second renewal', () => {
  const texts = current();
  assert.equal(refusal(() => v2(ts, texts, selections)), undefined, 'v2 passes the current sources');
  assert.match(refusal(() => v1(ts, texts, forV1)) ?? '', /loan lifetime\/reentry\/native-Promise refusal/, 'v1 refuses only the loan rule v2 amends');
});

test('E05 owner-closure v2 (MR-414) negative: a renewal after lending (inside the lent work) is refused for that reason', () => {
  const texts = withExecution(source => once(source, '                lent = true;\n', '                lent = true;\n                renewWitnessRead(store);\n'));
  assert.match(refusal(() => v2(ts, texts, selections)) ?? '', /loan renewal: no renewal after lending/);
});

test('E05 owner-closure v2 (MR-414) negative: the retry without the lent guard is refused for that reason', () => {
  const texts = withExecution(source => once(source, 'if (lent || retried || !(await renewOnceAfterEntryExpiry(', 'if (retried || !(await renewOnceAfterEntryExpiry('));
  assert.match(refusal(() => v2(ts, texts, selections)) ?? '', /loan renewal: only before the state is lent, once \(exact guard\)/);
});

const HOST_CHECK = '    () => relayDispatchNotStarted(context, intentId, facts));\n';
const withRelay = (edit) => { const texts = current(); texts.set(RELAY, edit(texts.get(RELAY))); return refusal(() => v2(ts, texts, selections)) ?? ''; };
test('E05 owner-closure v2 negative: relayHostCheck altered, or not in its file any more, is refused for that reason', () => {
  assert.match(withRelay(source => once(source, HOST_CHECK, '    () => true);\n')), /actual outer host delegates inner reader/);
  assert.match(withRelay(source => once(source, HOST_CHECK, '    () => relayDispatchNotStarted(context, intentId, { ...facts }));\n')), /actual outer host delegates inner reader/);
  assert.match(withRelay(source => once(source, 'function relayHostCheck(', 'function relayHostCheckElsewhere(')), /operations-relay\.ts.*relayHostCheck/);
});

// Every place in the Gateway's own source that names relayHostCheck, but for its declaration: the file and the top-level declaration around it.
const usesOfHostCheck = (texts) => [...texts].flatMap(([path, source]) => {
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS), found = [];
  for (const statement of file.statements) (function visit(node) {
    if (ts.isIdentifier(node) && node.text === 'relayHostCheck' && !(ts.isFunctionDeclaration(node.parent) && node.parent.name === node))
      found.push([path, statement.name?.text ?? ts.SyntaxKind[statement.kind], ts.isCallExpression(node.parent) && node.parent.expression === node ? 'call' : 'other']);
    ts.forEachChild(node, visit);
  })(statement);
  return found;
});
test('relayHostCheck has one caller, the operator command; a call or an export elsewhere is found', () => {
  const texts = new Map(readdirSync(new URL(GATEWAY, ROOT)).filter(name => name.endsWith('.ts')).sort().map(name => [GATEWAY + name, readFileSync(new URL(GATEWAY + name, ROOT), 'utf8')]));
  const only = [RELAY, 'runRelayOperatorCommand', 'call'];
  assert.deepEqual(usesOfHostCheck(texts), [only]);
  const other = GATEWAY + 'operations.ts', add = (path, more) => usesOfHostCheck(new Map(texts).set(path, texts.get(path) + more));
  assert.deepEqual(add(other, '\nfunction another(c, i, f) { return relayHostCheck(c, i, f); }\n'), [only, [other, 'another', 'call']]);
  assert.deepEqual(add(RELAY, '\nexport { relayHostCheck };\n'), [only, [RELAY, 'ExportDeclaration', 'other']]);
});
