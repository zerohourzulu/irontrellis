// AT-081's concrete operator-generated code check, with a focused REL-090 fallback control.
// This reads the real producer; arbitrary forwarded Core codes are not a closed catalog.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { RELAY_CODES, classifyRelayWrite, relayCodeMessage } from '../dist/outbox-relay.js';
import { IronTrellisError } from '../dist/input.js';

const operatorSource = new URL('../../mcp-gateway/src/operations-relay.ts', import.meta.url);
const fallbackNextStep = 'Run irontrellis verify, then relay-queue --operation <id>, and decide again from what they show.';
const fallbackText = code => ({
  message: `The history refused this write (${code}). Nothing was written.`,
  nextStep: fallbackNextStep,
});

function generatedOperatorRefusals() {
  const source = ts.createSourceFile(operatorSource.pathname, readFileSync(operatorSource, 'utf8'),
    ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  assert.equal(source.parseDiagnostics.length, 0, 'the real operator source must parse');
  const producer = source.statements.find(node => ts.isFunctionDeclaration(node)
    && node.name?.text === 'runRelayOperatorCommand');
  assert.ok(producer?.body, 'the real operator command producer must exist');
  const sites = [];
  function visit(node) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'relayRefused') {
      const code = node.arguments[2];
      let literal, form;
      if (code !== undefined && ts.isStringLiteral(code)) {
        literal = code; form = 'direct';
      } else if (code !== undefined && ts.isBinaryExpression(code)
        && code.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
        && ts.isCallExpression(code.left) && ts.isIdentifier(code.left.expression)
        && code.left.expression.text === 'codeOf' && ts.isStringLiteral(code.right)) {
        literal = code.right; form = 'codeOf-nullish-fallback';
      } else {
        assert.fail(`review this operator refusal expression: ${code?.getText(source)}`);
      }
      sites.push({ code: literal.text, form,
        line: source.getLineAndCharacterOfPosition(literal.getStart(source)).line + 1 });
    }
    ts.forEachChild(node, visit);
  }
  visit(producer.body);
  assert.ok(sites.some(site => site.form === 'direct'), 'collect the producer initialization');
  assert.ok(sites.some(site => site.form === 'codeOf-nullish-fallback'), 'collect its uncoded-error fallback');
  return sites;
}

test('AT081 catalog: real operator-generated literal refusals have command entries', t => {
  const sites = generatedOperatorRefusals();
  t.diagnostic(JSON.stringify({ source: 'packages/mcp-gateway/src/operations-relay.ts', sites }));
  for (const code of new Set(sites.map(site => site.code))) {
    assert.ok(Object.hasOwn(RELAY_CODES.command, code), `${code}: missing command catalog entry`);
  }
});

test('AT081 catalog: generated command wording and other uses retain their prior behavior', () => {
  const code = 'OPERATION_UNAVAILABLE';
  assert.deepEqual(relayCodeMessage('command', code), fallbackText(code));
  assert.ok(Object.isFrozen(relayCodeMessage('command', code)));
  for (const use of ['queue', 'call', 'write']) {
    assert.equal(Object.hasOwn(RELAY_CODES[use], code), false, `${use}: no unrelated catalog entry`);
    assert.deepEqual(relayCodeMessage(use, code), fallbackText(code));
  }
  // Section 10 distinguishes a call's send refusal from an operator's write refusal.
  const call = relayCodeMessage('call', 'RELAY_STORAGE_MISMATCH');
  const command = relayCodeMessage('command', 'RELAY_STORAGE_MISMATCH');
  assert.match(call.message, /This run sent nothing\./);
  assert.match(command.message, /Nothing was written\./);
  assert.notEqual(call.nextStep, command.nextStep);
});

test('every next step that names relay-queue gives a command that can be run; the general fallback keeps its short form', () => {
  let named = 0;
  for (const [use, table] of Object.entries(RELAY_CODES)) for (const [code, { nextStep }] of Object.entries(table)) {
    if (!nextStep.includes('relay-queue') || nextStep === fallbackNextStep) continue;
    named += 1;
    for (const [at] of nextStep.matchAll(/(?:\S+ )?relay-queue(?: \S+){0,2}/g)) assert.match(at, /^irontrellis-mcp-ops relay-queue --config <gateway\.json>/, `${use}/${code}: ${nextStep}`);
  }
  assert.ok(named > 0);
  for (const use of ['queue', 'command', 'write']) assert.match(RELAY_CODES[use].RELAY_OPERATOR_SIGNER_REQUIRED.nextStep, /No irontrellis command does that: it is the library call setRelayPolicy/);
});

test('a step that is returned with a call asks the operator to look at the relay queue; it gives the agent no operator command', () => {
  for (const code of ['RELAY_STATE_CHANGED', 'COMMITTED_WITH_FINDING', 'WRITE_UNCONFIRMED', 'RELAY_NOT_ANCHORED'])
    assert.match(RELAY_CODES.call[code].nextStep, /ask the operator to check the relay queue for this operation/i, code);
  for (const [code, { nextStep }] of Object.entries(RELAY_CODES.call)) assert.doesNotMatch(nextStep, /irontrellis-mcp-ops relay-queue/, code);
  assert.match(RELAY_CODES.command.RELAY_STATE_CHANGED.nextStep, /^Run irontrellis-mcp-ops relay-queue --config <gateway\.json> --operation <id>/, "the operator's own answer keeps the command");
});

test('AT081 fallback: an unlisted Core refusal keeps its code and uncertainty stays unknown', () => {
  // This deliberate test-only code is not an actual writer-capacity/AT-102 caller scenario.
  const code = 'TEST_ONLY_UNLISTED_CORE_REFUSAL';
  for (const table of Object.values(RELAY_CODES)) assert.equal(Object.hasOwn(table, code), false);
  const refused = classifyRelayWrite(new IronTrellisError(code, false));
  assert.deepEqual(refused, { kind: 'REFUSED', code });
  for (const use of ['command', 'call']) assert.deepEqual(relayCodeMessage(use, refused.code), fallbackText(code));
  assert.deepEqual(classifyRelayWrite(new IronTrellisError(code, true)), { kind: 'UNKNOWN', eventId: null });
  // The explicit caller-defect exception in section 6.8 still uses INVALID_INPUT fallback.
  for (const reason of ['PRECONDITION_REQUIRED', 'COMMAND_ID_REQUIRED', 'RELAY_STORAGE_REQUIRED']) {
    const classified = classifyRelayWrite(new IronTrellisError('INVALID_INPUT', false, undefined, { reason }));
    assert.deepEqual(classified, { kind: 'REFUSED', code: 'INVALID_INPUT' });
    assert.deepEqual(relayCodeMessage('command', classified.code), fallbackText('INVALID_INPUT'));
  }
});
