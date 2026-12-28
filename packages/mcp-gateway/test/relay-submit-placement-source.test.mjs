// AT027(d) bounded AST source oracle. No product module is imported/executed.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';

const HISTORICAL = {"head": "9c0058223ccba620583eb6babdbbe21a5155aac3", "tree": "fa018e84ae93f2ee9cd6d4f2fb781d09c5d69cb1", "fullSourceSha256": "40fc2852d08062572a28c0fc5664e57c759f11a12293a10a85181655e66fb1c1", "submitSha256": "1cad301a0319ab9e0208082e97fbfafe4f3e2faa5c66f97a81df86768c6d0cb7", "submit": "submit(submission, facts) { return withFacts(facts, () => {\n          const i = admittedSubmissionIdentity(submission).identity as unknown as Json, p = paths(op.operationId);\n          if (barrier !== undefined) {\n            try {\n              check(absent(), \"DISPATCH_STARTED\");\n              check(dispatchContext !== undefined && selected !== undefined, \"DELAYED\");\n              const current = progress(op.operationId, barrier.requestedPositions()), context = dispatchContext;\n              assertDispatchState(context);\n              barrier.horizon(context, current, rt.local.now());\n              // Exact report selected by the wait is re-read under invoke's writer lock.\n              check(barrier.eligible(context, current, selected.evidence.reportDigest) !== undefined, \"DELAYED\");\n              // FABLE-RELAY-01, V1: the row is PENDING, in time, for this target; the admission is still at its anchored head\n              // (same event, same record hash); the report's head is at or after the admission and is a head this log has.\n              relayGlue?.check(context, selected, relayLogOfFacts(facts));\n              assertCurrent();\n              appendBarrier(storage, context, selected.evidence, barrier.profile);\n            } catch (error) { blockedReason = closedReason(error); return Promise.resolve(unknownOutcome(i as never)); }\n          } else assertCurrent();\n          // A recovery can occur while waiting. Re-check generation and its boundary\n          // under the same writer lock immediately before creating the attempt.\n          try {\n            const selectedGeneration = generation(op.operationId), admission = current(op.operationId).admission;\n            check(admission !== undefined && !predatesStorageRecovery(selectedGeneration, admission.admissionHead.position), \"STORAGE_UNAVAILABLE\");\n          } catch { blockedReason = \"STORAGE_UNAVAILABLE\"; return Promise.resolve(unknownOutcome(i as never)); }\n          // invoke calls submit while holding the history writer lock. STOPPING\n          // creation must use that same lock; presence alone blocks dispatch.\n          try { assertNotStopped(stoppingPath(storage, op.operationId)); } catch (error) { blockedReason = closedReason(error); return Promise.resolve(unknownOutcome(i as never)); }\n          let permit: RecoveryPermit | undefined;\n          if (permitResume) {\n            try { permit = checkedPermit(); }\n            catch { blockedReason = \"RECOVERY_PERMIT_INVALID\"; return Promise.resolve(unknownOutcome(i as never)); }\n          }\n          // FABLE-RELAY-01 (rc3-integ-01): the ANCHORED row was appended before this V1 (in the barrier hook, no lock held); the\n          // facts V1 captured with the admission must show it for this very report, or nothing starts (row, then attempt,\n          // then send; a resume after a crash between the row and the attempt confirms the same row here).\n          if (barrier !== undefined && relayGlue !== undefined) {\n            try { relayGlue.confirm(dispatchContext!, selected!, relayLogOfFacts(facts)); } catch (error) { blockedReason = closedReason(error); return Promise.resolve(unknownOutcome(i as never)); }\n          }\n          try { durableCreate(p.attempt, { version: \"irontrellis-mcp-attempt/1\", identity: i, terms: op.terms }); } catch { blockedReason = \"STORAGE_UNAVAILABLE\"; return Promise.resolve(unknownOutcome(i as never)); }\n          if (permit !== undefined) {\n            try { consumeRecoveryPermit(storage, permit); }\n            catch { blockedReason = \"RECOVERY_PERMIT_INVALID\"; return Promise.resolve(unknownOutcome(i as never)); }\n          }\n          // All current-authority/report checks precede the durable start.\n          // A later revocation cannot recall an already-started dispatch, and\n          // any interruption here leaves the attempt as restart evidence.\n          if (barrier !== undefined) check(barrier.eligible(dispatchContext!, progress(op.operationId, barrier.requestedPositions()), selected!.evidence.reportDigest) !== undefined, \"DELAYED\");\n          assertCurrent();\n          markDispatchStart();\n          forwardedThisRun = true;\n          return upstream!.call(op.approval, op.args).then((result) => {\n            const attempt = readPrivate(p.attempt);\n            const retained: Retained = { version: \"irontrellis-mcp-response/1\", attemptDigest: hash(attempt), identity: i, result };\n            durableCreate(p.report, retained);\n            report = retained;\n            return reportedOutcome(retained, i, \"SUBMITTED\");\n          }).catch(() => unknownOutcome(i as never));\n        }); }"};
const hash = source => createHash('sha256').update(source).digest('hex');
const compact = node => node.getText().replace(/\s+/g, '');
const walk = (node, visit) => { visit(node); ts.forEachChild(node, child => walk(child, visit)); };
const callName = node => ts.isIdentifier(node.expression) ? node.expression.text : node.expression.getText();
const isCall = (node, name) => ts.isCallExpression(node) && callName(node) === name;
const parentStatement = (node, block) => { while (node.parent !== block && node.parent !== undefined) node = node.parent; return node; };
const source = readFileSync(new URL('../src/gateway.ts', import.meta.url), 'utf8');

function parseSubmit(text) {
  const file = ts.createSourceFile('gateway.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  assert.equal(file.parseDiagnostics.length, 0, 'input must parse as TypeScript');
  const candidates = [];
  walk(file, node => {
    if (!ts.isMethodDeclaration(node) || node.name.getText() !== 'submit') return;
    let parent = node.parent;
    while (parent !== undefined && !(ts.isFunctionDeclaration(parent) && parent.name?.text === 'recordedExecution')) parent = parent.parent;
    if (parent !== undefined) candidates.push(node);
  });
  assert.equal(candidates.length, 1, 'exactly one recordedExecution adapter submit must exist');
  const method = candidates[0], returned = method.body.statements[0];
  assert.equal(method.body.statements.length, 1, 'submit has only the withFacts return wrapper');
  assert.ok(ts.isReturnStatement(returned) && isCall(returned.expression, 'withFacts'));
  const callback = returned.expression.arguments[1];
  assert.ok(ts.isArrowFunction(callback) && ts.isBlock(callback.body));
  return { file, method, body: callback.body };
}

function checkPlacement(text) {
  const parsed = parseSubmit(text), { file, method, body } = parsed, statements = [...body.statements];
  const location = node => ({ start: node.getStart(file), end: node.end, line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1 });
  const calls = []; walk(body, node => { if (ts.isCallExpression(node)) calls.push(node); });
  const guardCalls = calls.filter(node => isCall(node, 'confirmRelay') || (ts.isPropertyAccessExpression(node.expression)
    && ts.isIdentifier(node.expression.expression) && node.expression.expression.text === 'relayGlue' && ['check', 'confirm'].includes(node.expression.name.text)));
  const confirms = calls.filter(node => isCall(node, 'confirmRelay')), folders = calls.filter(node => isCall(node, 'confirmRelayFolder'));
  const attemptReferences = []; walk(body, node => { if (ts.isPropertyAccessExpression(node) && node.name.text === 'attempt') attemptReferences.push(node); });
  const attempts = calls.filter(node => isCall(node, 'durableCreate') && compact(node.arguments[0]) === 'p.attempt');
  const identities = statements.filter(node => ts.isVariableStatement(node) && compact(node) === 'consti=admittedSubmissionIdentity(submission).identityasunknownasJson,p=paths(op.operationId);');
  const barriers = statements.filter(node => ts.isIfStatement(node) && compact(node.expression) === 'barrier!==undefined' && ts.isBlock(node.thenStatement) && node.elseStatement !== undefined);
  const receipt = { inputSha256: hash(text), submit: location(method), guardCalls: guardCalls.map(node => ({ callee: callName(node), ...location(node) })),
    confirmCalls: confirms.map(location), folderCalls: folders.map(location), identityStatements: identities.map(location), barrierBranches: barriers.map(location),
    attemptCreates: attempts.map(location), attemptReferences: attemptReferences.map(location), statementKinds: statements.map((node, index) => ({ index, kind: ts.SyntaxKind[node.kind], ...location(node) })) };
  receipt.scope = 'Concrete direct-attempt placement and existence only; not the only-added-statements/comparator obligation.';
  const require = (ok, code, message) => { if (!ok) { const error = new Error(message); error.code = code; error.receipt = receipt; throw error; } };
  require(guardCalls.length === 1, 'RELAY_GUARD_COUNT', 'exactly one relay confirm operation is required (including historical check/confirm names)');
  require(confirms.length === 1, 'CONFIRM_PRESENT', 'one explicit confirmRelay call must exist');
  require(folders.length === 1, 'FOLDER_PRESENT', 'one explicit confirmRelayFolder call must exist');
  require(identities.length === 1, 'IDENTITY_PRESENT', 'submission identity and paths boundary must explicitly exist');
  require(barriers.length === 1, 'BARRIER_PRESENT', 'anchored and else branches must explicitly exist');
  require(attempts.length === 1, 'ATTEMPT_PRESENT', 'this concrete submit has exactly one direct durable attempt creation');
  const identityIndex = statements.indexOf(identities[0]), confirmTry = statements[identityIndex + 1], barrier = barriers[0];
  receipt.beforeIdentity = statements.slice(0, identityIndex).map(node => ({ text: node.getText(file), ...location(node) }));
  require(ts.isTryStatement(confirmTry) && parentStatement(confirms[0], body) === confirmTry, 'FIRST_AFTER_IDENTITY', 'unconditional confirm try is first after identity/paths');
  require(statements[identityIndex + 2] === barrier, 'BEFORE_BARRIER', 'the confirm/folder block immediately precedes the barrier branch');
  const checks = [...confirmTry.tryBlock.statements];
  require(checks.length === 3 && ts.isVariableStatement(checks[0]) && compact(checks[0]) === 'constrefusal=confirmRelay(facts,relay!==undefined);', 'CONFIRM_FIRST', 'pure confirm is the first instruction of the unconditional try');
  require(ts.isIfStatement(checks[1]) && /* f22 step 6: the relay check's code is passed on through computedCode() (GatewayError's code is typed) */ compact(checks[1]) === 'if(refusal!==undefined)thrownewGatewayError(computedCode(refusal));', 'REFUSAL_STOPS', 'a refused confirm exits through the refusal catch');
  require(ts.isIfStatement(checks[2]) && compact(checks[2].expression) === 'facts.relay!==undefined' && checks[2].elseStatement === undefined
    && ts.isExpressionStatement(checks[2].thenStatement) && checks[2].thenStatement.expression === folders[0], 'CHAIN_ONLY_FOLDER', 'folder check immediately follows the refusal test, only when facts holds a chain');
  require(confirmTry.finallyBlock === undefined && confirmTry.catchClause !== undefined && ts.isReturnStatement(confirmTry.catchClause.block.statements.at(-1)), 'CATCH_RETURNS', 'confirm/folder failure cannot fall through to an attempt');
  const attempt = attempts[0], attemptStatement = parentStatement(attempt, body), barrierIndex = statements.indexOf(barrier), attemptIndex = statements.indexOf(attemptStatement);
  require(attemptIndex > barrierIndex && ts.isTryStatement(attemptStatement), 'ATTEMPT_DOMINATED', 'the shared direct attempt is after both barrier branches and the unconditional guards');
  require(attemptReferences.every(node => ts.isCallExpression(node.parent) && node.parent.arguments[0] === node && ['durableCreate', 'readPrivate'].includes(callName(node.parent))), 'ATTEMPT_USAGE', 'all concrete p.attempt uses are enumerated create/read calls');
  receipt.positions = { identityStatement: identityIndex, confirmTry: identityIndex + 1, barrier: barrierIndex, attemptTry: attemptIndex };
  receipt.paths = [{ barrier: 'present', confirm: true, folder: 'iff facts.relay exists', attempt: location(attempt) }, { barrier: 'absent/else', confirm: true, folder: 'iff facts.relay exists', attempt: location(attempt) }];
  return { receipt, parsed, confirmTry, barrier, attempt };
}

function retain(name, text, receipt) {
  const out = process.env.AT027_SOURCE_EVIDENCE;
  if (out !== undefined) { mkdirSync(out, { recursive: true }); writeFileSync(join(out, name + '.ts'), text); writeFileSync(join(out, name + '.json'), JSON.stringify(receipt, null, 2) + '\n'); }
}
function rejected(t, name, text, code) {
  let observed;
  try { checkPlacement(text); } catch (error) { observed = error; }
  assert.ok(observed, 'placement mutant/historical input must be rejected'); assert.equal(observed.code, code, observed.message);
  const result = { expected: code, actual: observed.code, message: observed.message, ...observed.receipt }; retain(name, text, result); t.diagnostic(JSON.stringify(result));
}

test('AT027(d) source: actual submit explicitly guards both direct attempt paths before barrier branching', t => {
  const { receipt } = checkPlacement(source); retain('actual-current', source, receipt); t.diagnostic(JSON.stringify(receipt));
});

test('AT027(d) contrast: exact edition12 submit has two relay guard operations and is rejected', t => {
  const supplied = process.env.AT027_EDITION12_SOURCE;
  const text = supplied === undefined ? `function recordedExecution(){ const adapter = { ${HISTORICAL.submit} }; }` : readFileSync(supplied, 'utf8');
  if (supplied !== undefined) assert.equal(hash(text), HISTORICAL.fullSourceSha256);
  assert.equal(hash(parseSubmit(text).method.getText()), HISTORICAL.submitSha256);
  rejected(t, 'exact-edition12', text, 'RELAY_GUARD_COUNT');
});

test('AT027(d) contrast: r3 design placement adapted to current source leaves else bypass and is rejected', t => {
  const { parsed: { file }, confirmTry, barrier } = checkPlacement(source);
  const appends = []; walk(barrier, node => { if (isCall(node, 'appendBarrier')) appends.push(node); }); assert.equal(appends.length, 1);
  const insertion = appends[0].parent.getStart(file), begin = confirmTry.getStart(file), end = confirmTry.end;
  const text = source.slice(0, begin) + source.slice(end, insertion) + confirmTry.getText(file) + '\n' + source.slice(insertion);
  rejected(t, 'adapted-r3-placement', text, 'FIRST_AFTER_IDENTITY');
});

test('AT027(d) oracle sensitivity: missing confirm token is rejected explicitly', t => {
  const { parsed: { file }, confirmTry } = checkPlacement(source), call = confirmTry.tryBlock.statements[0].declarationList.declarations[0].initializer;
  rejected(t, 'missing-confirm', source.slice(0, call.getStart(file)) + 'undefined' + source.slice(call.end), 'RELAY_GUARD_COUNT');
});

test('AT027(d) oracle sensitivity: missing folder token is rejected explicitly', t => {
  const { parsed: { file }, confirmTry } = checkPlacement(source), statement = confirmTry.tryBlock.statements[2];
  rejected(t, 'missing-folder', source.slice(0, statement.getStart(file)) + source.slice(statement.end), 'FOLDER_PRESENT');
});

test('AT027(d) oracle sensitivity: missing anchored/else branch token is rejected explicitly', t => {
  const { parsed: { file }, barrier } = checkPlacement(source);
  rejected(t, 'missing-barrier', source.slice(0, barrier.getStart(file)) + source.slice(barrier.end), 'BARRIER_PRESENT');
});

// Accepted ledger07 E12 is a closed list, never a generic metadata exception.
const E12_BASE = {"head": "ffa247d0da82e567cb611d827a356be9b9b99bf6", "tree": "a525c4ff1cce7bf25e0226de739b6d90c57520ba", "submitSha256": "1e6404bf8386a3d43d5b2960a4a07bdf057ef2f35b8b5cde76c3983c5da01a34", "submit": "submit(submission, facts) { return withFacts(facts, () => {\n          const i = admittedSubmissionIdentity(submission).identity as unknown as Json, p = paths(op.operationId);\n          if (barrier !== undefined) {\n            try {\n              check(absent(), \"DISPATCH_STARTED\");\n              check(dispatchContext !== undefined && selected !== undefined, \"DELAYED\");\n              const current = progress(op.operationId, barrier.requestedPositions()), context = dispatchContext;\n              assertDispatchState(context);\n              barrier.horizon(context, current, rt.local.now());\n              // Exact report selected by the wait is re-read under invoke's writer lock.\n              check(barrier.eligible(context, current, selected.evidence.reportDigest) !== undefined, \"DELAYED\");\n              assertCurrent();\n              appendBarrier(storage, context, selected.evidence, barrier.profile);\n            } catch (error) { blockedReason = closedReason(error); return Promise.resolve(unknownOutcome(i as never)); }\n          } else assertCurrent();\n          // A recovery can occur while waiting. Re-check generation and its boundary\n          // under the same writer lock immediately before creating the attempt.\n          try {\n            const selectedGeneration = generation(op.operationId), admission = current(op.operationId).admission;\n            check(admission !== undefined && !predatesStorageRecovery(selectedGeneration, admission.admissionHead.position), \"STORAGE_UNAVAILABLE\");\n          } catch { blockedReason = \"STORAGE_UNAVAILABLE\"; return Promise.resolve(unknownOutcome(i as never)); }\n          // invoke calls submit while holding the history writer lock. STOPPING\n          // creation must use that same lock; presence alone blocks dispatch.\n          try { assertNotStopped(stoppingPath(storage, op.operationId)); } catch (error) { blockedReason = closedReason(error); return Promise.resolve(unknownOutcome(i as never)); }\n          let permit: RecoveryPermit | undefined;\n          if (permitResume) {\n            try { permit = checkedPermit(); }\n            catch { blockedReason = \"RECOVERY_PERMIT_INVALID\"; return Promise.resolve(unknownOutcome(i as never)); }\n          }\n          try { durableCreate(p.attempt, { version: \"irontrellis-mcp-attempt/1\", identity: i, terms: op.terms }); } catch { blockedReason = \"STORAGE_UNAVAILABLE\"; return Promise.resolve(unknownOutcome(i as never)); }\n          if (permit !== undefined) {\n            try { consumeRecoveryPermit(storage, permit); }\n            catch { blockedReason = \"RECOVERY_PERMIT_INVALID\"; return Promise.resolve(unknownOutcome(i as never)); }\n          }\n          // All current-authority/report checks precede the durable start.\n          // A later revocation cannot recall an already-started dispatch, and\n          // any interruption here leaves the attempt as restart evidence.\n          if (barrier !== undefined) check(barrier.eligible(dispatchContext!, progress(op.operationId, barrier.requestedPositions()), selected!.evidence.reportDigest) !== undefined, \"DELAYED\");\n          assertCurrent();\n          markDispatchStart();\n          forwardedThisRun = true;\n          return upstream!.call(op.approval, op.args).then((result) => {\n            const attempt = readPrivate(p.attempt);\n            const retained: Retained = { version: \"irontrellis-mcp-response/1\", attemptDigest: hash(attempt), identity: i, result };\n            durableCreate(p.report, retained);\n            report = retained;\n            return reportedOutcome(retained, i, \"SUBMITTED\");\n          }).catch(() => unknownOutcome(i as never));\n        }); }", "flagRead": "if (!submitEntered && relay !== undefined && relayStop?.relayWrite !== undefined) return {\n          ...noDispatch(relayStop.reason), relayWrite: relayStop.relayWrite, ...relay.describe(relayStop.reason),\n        };"};
const tokens = text => {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, text), result = [];
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) result.push([token, scanner.getTokenText()]);
  return result;
};
function checkClosedE12(text) {
  const placement = checkPlacement(text), { parsed: { file, method, body }, confirmTry, attempt } = placement;
  const fail = (ok, code) => { if (!ok) { const error = new Error(code); error.code = code; throw error; } };
  const before = [...body.statements].slice(0, placement.receipt.positions.identityStatement);
  fail(before.length === 1 && before[0].getText(file) === 'submitEntered = true;', 'CLOSED_STATEMENT_LIST');
  const refs = []; walk(file, node => { if (ts.isIdentifier(node) && node.text === 'submitEntered') refs.push(node); });
  fail(refs.length === 3, 'FLAG_CURRENT_USES');
  const declaration = refs.find(node => ts.isVariableDeclaration(node.parent) && node.parent.name === node);
  fail(declaration !== undefined && declaration.parent.initializer?.kind === ts.SyntaxKind.FalseKeyword, 'FLAG_CURRENT_USES');
  const read = refs.find(node => ts.isPrefixUnaryExpression(node.parent) && node.parent.operator === ts.SyntaxKind.ExclamationToken);
  fail(read !== undefined, 'FLAG_CURRENT_USES');
  let readIf = read.parent; while (readIf !== undefined && !ts.isIfStatement(readIf)) readIf = readIf.parent;
  fail(readIf !== undefined && JSON.stringify(tokens(readIf.getText(file))) === JSON.stringify(tokens(E12_BASE.flagRead)), 'FLAG_CURRENT_USES');
  const forgets = []; walk(file, node => { if (isCall(node, 'relay?.live.forget')) forgets.push(node); });
  fail(forgets.length === 1 && forgets[0].parent.getText(file) === 'relay?.live.forget(op.operationId);', 'FORGET_CURRENT_USE');
  // B3's separately reviewed packed-aware guard threads exactly the existing
  // present capability to appendBarrier. Preserve the historical comparator;
  // remove only that fifth argument from its comparison projection.
  const packedAppends = []; walk(body, node => { if (isCall(node, 'appendBarrier')) packedAppends.push(node); });
  fail(packedAppends.length === 1 && compact(packedAppends[0]) ===
    'appendBarrier(storage,context,selected.evidence,barrier.profile,present)', 'B3_PRESENT_ARGUMENT');
  const presentBindings = []; walk(file, node => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === 'present') presentBindings.push(node);
  });
  fail(presentBindings.length === 1 && compact(presentBindings[0].initializer) ===
    '(operationId:string):boolean=>records.attemptPresent(operationId)', 'B3_PRESENT_BINDING');
  // Two refusals name the stage they were met in, for the operator's log only. Each name is bound to its own call: the catch of the
  // anchored branch and the catch of the stop check. The name is compared as the value of a string literal, never as text with the
  // white space taken out. Any other name, or a third call with a name, is refused.
  const staged = []; walk(body, node => { if (isCall(node, 'closedReason') && node.arguments.length !== 1) staged.push(node); });
  const catches = [['submit', placement.barrier.thenStatement.statements[0]],
    ['submit-stop', body.statements.find(node => ts.isTryStatement(node) && compact(node.tryBlock) === '{assertNotStopped(stoppingPath(storage,op.operationId));}')]];
  fail(staged.length === 2 && catches.every(([stage, owner], index) => staged[index].arguments.length === 2
    && ts.isStringLiteral(staged[index].arguments[1]) && staged[index].arguments[1].text === stage && owner !== undefined && ts.isTryStatement(owner)
    && owner.catchClause !== undefined && owner.finallyBlock === undefined && compact(owner.catchClause) ===
      `catch(error){blockedReason=closedReason(error,"${stage}");returnPromise.resolve(unknownOutcome(iasnever));}`
    && staged[index].getStart(file) > owner.catchClause.getStart(file) && staged[index].end < owner.catchClause.end), 'STAGE_NAMES');
  const attemptTry = parentStatement(attempt, body), forget = forgets[0].parent;
  fail(attemptTry.tryBlock.statements.length === 2 && attemptTry.tryBlock.statements[1] === forget
    && attemptTry.tryBlock.statements[0] === attempt.parent, 'FORGET_LOCATION');
  const start = method.getStart(file), appendArgs = packedAppends[0].arguments;
  const removals = [...[before[0], confirmTry, forget].map(node => [node.getStart(file) - start, node.end - start]),
    [appendArgs[3].end - start, appendArgs[4].end - start],
    ...staged.map(node => [node.arguments[0].end - start, node.arguments[1].end - start])].sort((a, b) => b[0] - a[0]);
  let stripped = method.getText(file);
  for (const [begin, end] of removals) stripped = stripped.slice(0, begin) + stripped.slice(end);
  fail(JSON.stringify(tokens(stripped)) === JSON.stringify(tokens(E12_BASE.submit)), 'ONLY_CLOSED_ADDITIONS');
  const host = ts.createSourceFile('outbox-relay.ts', readFileSync(new URL('../src/outbox-relay.ts', import.meta.url), 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const helpers = []; walk(host, node => { if (ts.isMethodDeclaration(node) && node.name.getText(host) === 'forget') helpers.push(node); });
  fail(helpers.length === 1 && compact(helpers[0]) === 'forget(intentId:string){entries.delete(intentId);}', 'FORGET_DELETE_ONLY');
  return { scope: 'E12 historical comparator plus proposed exact B3 present-argument union; final-source review required, no blanket metadata waiver.', comparator: E12_BASE.head,
    comparatorTree: E12_BASE.tree, comparatorSubmitSha256: E12_BASE.submitSha256, actualInputSha256: hash(text),
    flagReferences: refs.map(node => ({ line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1, text: node.parent.getText(file) })),
    forget: { line: file.getLineAndCharacterOfPosition(forget.getStart(file)).line + 1, text: forget.getText(file) },
    onlyConfirmFolderClosedTwoStatementsAndExactB3PresentArgumentAdded: true, b3PresentBinding: 'records.attemptPresent', forgetHelperDeletesOnlyPrivateMapEntry: true };
}

test('AT027(d) E12/B3 proposed union: comparator permits only confirm/folder, two local statements and exact packed-aware present argument', t => {
  const result = checkClosedE12(source); retain('e12-closed-current', source, result); t.diagnostic(JSON.stringify(result));
});

test('AT027(d) E12 sensitivity: no extra metadata statement, changed flag use or pre-attempt forget is permitted', t => {
  const { parsed: { file }, attempt } = checkPlacement(source), identity = parseSubmit(source).body.statements[1];
  const attemptStatement = attempt.parent, forget = attemptStatement.parent.statements[1];
  const adjacent = attemptStatement.getText(file) + ' ' + forget.getText(file); assert.equal(source.split(adjacent).length, 2);
  for (const [name, text, expected] of [
    ['b3-false-present-argument', source.replace('barrier.profile, present)', 'barrier.profile, () => false)'), 'B3_PRESENT_ARGUMENT'],
    ['b3-false-present-binding', source.replace('records.attemptPresent(operationId)', 'false'), 'B3_PRESENT_BINDING'],
    ['b3-wrong-callable-present-provider', source.replace('records.attemptPresent(operationId)', 'records.hasEntry(operationId)'), 'B3_PRESENT_BINDING'],
    ['e12-extra-metadata', source.slice(0, identity.getStart(file)) + 'const localMetadata = true;\n' + source.slice(identity.getStart(file)), 'CLOSED_STATEMENT_LIST'],
    ['e12-changed-flag-use', source.replace('if (!submitEntered && relay !== undefined', 'if (submitEntered && relay !== undefined'), 'FLAG_CURRENT_USES'],
    ['e12-forget-before-attempt', source.replace(adjacent, forget.getText(file) + ' ' + attemptStatement.getText(file)), 'FORGET_LOCATION'],
  ]) {
    let error; try { checkClosedE12(text); } catch (caught) { error = caught; }
    assert.equal(error?.code, expected); const result = { inputSha256: hash(text), expected, actual: error.code }; retain(name, text, result); t.diagnostic(JSON.stringify(result));
  }
});

test('AT027(d) sensitivity: only the two named calls may carry a stage name, each its own', t => {
  const first = 'closedReason(error, "submit")', second = 'closedReason(error, "submit-stop")', permit = 'catch { blockedReason = "RECOVERY_PERMIT_INVALID"; return';
  assert.equal(source.split(first).length, 2); assert.equal(source.split(second).length, 2); assert.equal(source.split(permit).length, 3);
  const third = value => source.replace(permit, () => `catch (error) { blockedReason = ${value}; return`);
  for (const [name, text, expected] of [
    ['stage-third-name', source.replace(second, 'closedReason(error, "submit-other")'), 'STAGE_NAMES'],
    ['stage-swapped', source.replace(first, 'closedReason(error, "@")').replace(second, first).replace('closedReason(error, "@")', second), 'STAGE_NAMES'],
    ['stage-space-inside', source.replace(first, 'closedReason(error, "sub mit")'), 'STAGE_NAMES'],
    ['stage-template', source.replace(first, () => 'closedReason(error, `submit`)'), 'STAGE_NAMES'],
    ['stage-third-argument', source.replace(first, 'closedReason(error, "submit", undefined)'), 'STAGE_NAMES'],
    ['stage-variable', source.replace(first, 'closedReason(error, stage)'), 'STAGE_NAMES'],
    ['stage-missing', source.replace(first, 'closedReason(error)'), 'STAGE_NAMES'],
    ['stage-third-call', third(first), 'STAGE_NAMES'],
    ['plain-third-call', third('closedReason(error)'), 'ONLY_CLOSED_ADDITIONS'],
  ]) {
    assert.notEqual(text, source, name);
    let error; try { checkClosedE12(text); } catch (caught) { error = caught; }
    assert.equal(error?.code, expected, name); const result = { inputSha256: hash(text), expected, actual: error.code }; retain(name, text, result); t.diagnostic(JSON.stringify(result));
  }
});
