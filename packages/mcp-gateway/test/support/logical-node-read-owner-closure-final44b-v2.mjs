/** Exact final44bad owner/CLI machinery extracted from the Root's actual d5e16 probe. No product imports.
 * final44b-v2 (MR-414, 6 Dec 2026): a new edition of final44b-v1, which stays as it is for the earlier bindings. The one change
 * is the state loan's renewal rule (withPackState): one renewal at its start, plus at most one renewOnceAfterEntryExpiry in the
 * catch of its boundary entry, before the state is lent (MR-413 site 7). Everything else is v1's, byte for byte,
 * but for the files: the command modules that were split from operations.ts are named where they are now, so the 38 selections are 40. */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parse, noAcquisition, declarationsOf, observeWork, astRecord, assertSemanticBindings }
  from './logical-node-read-legacy-access-final44b-v1.mjs';
const sha = value => createHash('sha256').update(value).digest('hex');
const need = (ok, message) => { if (!ok) throw new Error(`UNBOUND final44bad source probe: ${message}`); };
const json = path => JSON.parse(readFileSync(path, 'utf8'));
const text = node => node.getText().replace(/\s+/g, '');
const walk = (ts, node, visit) => { visit(node); ts.forEachChild(node, child => walk(ts, child, visit)); };
const find = (ts, node, predicate) => { const rows = []; walk(ts, node, n => { if (predicate(n)) rows.push(n); }); return rows; };
const one = (rows, name) => { need(rows.length === 1, `${name}: expected1 actual${rows.length}`); return rows[0]; };
const callee = node => text(node.expression);
const calls = (ts, node, name) => find(ts, node, n => ts.isCallExpression(n) && callee(n) === name);
const args = node => node.arguments.map(text);

function ownerChecks(ts, texts) {
  const files = new Map([...texts].filter(([p]) => /\.(ts|mjs)$/.test(p)).map(([p, s]) => [p, parse(ts, p, s)]));
  const file = p => { need(files.has(p), `missing ${p}`); return files.get(p); };
  const top = (p, name) => { const node = declarationsOf(ts, file(p)).get(name); need(node, `missing ${p}:${name}`); return node; };
  const method = (node, name) => one(find(ts, node, n => ts.isMethodDeclaration(n) && text(n.name) === name), `method ${name}`);
  const named = (node, name) => one(find(ts, node, n => ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name), `nested variable ${name}`);
  // Keep the owner assertion and the delegated publication hook separate.
  // Recursive calls() includes both; neither first/last ordering nor omission selects a role.
  const leaseRoles = (owner, publication, label) => {
    need(owner.body && ts.isBlock(owner.body), `${label}: own block body`);
    const statement = one(owner.body.statements.filter(n => ts.isExpressionStatement(n) &&
      ts.isCallExpression(n.expression) && callee(n.expression) === 'lease.assertOwned'), `${label}: direct owner lease assertion`);
    const direct = statement.expression;
    need(direct.arguments.length === 0, `${label}: direct lease has no arguments`);
    need(publication.arguments.length === 1 && ts.isObjectLiteralExpression(publication.arguments[0]), `${label}: actual publication options`);
    const option = one(publication.arguments[0].properties.filter(n => ts.isPropertyAssignment(n) &&
      text(n.name) === 'assertLease'), `${label}: delegated assertLease option`);
    const callback = option.initializer;
    need(ts.isArrowFunction(callback) && callback.parameters.length === 0 &&
      !callback.modifiers?.some(n => n.kind === ts.SyntaxKind.AsyncKeyword) &&
      ts.isCallExpression(callback.body) && callee(callback.body) === 'lease.assertOwned' &&
      callback.body.arguments.length === 0, `${label}: exact synchronous zero-argument lease arrow`);
    const all = calls(ts, owner, 'lease.assertOwned');
    need(all.length === 2 && all.includes(direct) && all.includes(callback.body), `${label}: exactly direct and delegated lease roles`);
    return { direct, delegated: callback.body };
  };
  const gw = 'packages/mcp-gateway/src/', core = 'packages/core/src/';
  // All original semantic guards, including the ee261 two-capability/alias denials.
  // This intentionally stops on an unexpected current invariant, never relaxes it.
  const preserved = assertSemanticBindings(ts, texts);
  const inner = observeWork(ts, top(gw + 'outbox-relay.ts', 'relayDispatchNotStarted'), 'relayDispatchNotStarted', 'host.historyFile');
  noAcquisition(ts, inner, 'host-inner-canonical-metadata-denial', ['canonicalPath']);
  noAcquisition(ts, file(core + 'record-read-facts.ts'), 'pure-canonical-metadata-denial', ['canonicalPath']);

  const shared = top(core + 'execution.ts', 'gatewaySharedCoreForStore');
  const loan = method(shared, 'withPackState');
  const boundary = one(calls(ts, loan, 'withValidationBoundary'), 'state-loan validation boundary');
  need(args(boundary)[0] === 'store' && args(boundary)[1] === '"QUERY"', 'loan uses own QUERY boundary');
  const work = boundary.arguments[2];
  need(ts.isArrowFunction(work) && find(ts, work, ts.isAwaitExpression).length === 0, 'loan work is synchronous');
  const current = one(calls(ts, work, 'currentState'), 'one locked currentState');
  const delivered = one(calls(ts, work, 'work'), 'one supplied owner work');
  const capture = one(calls(ts, work, 'captureData'), 'one state-loan result capture');
  need(args(current).join('|') === 'store|config' && args(delivered).join('|') === 'state|store.path', 'loan exact state and opened canonical path');
  need(current.pos < delivered.pos && delivered.pos < capture.pos && args(capture).join('|') === 'result|1_048_576|65_536|24', 'loan acquisition/work/capture order and bounds');
  // final44b-v2 (MR-414, B2): the loan renews its witness read once at its start, and may renew once more only in the catch of its
  // one boundary entry, before the state is lent (MR-413 site 7: the entry refused NOT_CHECKED at its first read). No renewal
  // after lending. The retry's guard is pinned exactly: the lent flag (set in the work arrow after the locked read and before
  // work() is called), the local once-bound, then the shared helper with the same store read.
  const renewals = calls(ts, loan, 'renewWitnessRead');
  const atStart = renewals.filter(n => n.pos < boundary.pos);
  need(atStart.length === 1 && args(atStart[0]).join('|') === 'store', 'loan renewal: one renewWitnessRead at the start');
  need(calls(ts, work, 'renewWitnessRead').length === 0 && calls(ts, work, 'renewOnceAfterEntryExpiry').length === 0, 'loan renewal: no renewal after lending (none inside the lent work)');
  const retries = calls(ts, loan, 'renewOnceAfterEntryExpiry');
  need(retries.length <= 1, 'loan renewal: at most one renewOnceAfterEntryExpiry');
  if (retries.length === 1) {
    const retry = retries[0];
    const entry = one(find(ts, loan, n => ts.isTryStatement(n) && n.catchClause !== undefined && n.tryBlock.pos <= boundary.pos && boundary.end <= n.tryBlock.end), 'loan renewal: the boundary entry\'s try');
    need(entry.catchClause.pos <= retry.pos && retry.end <= entry.catchClause.end, 'loan renewal: the retry is in the catch of the boundary entry');
    need(retry.arguments.length === 3 && text(retry.arguments[1]) === 'error' && text(retry.arguments[2]) === '()=>renewWitnessRead(store)', 'loan renewal: the retry renews the same store read');
    need(renewals.length === 2 && renewals.filter(n => n.pos >= entry.catchClause.pos && n.end <= entry.catchClause.end).length === 1, 'loan renewal: no other renewWitnessRead');
    const guard = one(find(ts, entry.catchClause, ts.isIfStatement), 'loan renewal: one guard in the catch');
    need(text(guard.expression) === 'lent||retried||!(awaitrenewOnceAfterEntryExpiry(writerBudget(),error,()=>renewWitnessRead(store)))' && text(guard.thenStatement) === 'throwerror;', 'loan renewal: only before the state is lent, once (exact guard)');
    const lending = one(find(ts, work, n => ts.isBinaryExpression(n) && text(n) === 'lent=true'), 'loan renewal: one lending flag');
    need(current.pos < lending.pos && lending.pos < delivered.pos, 'loan renewal: lent is set after the locked read and before work()');
  } else need(renewals.length === 1, 'loan renewal: no other renewWitnessRead');
  need(calls(ts, loan, 'outsideInspection').length === 1 &&
       calls(ts, work, 'types.isPromise').length === 1 && calls(ts, work, 'Promise.prototype.then.call').length === 1, 'loan lifetime/reentry/native-Promise refusal');
  need(find(ts, work, n => ts.isTryStatement(n) && n.finallyBlock && text(n.finallyBlock) === '{inspecting=false;}').length === 1, 'loan inspecting clears in finally');

  const bind = top(gw + 'operations-pack.ts', 'bindOwnedHistory');
  need(calls(ts, bind, 'canonicalPath').length === 1 && args(calls(ts, bind, 'canonicalPath')[0]).join('|') === 'config.historyFile', 'actual canonical path binding');
  // 09f moves the owned lease/canonical/publication units into this helper.
  const checked = top(gw + 'operations-pack.ts', 'packUnitsChecked');
  const checkedBind = one(calls(ts, checked, 'bindOwnedHistory'), 'packChecked canonical binding');
  const packed = one(calls(ts, checked, 'packStorage'), 'one packStorage');
  const checkedLease = leaseRoles(checked, packed, 'packChecked').direct;
  need(checkedLease.pos < checkedBind.pos && checkedBind.pos < packed.pos && args(checkedBind).join('|') === 'config|historyPath', 'lease/canonical binding precedes pack');
  need(args(one(calls(ts, checked, 'requireStorageGeneration'), 'pack generation'))[0] === 'historyPath', 'pack generation uses opened canonical path');
  const checkedWrapper = top(gw + 'operations-pack.ts', 'packChecked');
  const closeBudgetCall = one(calls(ts, checkedWrapper, 'withCloseBudget'), 'one checked close budget');
  const budgetWork = closeBudgetCall.arguments[1];
  need(args(closeBudgetCall)[0] === 'budget.deadline' && ts.isArrowFunction(budgetWork) &&
       budgetWork.parameters.length === 0 && !budgetWork.modifiers?.some(n => n.kind === ts.SyntaxKind.AsyncKeyword) &&
       find(ts, budgetWork, ts.isAwaitExpression).length === 0, 'checked budget owns synchronous work');
  const unitCalls = calls(ts, checkedWrapper, 'packUnitsChecked');
  const unbudgeted = one(unitCalls.filter(n => args(n).join('|') === 'config|storage|lease|state|undefined|historyPath'), 'unbudgeted checked units');
  const budgeted = one(calls(ts, budgetWork, 'packUnitsChecked'), 'budgeted checked units');
  need(unitCalls.length === 2 && unitCalls.includes(unbudgeted) && unitCalls.includes(budgeted) &&
       args(budgeted).join('|') === 'config|storage|lease|state|budget|historyPath' &&
       checkedWrapper.body.statements.filter(n => ts.isIfStatement(n) && text(n.expression) === 'budget===undefined' &&
         ts.isReturnStatement(n.thenStatement) && n.thenStatement.expression === unbudgeted).length === 1, 'distinct unbudgeted and budgeted roles, never first/last selection');
  need(find(ts, budgetWork, n => ts.isIfStatement(n) && text(n.expression) === '!(errorinstanceofCloseBudgetExpired)' &&
       text(n.thenStatement) === 'throwerror;').length === 1, 'only typed close expiry becomes deferral');

  const deadlineMechanism = top(gw + 'close-budget.ts', 'withCloseBudget');
  need(text(deadlineMechanism.body) === '{constprevious=active,previousSuspended=suspended;active={deadline};suspended=0;try{returnfn();}finally{active=previous;suspended=previousSuspended;}}', 'budget restoration exact on every exit');
  need(text(top(gw + 'close-budget.ts', 'mandatory').body) === '{suspended+=1;try{returnfn();}finally{suspended-=1;}}', 'mandatory suspension restores on every exit');
  need(text(top(gw + 'close-budget.ts', 'closeBudgetCheckpoint').body) === '{constforced=ownSeam(CLOSE_BUDGET,"observe")?.(id,suspended>0)===true;if(active===undefined||suspended>0)return;if(forced||performance.now()>=active.deadline)thrownewCloseBudgetExpired(id);}', 'checkpoint observes before inactive check; mandatory cannot expire');
  need(text(top(gw + 'close-budget.ts', 'rethrowCloseBudget').body) === '{if(errorinstanceofCloseBudgetExpired)throwerror;}', 'typed expiry passes verdict catches');
  need(text(top(gw + 'seams-inert.ts', 'CLOSE_BUDGET').initializer) === 'Object.freeze(Object.create(null))' &&
       text(top('packages/mcp-gateway/test/support/seams-live.mjs', 'CLOSE_BUDGET').initializer) === '{}', 'explicit default inert/live close-budget origins');
  need(text(top(gw + 'pack.ts', 'packStorage').body) === '{if(ctx.deadline===undefined||closeBudgetActive())returnpackUnits(ctx);returnwithCloseBudget(ctx.deadline,()=>packUnits(ctx));}', 'pack uses existing budget without resetting it');
  const prove = top(gw + 'operations-pack.ts', 'provePackedAtOpen');
  const proving = one(calls(ts, prove, 'withPackState'), 'proof state loan').arguments[0];
  need(ts.isArrowFunction(proving) && proving.parameters.map(p => text(p.name)).join('|') === 'state|historyPath', 'proof callback exact two arguments');
  const proofBind = one(calls(ts, proving, 'bindOwnedHistory'), 'proof canonical binding');
  const proofCall = one(calls(ts, proving, 'provePackedPairs'), 'one proof call');
  const proofLease = leaseRoles(proving, proofCall, 'proof').direct;
  need(proofLease.pos < proofBind.pos && proofBind.pos < proofCall.pos, 'proof lease/canonical before namespace work');
  need(args(one(calls(ts, proving, 'requireStorageGeneration'), 'proof generation'))[0] === 'historyPath', 'proof generation uses opened canonical path');
  const closePack = top(gw + 'operations-pack.ts', 'packAtCloseWithLease');
  const closeWork = one(calls(ts, closePack, 'withPackState'), 'close state loan').arguments[0];
  need(ts.isArrowFunction(closeWork) && closeWork.parameters.map(p => text(p.name)).join('|') === 'state|historyPath' &&
       calls(ts, closeWork, 'packChecked').length === 1 && args(calls(ts, closeWork, 'packChecked')[0]).at(-1) === 'historyPath', 'close exact own-state/path delegation');

  const closeCall = one(calls(ts, closeWork, 'packChecked'), 'one close pack');
  const budgetObject = closeCall.arguments[4];
  need(ts.isObjectLiteralExpression(budgetObject) && budgetObject.properties.length === 2, 'close budget exact two fields');
  const deadline = one(budgetObject.properties.filter(n => ts.isPropertyAssignment(n) && text(n.name) === 'deadline'), 'callback deadline');
  need(text(deadline.initializer) === 'performance.now()+budgetMs' && calls(ts, closePack, 'performance.now').length === 1 &&
       calls(ts, closeWork, 'performance.now').length === 1, 'deadline starts in supplied-state callback, not before Core await');

  const exactly = top(gw + 'gateway.ts', 'createExactlyOnceGateway');
  const exactClose = method(exactly, 'close');
  const drainClose = one(calls(ts, exactClose, 'drain.close'), 'exactly-once drain close');
  const dispose = drainClose.arguments[0];
  need(calls(ts, dispose, 'packAtClose').length === 1 && calls(ts, dispose, 'closeRuntime').length === 1 &&
       calls(ts, dispose, 'packAtClose')[0].pos < calls(ts, dispose, 'closeRuntime')[0].pos, 'pack before own store disposal');
  need(calls(ts, exactly, 'rt.shared!.withPackState').length === 2, 'same shared owner supplies direct alias and close loan');
  const perCall = top(gw + 'gateway.ts', 'createPerCallGateway');
  const recordCalls = named(perCall, 'recordCalls'), execution = named(perCall, 'execution');
  need(text(recordCalls.initializer) === 'options.recordCalls===true' && ts.isConditionalExpression(execution.initializer) &&
       text(execution.initializer.condition) === 'recordCalls' && calls(ts, execution, 'recordedExecution').length === 1, 'actual recordCalls producer route');
  need(calls(ts, perCall, 'rt.shared!.withPackState').length === 0 && calls(ts, method(perCall, 'close'), 'drain.close').length === 1, 'per-call close is separate drained owner');

  const cli = file(gw + 'cli.ts');
  const entry = one(cli.statements.filter(ts.isTryStatement), 'CLI top-level try');
  const closeOnce = named(entry, 'closeOnce');
  need(calls(ts, closeOnce, 'inner.close').length === 1 && calls(ts, closeOnce, 'packAtCloseWithLease').length === 1 &&
       calls(ts, closeOnce, 'packCaseWithLease').length === 1 && calls(ts, closeOnce, 'lease?.release').length === 1, 'CLI actual close/fallback/release owners');
  need(find(ts, entry, n => ts.isBinaryExpression(n) && text(n) === 'closing??=closeOnce()').length === 1, 'CLI one shared closing promise');
  need(one(calls(ts, entry, 'provePackedAtOpen'), 'CLI proof').pos < one(calls(ts, entry, 'serveGateway'), 'CLI server').pos, 'proof before serving');
  const store = top(core + 'store.ts', 'canonicalPath');
  need(calls(ts, store, 'historyReadMark').length === 1 && calls(ts, store, 'realpathSync').length === 2, 'actual Core canonical metadata helper');
  const exports = file(core + 'index.ts').statements.filter(n => ts.isExportDeclaration(n) && n.moduleSpecifier?.text === './store.ts' &&
    n.exportClause && ts.isNamedExports(n.exportClause) && n.exportClause.elements.some(e => e.name.text === 'canonicalPath'));
  need(exports.length === 1, 'actual canonicalPath package reexport');
  return { preserved, addedOwnerChecks: [
    'state-loan own lifetime/QUERY/current state/store.path/capture',
    'proof and pack lease/canonical path ordering',
    'exactly-once drained same-owner close; separate recordCalls/per-call owner',
    'CLI top-level executable close/proof/memo/fallback/release',
    'Core canonicalPath helper and package reexport',
    'canonicalPath remains disallowed in protected pure/host slice',
    '09f checked unit owner remains direct-plus-delegated; synchronous budget wrapper is separate',
    '09f budget restoration, mandatory suspension, typed signal and inert/live callback origins',
    '09f host deadline begins inside existing state-loan callback; does not bound prior Core await',
  ], callbackWorkAllowlistAdded: false, runtimeSpanProof: false };
}

function executableRecord(ts, path, source) {
  const file = parse(ts, path, source), statements = [];
  for (const node of file.statements) {
    if (ts.isImportDeclaration(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) continue;
    const point = file.getLineAndCharacterOfPosition(node.getStart(file)), found = [], dynamicForms = [];
    walk(ts, node, n => {
      if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
        found.push({ kind: ts.isNewExpression(n) ? 'new' : 'call', callee: n.expression.getText(file), arguments: (n.arguments ?? []).map(a => a.getText(file)) });
        if (n.expression.kind === ts.SyntaxKind.ImportKeyword || ['eval', 'require', 'Function'].includes(n.expression.getText(file))) dynamicForms.push(n.getText(file));
      }
    });
    statements.push({ kind: ts.SyntaxKind[node.kind], start: node.getStart(file), end: node.end,
      line: point.line + 1, column: point.character + 1, textSha256: sha(node.getText(file)), calls: found, dynamicForms });
  }
  return { path, purpose: 'all top-level executable statements including nested CLI try/close owner', statements };
}

export function evaluateCurrentOwnerClosure(ts, texts, selections) {
  need(selections.proposedSelections.length === 40 && selections.moduleExecutableRecords.length === 1, 'explicit final40 plus whole CLI record');
  const semantic = ownerChecks(ts, texts);
  const records = selections.proposedSelections.map(s => astRecord(ts, s.path, texts.get(s.path), s));
  const executable = selections.moduleExecutableRecords.map(s => executableRecord(ts, s.path, texts.get(s.path)));
  need(records.every(r => r.declarations.every(d => d.dynamicForms.length === 0)) && executable.every(r => r.statements.every(s => s.dynamicForms.length === 0)), 'new dynamic form needs manual review');
  return { semantic, records, executable };
}
