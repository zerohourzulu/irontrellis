// Build Core first. Packs locally/offline; never publishes or installs dependencies.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

test("H2 packed boundary: real relay rows and exact opaque capability inventories", (t) => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), ".."), temp = mkdtempSync(join(tmpdir(), "h2-core-pack-"));
  try {
    const args = ["pack", "--json", "--offline", "--ignore-scripts", "--cache", join(temp, "cache"), "--pack-destination", temp];
    const packed = JSON.parse(process.env.H2_NPM_CLI
      ? execFileSync(process.execPath, [process.env.H2_NPM_CLI, ...args], { cwd: join(root, "packages/core"), encoding: "utf8" })
      : execFileSync("npm", args, { cwd: join(root, "packages/core"), encoding: "utf8" }));
    const archive = join(temp, packed[0].filename);
    t.diagnostic("packed Core sha256 " + createHash("sha256").update(readFileSync(archive)).digest("hex"));
    execFileSync("tar", ["-xzf", archive, "-C", temp]);
    mkdirSync(join(temp, "node_modules/@ramex-labs"), { recursive: true });
    symlinkSync(join(temp, "package"), join(temp, "node_modules/@ramex-labs/irontrellis"));
    writeFileSync(join(temp, "package.json"), '{"type":"module","private":true}');
    const source = `
      import assert from 'node:assert/strict';
      import { pathToFileURL } from 'node:url';
      const name = '@ramex-labs/irontrellis';
      const core = await import(name), adapter = await import(name + '/adapter'), storePublic = await import(name + '/store');
      for (const subpath of ['/dist/store.js', '/dist/execution.js', '/execution', '/h2-boundaries']) {
        await assert.rejects(import(name + subpath), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
      }
      for (const module of [core, adapter, storePublic]) {
        assert.equal(Object.hasOwn(module, 'openGatewaySharedCore'), module === adapter);
        assert.equal(Object.hasOwn(module, 'openRelayOperator'), module === adapter);
        for (const key of ['enableBoundaryPooledChecks','relayWrites','relayOperatorForStore','gatewaySharedCoreForStore','withCompleteValidation','withValidationBoundary']) assert.equal(Object.hasOwn(module, key), false, key);
      }
      const store = await import(pathToFileURL(${JSON.stringify(join(temp, "package/dist/store.js"))}));
      const execution = await import(pathToFileURL(${JSON.stringify(join(temp, "package/dist/execution.js"))}));
      assert.equal(Object.hasOwn(store, 'enableBoundaryPooledChecks'), false);
      assert.equal(Object.hasOwn(execution, 'openGatewaySharedCore'), false);
      assert.strictEqual(adapter.openGatewaySharedCore, store.openGatewaySharedCore);
      assert.strictEqual(adapter.openRelayOperator, store.openRelayOperator);
      await assert.rejects(adapter.openRelayOperator({}, {}), { code: 'INVALID_INPUT' });
      // Even an absolute module import can construct only the opaque owner,
      // never turn off validation on a caller-owned raw store.
      await assert.rejects(store.openGatewaySharedCore({}), { code: 'INVALID_INPUT' });
      for (const input of [{}, {session:'session:1', signHash:() => {}}, {get session() {throw new Error('accessor must not run');}}]) {
        const code = async (open) => { try { await open(input); return 'ACCEPTED'; } catch (error) { return error.code; } };
        assert.equal(await code(adapter.openGatewaySharedCore), await code(store.openGatewaySharedCore));
      }
      const { generateKeyPair, signHashWith } = await import(pathToFileURL(${JSON.stringify(join(temp, "package/dist/crypto/suites.js"))}));
      assert.equal(typeof core.relayCommandRowId, 'function');
      assert.equal(core.relayCommandRowId('intent:pack', 'command:pack'), 'relay:' + core.hashCanonical(['irontrellis-relay-command/1','intent:pack','command:pack'], 'sha256'));
      let now = 100;
      const config = { historyFile: ${JSON.stringify(join(temp, "history.jsonl"))}, domain: core.createLocalDomain(), owner: 'operations', controller: 'operator', now: () => now, witness: false };
      const owner = await core.createLocalAttemptOwner(config);
      let shared, recording, operator, stepWriter;
      const noEscape = value => { for (const key of ['store','state','writer','append','appendAtExpectedHead','repin','setSigner','reopen','relayWrites']) assert.equal(value[key], undefined, key); };
      const visit = value => {
        if (value === null || typeof value !== 'object') { assert.notEqual(typeof value, 'function'); return; }
        assert.ok(Object.isFrozen(value));
        assert.ok(!(value instanceof Map) && !(value instanceof Set));
        // Every own key, symbols included (Astra-Sec 20261123T114938Z item 3: Object.values skipped symbol-keyed descriptors).
        for (const key of Reflect.ownKeys(value)) {
          const descriptor = Object.getOwnPropertyDescriptor(value, key);
          assert.ok(Object.hasOwn(descriptor, 'value')); visit(descriptor.value);
        }
      };
      // Refusal control: a frozen object hiding a function under a symbol key fails the walk, as a function.
      assert.throws(() => visit(Object.freeze({ [Symbol('hidden')]: () => {} })), { code: 'ERR_ASSERTION', actual: 'function' });
      visit(Object.freeze({ plain: Object.freeze([1, 'a', null]) }));
      try {
        await owner.createAgent({id:'bea'});
        const pair = generateKeyPair('ed25519', 'test-session');
        await owner.createRole({id:'reviewer'});
        await owner.appoint({agent:'bea', role:'reviewer', tenure:'shift:1', number:1});
        await owner.admitRuntime({session:'session:1', agent:'bea', epoch:1, key:'key:1', credential:pair.credential, expiresAt:1000});
        await owner.grant({id:'read', to:'bea', actions:['read'], resources:['incident:42'], expiresAt:900});
        const connectorPair = generateKeyPair('ed25519', 'connector'), operatorPair = generateKeyPair('ed25519', 'operator');
        for (const [agent,session,key,pair] of [['connector','session:connector','key:connector',connectorPair],['operator-agent','session:operator','key:operator',operatorPair]]) {
          await owner.createAgent({id:agent});
          await owner.admitRuntime({session,agent,epoch:1,key,credential:pair.credential,expiresAt:1000});
        }
        const storageBinding = {slot:'attempts',id:'0x'+'12'.repeat(32)};
        await owner.advanceStorageGeneration({slot:storageBinding.slot,storageId:storageBinding.id,generationId:'0x'+'34'.repeat(32),reason:'pack'});
        await owner.setRelayPolicy({connectorSession:'session:connector',operatorSession:'session:operator',reason:'pack'});
        let hostCalls = 0;
        const host = (intentId, facts) => { hostCalls++; assert.equal(typeof intentId, 'string'); visit(facts); assert.deepEqual(Reflect.ownKeys(facts).sort(), ['recordRead','storage','termsCommitment']); return true; };
        shared = await adapter.openGatewaySharedCore({...config, session:'session:1', signHash:signHashWith(pair), storageBinding,
          connectorSigner:{session:'session:connector',signHash:signHashWith(connectorPair)},relayDispatchNotStarted:host,
          inspectOperation: projection => ({facts:projection})});
        assert.equal(Object.isFrozen(shared), true);
        assert.equal(shared.witnessReadRequired(), false);
        assert.equal(shared.renewWitness(), undefined);
        assert.equal(shared.witnessExpiring(), undefined);
        assert.equal(shared.priorWitnessOutcome({code:'WITNESS_UNAVAILABLE', detail:{reason:'NOT_CHECKED'}}), undefined);
        const witnessed = await shared.inspectWitnessedOperation('intent:none');
        assert.ok(Object.isFrozen(witnessed) && Object.isFrozen(witnessed.facts));
        assert.deepEqual(Reflect.ownKeys(shared).sort(), ['close','facts','historyHashAt','inspectOperationLocked','inspectOperationStatus','inspectRelayLog','inspectWitnessedOperation','operationFacts','permission','prepareWitness','priorWitnessOutcome','recording','renewWitness','run','withCurrentVersionGate','withPackState','witnessExpiring','witnessReadRequired']);
        // rc3-integ-01: the packed version gate passes only a boolean and returns nothing (direct refusal checks are in core's execution-pool test).
        let gateSeen; assert.equal(shared.withCurrentVersionGate((gate) => { gateSeen = typeof gate; }), undefined); assert.equal(gateSeen, 'boolean');
        // rc.3 B3-S1-PACKCLOSE-01: the pack at close lends the CURRENT state and this store's history path to synchronous host
        // work; its plain-data result is copied out; a Promise result or a non-function is refused (INVALID_INPUT).
        let packSeen; const packResult = await shared.withPackState((state, historyPath) => { packSeen = [typeof state, typeof historyPath]; return {units:1}; });
        assert.deepEqual(packResult, {units:1}); assert.deepEqual(packSeen, ['object','string']);
        await assert.rejects(shared.withPackState(() => Promise.resolve(1)), {code:'INVALID_INPUT'});
        await assert.rejects(shared.withPackState(1), {code:'INVALID_INPUT'});
        noEscape(shared);
        recording = shared.recording();
        assert.ok(Object.isFrozen(recording) && Object.isFrozen(recording.actor));
        assert.deepEqual(Reflect.ownKeys(recording.actor).sort(), ['flushRateCounts','recordRefusal']);
        noEscape(recording); noEscape(recording.actor);
        assert.equal(recording.close, undefined);
        assert.ok(Object.isFrozen(recording.connector)); noEscape(recording.connector);
        assert.deepEqual(Reflect.ownKeys(recording.connector).sort(), ['flushRateCounts','recordCounterpartyReceipt','recordEffect','recordRefusal','recordRelayExpired']);
        const runtime = core.openLocalRuntime({...config,session:'session:operator',signHash:signHashWith(operatorPair)});
        assert.deepEqual(Reflect.ownKeys(runtime).sort(), ['assign','close','counterpartyState','flushRateCounts','headroom','inspectDutyPolicy','obligate','recordCounterpartyReceipt','recordEffect','recordObservation','recordRateCount','recordRefusal']);
        assert.ok(Object.isFrozen(runtime)); noEscape(runtime);
        assert.equal(Reflect.ownKeys(runtime).some(key => String(key).toLowerCase().includes('relay')), false);
        const op = id => ({id:'operation:'+id,intentId:'intent:'+id,action:'read',resource:'incident:42',role:'reviewer',tenure:'shift:1',termsCommitment:core.commitTerms({id})});
        const makeAdapter = () => { const simulated=core.createSimulatedAdapter(); return {adapterProfile:simulated.adapterProfile,submit:value=>simulated.submit(value),reconcile:value=>simulated.reconcile(value)}; };
        const hooks = beforeInvoke => ({resumeUndispatched:true,noDispatchStart:()=>true,beforeInvoke});
        const old = op('pack-expired');
        const waiting = await shared.run(old,makeAdapter(),hooks(async (context,relay) => {
          await relay.recordRelayIntent({intentId:old.intentId,target:'anchor:pack',expiresAt:101});
          return {status:'NOT_DISPATCHED',reason:'PACK_WAIT'};
        }));
        assert.equal(waiting.status,'NOT_DISPATCHED'); now=102;
        const current = op('pack-dispatch'), stepIds=[];
        const dispatched = await shared.run(current,makeAdapter(),hooks(async (context,relay) => {
          stepWriter=relay;assert.ok(Object.isFrozen(relay));noEscape(relay);
          assert.deepEqual(Reflect.ownKeys(relay).sort(),['recordRelayExpired','recordRelayIntent','recordRelayResult']);
          stepIds.push((await relay.recordRelayExpired({intentId:old.intentId})).eventId);
          stepIds.push((await relay.recordRelayIntent({intentId:current.intentId,target:'anchor:pack',expiresAt:500})).eventId);
          stepIds.push((await relay.recordRelayResult({intentId:current.intentId,reportDigest:'0x'+'56'.repeat(32),statementHead:{hash:context.admissionHead.hash,position:context.admissionHead.position}})).eventId);
          return {status:'READY'};
        }));
        assert.equal(dispatched.invocation.status,'SUBMITTED');
        const history=owner.exportHistory(), steps=stepIds.map(id=>history.findIndex(event=>event.id===id));
        const admitted=history.findIndex(event=>event.type==='TRANSACTION_INTENT_ADMITTED'&&event.data.intentId===current.intentId);
        const consumed=history.findIndex(event=>event.type==='TRANSACTION_INTENT_CONSUMED'&&event.data.intentId===current.intentId);
        assert.deepEqual(steps.map(i=>history[i].type),['RELAY_COMPENSATION_RECORDED','RELAY_INTENT_RECORDED','RELAY_RESULT_RECORDED']);
        assert.ok(admitted<steps[0]&&steps[0]<steps[1]&&steps[1]<steps[2]&&steps[2]<consumed);
        await assert.rejects(stepWriter.recordRelayExpired({intentId:old.intentId}),error=>error.code==='INVALID_INPUT'&&error.detail?.reason==='RELAY_STEP_CLOSED');
        const held = op('pack-operator');
        await shared.run(held,makeAdapter(),hooks(async (context,relay) => {await relay.recordRelayIntent({intentId:held.intentId,target:'anchor:pack',expiresAt:500});return {status:'NOT_DISPATCHED',reason:'PACK_WAIT'};}));
        operator=await adapter.openRelayOperator({...config,session:'session:operator',signHash:signHashWith(operatorPair),credential:operatorPair.credential,storageBinding},{dispatchNotStarted:host});
        assert.ok(Object.isFrozen(operator));assert.deepEqual(Reflect.ownKeys(operator).sort(),['close','record','recordReadFacts','view']);noEscape(operator);
        const heldResult=await operator.record({intentId:held.intentId,kind:'HELD',reason:'pack',commandId:'pack:hold'});
        assert.equal(typeof heldResult.eventId,'string');assert.equal(heldResult.eventId,core.relayCommandRowId(held.intentId,'pack:hold'));
        const view=operator.view({now,intents:[held.intentId]});visit(view);assert.equal(view.relays[0].held,true);
        const closing=operator.close();assert.strictEqual(operator.close(),closing);await closing;
        assert.throws(()=>operator.view({now}),{code:'READ_UNAVAILABLE'});
        await assert.rejects(operator.record({intentId:held.intentId,kind:'HELD',reason:'pack',commandId:'pack:after'}),{code:'READ_UNAVAILABLE'});
        assert.equal(hostCalls,2);
        visit(shared.inspectRelayLog({now,intents:[current.intentId,old.intentId]}));
        for (const projection of [shared.facts(), shared.operationFacts('intent:none')]) visit(projection);
      } finally { if (operator) await operator.close(); if (shared) await shared.close(); owner.close(); }
      await assert.rejects(recording.actor.recordRefusal({}), {code:'READ_UNAVAILABLE'});
      assert.throws(() => shared.witnessReadRequired(), {code:'READ_UNAVAILABLE'});
      assert.throws(() => shared.renewWitness(), {code:'READ_UNAVAILABLE'});
      assert.throws(() => shared.witnessExpiring(), {code:'READ_UNAVAILABLE'});
      assert.throws(() => shared.priorWitnessOutcome({}), {code:'READ_UNAVAILABLE'});
      await assert.rejects(shared.inspectWitnessedOperation('intent:none'), {code:'READ_UNAVAILABLE'});
      console.log('packed real relay rows, inventories shared16/connector5/step3/operator3/runtime11, no raw-store escape: PASS');
    `;
    const probe = join(temp, "probe.mjs"); writeFileSync(probe, source);
    const env = { ...process.env }; delete env.NODE_OPTIONS;
    const output = execFileSync(process.execPath, [probe], { cwd: temp, encoding: "utf8", env, timeout: 30_000 });
    assert.match(output, /packed real relay rows.*no raw-store escape: PASS/);
    t.diagnostic(output.trim());
  } finally { rmSync(temp, { recursive: true, force: true }); }
});
