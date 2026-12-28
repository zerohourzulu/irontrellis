// E05 final44bad successor candidate only; independent Review is required before adoption.
// Historical1c4f/ce88 helpers stay unchanged; current60 and38+CLI are separate source domains.
// One actual canonical(e) CLI, exact live host spans and distinct Core/Node API units.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { relayCommandRowId, storageGenerationView } from '@ramex-labs/irontrellis';
import { ownerOnlyModeEnforced } from '@ramex-labs/irontrellis/platform';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
import { recordStorageRecovery } from './support/storage.mjs';
import { childSource } from './support/relay-paired200-child.mjs';
import { readGatewayConfig } from '../dist/config.js';
import { checkStorageGeneration } from '../dist/storage-generation.js';
import { assertCurrentReaderSource } from './support/logical-node-read-source-oracle-integ08.mjs';

const ROOT = new URL('../../../', import.meta.url);
const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const OPERATIONS = new URL('../dist/operations.js', import.meta.url).href;
const STORE = new URL('../../core/dist/store.js', import.meta.url).href;
const ADAPTER = new URL('../../core/dist/adapter.js', import.meta.url).href;
const HOST = new URL('../dist/history-read-observation.js', import.meta.url).href;
const SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const OBSERVER = new URL('./support/logical-node-read-observer-v2.mjs', import.meta.url).href;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const encode = value => JSON.stringify(value, null, 2) + '\n';

// Reuse the accepted single-child Gateway/report/P4 protocol. Importing its
// source generator starts no work and does not run the paired200 suite.
async function literalFixture(f, operator, save) {
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'logical-node-literal-e' });
  const ticket = f.config.operations.find(job => job.name === 'create_incident_ticket'); assert.ok(ticket);
  const configFile = join(f.directory, 'g1.json'), secondConfig = join(f.directory, 'g2.json');
  const storageZ = join(f.directory, 'attempts-2'); fs.mkdirSync(storageZ, { mode: 0o700 });
  const generationZ = await recordStorageRecovery(f.owner, f.local.historyFile, storageZ, { slot: 'attempts-2' });
  const config = { ...f.config, operations: [ticket], relay: { expiresAfterMs: 60_000 } };
  const configZ = { ...config, storage: storageZ, storageId: generationZ.storageId, storageSlot: generationZ.storageSlot };
  fs.writeFileSync(configFile, encode(config), { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(secondConfig, encode(configZ), { mode: 0o600, flag: 'wx' });
  save('fixture-g1.json', config); save('fixture-g2.json', configZ);
  const state = f.state(), operation = { intentId: f.operationId }, callsFile = join(dirname(f.local.historyFile), 'tickets.calls.jsonl');
  const tickets = () => fs.readdirSync(dirname(f.local.historyFile)).filter(name => /^ticket-\d+\.json$/.test(name));
  const noSend = () => { assert.equal(f.countCalls(), 0); assert.deepEqual(tickets(), []);
    assert.equal(fs.existsSync(f.paths().attempt), false);
    assert.equal(fs.existsSync(join(storageZ, basename(f.paths().attempt))), false); };
  assert.equal(state.intentAdmissions.size, 0, 'both generations are published before any admission');
  const publications = [config, configZ].map(c => checkStorageGeneration(c.historyFile, c.storage,
    { id: c.storageId, slot: c.storageSlot }, storageGenerationView(state, { id: c.storageId, slot: c.storageSlot })));
  assert.deepEqual(publications.map(p => p.slot), ['attempts', 'attempts-2']);
  assert.equal(state.events.filter(event => event.type === 'STORAGE_GENERATION_ADVANCED').length, 2);
  save('fixture-published-history.jsonl', f.historyBytes(), true);
  save('fixture-publications.json', { head: state.head, beforeFirstAdmission: true, publications });
  const { readInstanceImmutables: _callback, ...anchoring } = f.anchoring;
  const helper = childSource(), helperSha256 = sha(Buffer.from(helper));
  function gatewayChild(label, selectedConfig, kill) {
    const identityFile = join(f.directory, `${label}-identity.json`), traceFile = join(f.directory, `${label}-trace.jsonl`);
    const reachedFile = join(f.directory, `${label}-reached.json`);
    const prefix = `import {writeFileSync as recordChildIdentity} from 'node:fs';\nrecordChildIdentity(${JSON.stringify(identityFile)},JSON.stringify({pid:process.pid,ppid:process.ppid,execPath:process.execPath})+'\\n',{flag:'wx',mode:0o600});\n`;
    const program = prefix + helper;
    const payload = { arm: 'on', label, enabled: true, kill,
      mapping: { mode: 'AWAIT_PREFIX', name: 'execution/localExecutionWithHooks/run/coordinator.invoke:' },
      floor: state.head.canonicalTime, configFile: selectedConfig, traceFile, reachedFile, intentId: operation.intentId,
      callsFile, name: ticket.name, args: relayTitle, report: f.report(), anchoring,
      immutables: { destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
        publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' } };
    save(`${label}-program.mjs`, program, true); save(`${label}-input.json`, payload);
    const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', program],
      { encoding: 'utf8', input: encode(payload), timeout: 25_000 });
    save(`${label}-stdout.log`, child.stdout ?? '', true); save(`${label}-stderr.log`, child.stderr ?? '', true);
    const identity = fs.existsSync(identityFile) ? JSON.parse(fs.readFileSync(identityFile, 'utf8')) : null;
    const reached = fs.existsSync(reachedFile) ? JSON.parse(fs.readFileSync(reachedFile, 'utf8')) : null;
    const traceBytes = fs.existsSync(traceFile) ? fs.readFileSync(traceFile) : Buffer.alloc(0);
    save(`${label}-trace.jsonl`, traceBytes, true);
    const receipt = { pid: child.pid, identity, status: child.status, signal: child.signal,
      error: child.error === undefined ? null : { code: child.error.code, message: child.error.message },
      programSha256: sha(Buffer.from(program)), reusedHelperProgramSha256: helperSha256, reached };
    save(`${label}-child.json`, receipt);
    assert.equal(child.error, undefined, child.stderr); assert.equal(identity?.pid, child.pid); assert.equal(identity?.ppid, process.pid);
    const trace = traceBytes.toString('utf8').split('\n').filter(Boolean).map(line => JSON.parse(line));
    if (kill) {
      // MR-334: process.kill(pid, 'SIGKILL') ends the process abruptly on every platform, but Windows has no signals: there the
      // child ends with status 1 and no signal. So the kill is proven by the marker the child writes and flushes just before it
      // kills itself (reachedFile, support/relay-paired200-child.mjs), with nothing written after it (stdout empty, the trace
      // ending at REACHED, below); a crash before the marker leaves no reached file. POSIX keeps the signal itself.
      // MR-351 row 03: the child ran no JavaScript after its kill. A child told to kill itself writes an EXIT row from its 'exit'
      // handler when it ends any other way (an exception after the marker, process.exit, a run past the kill point); a kill runs
      // no handler. On Windows a kill and an uncaught exception both end with status 1, so this row is what proves the kill there.
      assert.deepEqual(trace.filter(row => row.eventType === 'EXIT'), [], 'the child ended by its kill, not by an exception or an exit after the marker');
      if (process.platform === 'win32') { assert.equal(child.status, 1); assert.equal(child.signal, null); }
      else { assert.equal(child.status, null); assert.equal(child.signal, 'SIGKILL'); }
      assert.ok(reached !== null, 'the kill marker was written: the child reached its kill');
      assert.equal(child.stdout, '');
      assert.equal(reached.kind, 'AWAIT'); assert.ok(reached.name.startsWith(payload.mapping.name));
      assert.equal(reached.attemptPresent, false); assert.equal(reached.providerCount, 0);
      assert.equal(reached.lastEvent.type, 'RELAY_RESULT_RECORDED'); assert.equal(reached.lastEvent.kind, 'ANCHORED');
      assert.equal(reached.history.sha256, sha(f.historyBytes())); assert.equal(reached.history.bytes, f.historyBytes().length);
      assert.ok(trace.some(row => row.eventType === 'TRACE' && row.kind === 'AWAIT' && row.name === 'gateway/relay-await-003'));
      assert.equal(trace.filter(row => row.eventType === 'TRACE' && row.kind === 'DISPATCH_START').length, 0);
      // MR-366: the contrast must prove the kill happened, not only its side-signals: on both platforms the trace ends at REACHED
      // and the child never wrote CHILD_RESOURCES (the row a child that ran on past its kill point writes after Gateway.run).
      assert.equal(trace.at(-1).eventType, 'REACHED');
      assert.equal(trace.filter(row => row.eventType === 'CHILD_RESOURCES').length, 0, 'the child did not run on past its kill');
    } else {
      assert.equal(child.status, 0, child.stdout + child.stderr); assert.equal(child.signal, null);
      receipt.answer = JSON.parse(child.stdout); assert.equal(reached, null);
    }
    return receipt;
  }
  const killed = gatewayChild('g1-P4', configFile, true);
  const anchored = f.state(), chain = anchored.relays.get(operation.intentId), declaration = anchored.intentDeclarations.get(operation.intentId);
  assert.equal(chain.status, 'ANCHORED'); assert.equal(chain.storageId, config.storageId); noSend();
  const relayRows = anchored.events.filter(event => event.type.startsWith('RELAY_') && event.data.intentId === operation.intentId);
  assert.deepEqual(relayRows.map(event => event.type === 'RELAY_RESULT_RECORDED' ? event.data.kind : event.type), ['RELAY_INTENT_RECORDED', 'ANCHORED']);
  const request = f.requestPath(), requestZ = join(storageZ, basename(request));
  assert.equal(fs.existsSync(request), true); assert.equal(fs.existsSync(requestZ), false);
  const retained = JSON.parse(fs.readFileSync(request, 'utf8'));
  assert.equal(retained.operationId, operation.intentId); assert.equal(retained.termsCommitment, declaration.data.termsCommitment);
  save('fixture-P4-history.jsonl', f.historyBytes(), true);
  save('fixture-P4-request.json', fs.readFileSync(request), true);
  const beforeG2 = f.historyBytes(), negative = gatewayChild('g2-no-retained-request', secondConfig, false);
  // G2's own folder has no kept request, though the history shows the job as admitted: since 1f2945c7 the outcome is unknown, not "not dispatched".
  assert.equal(negative.answer.status, 'OUTCOME_UNKNOWN'); assert.equal(negative.answer.reason, 'ADMISSION_MISMATCH'); assert.match(negative.answer.notice, /kept request of this job is gone/);
  assert.deepEqual(f.historyBytes(), beforeG2, 'G2 adds no relay or history row'); noSend();
  assert.equal(fs.existsSync(requestZ), false);
  save('fixture-G2-negative-history.jsonl', f.historyBytes(), true);
  const listing = Object.fromEntries([['X', config.storage], ['Z', storageZ]].map(([label, folder]) => {
    const names = fs.readdirSync(folder).sort(); assert.equal(names.some(name => name.includes('relay')), false); return [label, names];
  }));
  const fixture = { source: 'actual G1 loadGatewayConfig/createGateway/Gateway.run; accepted exported single-child P4 protocol',
    helperSha256, configurations: { G1: configFile, G2: secondConfig }, H: f.local.historyFile,
    storage: { X: config.storage, Z: storageZ }, killed, G2: negative, N0: listing,
    Q: { path: request, sha256: sha(fs.readFileSync(request)), termsCommitment: declaration.data.termsCommitment, absentInZ: true },
    beforeAnyDispatch: true, ticketFiles: tickets(), providerCalls: f.countCalls(), attemptInX: false, attemptInZ: false,
    anchoringScope: 'Synthetic offline report custody; actual signed Gateway registration/ANCHORED rows; no chain/VM qualification' };
  save('literal-fixture.json', fixture);
  return { operation, config: readGatewayConfig(configFile), configFile, storageZ, fixture };
}

function preloadSource({ historyFile, aliases, sidefilePaths, absentMemberPaths, aliasPath, output, ownerOnlyModeEnforced }) {
  return `
import fs from 'node:fs';
import crypto from 'node:crypto';
import {createRequire,syncBuiltinESMExports} from 'node:module';
import {fileURLToPath} from 'node:url';
import {installLogicalNodeReadObserver} from ${JSON.stringify(OBSERVER)};
const originalWrite=fs.writeFileSync;
const signDescriptor=Object.getOwnPropertyDescriptor(crypto,'sign');let signs=0;
Object.defineProperty(crypto,'sign',{...signDescriptor,value:function(...args){signs++;return Reflect.apply(signDescriptor.value,this,args)}});
const observer=installLogicalNodeReadObserver({historyFile:${JSON.stringify(historyFile)},aliases:${JSON.stringify(aliases)},sidefilePaths:${JSON.stringify(sidefilePaths)},absentMemberPaths:${JSON.stringify(absentMemberPaths)},ownerOnlyModeEnforced:${JSON.stringify(ownerOnlyModeEnforced)}});
syncBuiltinESMExports();
// Product graph loads ONLY after all native API wrappers have been installed.
const store=await import(${JSON.stringify(STORE)}), adapter=await import(${JSON.stringify(ADAPTER)});
const {observeRelayHost}=await import(${JSON.stringify(HOST)});
const seams=await import(${JSON.stringify(SEAMS)});
const coreResolution=createRequire(${JSON.stringify(OPERATIONS)}).resolve('@ramex-labs/irontrellis/adapter');
if(coreResolution!==fileURLToPath(${JSON.stringify(ADAPTER)})||store.openRelayOperator!==adapter.openRelayOperator||!seams.SEAMS_LIVE)
 throw Error('TEST03 actual CLI must resolve the own shared Core graph');
const beforeCore=seams.snapshotHistoryReadsForTests(),beforeNode=observer.snapshot();
const beforeNamespaceKeys=Reflect.ownKeys(seams.HISTORY_READS),storeCounterKeys=Object.keys(seams.storeCounters);
if(beforeNamespaceKeys.length)throw Error('TEST03 live namespace must default empty');
if(beforeCore.captureEnabled||beforeCore.counter||beforeCore.entries.length||beforeCore.spans.length||beforeCore.errors.length)
 throw Error('TEST03 Core capture must default off');
if(beforeNode.captureEnabled||beforeNode.events.length||beforeNode.spans.length||beforeNode.errors.length)
 throw Error('TEST03 Node capture must default off');
const probe=store.openHistoryStore(${JSON.stringify(historyFile)},{witness:false}),canonical=probe.path;probe.close();
observer.bindCanonicalHistory(canonical,${JSON.stringify(aliases)});
for(const alias of [...${JSON.stringify(aliases)},canonical])seams.bindHistoryReadPathForTests(alias,canonical);
seams.startHistoryReadCaptureForTests();seams.resetHistoryReadsForTests();
const callbacks=Object.getOwnPropertyDescriptors(seams.HISTORY_READS);
observer.attachHostBridge(seams.HISTORY_READS);observer.startCapture();
const sameDescriptor=(a,b)=>a&&b&&a.value===b.value&&a.writable===b.writable&&a.configurable===b.configurable&&a.enumerable===b.enumerable;
process.on('exit',exitCode=>{
 const controlErrors=[];let positiveCore=null,positiveNode=null,core=null,node=null,restoration=null,bridgeRestored=false,captureStopped=false;
 const cliH2Trace=seams.h2Trace.map(entry=>({...entry}));
 const digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
 try{
  positiveCore=observeRelayHost('target-history-positive-core','same-process-core',canonical,()=>{
   const known=store.openHistoryStore(canonical,{witness:false});try{return{rows:known.readAll().length}}finally{known.close()}
  });
 }catch(error){controlErrors.push({phase:'Core-positive',message:String(error?.stack??error)})}
 try{
  positiveNode=observeRelayHost('target-history-positive-node','same-process-node',canonical,()=>{
   const direct=fs.readFileSync(canonical),fd=fs.openSync(canonical,fs.constants.O_RDONLY);let viaFD;
   try{viaFD=fs.readFileSync(fd)}finally{fs.closeSync(fd)}
   const alias=${JSON.stringify(aliasPath)},viaAlias=alias===null?null:fs.readFileSync(alias);
   return{canonical,alias,pathBytes:direct.length,fdBytes:viaFD.length,aliasBytes:viaAlias===null?null:viaAlias.length,
    pathSha256:digest(direct),fdSha256:digest(viaFD),aliasSha256:viaAlias===null?null:digest(viaAlias)};
  });
 }catch(error){controlErrors.push({phase:'Node-positive',message:String(error?.stack??error)})}
 try{core=seams.snapshotHistoryReadsForTests();node=observer.snapshot()}catch(error){controlErrors.push({phase:'snapshot',message:String(error?.stack??error)})}
 try{
  observer.detachHostBridge();bridgeRestored=Object.keys(callbacks).every(name=>sameDescriptor(Object.getOwnPropertyDescriptor(seams.HISTORY_READS,name),callbacks[name]));
  observer.stopCapture();seams.stopHistoryReadCaptureForTests();captureStopped=Reflect.ownKeys(seams.HISTORY_READS).length===0&&!seams.snapshotHistoryReadsForTests().captureEnabled;
 }catch(error){controlErrors.push({phase:'stop',message:String(error?.stack??error)})}
 try{restoration=observer.restoreNative()}catch(error){controlErrors.push({phase:'native-restore',message:String(error?.stack??error)})}
 try{Object.defineProperty(crypto,'sign',signDescriptor);syncBuiltinESMExports()}catch(error){controlErrors.push({phase:'sign-restore',message:String(error?.stack??error)})}
 const signerRestored=sameDescriptor(Object.getOwnPropertyDescriptor(crypto,'sign'),signDescriptor);
 const data={authoritative:true,phase:'final-after-actual-CLI-and-connected-positives',pid:process.pid,exitCode,
  canonicalHistoryPath:canonical,aliases:${JSON.stringify(aliases)},registeredAbsentMemberPaths:${JSON.stringify(absentMemberPaths)},coreResolution,nativeSignCalls:signs,
  beforeCore,beforeNode,beforeNamespaceKeys,storeCounterKeys,core,node,positiveCore,positiveNode,controlErrors,bridgeRestored,captureStopped,restoration,signerRestored,
  cliH2Trace,finalH2Trace:seams.h2Trace.map(entry=>({...entry})),
  units:{core:'existing instrumented Core entries',nodeOpen:'Node logical open API invocations',nodeRead:'Node logical read API invocations',neverSummed:true},
  scope:'Prototype of finite current synchronous source/identity domain only; no physical IO count, arbitrary future reader/alias or E05 acceptance claim'};
 try{originalWrite(${JSON.stringify(output)},JSON.stringify(data,null,2)+'\\n',{flag:'wx'})}catch{/* missing evidence fails parent */}
});
`;
}

test('E05 merged-source v2 literal AT110(e): P4-killed G1 CLI retains separate Core and Node logical host-read gates', { timeout: 90_000 }, async t => {
  const variant = process.env.IRONTRELLIS_TEST03_DECLARED_VARIANT ?? 'baseline';
  const oracle = assertCurrentReaderSource({ rootURL: ROOT, variant });
  assert.equal(oracle.sourceOraclePassed, true);
  const f = await relayStorageFixture(t, { label: 'logical-node-literal-e' });
  const directory = process.env.IRONTRELLIS_TEST03_NODE_EVIDENCE
    ? resolve(process.env.IRONTRELLIS_TEST03_NODE_EVIDENCE) : join(f.directory, 'logical-node-artifacts');
  fs.mkdirSync(directory, { recursive: true });
  const save = (name, value, raw = false) => fs.writeFileSync(join(directory, name), raw ? value : encode(value), { flag: 'wx' });
  save('source-oracle.json', oracle);
  const operator = await f.installOperator();
  const { operation, config, configFile, storageZ, fixture } = await literalFixture(f, operator, save);
  const beforeState = f.state(), before = f.historyBytes(), paths = f.paths(operation.intentId);
  assert.equal(beforeState.relays.get(operation.intentId).status, 'ANCHORED');
  assert.equal(fs.existsSync(paths.attempt), false); assert.equal(f.countCalls(), 0);
  const anchors = fs.readdirSync(dirname(f.local.historyFile)).filter(name => name.startsWith(basename(f.local.historyFile) + '.attempt-storage-'));
  assert.equal(anchors.length, 2);
  const anchor = anchors.find(name => JSON.parse(fs.readFileSync(join(dirname(f.local.historyFile), name), 'utf8')).storage === config.storage);
  assert.ok(anchor);
  const sidePaths = { marker: join(f.config.storage, 'irontrellis-storage-generation.json'),
    anchor: join(dirname(f.local.historyFile), anchor), request: f.requestPath(operation.intentId) };
  const sideBytes = Object.fromEntries(Object.entries(sidePaths).map(([name, path]) => [name, fs.readFileSync(path)]));
  // Capability probe, not an account check: a Windows account without the symlink privilege (not an administrator, no
  // developer mode) is refused with EPERM. Only there is the alias arm (its registration and its read) skipped and counted.
  let aliasPath = join(f.directory, 'known-H-symlink');
  try { fs.symlinkSync(f.local.historyFile, aliasPath); }
  catch (error) {
    if (process.platform !== 'win32' || error?.code !== 'EPERM') throw error;
    assert.throws(() => fs.lstatSync(aliasPath), { code: 'ENOENT' }, 'the refused symlink left no alias behind');
    aliasPath = null;
    await t.test('AT110 known-H symbolic-link alias arm (alias registration and alias read)', { skip:
      'creating a symbolic link was refused with EPERM: this Windows account lacks the symlink privilege; the alias registration ' +
      'and the alias read and its assertions are skipped, the canonical-path and fd arms still run' }, () => {});
  }
  save('history-before.jsonl', before, true);
  for (const [name, bytes] of Object.entries(sideBytes)) save(`side-${name}-before.json`, bytes, true);
  // Candidate02: finite readLiveFamily member provenance, distinct from present sidefile paths. The native baseline's
  // five unknown ENOENT events remain retained; this explicitly registered edition does not change their API units.
  const canonicalStorage = fs.realpathSync(config.storage), parentStat = fs.lstatSync(canonicalStorage, { bigint: true });
  assert.equal(canonicalStorage, resolve(config.storage));
  assert.equal(parentStat.isDirectory(), true); assert.equal(parentStat.isSymbolicLink(), false);
  // MR-412 (#8): the storage folder's POSIX privacy is checked where the product checks it (ownerOnlyModeEnforced; on Windows
  // the folder is private by its ACL and stat().mode is synthesised, 0o666). The diagnostic shows which ran.
  const modeChecked = ownerOnlyModeEnforced();
  if (modeChecked) assert.equal(Number(parentStat.mode) & 0o077, 0);
  t.diagnostic(`AT110 storage folder owner-only mode check: ${modeChecked ? 'ran' : 'not applicable here (ACL privacy)'}`);
  if (typeof process.getuid === 'function') assert.equal(parentStat.uid.toString(), String(process.getuid()));
  const nativeIdentity = stat => ({ dev: stat.dev.toString(), ino: stat.ino.toString(), nlink: stat.nlink.toString(), scalarType: 'bigint-decimal' });
  const targetIdentity = nativeIdentity(fs.lstatSync(f.local.historyFile, { bigint: true }));
  const stem = operation.intentId.slice(operation.intentId.indexOf(':') + 1); assert.match(stem, /^[0-9a-f]{64}$/);
  const memberSuffixes = ['attempt.json', 'report.json', 'stopping.json', 'recovery-permit.json', 'recovery-used.json'];
  const absentMemberPaths = memberSuffixes.map(member => join(canonicalStorage, `${stem}.${member}`));
  const preAbsence = absentMemberPaths.map((path, index) => {
    let code = null;
    try { fs.lstatSync(path, { bigint: true }); } catch (error) { code = error.code; }
    assert.equal(code, 'ENOENT', `${path}: caller verifies actual native absence before registration`);
    assert.equal(dirname(path), canonicalStorage);
    return { path, parentPath: canonicalStorage, stem, member: memberSuffixes[index], childLstat: code };
  });
  assert.equal(new Set(absentMemberPaths).size, 5);
  for (const path of absentMemberPaths) assert.equal(Object.values(sidePaths).includes(path) || path === f.local.historyFile || path === aliasPath || dirname(path) === storageZ, false);
  save('fixture-absent-members.json', { source: 'pinned readLiveFamily constant member list, G1 configured storage only',
    parent: { identity: nativeIdentity(parentStat), uid: parentStat.uid.toString(), mode: parentStat.mode.toString(), canonicalPath: canonicalStorage },
    targetIdentity, members: preAbsence, residual: 'native before/after binding retains the reviewed swap-and-restore residual; no arbitrary path or errno exemption' });
  const observed = join(f.directory, 'logical-node-final.json'), preload = join(f.directory, 'logical-node-preload.mjs');
  fs.writeFileSync(preload, preloadSource({ historyFile: f.local.historyFile,
    aliases: [config.historyFile, f.local.historyFile, ...(aliasPath === null ? [] : [aliasPath])],
    sidefilePaths: Object.values(sidePaths), absentMemberPaths, aliasPath, output: observed, ownerOnlyModeEnforced: modeChecked }), { mode: 0o600, flag: 'wx' });
  save('preload.mjs', fs.readFileSync(preload), true);
  const commandId = 'logical-node:cancel', eventId = relayCommandRowId(operation.intentId, commandId);
  const argv = ['--import', pathToFileURL(preload).href, OPS, 'relay-cancel', '--config', configFile, '--operation', operation.intentId,
    '--command-id', commandId, '--operator-session', operator.session, '--operator-key', operator.keyFile, '--reason', 'logical-node-prototype'];
  const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 45_000 });
  save('cli-stdout.log', child.stdout ?? '', true); save('cli-stderr.log', child.stderr ?? '', true);
  save('cli-result.json', { argv: [process.execPath, ...argv], status: child.status, signal: child.signal,
    error: child.error === undefined ? null : { code: child.error.code ?? null, message: child.error.message }, variant });
  if (fs.existsSync(observed)) save('authoritative-observation.json', fs.readFileSync(observed), true);
  const after = f.historyBytes(), afterState = f.state(); save('history-after.jsonl', after, true);
  const sideProof = {};
  for (const [name, path] of Object.entries(sidePaths)) {
    const bytes = fs.readFileSync(path); save(`side-${name}-after.json`, bytes, true);
    sideProof[name] = { before: sha(sideBytes[name]), after: sha(bytes), unchanged: bytes.equals(sideBytes[name]) };
  }
  save('history-proof.json', { before: { sha256: sha(before), bytes: before.length, head: beforeState.head },
    after: { sha256: sha(after), bytes: after.length, head: afterState.head }, prefixUnchanged: after.subarray(0, before.length).equals(before), sideProof });
  assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null); assert.equal(child.status, 0, child.stdout + child.stderr);
  const answer = JSON.parse(child.stdout); assert.equal(answer.status, 'RECORDED'); assert.equal(answer.written, true); assert.equal(answer.eventId, eventId);
  const added = afterState.events.slice(beforeState.events.length); assert.equal(added.length, 1);
  assert.equal(added[0].type, 'RELAY_COMPENSATION_RECORDED'); assert.equal(added[0].data.kind, 'CANCELLED'); assert.equal(added[0].id, answer.eventId);
  assert.equal(after.subarray(0, before.length).equals(before), true);
  for (const value of Object.values(sideProof)) assert.equal(value.unchanged, true);
  assert.equal(fs.existsSync(paths.attempt), false); assert.equal(f.countCalls(), 0);
  assert.deepEqual(fs.readdirSync(dirname(f.local.historyFile)).filter(name => /^ticket-\d+\.json$/.test(name)), []);
  for (const folder of [config.storage, storageZ]) assert.equal(fs.readdirSync(folder).some(name => name.includes('relay')), false);
  const data = JSON.parse(fs.readFileSync(observed, 'utf8')), core = data.core, node = data.node;
  // The observer's storage-folder privacy check: on POSIX its uid and mode comparison ran (never skipped there); where the
  // product does not enforce owner-only modes the comparison is skipped, its premise checked, and the skip is counted here.
  const privacy = [...new Set(node.absentMemberRegistration.map(item => JSON.stringify(item.parent.privacy)))].map(text => JSON.parse(text));
  assert.equal(privacy.length, 1, 'one storage folder, one privacy verdict');
  if (modeChecked) assert.deepEqual(privacy[0], { check: 'uid-and-mode', skipReason: null }, 'on POSIX the observer compared uid and mode');
  else {
    assert.equal(privacy[0].check, 'acl-premise'); assert.equal(typeof privacy[0].skipReason, 'string');
    await t.test('AT110 observer storage-folder uid and owner-only mode comparison', { skip: privacy[0].skipReason }, () => {});
  }
  assert.equal(data.authoritative, true); assert.equal(data.phase, 'final-after-actual-CLI-and-connected-positives');
  assert.equal(data.canonicalHistoryPath, fs.realpathSync(f.local.historyFile));
  assert.equal(data.nativeSignCalls, 1); assert.equal(data.signerRestored, true); assert.deepEqual(data.controlErrors, []);
  assert.deepEqual(data.beforeNamespaceKeys, []);
  assert.deepEqual(data.storeCounterKeys, ['fullReplays', 'resumes', 'snapshotRebuilds', 'rootRecomputations', 'poolPrefixHashes', 'poolPrefixBytes', 'poolReloads', 'packedItemIndexBuilds', 'packedItemIndexEvents']);
  assert.equal(data.bridgeRestored, true); assert.equal(data.captureStopped, true);
  assert.equal(data.restoration.descriptorsRestored, true); assert.deepEqual(data.restoration.errors, []);
  assert.deepEqual(core.errors, []); assert.equal(core.unknownAttributions, 0); assert.equal(core.pendingEntries, 0); assert.equal(core.pendingSpans, 0);
  assert.deepEqual(node.errors, []); assert.equal(node.unknownAttributions, 0); assert.equal(node.pendingEntries, 0);
  assert.equal(node.pendingSpans, 0); assert.equal(node.lateTargetEntries, 0); assert.equal(node.droppedEvents, 0);
  // unknownAttributions is fail-closed for protected host/positive spans. Keep
  // unscoped failed metadata probes visible without claiming global coverage.
  const outsideUnknown = node.events.filter(event => !event.attributionComplete && event.spanIds.length === 0);
  assert.equal(node.events.filter(event => !event.attributionComplete && event.spanIds.length > 0).length, 0);
  save('observation-scope.json', { protectedUnknownAttributions: node.unknownAttributions,
    outsideUnknownEvents: outsideUnknown, claim: 'zero unknown attribution in protected spans only; no whole-process fully-attributed claim' });
  // Preserve actual outside-host acquisition data without manufacturing a fixed QUERY total or claiming a per-entry
  // phase join that the independent Core ledger/H2 event streams do not carry. The v2 oracle source-binds the owners.
  const outsideCore = core.entries.filter(entry => entry.spanIds.length === 0);
  save('outside-acquisition-phases.json', {
    sourceBoundSemanticPhases: [
      { owner: 'openRelayOperator construction', phase: 'ordinary initial validation before command work' },
      { owner: 'operator view/new-command decision', phase: 'ordinary QUERY before prospective write' },
      { owner: 'operator.recordReadFacts', phase: 'ordinary QUERY acquiring selector-bound compact facts outside host/SIGN' },
      { owner: 'session writer', phase: 'prospective validation and current locked projection before actual host invocation' },
    ],
    outsideCoreEntries: outsideCore, cliH2Trace: data.cliH2Trace, finalH2Trace: data.finalH2Trace,
    runtimeAttribution: 'Raw Core entry and H2 sequences retained; they do not provide a reliable per-entry cross-ledger phase join. No fixed expected QUERY total and no blanket callback exemption.',
    protectedClaim: 'All actual host Core target-H entries and Node target-H opens/reads/unknown/late remain independently zero.',
  });
  const actualNames = ['relayHostCheck', 'relayDispatchNotStarted'];
  const cs = actualNames.map(name => core.spans.filter(span => span.name === name));
  const ns = actualNames.map(name => node.spans.filter(span => span.name === name));
  assert.deepEqual(cs.map(values => values.length), [1, 1]); assert.deepEqual(ns.map(values => values.length), [1, 1]);
  for (let i = 0; i < 2; i++) {
    const c = cs[i][0], n = ns[i][0];
    assert.equal(c.intentId, operation.intentId); assert.equal(n.intentId, operation.intentId);
    assert.equal(c.canonicalHistoryPath, data.canonicalHistoryPath); assert.equal(n.canonicalHistoryPath, data.canonicalHistoryPath);
    assert.equal(c.outcome, 'returned'); assert.equal(n.outcome, 'returned');
    assert.ok(c.exitSequence !== null && n.exitSequence !== null && c.leaveSequence !== null && n.leaveSequence !== null);
    assert.deepEqual(c.targetEntryIds, []); assert.deepEqual(c.afterExitTargetEntryIds, []);
    for (const sidePath of Object.values(sidePaths))
      assert.ok(node.events.some(event => n.entryIds.includes(event.id) && event.family === 'read'
        && event.role === 'host-sidefile' && event.canonicalPath === sidePath && event.outcome === 'returned'),
      'actual current host reader binding was observed for each retained sidefile');
  }
  assert.equal(cs[1][0].parentId, cs[0][0].id); assert.equal(ns[1][0].parentId, ns[0][0].id);
  const outerIds = ns[0][0].entryIds, innerIds = ns[1][0].entryIds;
  assert.ok(innerIds.length > 0, 'the nested actual host performed observed side-file work');
  assert.equal(innerIds.every(id => outerIds.includes(id)), true, 'nested spans share global Node event ids');
  assert.equal(new Set(node.events.map(event => event.id)).size, node.events.length, 'one global event per Node invocation');
  save('nested-event-proof.json', { outerIds, innerIds, sharedIds: innerIds.filter(id => outerIds.includes(id)),
    targetReadIds: ns.map(values => values[0].targetReadEntryIds), globalIdsNotSummed: true });
  assert.deepEqual(data.registeredAbsentMemberPaths, absentMemberPaths);
  assert.deepEqual(node.absentMemberRegistration.map(item => item.path).sort(), [...absentMemberPaths].sort());
  const knownAbsentEvents = node.events.filter(event => event.role === 'registered-reader-member-absent' && event.spanIds.includes(ns[1][0].id));
  for (const path of absentMemberPaths) {
    const registration = node.absentMemberRegistration.find(item => item.path === path);
    assert.equal(registration.parentPath, canonicalStorage); assert.equal(registration.stem, stem);
    assert.equal(typeof registration.member, 'string'); assert.ok(registration.member.length > 0);
    assert.deepEqual(registration.parent.identity, nativeIdentity(parentStat));
    const matched = knownAbsentEvents.filter(event => event.resolvedPath === path);
    assert.ok(matched.length > 0, `${path}: original native invocation remains present, never suppressed`);
    for (const event of matched) {
      assert.equal(event.api, 'fs.openSync'); assert.equal(event.family, 'open'); assert.equal(event.outcome, 'threw');
      assert.equal(event.nativeError.code, 'ENOENT'); assert.equal(event.nativeENOENT, true);
      assert.equal(event.attributionComplete, true); assert.equal(event.unknownRecorded, false); assert.equal(event.registeredAbsenceVerified, true);
      assert.equal(event.spanIds.includes(ns[0][0].id), true);
      assert.deepEqual(event.registeredMember, { stem: registration.stem, member: registration.member, parentPath: registration.parentPath });
      const entered = event.registeredAbsenceAtEntry, afterAbsence = event.registeredAbsenceAfter;
      assert.equal(entered.allAncestorsUnsettled, true);
      assert.equal(entered.metadata.childLstat, 'ENOENT'); assert.equal(afterAbsence.childLstat, 'ENOENT');
      assert.deepEqual(entered.metadata.parent.identity, nativeIdentity(parentStat));
      assert.equal(entered.metadata.parent.canonicalPath, canonicalStorage);
      assert.deepEqual(afterAbsence.parent, entered.metadata.parent);
      assert.deepEqual(entered.metadata.targetIdentity, targetIdentity); assert.deepEqual(afterAbsence.targetIdentity, targetIdentity);
    }
  }
  assert.equal(knownAbsentEvents.every(event => absentMemberPaths.includes(event.resolvedPath)), true);
  save('registered-absence-proof.json', { registration: node.absentMemberRegistration, matchedEvents: knownAbsentEvents,
    noSuppression: true, exactG1PathsOnly: true, perPathCountsNotTuned: true, globalIdsNotSummed: true });
  const cp = core.spans.find(span => span.name === 'target-history-positive-core');
  const np = node.spans.find(span => span.name === 'target-history-positive-core');
  const cr = core.spans.find(span => span.name === 'target-history-positive-node');
  const nr = node.spans.find(span => span.name === 'target-history-positive-node');
  assert.ok(data.positiveCore.rows > 0 && cp.targetEntryIds.length > 0);
  assert.ok(np.targetOpenEntryIds.length > 0 && np.targetReadEntryIds.length > 0);
  assert.deepEqual(cr.targetEntryIds, []); assert.ok(nr.targetOpenEntryIds.length > 0 && nr.targetReadEntryIds.length > 0);
  assert.ok(data.positiveNode.pathBytes > 0 && data.positiveNode.fdBytes > 0);
  assert.equal(data.positiveNode.pathSha256, sha(after)); assert.equal(data.positiveNode.fdSha256, sha(after));
  if (aliasPath !== null) { assert.ok(data.positiveNode.aliasBytes > 0); assert.equal(data.positiveNode.aliasSha256, sha(after)); }
  else assert.deepEqual([data.positiveNode.alias, data.positiveNode.aliasBytes], [null, null], 'skipped alias arm read nothing (counted skip above)');
  const targetIds = ns.map(values => values[0].targetReadEntryIds);
  t.diagnostic(JSON.stringify({ prototypeOnly: true, variant, answer: answer.status, nativeSigns: data.nativeSignCalls,
    literalFixture: { G1: 'actual Gateway registered+anchored, child SIGKILL at P4', killedPID: fixture.killed.pid,
      G2: fixture.G2.answer.status, beforeAnyDispatch: fixture.beforeAnyDispatch },
    protectedUnknownAttributions: node.unknownAttributions, outsideUnknownEvents: outsideUnknown.length,
    HprefixUnchanged: true, U: 0, CoreHostEntries: cs.map(values => values[0].targetEntryIds), NodeHostReadEntryIds: targetIds,
    NodeHostOpenEntryIds: ns.map(values => values[0].targetOpenEntryIds), CorePositive: cp.targetEntryIds.length,
    NodePositive: { open: nr.targetOpenEntryIds.length, read: nr.targetReadEntryIds.length }, unitsNeverSummed: true }));
  // FIRST target-host zero oracle: the separately declared benign raw-read
  // mutant must be red here with one shared added event in BOTH actual spans.
  assert.deepEqual(targetIds, [[], []], 'actual host Node logical-read entries must stay zero; Core marks alone are insufficient');
  assert.deepEqual(ns.map(values => values[0].targetOpenEntryIds), [[], []]);
});
