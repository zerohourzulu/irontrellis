// One isolated arm; launched only by the explicitly enabled paired200 test.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { canonicalEncode } from '@ramex-labs/irontrellis';
import { createGateway, operationIdentity } from '../../dist/gateway.js';
import { dispatchPaths } from '../../dist/dispatch-files.js';
import { encodeAnchorVerifyReport } from '../../dist/anchor-profile/index.js';
import { h2Trace, setH2AwaitHook } from '../../../core/test/support/seams-live.mjs';
import { relayStorageFixture } from './relay-storage-fixture.mjs';
import { childSource } from './relay-paired200-child.mjs';
import { loadPlan, PLAN_SHA256, sha, json, save, retain, inventory, checkpoint, verifyPrefix,
  operationFiles, categories, expectedCategories, globals, resources, errorData, manifest, directoryBytes } from './relay-paired200-data.mjs';

const input = JSON.parse(readFileSync(0, 'utf8'));
assert.ok(['on', 'off'].includes(input.arm)); assert.equal(process.env.RELAY_PAIRED200_RUN, '1');
const plan = loadPlan(input.planFile), enabled = input.arm === 'on', directory = input.directory;
const childProgram = childSource();
writeFileSync(join(directory, 'child-program.original.mjs'), childProgram, { mode: 0o600, flag: 'wx' });
const operationsDirectory = join(directory, 'operations'); mkdirSync(operationsDirectory, { recursive: true, mode: 0o700 });
let fixture, floor = 0, currentLabel = null, failure, result, emergency = false;
const cleanup = [], gateways = new Set(), records = [], boundaries = [], batchResources = [], started = performance.now();
const beforeResources = resources();


function calls() {
  const path = join(dirname(fixture.local.historyFile), 'tickets.calls.jsonl');
  return existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) : [];
}
function preserveOriginals(reason) {
  if (!fixture) return;
  const target = join(directory, reason === 'complete' ? 'originals' : `forensic-${reason}`);
  mkdirSync(target, { recursive: true, mode: 0o700 });
  const keep = (from, relative) => { if (existsSync(from)) retain(from, join(target, relative)); };
  keep(fixture.local.historyFile, 'history.jsonl'); keep(fixture.configFile, 'gateway.json');
  for (const suffix of ['.head', '.anchors', '.witness.json']) keep(fixture.local.historyFile + suffix, 'history.jsonl' + suffix);
  keep(join(dirname(fixture.local.historyFile), 'tickets.calls.jsonl'), 'provider.original.jsonl');
  for (const file of inventory(fixture.config.storage)) keep(join(fixture.config.storage, file.path), join('storage', file.path));
  for (const file of inventory(fixture.anchoring.reportDirectory)) keep(join(fixture.anchoring.reportDirectory, file.path), join('reports', file.path));
  save(join(target, 'retention.json'), { reason, currentLabel, recordsCompleted: records.length,
    history: checkpoint(fixture.local.historyFile), provider: checkpoint(join(dirname(fixture.local.historyFile), 'tickets.calls.jsonl')),
    storage: inventory(fixture.config.storage), resources: resources(), privateKeysArchived: false });
  manifest(target);
}
const watchdog = setTimeout(() => {
  emergency = true;
  try { preserveOriginals('watchdog'); save(join(directory, 'watchdog.json'), { currentLabel, records: records.length, fixtureDirectory: fixture?.directory, privateFixtureCleanupRequired: true, resources: resources() }); }
  finally { process.exit(124); }
}, input.perArmBudgetMs);
process.once('SIGTERM', () => {
  emergency = true;
  try { preserveOriginals('sigterm'); save(join(directory, 'signal.json'), { fixtureDirectory: fixture?.directory, privateFixtureCleanupRequired: true }); } finally { process.exit(124); }
});

try {
  fixture = await relayStorageFixture({ after: callback => cleanup.push(callback) }, { label: `paired200-${input.arm}` });
  await fixture.owner.setRelayPolicy({ connectorSession: fixture.connectorSigner.session, operatorSession: null, reason: 'paired200' });
  fixture.local.now = () => Math.max(Date.now(), floor);
  const config = fixture.config, ticket = config.operations.find(job => job.name === plan.jobTemplate.configuredJobName); assert.ok(ticket);
  const jobs = plan.operations.map(p => ({ ...ticket, ...p.jobPatch }));
  const callsFile = join(dirname(fixture.local.historyFile), 'tickets.calls.jsonl');
  const { readInstanceImmutables: _observer, ...anchoring } = fixture.anchoring;
  const immutables = { destination: fixture.trustRoot.destination, namespaceId: fixture.trustRoot.namespaceId,
    publisher: fixture.manifest.publisher, chainId: fixture.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' };
  const persist = () => {
    const report = fixture.report(), b = encodeAnchorVerifyReport(canonicalEncode(report));
    const path = join(fixture.anchoring.reportDirectory, b.reportDigest.slice(2) + '.json');
    if (existsSync(path)) assert.equal(readFileSync(path, 'utf8'), b.canonicalText); else fixture.persist(report);
  };
  for (let start = 0; start < 200; start += 32) {
    setH2AwaitHook(undefined);
    const configured = jobs.slice(start, start + 32); assert.ok(configured.length <= 32);
    writeFileSync(fixture.configFile, JSON.stringify({ ...config, operations: configured }) + '\n', { mode: 0o600 });
    retain(fixture.configFile, join(directory, `batch-${start}.gateway.original.json`));
    const g = await createGateway({ ...fixture.config, local: fixture.local, connectorSigner: fixture.connectorSigner,
      anchoring: fixture.anchoring, ...(enabled ? { relay: { expiresAfterMs: 60_000 } } : {}) });
    gateways.add(g); const resourceBeforeBatch = resources(); let batchFailure;
    try {
      for (let i = start; i < start + configured.length; i++) {
        assert.ok(performance.now() - started < input.perArmBudgetMs);
        const p = plan.operations[i], job = jobs[i], args = p.args;
        currentLabel = p.label; h2Trace.length = 0; setH2AwaitHook(undefined);
        const intentId = operationIdentity(fixture.local.domain, job.businessKey), paths = dispatchPaths(fixture.config.storage, intentId);
        if (p.kind === 'EXPIRED') {
          const wait = await g.run(job.name, args); assert.equal(wait.reason, 'DELAYED', JSON.stringify(wait));
          floor = enabled ? fixture.state().relays.get(intentId).expiresAt + 1 : fixture.local.now() + 60_001;
        }
        const operationDirectory = join(operationsDirectory, p.label); mkdirSync(operationDirectory, { mode: 0o700 });
        const before = { history: checkpoint(fixture.local.historyFile), provider: checkpoint(callsFile) };
        const mapping = enabled ? p.onCheckpoint : p.offCheckpoint;
        const reachedFile = join(operationDirectory, 'checkpoint-reached.json');
        const payload = { ...p, arm: input.arm, enabled, mapping, floor, configFile: fixture.configFile,
          traceFile: join(operationDirectory, 'child.trace.original.jsonl'), reachedFile, intentId, callsFile,
          name: job.name, args, report: fixture.report(), anchoring, immutables };
        const childInput = JSON.stringify(payload);
        writeFileSync(join(operationDirectory, 'input.original.json'), childInput, { mode: 0o600, flag: 'wx' });
        const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', childProgram], {
          encoding: 'utf8', timeout: 30_000, maxBuffer: 4_194_304, input: childInput,
        });
        const childReceipt = { status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
          ...(child.error ? { error: { code: child.error.code, message: child.error.message } } : {}) };
        save(join(operationDirectory, 'child-receipt.json'), childReceipt);
        assert.equal(child.error, undefined, child.error?.message);
        const afterChild = { history: checkpoint(fixture.local.historyFile), provider: checkpoint(callsFile) };
        verifyPrefix(fixture.local.historyFile, before.history); if (before.provider.present) verifyPrefix(callsFile, before.provider);
        let reached = null;
        if (p.kill) {
          assert.equal(child.signal, 'SIGKILL', child.stdout + child.stderr); assert.equal(existsSync(reachedFile), true);
          reached = json(reachedFile); assert.equal(reached.label, p.label); assert.equal(reached.arm, input.arm);
          verifyPrefix(fixture.local.historyFile, reached.history);
          if (mapping.mode === 'CUT') {
            assert.equal(reached.name, mapping.cut); assert.equal(reached.armedAt, mapping.armAt);
            if (mapping.cut === 'before-append') assert.deepEqual(reached.history, reached.armedState.history);
            else {
              const expectedType = mapping.targetEvent ?? ({ INTENT: 'RELAY_INTENT_RECORDED', ANCHORED: 'RELAY_RESULT_RECORDED', EXPIRED: 'RELAY_COMPENSATION_RECORDED' }[p.kind]);
              assert.equal(reached.lastEvent.type, expectedType); assert.equal(reached.lastEvent.intentId, intentId);
            }
          } else assert.equal(reached.kind, mapping.mode === 'MARK' ? 'MARK' : 'AWAIT');
        } else { assert.equal(child.signal, null); assert.equal(child.status, 0, child.stderr); assert.equal(JSON.parse(child.stdout).status, 'RESPONSE_RETAINED'); }
        const answers = []; let terminal;
        setH2AwaitHook(name => { if (name === 'gateway/await-018') persist(); });
        for (let retry = 0; retry < 3; retry++) {
          answers.push(await g.run(job.name, args));
          const sent = calls().filter(row => row.arguments.title === args.title).length;
          assert.ok(sent <= 1, `duplicate actual provider call ${p.label}`);
          terminal = enabled && fixture.state().relays.get(intentId)?.status === 'EXPIRED' ? 'EXPIRED'
            : sent === 1 ? 'DISPATCHED' : existsSync(paths.attempt) ? 'DISPATCH_STARTED' : undefined;
          if (terminal !== undefined) break;
        }
        setH2AwaitHook(undefined);
        const expectedTerminal = p.point === 5 ? 'DISPATCH_STARTED' : enabled && p.kind === 'EXPIRED' ? 'EXPIRED' : 'DISPATCHED';
        assert.equal(terminal, expectedTerminal, JSON.stringify({ p, answers }));
        const state = fixture.state(), sent = calls().filter(row => row.arguments.title === args.title).length;
        assert.equal(sent, terminal === 'DISPATCHED' ? 1 : 0);
        const events = state.events.map((event, position) => ({ event, position })).filter(row => row.event.data.intentId === intentId);
        assert.equal(events.filter(row => row.event.type === 'TRANSACTION_INTENT_ADMITTED').length, 1);
        assert.equal(events.filter(row => row.event.type === 'RELAY_INTENT_RECORDED').length, enabled ? 1 : 0);
        assert.equal(events.filter(row => row.event.type === 'RELAY_RESULT_RECORDED').length, enabled && terminal !== 'EXPIRED' ? 1 : 0);
        assert.equal(events.filter(row => row.event.type === 'RELAY_COMPENSATION_RECORDED' && row.event.data.kind === 'EXPIRED').length, enabled && terminal === 'EXPIRED' ? 1 : 0);
        const listing = inventory(fixture.config.storage); assert.equal(listing.some(f => f.path.split('/').some(name => name.includes('relay'))), false);
        const ownFiles = operationFiles(listing, intentId), kinds = categories(ownFiles); assert.deepEqual(kinds, expectedCategories(terminal));
        const after = { history: checkpoint(fixture.local.historyFile), provider: checkpoint(callsFile) };
        const record = { ...p, arm: input.arm, mapping, intentId, terminal, sends: sent, child: childReceipt, reached,
          answers, before, afterChild, after, categories: kinds, files: ownFiles,
          orderedEvents: events.map(({ event, position }) => ({ position, eventId: event.id, type: event.type, timestamp: event.timestamp,
            ...(Object.hasOwn(event.data, 'kind') ? { kind: event.data.kind } : {}) })) };
        records.push(record); boundaries.push(before, afterChild, after);
        save(join(operationDirectory, 'operation.json'), record); save(join(operationDirectory, 'parent.trace.json'), [...h2Trace]);
        appendFileSync(join(directory, 'operations.original.jsonl'), JSON.stringify(record) + '\n', { mode: 0o600 });
        h2Trace.length = 0;
        assert.ok(process.memoryUsage().rss <= 1_073_741_824, 'RESOURCE_RSS_LIMIT: sampled worker exceeds1GiB');
        assert.ok(directoryBytes(dirname(directory)) <= 209_715_200, 'RESOURCE_DISK_LIMIT: paired logical artifacts exceed200MiB');
        if ((i + 1) % 20 === 0) process.stdout.write(JSON.stringify({ arm: input.arm, completed: i + 1, providerRows: calls().length, elapsedMs: performance.now() - started }) + '\n');
      }
    } catch (error) {
      batchFailure = error;
      save(join(directory, `batch-${start}-primary-failure.json`), { currentLabel, error: errorData(error) });
      throw error;
    } finally {
      setH2AwaitHook(undefined);
      try { await g.close(); gateways.delete(g); }
      catch (error) {
        save(join(directory, `batch-${start}-close-failure.json`), errorData(error));
        if (!batchFailure) throw error;
      }
    }
    batchResources.push({ first: start, count: configured.length, before: resourceBeforeBatch, afterGatewayClose: resources() });
  }
  const provider = calls(), wanted = plan.operations.filter(p => !(p.point === 5 || enabled && p.kind === 'EXPIRED')).map(p => p.args.title);
  assert.deepEqual(provider.map(row => row.arguments.title), wanted); assert.equal(new Set(wanted).size, provider.length);
  for (const boundary of boundaries) {
    verifyPrefix(fixture.local.historyFile, boundary.history); if (boundary.provider.present) verifyPrefix(callsFile, boundary.provider);
  }
  const state = fixture.state(); if (!enabled) assert.equal(state.relays.size, 0);
  result = { status: 'PASS', arm: input.arm, enabled, planSHA256: PLAN_SHA256, childProgramSHA256: sha(Buffer.from(childProgram)), records,
    providerRows: provider.length, terminalCounts: Object.fromEntries(['DISPATCHED', 'EXPIRED', 'DISPATCH_STARTED'].map(kind => [kind, records.filter(r => r.terminal === kind).length])),
    storage: inventory(fixture.config.storage), historyHead: state.head, history: checkpoint(fixture.local.historyFile),
    resourcesBefore: beforeResources, resourcesAfterGatewayClose: resources(), batches: batchResources, elapsedMs: performance.now() - started };
} catch (error) {
  failure = error;
  save(join(directory, 'failure.json'), { currentLabel, completed: records.length, error: errorData(error), resources: resources() });
  if (currentLabel !== null) save(join(operationsDirectory, currentLabel, 'parent-failure.trace.json'), [...h2Trace]);
}
finally {
  clearTimeout(watchdog); setH2AwaitHook(undefined);
  for (const g of gateways) { try { await g.close(); } catch (error) { failure ??= error; save(join(directory, 'gateway-close-failure.json'), errorData(error)); } }
  try { preserveOriginals(failure ? 'failure' : 'complete'); } catch (error) {
    save(join(directory, 'retention-failure.json'), { error: errorData(error), fixtureDirectory: fixture?.directory,
      privateFixtureCleanupRequired: true, reason: 'Stop before automatic fixture deletion; original private temporary directory remains for root review.' });
    process.exit(125);
  }
  // The shared fixture runs its real N0/close/delete cleanup only after public
  // originals have been retained. No private key or fixture-directory copy.
  for (const callback of cleanup) { try { await callback(); } catch (error) { failure ??= error; save(join(directory, 'cleanup-failure.json'), errorData(error)); } }
  if (failure) { process.exitCode = 1; if (result) result.status = 'FAIL'; }
  if (result) save(join(directory, 'result.json'), result);
  manifest(directory);
  process.stdout.write(JSON.stringify({ arm: input.arm, status: failure ? 'FAIL' : 'PASS', completed: records.length,
    emergency, ...(failure ? { error: errorData(failure) } : {}) }) + '\n');
}
