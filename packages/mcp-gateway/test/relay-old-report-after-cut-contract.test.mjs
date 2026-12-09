// AT-050-G01 only: supplement the existing P3/truncation + CLI baseline.
// Actual Gateway/Core and a killed child; supplied report is synthetic offline
// custody, as in relay-storage-fixture.mjs, and proves no public-chain finality.
// Optional AT050_G01_EVIDENCE retains artifacts; otherwise ordinary tracked
// temporary storage is cleaned by this package's existing test hook.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { canonicalEncode, EngineError, IronTrellisError } from '@ramex-labs/irontrellis';
import { createGateway } from '../dist/gateway.js';
import { GatewayError } from '../dist/data.js';
import { encodeAnchorVerifyReport } from '../dist/anchor-profile/index.js';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
import { tracked } from './support/tmp.mjs';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const retainedEvidence = process.env.AT050_G01_EVIDENCE;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const typed = error => ({ type: error.constructor.name, name: error.name, code: error.code,
  ...(typeof error.detail?.reason === 'string' ? { reason: error.detail.reason } : {}) });

test('AT-050-G01: old-admission report cannot reopen a pinned cut; calibrated barrier request count stays zero', { timeout: 45_000 }, async t => {
  const evidence = retainedEvidence === undefined
    ? tracked(mkdtempSync(join(tmpdir(), 'relay-old-report-cut-')))
    : retainedEvidence;
  if (retainedEvidence !== undefined) mkdirSync(evidence, { mode: 0o700 }); // Never overwrite retained runs.
  const save = (name, value) => writeFileSync(join(evidence, name), value, { mode: 0o600, flag: 'wx' });
  const json = (name, value) => save(name, JSON.stringify(value, null, 2) + '\n');
  const result = { status: 'STARTED', scope: 'Native G01 supplement only, not full AT050/VM/chain qualification',
    reportCustody: 'Existing supplied synthetic offline report fixture; no real chain finality claim',
    startedUtc: new Date().toISOString(), requests: [], steps: [] };
  let full, cut, pin, f, calibration, unexpected;
  let requestCount = 0, phase = 'positive-control';
  try {
    f = await relayStorageFixture(t, { label: 'at050-g01-old-report' });
    const operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'at050-g01' });
    f.local.now = Date.now;
    const originalRead = f.anchoring.readInstanceImmutables;
    const anchoring = { ...f.anchoring, readInstanceImmutables(request) {
      requestCount += 1;
      result.requests.push({ phase, destination: request.destination, chainId: request.chainId });
      return originalRead(request); // Exact original Promise, no response/state substitution.
    } };
    const open = () => createGateway({ ...f.config, local: f.local, connectorSigner: f.connectorSigner,
      anchoring, relay: { expiresAfterMs: 60_000 } });

    // Connected same-process positive: this exact factory/options/callback can
    // reach the actual barrier. The counter is never reset or replaced.
    calibration = await open();
    assert.equal(requestCount, 1);
    await calibration.close(); calibration = undefined;
    result.positiveControl = { actualGatewayOpened: true, callbackRequests: requestCount, gatewayClosed: true };

    // Same actual P3 kill point as the retained AT050 baseline. The child opens
    // the real config and actual Gateway, then dies before report production.
    const { readInstanceImmutables: _callback, ...childAnchoring } = f.anchoring;
    const immutables = { destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
      publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED' };
    const childSource = `
import {readFileSync} from 'node:fs';
import {createGateway} from ${JSON.stringify(new URL('../dist/gateway.js', import.meta.url).href)};
import {loadGatewayConfig} from ${JSON.stringify(new URL('../dist/config.js', import.meta.url).href)};
import {setH2AwaitHook} from ${JSON.stringify(new URL('../../core/test/support/seams-live.mjs', import.meta.url).href)};
const p=JSON.parse(readFileSync(0,'utf8')),loaded=loadGatewayConfig(p.configFile);
setH2AwaitHook(name=>{if(name==='gateway/await-018')process.kill(process.pid,'SIGKILL');});
const anchoring={...p.anchoring,readInstanceImmutables(){return Promise.resolve(p.immutables);}};
const g=await createGateway({...loaded.options,anchoring,relay:{expiresAfterMs:60000}});
const r=await g.run('create_incident_ticket',p.title);await g.close();
throw new Error('P3_CRASH_POINT_NOT_REACHED '+JSON.stringify(r));
`;
    save('child-source.mjs', childSource);
    const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', childSource], {
      input: JSON.stringify({ configFile: f.configFile, anchoring: childAnchoring, immutables, title: relayTitle }),
      encoding: 'utf8', timeout: 15_000, maxBuffer: 1_048_576,
    });
    save('child.stdout.log', child.stdout ?? ''); save('child.stderr.log', child.stderr ?? '');
    result.child = { status: child.status, signal: child.signal, errorCode: child.error?.code ?? null };
    killedBySignal(child, child.stderr || child.stdout || String(child.error));
    const old = f.state(), admission = old.intentAdmissions.get(f.operationId), relay = old.relays.get(f.operationId);
    assert.ok(admission); assert.equal(relay.status, 'PENDING');
    assert.equal(old.eventHistoryHashes[admission.admissionHead.position], admission.admissionHead.hash);
    assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
    full = f.historyBytes(); pin = readFileSync(`${f.local.historyFile}.head`);
    save('history-before-cut.jsonl', full); save('pin-before-cut.json', pin);

    // Build/encode while the real full signed history exists; deliver only
    // after truncation. The report names exactly the old admitted prefix.
    const draft = f.report(), oldHead = { hash: admission.admissionHead.hash, position: admission.admissionHead.position };
    const oldReport = { ...draft, statement: { ...draft.statement, head: oldHead } };
    const encoded = encodeAnchorVerifyReport(canonicalEncode(oldReport));
    save('old-admission-report.json', encoded.canonicalText);
    result.oldAdmission = { eventId: admission.admissionEventId, head: oldHead, reportDigest: encoded.reportDigest,
      reportBytesSha256: sha(Buffer.from(encoded.canonicalText)), operationId: f.operationId };
    cut = Buffer.from(full.toString().trimEnd().split('\n').slice(0, admission.admissionHead.position).join('\n') + '\n');
    assert.ok(cut.length < full.length);
    writeFileSync(f.local.historyFile, cut);
    save('history-cut.jsonl', cut); save('pin-after-cut.json', readFileSync(`${f.local.historyFile}.head`));
    assert.deepEqual(readFileSync(`${f.local.historyFile}.head`), pin, 'the old higher pin is left untouched');
    const beforeRequests = requestCount;
    phase = 'after-cut';
    const refusedOpen = async label => {
      const step = { label, beforeRequests: requestCount };
      result.steps.push(step);
      let refusal;
      try { unexpected = await open(); }
      catch (error) { refusal = error; }
      if (refusal !== undefined) step.refusal = typed(refusal);
      step.afterRequests = requestCount;
      const observed = f.historyBytes(), observedPin = readFileSync(`${f.local.historyFile}.head`);
      save(`history-${label}.jsonl`, observed); save(`pin-${label}.json`, observedPin);
      step.historySha256 = sha(observed); step.historyBytes = observed.length;
      step.pinSha256 = sha(observedPin); step.upstreamCalls = f.countCalls(); step.attemptPresent = existsSync(f.paths().attempt);
      assert.ok(refusal instanceof IronTrellisError || refusal instanceof EngineError || refusal instanceof GatewayError,
        'factory must return a real typed refusal');
      assert.equal(refusal.code, 'ROLLBACK_DETECTED');
      assert.deepEqual(observed, cut); assert.deepEqual(observedPin, pin);
      assert.equal(requestCount, beforeRequests, 'no actual barrier callback request after truncation');
      assert.equal(step.upstreamCalls, 0); assert.equal(step.attemptPresent, false);
    };
    await refusedOpen('before-old-report');
    const delivered = f.persist(oldReport), deliveredPath = join(f.anchoring.reportDirectory, `${delivered.reportDigest.slice(2)}.json`);
    const deliveredBytes = readFileSync(deliveredPath);
    assert.equal(delivered.reportDigest, encoded.reportDigest);
    assert.deepEqual(deliveredBytes, Buffer.from(encoded.canonicalText));
    save('old-report-delivered.json', deliveredBytes);
    result.delivery = { afterTruncation: true, reportDigest: delivered.reportDigest, deliveredBytesSha256: sha(deliveredBytes),
      oldHead, historyStillCut: f.historyBytes().equals(cut), callbackRequestsBeforeDelivery: requestCount };
    await refusedOpen('after-old-report');
    assert.equal(requestCount - beforeRequests, 0);
    result.postCutBarrierRequests = requestCount - beforeRequests;
    result.calibrationRequests = beforeRequests;
    // The shared fixture's existing after hook applies the standing N0 check.
    result.status = 'PASS_NATIVE_G01_ONLY';
  } catch (error) {
    result.status = 'FAILED_NATIVE_G01';
    result.failure = { type: error.constructor.name, name: error.name, code: error.code ?? null };
    throw error;
  } finally {
    // Preserve the actual attack state before restoration/ordinary fixture
    // cleanup, even on red. No evidence folder is deleted by this test.
    if (f !== undefined && cut !== undefined) {
      const observed = f.historyBytes(); save('history-before-restoration.jsonl', observed);
      result.beforeRestoration = { bytes: observed.length, sha256: sha(observed), equalsCut: observed.equals(cut) };
      result.finalCallbackCount = requestCount;
      result.finalUpstreamCalls = f.countCalls(); result.finalAttemptPresent = existsSync(f.paths().attempt);
    }
    if (full !== undefined) writeFileSync(f.local.historyFile, full);
    if (unexpected !== undefined) await unexpected.close().catch(() => {});
    if (calibration !== undefined) await calibration.close().catch(() => {});
    result.finishedUtc = new Date().toISOString();
    json('OBSERVATIONS-01.json', result);
    const files = readdirSync(evidence).sort().map(name => ({ name, bytes: statSync(join(evidence, name)).size,
      sha256: sha(readFileSync(join(evidence, name))) }));
    json('SHA256SUMS-01.json', files);
    assert.ok(files.reduce((sum, file) => sum + file.bytes, 0) < 5 * 1024 * 1024, 'retained test evidence below 5MiB');
    t.diagnostic(JSON.stringify({ scope: 'AT050-G01 native only', status: result.status,
      positiveRequests: result.positiveControl?.callbackRequests, postCutBarrierRequests: result.postCutBarrierRequests,
      reopenRefusals: result.steps.map(s => s.refusal), cutHistory: result.beforeRestoration,
      oldAdmission: result.oldAdmission, oldReportDelivered: result.delivery,
      upstreamCalls: result.finalUpstreamCalls, attemptPresent: result.finalAttemptPresent,
      evidenceMode: retainedEvidence === undefined ? 'TRACKED_TEMP_CLEANUP' : 'RETAINED_EXTERNAL', evidenceDirectory: evidence }));
  }
});
