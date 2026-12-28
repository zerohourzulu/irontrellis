// Explicit opt-in long CHILD/VM case. Preparation never runs it implicitly.
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPlan, PLAN_SHA256, sha, json, save, retain, inventory, globals, normalizeGlobal, expectedCategories, manifest, directoryBytes, errorData } from './support/relay-paired200-data.mjs';

const planFile = fileURLToPath(new URL('./fixtures/relay-paired200-plan.json', import.meta.url));
const worker = fileURLToPath(new URL('./support/relay-paired200-worker.mjs', import.meta.url));
const root = fileURLToPath(new URL('../../../', import.meta.url));
const runAuthorized = process.env.RELAY_PAIRED200_RUN === '1';

test('AT049 paired200: one frozen kill plan, relay-on and relay-off, exact base artifact delta',
  { skip: runAuthorized ? false : 'opt-in soak on a quiet machine (RELAY_PAIRED200_RUN=1 with RELAY_SOAK_PARITY_EVIDENCE and RELAY_PAIRED200_SOURCE_ID): docs/TESTING.md says when it last ran', timeout: 2_500_000 }, async () => {
    assert.ok(process.env.RELAY_SOAK_PARITY_EVIDENCE, 'explicit private evidence destination required');
    assert.match(process.env.RELAY_PAIRED200_SOURCE_ID ?? '', /^[0-9a-f]{40}$/, 'root-pinned final source required');
    const directory = resolve(process.env.RELAY_SOAK_PARITY_EVIDENCE);
    assert.equal(existsSync(directory), false, 'new destination: never overwrite an earlier run');
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const plan = loadPlan(planFile), git = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' });
    if (git.status === 0) assert.equal(git.stdout.trim(), process.env.RELAY_PAIRED200_SOURCE_ID);
    const relevant = [
      'packages/core/src/execution.ts', 'packages/core/src/coordinators.ts', 'packages/core/src/session-writes.ts',
      'packages/core/src/session-write-class.ts', 'packages/core/src/store.ts',
      'packages/core/dist/execution.js', 'packages/core/dist/coordinators.js', 'packages/core/dist/session-writes.js',
      'packages/mcp-gateway/src/gateway.ts', 'packages/mcp-gateway/src/outbox-relay.ts',
      'packages/mcp-gateway/src/dispatch-files.ts', 'packages/mcp-gateway/src/anchor-barrier.ts', 'packages/mcp-gateway/src/storage-generation.ts',
      'packages/mcp-gateway/dist/gateway.js', 'packages/mcp-gateway/dist/outbox-relay.js',
      'packages/mcp-gateway/test/relay-paired200-contract.test.mjs', 'packages/mcp-gateway/test/support/relay-paired200-worker.mjs',
      'packages/mcp-gateway/test/support/relay-paired200-data.mjs', 'packages/mcp-gateway/test/support/relay-paired200-child.mjs', 'packages/mcp-gateway/test/support/relay-storage-fixture.mjs',
    ];
    save(join(directory, 'identity.json'), { pinnedSource: process.env.RELAY_PAIRED200_SOURCE_ID,
      git: { status: git.status, stdout: git.stdout, stderr: git.stderr }, node: process.version,
      platform: process.platform, architecture: process.arch, planSHA256: PLAN_SHA256,
      files: relevant.map(path => ({ path, sha256: sha(readFileSync(join(root, path))) })) });
    assert.equal(sha(readFileSync(join(root, 'packages/mcp-gateway/src/demo.ts'))), plan.jobTemplate.sha256);
    retain(planFile, join(directory, 'frozen-plan.original.json'));
    const results = {}; let primaryFailure;
    try {
      for (const arm of ['on', 'off']) {
        const armDirectory = join(directory, arm); mkdirSync(armDirectory, { mode: 0o700 });
        const workerInput = JSON.stringify({ arm, planFile, directory: armDirectory, perArmBudgetMs: 1_200_000 });
        writeFileSync(join(directory, `${arm}-worker-input.original.json`), workerInput, { mode: 0o600, flag: 'wx' });
        const child = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--experimental-strip-types', worker], {
          cwd: root, encoding: 'utf8', timeout: 1_250_000, maxBuffer: 16_777_216,
          input: workerInput,
        });
        save(join(directory, `${arm}-worker-receipt.json`), { status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
          ...(child.error ? { error: { code: child.error.code, message: child.error.message } } : {}) });
        assert.equal(child.error, undefined, child.error?.message); assert.equal(child.signal, null, child.stderr);
        assert.equal(child.status, 0, child.stdout + child.stderr);
        results[arm] = json(join(armDirectory, 'result.json'));
        assert.equal(results[arm].status, 'PASS'); assert.equal(results[arm].records.length, 200);
      }
      const { on, off } = results;
      assert.equal(on.childProgramSHA256, off.childProgramSHA256, 'same generated program for both arms');
      assert.deepEqual(on.records.map(r => r.label), plan.operations.map(p => p.label));
      assert.deepEqual(off.records.map(r => r.label), plan.operations.map(p => p.label));
      for (const arm of [on, off]) {
        assert.equal(arm.records.filter(r => r.child.signal === 'SIGKILL').length, 100);
        assert.equal(new Set(arm.records.map(r => r.intentId)).size, 200);
        assert.ok(arm.records.every(r => r.sends <= 1));
      }
      assert.deepEqual(on.terminalCounts, { DISPATCHED: 180, EXPIRED: 3, DISPATCH_STARTED: 17 });
      assert.deepEqual(off.terminalCounts, { DISPATCHED: 183, EXPIRED: 0, DISPATCH_STARTED: 17 });
      const onGlobals = globals(on.storage, on.records), offGlobals = globals(off.storage, off.records);
      assert.deepEqual(onGlobals.map(normalizeGlobal).sort(), offGlobals.map(normalizeGlobal).sort());
      let expectedDelta = offGlobals.length - onGlobals.length;
      const differences = [];
      for (let i = 0; i < 200; i++) {
        const a = on.records[i], b = off.records[i], expectedA = expectedCategories(a.terminal), expectedB = expectedCategories(b.terminal);
        assert.deepEqual(a.categories, expectedA); assert.deepEqual(b.categories, expectedB);
        const delta = expectedB.length - expectedA.length; expectedDelta += delta;
        if (delta) differences.push({ label: a.label, onTerminal: a.terminal, offTerminal: b.terminal, baseArtifactDelta: delta });
      }
      assert.equal(off.storage.length - on.storage.length, expectedDelta, 'base artifact formula, not a hardcoded nine-file allowance');
      assert.ok(directoryBytes(directory) <= 209_715_200, 'RESOURCE_DISK_LIMIT: paired logical artifacts exceed200MiB');
      save(join(directory, 'comparison.json'), { status: 'PASS', operationsPerArm: 200, planSHA256: PLAN_SHA256,
        mapping: 'Frozen exact common boundaries and disclosed nearest off equivalents, not identical relay phases.',
        on: { terminals: on.terminalCounts, providerRows: on.providerRows, regularSFiles: on.storage.length, globalFiles: onGlobals },
        off: { terminals: off.terminalCounts, providerRows: off.providerRows, regularSFiles: off.storage.length, globalFiles: offGlobals },
        expectedBaseArtifactDelta: expectedDelta, observedDelta: off.storage.length - on.storage.length, differences,
        executionPlatform: process.platform, vmQualification: 'Root must bind this actual execution to the prepared ProofRun identity; no VM claim inferred from platform alone.' });
    } catch (error) {
      primaryFailure = error; save(join(directory, 'controller-failure.json'), errorData(error)); throw error;
    } finally {
      try { manifest(directory); } catch (error) {
        save(join(directory, 'manifest-failure.json'), errorData(error));
        if (!primaryFailure) throw error;
      }
    }
  });
