import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  canonicalEncode, eventHash, generateKeyPair, historyIdOfGenesis, openHistoryStore,
  PRODUCTION_ANCHORING_PROFILE, signHashWith, storageGenerationView,
} from '@ramex-labs/irontrellis';
import { createGateway, operationIdentity } from '../../dist/gateway.js';
import { readGatewayConfig } from '../../dist/config.js';
import { deriveNamespace, encodeAnchorVerifyReport, encodeTrustRoot } from '../../dist/anchor-profile/index.js';
import { checkStorageGeneration, publishStorageGeneration } from '../../dist/storage-generation.js';
import { dispatchPaths, dispatchStarted, readDispatchRequest, retainDispatchRequest } from '../../dist/dispatch-files.js';
import { algorithmFor, hash } from '../../dist/data.js';
import { recoverAttemptStorage } from '../../dist/operations.js';
import { setup } from '../fixtures.mjs';
import { tracked } from './tmp.mjs';

export const relayTitle = Object.freeze({ title: 'Synthetic relay storage control' });
const hex = (digit) => `0x${digit.repeat(64)}`;

export function readRelayState(historyFile) {
  const store = openHistoryStore(historyFile, { inspect: true, witness: false });
  try { return store.state(); } finally { store.close(); }
}

/** Capture the trusted side-file domain once, as a gateway/operator does. */
export function dispatchNotStartedFor({ historyFile, storage, storageBinding, domain }) {
  const binding = Object.freeze({ id: storageBinding.id, slot: storageBinding.slot });
  const algorithm = algorithmFor(domain);
  return (intentId, facts) => {
    checkStorageGeneration(historyFile, storage, binding, facts.storage);
    assert.notEqual(facts.termsCommitment, null, 'a compensation needs the retained request commitment');
    readDispatchRequest(storage, intentId, facts.termsCommitment, algorithm);
    return !dispatchStarted(dispatchPaths(storage, intentId).attempt);
  };
}

/** Pair the existing-history Core producer with an actual gateway retained request. */
export function retainRelayOperation(fixture, label) {
  const intentId = operationIdentity(fixture.local.domain, `relay-fixture:${label}`);
  const role = 'analyst', tenure = 'shift:1';
  const retained = retainDispatchRequest(fixture.config.storage, {
    operationId: intentId, role, tenure, upstream: 'tickets',
    terms: { tool: 'create_ticket', args: { title: `Relay fixture ${label}` } },
  }, algorithmFor(fixture.local.domain));
  return { id: intentId, intentId, action: 'create-ticket', resource: 'queue:incident', role, tenure,
    termsCommitment: retained.termsCommitment };
}

/** A real demo history/storage pair and offline report producer; no relay rows are fabricated here. */
export async function relayStorageFixture(t, { label = 'case', versionSet = '2.4', setupOptions = {}, expectedStickySplitViewClose = false, expectedStickyRollbackClose = false } = {}) {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), `relay-storage-${label}-`))));
  const base = await setup(join(directory, 'case'), { versionSet, recordCalls: true, ...setupOptions });
  const gateways = new Set();
  const storageFolders = new Set([base.config.storage]);
  const cleanup = [];
  const state = () => readRelayState(base.local.historyFile);
  const historyBytes = () => readFileSync(base.local.historyFile);
  const config = () => readGatewayConfig(base.configFile);
  const binding = () => ({ id: config().storageId, slot: config().storageSlot });
  const operationId = operationIdentity(base.local.domain, base.config.operations[1].businessKey);
  const reportDirectory = join(directory, 'reports');
  mkdirSync(reportDirectory, { mode: 0o700 });
  const initial = state();
  // This is the existing synthetic privileged producer, not chain/provider qualification.
  const manifest = {
    version: 'irontrellis-profile-manifest/1', id: PRODUCTION_ANCHORING_PROFILE.profileId,
    domain: initial.genesis.domain, historyId: historyIdOfGenesis(initial.events[0]),
    genesisEventHash: eventHash(initial.events[0]), chain: { id: 'eip155:42793' },
    publisher: `0x${'44'.repeat(20)}`,
    operatorKeys: [{ keyId: 'public-test-base-point', scheme: 'ed25519', credential: `0x58${'66'.repeat(31)}` }],
    nodes: { evm: { chainId: 'eip155:42793', operator: 'synthetic-evm' }, l1: { chainId: 'synthetic-tezos', operator: 'synthetic-l1' }, ownRollup: null },
    bodyStore: null, maxL1HeadLag: null, supersedes: null,
  };
  const namespace = deriveNamespace(canonicalEncode(manifest));
  const trustRoot = {
    version: 'irontrellis-profile-trust-root/1', manifest,
    manifestHash: namespace.manifestHash, namespaceId: namespace.namespaceId,
    destination: `0x${'55'.repeat(20)}`,
  };
  const anchoring = {
    trustRootBytes: encodeTrustRoot(canonicalEncode(trustRoot)).canonicalText,
    reportDirectory, stopFile: join(directory, 'stop.json'), waitMs: 0, pollMs: 5,
    async readInstanceImmutables() {
      return { destination: trustRoot.destination, namespaceId: trustRoot.namespaceId, publisher: manifest.publisher, chainId: manifest.chain.id, mode: 'CONSENSUS_VERIFIED' };
    },
  };
  function report(patch = {}) {
    const current = state();
    return {
      version: 'irontrellis-anchor-verify-report/1', profileId: manifest.id, chainId: manifest.chain.id,
      statement: { digest: hex('1'), historyId: manifest.historyId, head: { hash: current.head.hash, position: current.head.position } },
      tx: { hash: hex('2'), l2Block: 0, l2BlockHash: 'SYNTHETIC' },
      nodes: { evm: { ...manifest.nodes.evm, protocol: 'synthetic', softwareCommit: 'fixture', headLevel: 0 }, l1: { ...manifest.nodes.l1, protocol: 'synthetic', softwareCommit: 'fixture', headLevel: 102 }, ownRollup: null },
      finality: { label: 'L1_FINAL', mode: 'CONSENSUS_VERIFIED', l1Level: 100, l1BlockHash: 'BKiHLREqU3JkXfzEDYAkmmfX48gBDtYhMrpA98s7Aq4SzbUAB6M', l1BlockTime: 1_760_000_000_000, operationHash: 'oneev3QMfQJd2fEM3zQPdFwwPY1aohkxffttrK8Qrswemnh2nML', refutationResidual: 'OPEN', cementedAt: null },
      sentence: 'Synthetic offline fixture; not actual chain finality.', observedAt: 0,
      continuity: { previousReportDigest: null, contradiction: false }, ...patch,
    };
  }
  function persist(value = report()) {
    const encoded = encodeAnchorVerifyReport(canonicalEncode(value));
    writeFileSync(join(reportDirectory, `${encoded.reportDigest.slice(2)}.json`), encoded.canonicalText, { mode: 0o600, flag: 'wx' });
    return encoded;
  }
  /** `create`: a gateway made by another copy of the module stands for one of another process: it doesn't know what this one sent. */
  async function open(overrides = {}, create = createGateway) {
    const options = { ...config(), local: base.local, connectorSigner: base.connectorSigner, anchoring, ...overrides };
    if (options.storage !== undefined) storageFolders.add(options.storage);
    const gateway = await create(options);
    gateways.add(gateway);
    return gateway;
  }
  function requestPath(intentId = operationId, commitment = state().intentDeclarations.get(intentId)?.data.termsCommitment) {
    assert.match(intentId, /^mcp(?:-call)?:[0-9a-f]{64}$/);
    assert.match(commitment, /^0x[0-9a-f]{64}$/);
    return join(config().storage, `${intentId.slice(intentId.indexOf(':') + 1)}.request-${commitment.slice(2)}.json`);
  }
  const hostDispatchNotStarted = dispatchNotStartedFor({
    historyFile: base.local.historyFile, storage: config().storage, storageBinding: binding(), domain: base.local.domain,
  });
  let replacement = 0;
  function replaceStorage() {
    const path = config().storage, old = `${path}.replaced-${++replacement}`;
    renameSync(path, old);
    storageFolders.add(old);
    mkdirSync(path, { mode: 0o700 });
    return old;
  }
  function stageSecondFolderForTest(storage) {
    const current = state(), selected = binding(), original = config().storage;
    assert.equal(current.intentAdmissions.size, 0, 'F2 is staged before any admission');
    const before = historyBytes();
    const generation = checkStorageGeneration(base.local.historyFile, original, selected, storageGenerationView(current, selected));
    storageFolders.add(storage);
    let publication = 'BASE_PUBLISHED';
    try {
      publishStorageGeneration(base.local.historyFile, storage, generation.historyId, generation);
    } catch (error) {
      assert.equal(error?.code, 'STORAGE_UNAVAILABLE');
      assert.equal(error.reason, 'GENERATION_PUBLISHED_ELSEWHERE');
      // r4 ACCEPTANCE-TESTS convention14 explicitly requires a manually built
      // F2 pair if base refuses second publication. Current base hardens L096;
      // this fixture preserves the disclosed legacy side-file state only.
      const directory = realpathSync(storage), identity = lstatSync(directory, { bigint: true });
      assert.equal(identity.isDirectory(), true);
      const { recoveryHeadPosition: _boundary, ...sourcePair } = generation;
      const pair = { ...sourcePair, storage: directory,
        directoryDevice: identity.dev.toString(), directoryInode: identity.ino.toString() };
      const bytes = `${canonicalEncode(pair)}\n`;
      writeFileSync(join(directory, 'irontrellis-storage-generation.json'), bytes, { mode: 0o600, flag: 'wx' });
      writeFileSync(`${resolve(base.local.historyFile)}.attempt-storage-${hash({ storage: directory }).slice(2)}.json`, bytes, { mode: 0o600, flag: 'wx' });
      publication = 'MANUAL_R4_F2_AFTER_BASE_REFUSAL';
    }
    const matched = checkStorageGeneration(base.local.historyFile, storage, selected, storageGenerationView(current, selected));
    assert.equal(matched.storageId, generation.storageId);
    assert.equal(matched.generationId, generation.generationId);
    assert.deepEqual(historyBytes(), before, 'staging F2 changes no signed history');
    return { publication, storageId: matched.storageId, generationId: matched.generationId };
  }
  async function installOperator({ agent = 'relay-operator', session = 'relay-operator:1' } = {}) {
    const pair = generateKeyPair('ed25519', `${label}-operator`);
    await base.owner.createAgent({ id: agent });
    await base.owner.admitRuntime({ agent, session, epoch: 1, key: `key:${agent}`, credential: pair.credential, expiresAt: Date.now() + 86_400_000 });
    const keyFile = join(directory, `${agent}.key`);
    writeFileSync(keyFile, `${pair.privateKey}\n`, { mode: 0o600 });
    return { agent, session, pair, keyFile, signHash: signHashWith(pair) };
  }
  t.after(async () => {
    const failures = [];
    // N0 must inspect retained files before any close/deletion can hide them.
    // Include secondary gateway folders and replaced generations, recursively.
    const inspectNames = (directory) => {
      for (const entry of readdirSync(directory, { withFileTypes: true })) {
        assert.equal(entry.name.includes('relay'), false, `N0: host relay filename ${join(directory, entry.name)}`);
        if (entry.isDirectory()) inspectNames(join(directory, entry.name));
      }
    };
    try { storageFolders.add(config().storage); } catch (error) { failures.push(error); }
    for (const storage of storageFolders) {
      try { if (existsSync(storage)) inspectNames(storage); } catch (error) { failures.push(error); }
    }
    const close = async (resource) => {
      try { await resource.close(); }
      catch (error) {
        // Only W3 (split view) and AW5 (rollback) deliberately establish these sticky Core witness findings.
        // A close failure with any other identity remains a test failure.
        if (!(error?.name === 'EngineError' && (expectedStickySplitViewClose && error.code === 'WITNESS_SPLIT_VIEW' || expectedStickyRollbackClose && error.code === 'ROLLBACK_DETECTED'))) failures.push(error);
      }
    };
    try { for (const gateway of gateways) await close(gateway); }
    finally {
      try { await close(base.owner); }
      finally {
        try {
          for (const release of cleanup) {
            try { await release(); } catch (error) { failures.push(error); }
          }
        } finally { rmSync(directory, { recursive: true, force: true, maxRetries: 5 }); }
      }
    }
    if (failures.length === 1) throw failures[0];
    if (failures.length > 1) throw new AggregateError(failures, 'Unexpected relay fixture teardown failures');
  });
  return {
    ...base, directory, state, historyBytes, binding, operationId, manifest, trustRoot, anchoring,
    report, persist, open, requestPath, hostDispatchNotStarted, replaceStorage, installOperator, stageSecondFolderForTest,
    addCleanup: (release) => { assert.equal(typeof release, 'function'); cleanup.push(release); },
    get config() { return config(); },
    paths: (intentId = operationId) => dispatchPaths(config().storage, intentId),
    storageView: () => storageGenerationView(state(), binding()),
    recover: (options = { new: true }) => recoverAttemptStorage(base.configFile, options),
    countCalls: () => {
      const path = join(base.directory, 'tickets.calls.jsonl');
      return existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n').filter(Boolean).length : 0;
    },
  };
}
