#!/usr/bin/env node
/**
 * ENGINE-DERIVED format-2.1 vectors (SPEC §5.1.1, normative): the renamed protocol literals
 * `irontrellis-query-envelope/2` (genesis `versions.queryEnvelopeVersion`) and `irontrellis-remote-service-report-ack/1`
 * (the remote-report acknowledgment of the editions E7–E9), and the rules that keep them apart from the original
 * literals. Every history is written by the public writer (`createLocalOwner`/`createLocalAttemptOwner` with
 * `versionSet: "2.1"`), so these vectors also pin what a 2.1 writer emits. No frozen tree is read or changed.
 *
 *   pnpm --filter @ramex-labs/irontrellis build
 *   node conformance/v2-renamed-literals/generate.mjs            # write
 *   node conformance/v2-renamed-literals/generate.mjs --check    # exit 1 when a fresh generation differs from the files
 *   node scripts/with-test-seams.mjs conformance/run.mjs --suite v2-renamed-literals --adapter conformance/adapters/node.mjs
 *
 * Deterministic: fixed seeds (MANIFEST.json `keys`), a counter for ids and a fixed clock. The expectations are this
 * engine's own answers (packages/core/dist); they are not acceptance.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = dirname(dirname(HERE));
const CHECK = process.argv.includes('--check');
const SUITE = 'v2-renamed-literals';
const core = await import(join(ROOT, 'packages/core/dist/index.js'));
const { signerFromKeyPair } = await import(join(ROOT, 'packages/core/dist/signer.js'));
const { signHashWith } = await import(join(ROOT, 'packages/core/dist/crypto/suites.js'));
const { replay, keyPairFromPrivateKey } = core;
if (core.challengeProfile() !== 'g3') throw new Error(`this suite is generated under profile g3; this process runs ${core.challengeProfile()} (unset IRONTRELLIS_CHALLENGE_PROFILE)`);

const NEW_QUERY = core.QUERY_VERSION_2, OLD_QUERY = core.QUERY_VERSION;
const NEW_ACK = core.REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION_2, OLD_ACK = core.REMOTE_SERVICE_REPORT_ACKNOWLEDGMENT_VERSION;
const DOMAIN = Object.freeze({ protocol: 'irontrellis', version: '2', deploymentId: 'irontrellis-conformance-v2-renamed' });
const KEYS = {};
const key = (keyId, n) => {
  const seed = `0x${n.toString(16).padStart(64, '0')}`;
  const pair = keyPairFromPrivateKey('ed25519', keyId, seed);
  KEYS[keyId] = { keyId, scheme: 'ed25519', seed, credential: pair.credential };
  return pair;
};
const OWNER = key('owner:1', 0x8001), SESSION = key('session:worker', 0x8101);
const WRITTEN_BY = Object.freeze({ implementation: 'irontrellis', release: 'conformance' });
const clone = (value) => JSON.parse(JSON.stringify(value));

// ================================================================ histories (written by the public 2.1 writer)

async function write(name, build, create = core.createLocalOwner) {
  const dir = mkdtempSync(join(tmpdir(), `irontrellis-${SUITE}-`));
  try {
    let n = 0, clock = 100;
    const config = {
      historyFile: join(dir, 'history.jsonl'), domain: DOMAIN, owner: 'operations', controller: 'operator', now: () => clock, ids: () => `${name}:${(n += 1)}`,
      signer: signerFromKeyPair(OWNER), nextKey: false, witness: false, versionSet: '2.1',
      // SPEC §5.1.1: pinned, so the vectors do not change at every release (the default names this release).
      writtenBy: WRITTEN_BY,
    };
    const owner = await create(config);
    await build({ owner, config, tick: () => { clock += 1; } });
    const events = owner.exportHistory();
    owner.close();
    return clone(events);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const plain = await write('plain', async ({ owner, tick }) => {
  await owner.createAgent({ id: 'worker' });
  await owner.createRole({ id: 'desk' });
  tick();
  await owner.appoint({ agent: 'worker', role: 'desk', tenure: 'desk:1', number: 1 });
  await owner.grant({ id: 'inspect', to: 'worker', actions: ['inspect'], resources: ['incident'], expiresAt: 100_000 });
});

const reportDigest = `0x${'d'.repeat(64)}`;
const attempt = await write('attempt', async ({ owner, config, tick }) => {
  await owner.createAgent({ id: 'worker' });
  await owner.createRole({ id: 'desk' });
  await owner.appoint({ agent: 'worker', role: 'desk', tenure: 'desk:1', number: 1 });
  await owner.admitRuntime({ agent: 'worker', session: 'session:worker', epoch: 1, key: 'key:worker', credential: SESSION.credential, expiresAt: 100_000 });
  await owner.grant({ id: 'work', to: 'worker', actions: ['inspect'], resources: ['incident'], expiresAt: 100_000, maxTransactions: 1 });
  await owner.grant({ id: 'record', to: 'worker', actions: ['OBSERVE_OUTCOME', 'CREATE_ATTEMPT_DUTY', 'ASSIGN_ATTEMPT_DUTY'], resources: ['incident', 'job'], expiresAt: 100_000 });
  tick();
  const options = { ...config, session: 'session:worker', signHash: signHashWith(SESSION) };
  const genesisHash = owner.exportHistory()[0].data.adapterPolicyHash;
  const unknown = (input) => { const i = core.deriveAdapterIdentity(input); return { status: 'OUTCOME_UNKNOWN', idempotencyKey: i.idempotencyKey, submissionFingerprint: i.submissionFingerprint }; };
  const adapter = { adapterProfile: core.approvedAdapterProfileForPolicy(genesisHash, core.REMOTE_SERVICE_REPORT_ADAPTER_ID), submit: async (input) => unknown(input), reconcile: unknown };
  await core.openLocalExecution(options, adapter, 'REMOTE_REPORT').run({ id: 'job', intentId: 'job', action: 'inspect', resource: 'incident', role: 'desk', tenure: 'desk:1', termsCommitment: core.commitTerms({ case: 'synthetic' }) });
  tick();
  const identity = replay(owner.exportHistory()).state.intentAdmissions.get('job').adapterIdentity;
  const acknowledgment = core.createRemoteServiceReportAcknowledgment(identity, reportDigest);
  await core.openLocalAttemptRecorder(options).observe({ id: 'report', intent: 'job', acknowledgment });
}, core.createLocalAttemptOwner);

// The writer contract this suite pins: no former-name literal anywhere, the 2.1 set and the renamed edition.
for (const [name, events] of [['plain', plain], ['attempt', attempt]]) {
  const text = JSON.stringify(events);
  if (text.includes(OLD_QUERY) || text.includes(OLD_ACK)) throw new Error(`${name}: a 2.1 writer emitted a former-name literal`);
  if (events[0].data.versions.queryEnvelopeVersion !== NEW_QUERY) throw new Error(`${name}: genesis does not declare ${NEW_QUERY}`);
  if (JSON.stringify(events[0].data.writtenBy) !== JSON.stringify(WRITTEN_BY)) throw new Error(`${name}: the 2.1 genesis does not carry the pinned writtenBy`);
}
if (attempt[0].data.adapterPolicyHash !== core.ADAPTER_POLICY_E8_HASH) throw new Error('attempt: a 2.1 attempt owner must select E8');
if (!JSON.stringify(attempt).includes(NEW_ACK)) throw new Error(`attempt: the observation does not carry ${NEW_ACK}`);

// ================================================================ vectors

const vectors = [];
const histories = { 'plain-v2-1': plain, 'attempt-e8-v2-1': attempt };
const TOPICS = ['writer-output', 'version-set', 'edition-binding', 'written-by'];
const projected = (events) => {
  const r = replay(events);
  return r.status === 'ACCEPTED'
    ? { expect: { status: 'ACCEPTED', head: r.head, code: null, stateRoot: r.stateRoot, projectionHead: r.projectionHead }, rejection: undefined }
    : { expect: { status: 'REJECTED', head: null, code: r.code, stateRoot: null, projectionHead: null }, rejection: { code: r.code, position: r.position } };
};
const vector = (name, topic, purpose, events, expected, history) => {
  const { expect, rejection } = projected(events);
  const got = expect.status === 'ACCEPTED' ? 'ACCEPTED' : `${rejection.code}@${rejection.position}`;
  if (got !== expected) throw new Error(`${name}: expected ${expected}, the engine answers ${got}${rejection === undefined ? '' : ` (${replay(events).reason})`}`);
  vectors.push({
    id: `replay/v2rl/${name}`, kind: 'replay', topic, purpose, input: { operationVersion: 'continuity-replay/0.2' },
    ...(history === undefined ? { events } : { history: { ref: history, eventCount: events.length } }), expect, ...(rejection === undefined ? {} : { rejection }),
  });
};
const genesisWith = (events, versions, adapterPolicyHash = events[0].data.adapterPolicyHash) =>
  [{ ...events[0], data: { ...events[0].data, adapterPolicyHash, versions: { ...events[0].data.versions, ...versions } } }];
/** The same genesis with `writtenBy` replaced (`undefined` removes it). */
const writtenByAs = (events, value) => {
  const data = { ...events[0].data };
  delete data.writtenBy;
  return [{ ...events[0], data: value === undefined ? data : { ...data, writtenBy: value } }, ...events.slice(1)];
};
/** A 2.0 genesis is the 2.1 one with the frozen literal and without `writtenBy`, which 2.0 does not have. */
const as20 = (events, adapterPolicyHash) => genesisWith(writtenByAs(events, undefined), { queryEnvelopeVersion: OLD_QUERY }, adapterPolicyHash);
const observation = attempt.findIndex((e) => e.type === 'OUTCOME_OBSERVATION_RECORDED');

vector('accepts-2-1-owner-history', 'writer-output', `A 2.1 owner history: the genesis declares ${NEW_QUERY} (every other version literal as in format 2) under E1.`, plain, 'ACCEPTED', 'plain-v2-1');
vector('accepts-e8-attempt-history-with-renamed-ack', 'writer-output', `A 2.1 attempt history under E8 (E5 with the renamed remote-report descriptor): the admission names the renamed profile tuple and the observation carries ${NEW_ACK}.`, attempt, 'ACCEPTED', 'attempt-e8-v2-1');
vector('accepts-2-1-genesis-under-e2', 'version-set', 'E1–E3 carry no remote-report profile, so a 2.1 genesis may select them.', genesisWith(plain, {}, core.ADAPTER_POLICY_E2_HASH), 'ACCEPTED');
vector('accepts-2-1-genesis-under-e9', 'version-set', 'E9 is E6 with the renamed remote-report descriptor.', genesisWith(plain, {}, core.ADAPTER_POLICY_E9_HASH), 'ACCEPTED');
vector('accepts-2-0-genesis-unchanged', 'version-set', `The frozen format-2 set (${OLD_QUERY}) is still accepted beside 2.1.`, as20(plain), 'ACCEPTED');
vector('rejects-unknown-query-envelope-literal', 'version-set', 'A queryEnvelopeVersion naming neither set is UNSUPPORTED_VERSION, as before; with writtenBy too (a later set may carry it), never a shape error on writtenBy.', genesisWith(plain, { queryEnvelopeVersion: 'irontrellis-query-envelope/3' }), 'UNSUPPORTED_VERSION@0');
vector('rejects-2-1-literal-with-format-1-receipt-literal', 'version-set', 'The 2.1 set is exact: only queryEnvelopeVersion differs from format 2.', genesisWith(plain, { receiptSchemaVersion: 'irontrellis-receipt/1' }), 'UNSUPPORTED_VERSION@0');
for (const edition of ['E4', 'E5', 'E6']) {
  vector(`rejects-2-1-genesis-under-${edition.toLowerCase()}`, 'edition-binding', `A 2.1 genesis may not select ${edition}: its remote-report descriptor names the original ACK literal.`, genesisWith(plain, {}, core.ADAPTER_POLICY_HASHES[edition]), 'EVENT_DATA_INVALID@0');
}
for (const edition of ['E7', 'E8', 'E9']) {
  vector(`rejects-2-0-genesis-under-${edition.toLowerCase()}`, 'edition-binding', `A 2.0 genesis may not select ${edition}: to every earlier genesis it is an unknown policy hash, as before it existed.`, as20(plain, core.ADAPTER_POLICY_HASHES[edition]), 'EVENT_DATA_INVALID@0');
}
// SPEC §5.1.1 writtenBy: optional in 2.1, a closed record of two bounded strings, absent from 2.0; never decides.
vector('accepts-2-1-genesis-without-written-by', 'written-by', 'writtenBy is optional: a 2.1 genesis without it is accepted.', writtenByAs([plain[0]], undefined), 'ACCEPTED');
vector('accepts-2-1-genesis-with-another-written-by', 'written-by', 'Any well-formed writtenBy is accepted; no reader decides on it.', writtenByAs([plain[0]], { implementation: 'another-writer', release: '9.9.9-beta.1+build.7' }), 'ACCEPTED');
vector('rejects-2-0-genesis-with-written-by', 'written-by', 'A 2.0 genesis with writtenBy is refused as before the field existed (an unknown genesis key).', genesisWith([plain[0]], { queryEnvelopeVersion: OLD_QUERY }), 'EVENT_DATA_INVALID@0');
for (const [name, value, purpose] of [
  ['extra-key', { ...WRITTEN_BY, host: 'build-01' }, 'a third key (it carries no host, user or path information)'],
  ['missing-release', { implementation: 'irontrellis' }, 'a missing release'],
  ['uppercase-implementation', { implementation: 'IronTrellis', release: '1.0.0' }, 'an implementation outside [a-z][a-z0-9-]*'],
  ['long-implementation', { implementation: 'a'.repeat(33), release: '1.0.0' }, 'an implementation over 32 bytes'],
  ['empty-release', { implementation: 'irontrellis', release: '' }, 'an empty release'],
  ['release-with-space', { implementation: 'irontrellis', release: '1.0 rc' }, 'a release with a space'],
  ['long-release', { implementation: 'irontrellis', release: '1'.repeat(65) }, 'a release over 64 bytes'],
  ['not-a-record', 'irontrellis 1.0.0', 'a string instead of the record'],
]) vector(`rejects-written-by-${name}`, 'written-by', `writtenBy with ${purpose} is EVENT_DATA_INVALID.`, writtenByAs([plain[0]], value), 'EVENT_DATA_INVALID@0');
{
  const tampered = clone(attempt); tampered[observation].data.acknowledgment.schemaVersion = OLD_ACK;
  vector('rejects-former-ack-literal-under-e8', 'edition-binding', `Under E8 an observation ACK carrying ${OLD_ACK} does not match its descriptor (schema stage).`, tampered, `EVENT_DATA_INVALID@${observation}`);
  const swapped = clone(attempt);
  swapped[observation].data.acknowledgment.schemaVersion = OLD_ACK;
  swapped[observation].data.acknowledgment.adapterProfile = clone(core.resolveAdapterPolicy(core.ADAPTER_POLICY_E5_HASH).profiles.find((p) => p.profileId === core.REMOTE_SERVICE_REPORT_ADAPTER_ID));
  vector('rejects-original-remote-report-tuple-under-e8', 'edition-binding', 'A shape-consistent original ACK (original tuple, original literal) is not the ACK the E8 admission identity prescribes.', swapped, `TRANSITION_INVALID@${observation}`);
}

// ================================================================ outputs

vectors.sort((a, b) => TOPICS.indexOf(a.topic) - TOPICS.indexOf(b.topic));
const ids = new Set();
for (const v of vectors) { if (ids.has(v.id)) throw new Error(`duplicate vector id ${v.id}`); ids.add(v.id); }
const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const outputs = new Map();
for (const [name, events] of Object.entries(histories)) outputs.set(`histories/${name}.json`, `${JSON.stringify(events, null, 1)}\n`);
outputs.set('vectors.json', `${JSON.stringify(vectors, null, 1)}\n`);
const summary = (events) => { const r = replay(events); return { eventCount: events.length, head: r.head, stateRoot: r.stateRoot, recordCount: r.state.stateRecords.size, projectionHead: r.projectionHead }; };
const manifest = {
  schemaVersion: 'irontrellis-conformance/2', suite: SUITE, protocol: 'irontrellis', format: 'irontrellis-event/2', versionSet: '2.1', challengeProfile: 'g3', engineDerived: true,
  generatedFrom: { reference: '@ramex-labs/irontrellis (packages/core)', replay: core.REPLAY_VERSION, spec: 'SPEC-IRONTRELLIS-CORE-v2 §5.1.1 (normative)' },
  note: `ENGINE-DERIVED format-2.1 vectors: the renamed literals ${NEW_QUERY} and ${NEW_ACK}. Not acceptance. \`node conformance/${SUITE}/generate.mjs --check\` reproduces these files byte for byte.`,
  literals: { queryEnvelopeVersion: { original: OLD_QUERY, renamed: NEW_QUERY }, remoteServiceReportAcknowledgment: { original: OLD_ACK, renamed: NEW_ACK } },
  editions: Object.fromEntries(['E7', 'E8', 'E9'].map((e) => [e, core.ADAPTER_POLICY_HASHES[e]])),
  domain: DOMAIN,
  keys: KEYS,
  topics: TOPICS,
  histories: Object.fromEntries(Object.entries(histories).map(([name, events]) => [name, { ...summary(events), sha256: sha256(outputs.get(`histories/${name}.json`)) }])),
  counts: { replay: vectors.length, total: vectors.length, byTopic: Object.fromEntries(TOPICS.map((t) => [t, vectors.filter((v) => v.topic === t).length])) },
  vectors: vectors.map((v) => ({ id: v.id, kind: v.kind, topic: v.topic, purpose: v.purpose, sha256: sha256(JSON.stringify(v)) })),
};
outputs.set('MANIFEST.json', `${JSON.stringify(manifest, null, 1)}\n`);

const HISTORIES = join(HERE, 'histories');
const produced = new Set([...outputs.keys()].filter((path) => path.startsWith('histories/')).map((path) => path.slice('histories/'.length)));
const stale = existsSync(HISTORIES) ? readdirSync(HISTORIES).filter((file) => !produced.has(file)) : [];
if (CHECK) {
  const differ = [...outputs].filter(([path, text]) => { const file = join(HERE, path); return !existsSync(file) || readFileSync(file, 'utf8') !== text; }).map(([path]) => `conformance/${SUITE}/${path}`);
  differ.push(...stale.map((file) => `conformance/${SUITE}/histories/${file} (not generated)`));
  if (differ.length > 0) { console.error(`a fresh generation differs:\n  ${differ.join('\n  ')}`); process.exit(1); }
  console.log(`conformance/${SUITE} is up to date (${vectors.length} vectors over ${Object.keys(histories).length} histories)`);
} else {
  mkdirSync(HISTORIES, { recursive: true });
  for (const file of stale) rmSync(join(HISTORIES, file));
  for (const [path, text] of outputs) writeFileSync(join(HERE, path), text);
  console.log(`wrote ${vectors.length} replay vectors over ${Object.keys(histories).length} histories`);
}
