#!/usr/bin/env node
/**
 * ENGINE-DERIVED format-2 version set 2.4 vectors (design DESIGN-VERSION-SET-2.4-02, accepted by Astra-Sec
 * 20261110T034043Z): STORAGE_GENERATION_ADVANCED (an owner-recorded storage recovery) and RECORD_RETENTION_POLICY_SET (the
 * owner's retention policy; replay rules only, every writer refuses it until packed record storage exists). Histories
 * come from the public 2.4 writer (`createLocalOwner` with `versionSet: "2.4"`, and `upgradeHistoryVersion` for the
 * upgraded one); every other vector event is signed by the same owner key over the exact head it extends, so each
 * refusal is its rule's, never the signature's. No frozen tree is read or changed.
 *
 *   pnpm --filter @ramex-labs/irontrellis build
 *   node conformance/v2-version-set-2-4/generate.mjs            # write
 *   node conformance/v2-version-set-2-4/generate.mjs --check    # exit 1 when a fresh generation differs from the files
 *   node scripts/with-test-seams.mjs conformance/run.mjs --suite v2-version-set-2-4 --adapter conformance/adapters/node.mjs
 *
 * Deterministic: fixed seeds (MANIFEST.json `keys`), fixed ids and generation ids, a counter for event ids and a fixed
 * clock. The expectations are this engine's own answers (packages/core/dist); they are not acceptance.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = dirname(dirname(HERE));
const CHECK = process.argv.includes('--check');
const SUITE = 'v2-version-set-2-4';
const core = await import(join(ROOT, 'packages/core/dist/index.js'));
const { signerFromKeyPair, signControlEvent } = await import(join(ROOT, 'packages/core/dist/signer.js'));
const { replay, keyPairFromPrivateKey } = core;
if (core.challengeProfile() !== 'g3') throw new Error(`this suite is generated under profile g3; this process runs ${core.challengeProfile()} (unset IRONTRELLIS_CHALLENGE_PROFILE)`);

const DOMAIN = Object.freeze({ protocol: 'irontrellis', version: '2', deploymentId: 'irontrellis-conformance-v2-version-set-2-4' });
const KEYS = {};
const key = (keyId, n) => {
  const seed = `0x${n.toString(16).padStart(64, '0')}`;
  const pair = keyPairFromPrivateKey('ed25519', keyId, seed);
  KEYS[keyId] = { keyId, scheme: 'ed25519', seed, credential: pair.credential };
  return pair;
};
const OWNER = key('owner:1', 0x8401);
const OWNER_SIGNER = signerFromKeyPair(OWNER);
const WRITTEN_BY = Object.freeze({ implementation: 'irontrellis', release: 'conformance' });
const clone = (value) => JSON.parse(JSON.stringify(value));
const hex = (c) => `0x${c.repeat(64)}`;
const ID_A = hex('a'), ID_B = hex('b'), ID_C = hex('c');
const GEN = (n) => `0x${n.toString(16).padStart(64, 'e')}`;

// ================================================================ histories (written by the public 2.4 writer)

async function write(name, versionSet, build) {
  const dir = mkdtempSync(join(tmpdir(), `irontrellis-${SUITE}-`));
  try {
    let n = 0, clock = 100;
    const config = {
      historyFile: join(dir, 'history.jsonl'), domain: DOMAIN, owner: 'operations', controller: 'operator', now: () => clock, ids: () => `${name}:${(n += 1)}`,
      signer: OWNER_SIGNER, nextKey: false, witness: false, versionSet, ...(versionSet === '2.0' ? {} : { writtenBy: WRITTEN_BY }), // 2.0 has no writtenBy
    };
    const owner = await core.createLocalOwner(config);
    await build({ owner, tick: () => { clock += 1; } });
    const events = owner.exportHistory();
    owner.close();
    return clone(events);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

const native = await write('native', '2.4', async ({ owner, tick }) => {
  await owner.createAgent({ id: 'worker' });
  tick();
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId: ID_A, generationId: GEN(1), reason: 'first-recovery' });
  tick();
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId: ID_A, generationId: GEN(2), reason: 'restored-storage' });
  tick();
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId: ID_B, generationId: GEN(3), rebind: { previousStorageId: ID_A }, reason: 'new-storage' });
});
const upgraded = await write('upgraded', '2.3', async ({ owner, tick }) => {
  await owner.createAgent({ id: 'worker' });
  tick();
  await owner.upgradeHistoryVersion({ to: '2.4', reason: 'storage recovery' });
  tick();
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId: ID_C, generationId: GEN(9), reason: 'first-recovery' });
});
const before23 = await write('plain-2-3', '2.3', async ({ owner }) => { await owner.createAgent({ id: 'worker' }); });
// A 2.0 genesis (the set older readers do read) upgraded straight to 2.4: an older reader must stop at the upgrade.
const from20 = await write('from-2-0', '2.0', async ({ owner, tick }) => {
  await owner.createAgent({ id: 'worker' });
  tick();
  await owner.upgradeHistoryVersion({ to: '2.4', reason: 'storage recovery' });
  tick();
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId: hex('f'), generationId: GEN(11), reason: 'first-recovery' });
});

/** An owner-signed control event extending `events` (timestamp = head time + 1). */
async function signed(events, type, data, id) {
  const state = replay(events).state;
  return signControlEvent(OWNER_SIGNER, { id, type, timestamp: state.head.canonicalTime + 1, data }, state.genesis.domain, state.head, 'sha256');
}
const headOf = (events) => { const h = replay(events).state.head; return { hash: h.hash, position: h.position, canonicalTime: h.canonicalTime }; };
const generation = (events, slot, storageId, generationId, previousGenerationId, extra = {}) =>
  ({ slot, storageId, generationId, previousGenerationId, recoveryHead: headOf(events), reason: 'recovery', ...extra });

// Design 02 §6 upgrade matrix (Astra-Sec 061611Z): 2.1 and 2.2 directly to 2.4, and 2.0 hop by hop (2.2, 2.3, 2.4); with
// 2.0 -> 2.4 and 2.3 -> 2.4 above, every start set reaches 2.4 directly, and one path takes every hop.
const upgradedTo24 = (name, versionSet, hops, storageId, generationId) => write(name, versionSet, async ({ owner, tick }) => {
  await owner.createAgent({ id: 'worker' });
  for (const to of hops) { tick(); await owner.upgradeHistoryVersion({ to, reason: `to ${to}` }); tick(); await owner.createAgent({ id: `agent-${to.replace('.', '-')}` }); }
  tick();
  await owner.advanceStorageGeneration({ slot: 'attempts', storageId, generationId, reason: 'first-recovery' });
});
const from21 = await upgradedTo24('from-2-1', '2.1', ['2.4'], hex('1'), GEN(21));
const from22 = await upgradedTo24('from-2-2', '2.2', ['2.4'], hex('2'), GEN(22));
const hopByHop = await upgradedTo24('hop-by-hop', '2.0', ['2.2', '2.3', '2.4'], hex('3'), GEN(23));

// The writer contract this suite pins.
for (const [name, events] of [['native', native], ['upgraded', upgraded], ['from-2-0', from20], ['from-2-1', from21], ['from-2-2', from22], ['hop-by-hop', hopByHop]]) {
  const state = replay(events).state;
  if (core.historyVersionSetOf(state) !== '2.4') throw new Error(`${name}: not at version set 2.4`);
}
if (native[0].data.versions.storageGenerationVersion !== core.STORAGE_GENERATION_EVENT_VERSION) throw new Error('native: the 2.4 genesis does not declare storageGenerationVersion');
if (upgraded[0].data.versions.storageGenerationVersion !== undefined) throw new Error('upgraded: a 2.3 genesis must not declare the 2.4 literals');
// The retention policies, owner-signed (every writer refuses them until packed record storage exists).
const retention = [...native];
retention.push(await signed(retention, 'RECORD_RETENTION_POLICY_SET', { slot: 'attempts', storageId: ID_B, policy: 'KEEP_ALL', reason: 'policy' }, 'retention:keep'));
retention.push(await signed(retention, 'RECORD_RETENTION_POLICY_SET', { slot: 'attempts', storageId: ID_B, policy: 'PRUNE_AFTER_DAYS', days: 30, custody: { disclosureHash: hex('d'), location: 'offsite-archive' }, reason: 'policy' }, 'retention:prune'));

// ================================================================ vectors

const vectors = [];
const histories = { 'native-v2-4': native, 'upgraded-v2-3-to-2-4': upgraded, 'upgraded-v2-0-to-2-4': from20, 'upgraded-v2-1-to-2-4': from21, 'upgraded-v2-2-to-2-4': from22, 'upgraded-v2-0-hop-by-hop-to-2-4': hopByHop, 'native-v2-4-with-retention': retention, 'plain-v2-3': before23 };
const TOPICS = ['writer-output', 'version-set', 'storage-generation', 'retention'];
const projected = (events) => {
  const r = replay(events);
  return r.status === 'ACCEPTED'
    ? { expect: { status: 'ACCEPTED', head: r.head, code: null, stateRoot: r.stateRoot, projectionHead: r.projectionHead }, rejection: undefined }
    : { expect: { status: 'REJECTED', head: null, code: r.code, stateRoot: null, projectionHead: null }, rejection: { code: r.code, position: r.position } };
};
/** `expected` is "ACCEPTED" or "CODE@position"; `tag` (optional) must appear in the engine's reason: the refusal is that rule's. */
const vector = (name, topic, purpose, events, expected, history, tag) => {
  const { expect, rejection } = projected(events);
  const got = expect.status === 'ACCEPTED' ? 'ACCEPTED' : `${rejection.code}@${rejection.position}`;
  const reason = expect.status === 'ACCEPTED' ? '' : replay(events).reason;
  if (got !== expected) throw new Error(`${name}: expected ${expected}, the engine answers ${got} (${reason})`);
  if (tag !== undefined && !reason.includes(tag)) throw new Error(`${name}: refused, but not by ${tag}: ${reason}`);
  vectors.push({
    id: `replay/v2vs24/${name}`, kind: 'replay', topic, purpose, input: { operationVersion: 'continuity-replay/0.2' },
    ...(history === undefined ? { events } : { history: { ref: history, eventCount: events.length } }), expect, ...(rejection === undefined ? {} : { rejection }),
  });
};
const at = (events) => events.length;

vector('accepts-native-2-4-history', 'writer-output', 'A 2.4 genesis (declaring storageGenerationVersion and recordRetentionVersion), two generations of one storage id and an owner rebind of the slot to a second id.', native, 'ACCEPTED', 'native-v2-4');
vector('accepts-2-3-history-upgraded-to-2-4', 'writer-output', 'A 2.3 genesis upgraded to 2.4 (HISTORY_VERSION_UPGRADED from 2.3), then a first storage generation.', upgraded, 'ACCEPTED', 'upgraded-v2-3-to-2-4');
vector('accepts-2-0-history-upgraded-to-2-4', 'writer-output', 'A 2.0 genesis (no writtenBy, the frozen query literal) upgraded straight to 2.4, then a first storage generation. A reader that implements only 2.0 must stop at the upgrade event.', from20, 'ACCEPTED', 'upgraded-v2-0-to-2-4');
vector('accepts-2-1-history-upgraded-to-2-4', 'writer-output', 'A 2.1 genesis upgraded straight to 2.4, then a first storage generation.', from21, 'ACCEPTED', 'upgraded-v2-1-to-2-4');
vector('accepts-2-2-history-upgraded-to-2-4', 'writer-output', 'A 2.2 genesis upgraded straight to 2.4, then a first storage generation.', from22, 'ACCEPTED', 'upgraded-v2-2-to-2-4');
vector('accepts-2-0-history-upgraded-hop-by-hop-to-2-4', 'writer-output', 'A 2.0 genesis upgraded to 2.2, then 2.3, then 2.4 (three upgrade events), then a first storage generation.', hopByHop, 'ACCEPTED', 'upgraded-v2-0-hop-by-hop-to-2-4');
{
  // The root just before the 2.4 upgrade is a pre-2.4 root: none of the 2.4 record kinds is present there.
  const before = hopByHop.slice(0, hopByHop.findLastIndex((e) => e.type === 'HISTORY_VERSION_UPGRADED'));
  const kinds = new Set(core.stateRecordsOf(replay(before).state).map((e) => e.kind));
  for (const kind of ['storageGeneration', 'storageSlot', 'recordRetention']) if (kinds.has(kind)) throw new Error(`hop-by-hop: a pre-2.4 prefix carries ${kind}`);
  vector('accepts-hop-by-hop-prefix-before-2-4', 'writer-output', 'The hop-by-hop history up to its 2.3 state (before the 2.4 upgrade): a pre-2.4 root, with none of the 2.4 record kinds.', before, 'ACCEPTED', 'upgraded-v2-0-hop-by-hop-to-2-4');
}
vector('accepts-retention-policies', 'retention', 'KEEP_ALL, then PRUNE_AFTER_DAYS (30 days, with a custody disclosure) for the slot\'s active id: every policy is kept, keyed by its position.', retention, 'ACCEPTED', 'native-v2-4-with-retention');
vector('accepts-2-3-history-unchanged', 'version-set', 'A 2.3 history is read as before.', before23, 'ACCEPTED', 'plain-v2-3');

vector('rejects-storage-generation-in-2-3-history', 'version-set', 'STORAGE_GENERATION_ADVANCED needs version set 2.4: in a 2.3 history it is refused even when owner-signed.',
  [...before23, await signed(before23, 'STORAGE_GENERATION_ADVANCED', generation(before23, 'attempts', ID_A, GEN(1), null), 'gen:1')], `TRANSITION_INVALID@${at(before23)}`, undefined, 'VERSION_SET');
{
  const upgradeAt = upgraded.findIndex((e) => e.type === 'HISTORY_VERSION_UPGRADED');
  for (const [name, change, purpose] of [
    ['to-2-5', (d) => { d.to = '2.5'; }, 'an upgrade to a version set this format does not name'],
    ['to-same-set', (d) => { d.from = '2.3'; d.to = '2.3'; }, 'an upgrade whose target is not later than its source'],
    ['to-earlier-set', (d) => { d.from = '2.3'; d.to = '2.2'; }, 'an upgrade to an earlier set'],
  ]) {
    const copy = clone(upgraded.slice(0, upgradeAt + 1)); change(copy[upgradeAt].data);
    vector(`rejects-upgrade-${name}`, 'version-set', `The upgrade schema refuses ${purpose} (EVENT_DATA_INVALID, before any signature check).`, copy, `EVENT_DATA_INVALID@${upgradeAt}`);
  }
}

// STORAGE_GENERATION_ADVANCED replay rules, each on an owner-signed event over the exact head.
const one = native.slice(0, native.findIndex((e) => e.type === 'STORAGE_GENERATION_ADVANCED') + 1); // first generation of A
const rule = async (name, base, data, tag, purpose) => vector(`rejects-${name}`, 'storage-generation', purpose,
  [...base, await signed(base, 'STORAGE_GENERATION_ADVANCED', data, `${name}:1`)], `TRANSITION_INVALID@${at(base)}`, undefined, tag);
await rule('stale-recovery-head', one, { ...generation(one, 'attempts', ID_A, GEN(2), GEN(1)), recoveryHead: headOf(one.slice(0, -1)) }, 'STALE_RECOVERY_HEAD', 'recoveryHead must be the exact head immediately before the event.');
await rule('generation-chain-null', one, generation(one, 'attempts', ID_A, GEN(2), null), 'GENERATION_CHAIN', 'A second generation must name the first as previousGenerationId.');
await rule('generation-chain-wrong', one, generation(one, 'attempts', ID_A, GEN(2), GEN(7)), 'GENERATION_CHAIN', 'previousGenerationId must be the latest generation of this storage id.');
await rule('generation-reused', one, generation(one, 'other', ID_C, GEN(1), null), 'GENERATION_REUSED', 'A generation id used before (here by another storage id) is refused.');
await rule('storage-slot-foreign', one, generation(one, 'other', ID_A, GEN(2), GEN(1)), 'STORAGE_SLOT_FOREIGN', 'A storage id is bound to one slot for life: the same id on another slot is refused.');
await rule('slot-bound', one, generation(one, 'attempts', ID_B, GEN(2), null), 'SLOT_BOUND', 'A slot bound to an id takes another id only by an owner rebind.');
await rule('rebind-wrong-previous', one, generation(one, 'attempts', ID_B, GEN(2), null, { rebind: { previousStorageId: ID_C } }), 'SLOT_BOUND', 'A rebind must name the slot\'s active id.');
{
  // Three generations back on one id (B: G3 → G4 → G5, then G3 again): "used anywhere before", not only latest/previous.
  let longer = [...native];
  longer = [...longer, await signed(longer, 'STORAGE_GENERATION_ADVANCED', generation(longer, 'attempts', ID_B, GEN(4), GEN(3)), 'gen:b4')];
  longer = [...longer, await signed(longer, 'STORAGE_GENERATION_ADVANCED', generation(longer, 'attempts', ID_B, GEN(5), GEN(4)), 'gen:b5')];
  await rule('generation-reused-three-back', longer, generation(longer, 'attempts', ID_B, GEN(3), GEN(5)), 'GENERATION_REUSED', 'A generation id used three generations earlier on the same storage id is refused: the rule covers every earlier recovery event, not only the latest and previous generation.');
}
await rule('storage-retired', native, generation(native, 'attempts', ID_A, GEN(4), GEN(2)), 'STORAGE_RETIRED', 'An id the slot left by a rebind can never be active again.');
for (const [name, change, purpose] of [
  ['extra-field', (d) => ({ ...d, extra: 1 }), 'a field the closed record does not have'],
  ['uppercase-storage-id', (d) => ({ ...d, storageId: hex('A') }), 'a storage id with upper-case hex'],
  ['short-generation-id', (d) => ({ ...d, generationId: '0xabc' }), 'a generation id that is not 64 hex digits'],
  ['generation-equals-previous', (d) => ({ ...d, generationId: GEN(1), previousGenerationId: GEN(1) }), 'a generation id equal to its predecessor'],
  ['rebind-to-itself', (d) => ({ ...d, rebind: { previousStorageId: d.storageId } }), 'a rebind naming the event\'s own id'],
]) {
  vector(`rejects-schema-${name}`, 'storage-generation', `The event schema refuses ${purpose}.`,
    [...one, await signed(one, 'STORAGE_GENERATION_ADVANCED', change(generation(one, 'attempts', ID_A, GEN(2), GEN(1))), `schema:${name}`)], `EVENT_DATA_INVALID@${at(one)}`);
}

// RECORD_RETENTION_POLICY_SET replay rules (owner-signed).
const retentionRule = async (name, base, data, tag, purpose) => vector(`rejects-retention-${name}`, 'retention', purpose,
  [...base, await signed(base, 'RECORD_RETENTION_POLICY_SET', data, `retention:${name}`)], `TRANSITION_INVALID@${at(base)}`, undefined, tag);
await retentionRule('unknown-storage', native, { slot: 'attempts', storageId: ID_A, policy: 'KEEP_ALL', reason: 'policy' }, 'RETENTION_STORAGE_UNKNOWN', 'A policy must name the slot\'s active id (here the retired one).');
await retentionRule('below-minimum', native, { slot: 'attempts', storageId: ID_B, policy: 'PRUNE_AFTER_DAYS', days: 29, custody: { disclosureHash: hex('d'), location: 'vault' }, reason: 'policy' }, 'RETENTION_MINIMUM', 'PRUNE_AFTER_DAYS needs at least 30 days.');
await retentionRule('no-custody', native, { slot: 'attempts', storageId: ID_B, policy: 'PRUNE_AFTER_DAYS', days: 30, reason: 'policy' }, 'CUSTODY_REQUIRED', 'PRUNE_AFTER_DAYS needs a custody disclosure.');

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
  schemaVersion: 'irontrellis-conformance/2', suite: SUITE, protocol: 'irontrellis', format: 'irontrellis-event/2', versionSet: '2.4', challengeProfile: 'g3', engineDerived: true,
  generatedFrom: { reference: '@ramex-labs/irontrellis (packages/core)', replay: core.REPLAY_VERSION, design: 'DESIGN-VERSION-SET-2.4-02 (accepted by Astra-Sec 20261110T034043Z)' },
  note: `ENGINE-DERIVED version set 2.4 vectors: STORAGE_GENERATION_ADVANCED and RECORD_RETENTION_POLICY_SET. Not acceptance. \`node conformance/${SUITE}/generate.mjs --check\` reproduces these files byte for byte.`,
  literals: { storageGenerationVersion: core.STORAGE_GENERATION_EVENT_VERSION, recordRetentionVersion: core.RECORD_RETENTION_VERSION },
  eventTypeCodes: { STORAGE_GENERATION_ADVANCED: core.EVENT_TYPE_CODES.get('STORAGE_GENERATION_ADVANCED'), RECORD_RETENTION_POLICY_SET: core.EVENT_TYPE_CODES.get('RECORD_RETENTION_POLICY_SET') },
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
