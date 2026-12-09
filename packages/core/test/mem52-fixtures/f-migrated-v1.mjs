// OUT [prefixEvents >= 22]. M07's source history and hop-by-hop upgrade are pinned conformance inputs.
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { signControlEvent, signerFromKeyPair, attestHead } from '../../src/signer.ts';
import { keyPairFromPrivateKey } from '../../src/crypto/suites.ts';
import { applyEvent } from '../../src/replay.ts';
import { migrateHistory } from '../../src/migrate.ts';
import { encodeLine, encodedHistoryBytes } from '../../src/store.ts';
import { historyVersionSetOf } from '../../src/state.ts';
import { root, directory, digest, integer, ordinary, summary, manifest } from './common.mjs';

const [output, size = '64'] = process.argv.slice(2);
const prefixEvents = integer(size, 'prefixEvents', 22);
const dir = directory(output);
const sourceRef = 'conformance/v1/histories/handover-v1.jsonl';
const hopRef = 'conformance/v2-version-set-2-4/histories/upgraded-v2-0-hop-by-hop-to-2-4.json';
const src = path.join(dir, 'source.jsonl'), target = path.join(dir, 'history.jsonl');
fs.copyFileSync(path.join(root, sourceRef), src);
const original = fs.readFileSync(src);
const source = ordinary(original);
assert.equal(source.events.length, 22);
const pair = (hex) => signerFromKeyPair(keyPairFromPrivateKey('ed25519', 'owner:1', hex));
const signer = pair('0x' + '1001'.padStart(64, '0')); // conformance/v1/generate.mjs
assert.equal(signer.credential, source.genesis.ownerKeys[0].credential);
let recordHash = JSON.parse(original.toString().trimEnd().split('\n').at(-1)).recordHash;
const fd = fs.openSync(src, 'a');
try {
  for (let i = source.events.length; i < prefixEvents; i++) {
    const event = await signControlEvent(signer, {type:'AGENT_CREATED', id:'mem52:event:' + i,
      timestamp:source.head.canonicalTime, data:{agentId:'mem52:agent:' + i, principalId:'operations', controllerId:'operator', initialControlEpoch:1}},
      source.genesis.domain, source.head, source.hashAlgorithm);
    const result = applyEvent(source, event);
    assert.equal(result.ok, true, result.reason);
    const line = encodeLine(source.format, recordHash, event, i);
    fs.writeFileSync(fd, line.bytes);
    recordHash = line.recordHash;
  }
} finally { fs.closeSync(fd); }
const attestation = await attestHead(signer, source.genesis.domain, source.head, source.hashAlgorithm);
fs.writeFileSync(src + '.head', JSON.stringify({version:'irontrellis-pinned-head/1', ...source.head, recordHash,
  pinnedAt:5000, attestation}) + '\n');
const sourceDigest = digest(src);
const result = await migrateHistory({source:src, target, signer:pair('0x' + '7e'.repeat(32)), nextKey:false,
  now:() => 5000, migrationId:'0x' + '4d'.repeat(32), versionSet:'2.0'});
assert.equal(result.phase, 'FENCED');
assert.equal(digest(src), sourceDigest);
const moved = ordinary(fs.readFileSync(target));
assert.equal(moved.events.length, prefixEvents);
assert.equal(moved.genesis.migratedFrom.position, prefixEvents - 1);
assert.deepEqual(moved.genesis.migratedFrom.sourceAttestation, attestation);
assert.deepEqual(Array.from(moved.shadowHashes), Array.from(source.eventHistoryHashes));
const expected = summary(moved);
assert.equal(expected.root, result.stateRoot);
const upgrade = JSON.parse(fs.readFileSync(path.join(root, hopRef)));
const hops = [];
for (let i = 0; i < upgrade.length; i++) {
  if (i === 0 || upgrade[i].type === 'HISTORY_VERSION_UPGRADED') {
    const state = ordinary(encodedHistoryBytes('irontrellis-event/2', upgrade.slice(0, i + 1)));
    hops.push({position:i, versionSet:historyVersionSetOf(state), ...summary(state)});
  }
}
assert.deepEqual(hops.map(h => h.versionSet), ['2.0','2.2','2.3','2.4']);
const upgradeBytes = encodedHistoryBytes('irontrellis-event/2', upgrade);
const upgradeExpected = summary(ordinary(upgradeBytes));
fs.writeFileSync(path.join(dir,'upgrade.jsonl'), upgradeBytes);
manifest(dir, 'F-migrated', import.meta.filename, {prefixEvents}, {[sourceRef]:digest(path.join(root,sourceRef)), [hopRef]:digest(path.join(root,hopRef))},
  {sourceHead:source.head, expected, migratedPrefixEnd:prefixEvents-1, shadowHashesCompared:prefixEvents, hops, upgradeExpected},
  ['history.jsonl','history.jsonl.head','source.jsonl','source.jsonl.head','upgrade.jsonl']);
