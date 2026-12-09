// Derive public signed test companions from the retained M21 F-cold history.
// Only public fixture data leaves this directory. The retained signing key stays with F-cold.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { attestHead, signerFromKeyPair, verifyHeadAttestation } from '../../packages/core/src/signer.ts';
import { keyPairFromPrivateKey } from '../../packages/core/src/crypto/suites.ts';
import { createOrdinaryReplayState } from '../../packages/core/src/state.ts';
import { FORMAT2 } from '../../packages/core/src/s1/foundation.ts';
import { replayFrom } from '../../packages/core/src/replay.ts';
import { projectionHeadAt, rootAt } from '../../packages/core/src/state-records.ts';

const [history, output] = process.argv.slice(2);
const raw = fs.readFileSync(history);
const records = raw.toString().trimEnd().split('\n').map(line => JSON.parse(line));
const replay = replayFrom(createOrdinaryReplayState(FORMAT2), records.map(record => record.event));
assert.equal(replay.status, 'ACCEPTED', JSON.stringify({ code: replay.code, position: replay.position }));
const pin = JSON.parse(fs.readFileSync(history + '.head'));
const original = JSON.parse(fs.readFileSync(history + '.anchors'));
const key = JSON.parse(fs.readFileSync(history + '.owner-key.json'));
const signer = signerFromKeyPair(keyPairFromPrivateKey(key.scheme, key.keyId, key.privateKey));
const originalPos = original.attestation.head.position;
const last = replay.head.position;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
async function entry(position, version, wrongRoot = false) {
  const inHistory = position <= last;
  const head = { position, canonicalTime: inHistory ? records[position].event.timestamp : replay.head.canonicalTime, hash: inHistory ? replay.state.eventHistoryHashes[position] : replay.head.hash };
  const commitment = version === 1 ? undefined : { stateRoot: wrongRoot ? '0x' + '0'.repeat(64) : rootAt(replay.state, position), projectionHead: projectionHeadAt(replay.state, position) };
  const attestation = await attestHead(signer, replay.state.genesis.domain, head, replay.state.hashAlgorithm, commitment);
  assert.ok(verifyHeadAttestation(attestation, replay.state.genesis.domain, [key], replay.state.hashAlgorithm));
  return { attestation, receivedAt: original.receivedAt };
}
const early = await entry(originalPos + 1, 2);
const v1 = await entry(originalPos + 2, 1);
const wrong = await entry(originalPos + 1, 2, true);
const unseen = await entry(originalPos + 3, 2, true);
const beyond = await entry(last + 1, 1);
const toLine = data => JSON.stringify(data);
const full = (data, length) => toLine(data).padEnd(length, ' ');
const lines = (...data) => data.map(item => typeof item === 'string' ? item : toLine(item)).join('\n') + '\n';
fs.mkdirSync(output);
const manifest = {};
function save(name, contents) {
  fs.writeFileSync(path.join(output, name), contents);
  manifest[name] = { bytes: Buffer.byteLength(contents), sha256: digest(contents) };
}
save('a-mixed', lines(original, early, early, v1));
save('b-wrong', lines(original, early, wrong));
save('c-exact', lines(original, full(early, 65536)));
for (const [name, defect] of Object.entries({ json: 'no json', headless: { attestation: {} }, oversized: full(early, 65537) })) {
  for (const [i, sequence] of [[defect, wrong, beyond], [wrong, defect, beyond], [wrong, beyond, defect]].entries())
    save('c-' + name + '-' + i, lines(original, ...sequence));
}
save('c-incomplete', lines(original, wrong, beyond) + toLine(early));
save('d-rollback', lines(original, beyond));
save('e-start', lines(original, early));
save('e-rewrite', lines(original, wrong));
save('e-append', lines(unseen));
assert.equal(manifest['e-start'].bytes, manifest['e-rewrite'].bytes);
save('v1-only', lines(v1));
fs.writeFileSync(path.join(output, 'manifest.json'), JSON.stringify({
  history: digest(raw), pin: digest(fs.readFileSync(history + '.head')), events: records.length,
  expectedPlanned: new Set([originalPos, early.attestation.head.position, pin.attestation.head.position]).size,
  versionsAndPositions: [original, early, early, v1].map(e => [e.attestation.version, e.attestation.head.position]), files: manifest,
}, null, 2) + '\n');
console.log(JSON.stringify({ history: digest(raw), events: records.length, originalPos, last, files: Object.keys(manifest).length }));
