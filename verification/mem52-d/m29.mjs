// Test-only load hook. The callback sits after the replay has populated the planned table and before
// the real anchor judgement. Both reads, judgement and refusal paths stay in Core.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { registerHooks } from 'node:module';
import { createHash } from 'node:crypto';

const [file, fixtures, name] = process.argv.slice(2);
const boundary = name.startsWith('e-') || name === 'f-append';
const originalManifest = JSON.parse(fs.readFileSync(path.join(fixtures, 'manifest.json')));
const shared = originalManifest.name === 'F-anchors';
const aliases = {'a-mixed':'history.jsonl.anchors','e-start':'history.jsonl.anchors','e-rewrite':'rewrite-after.anchors',
  'e-append':'append-after.anchors','b-wrong':'wrong-root.anchors','d-rollback':'rollback.anchors','c-exact':'exact-limit.anchors'};
function sharedDetails() {
  const mixed = fs.readFileSync(path.join(fixtures,aliases['a-mixed']),'utf8').trimEnd().split('\n').map(line=>JSON.parse(line));
  return {files:Object.fromEntries(Object.entries(aliases).map(([alias,file])=>[alias,{sha256:originalManifest.files[file]}])),
    history:originalManifest.files['history.jsonl'],pin:originalManifest.files['history.jsonl.head'],events:originalManifest.historyEvents,
    expectedPlanned:originalManifest.cases.find(c=>c.file===aliases['a-mixed']).expected.plannedPositions.length,
    wrongPosition:originalManifest.cases.find(c=>c.file===aliases['b-wrong']).expected.position,
    versionsAndPositions:mixed.map(e=>[e.attestation.version,e.attestation.head.position])};
}
const manifest = shared ? sharedDetails() : originalManifest;
const sha = b => createHash('sha256').update(b).digest('hex');
function read(part) {
  const bytes = fs.readFileSync(path.join(fixtures, shared ? aliases[part] : part));
  assert.equal(sha(bytes), manifest.files[part].sha256);
  return bytes;
}
const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'm29-'));
const log = path.join(dir, 'history.jsonl.anchors');
const source = boundary ? 'e-start' : name;
fs.writeFileSync(log, read(source));
let boundaryCalls = 0;
const judged = [];
globalThis.mem52D = {
  between() {
    if (!boundary) return;
    boundaryCalls++;
    if (name === 'e-rewrite') fs.writeFileSync(log, read('e-rewrite'), {flag:'r+'});
    else {
      const after=read('e-append'),before=read('e-start');
      if(shared)assert.ok(after.subarray(0,before.length).equals(before));
      fs.appendFileSync(log,shared?after.subarray(before.length):after);
    }
  },
  entry(status, head) { judged.push({ status, position: head.position }); }
};
const held = new URL('../../packages/core/src/history-facts-held-owner.ts', import.meta.url).href;
const prepared = new URL('../../packages/core/src/history-facts-prepared-replay.ts', import.meta.url).href;
const anchor = new URL('../../packages/core/src/anchor.ts', import.meta.url).href;
function edit(source, needle, replacement) {
  const parts = source.split(needle);
  assert.equal(parts.length, 2, needle);
  return parts[0] + replacement + parts[1];
}
registerHooks({ load(url, context, next) {
  const result = next(url, context);
  if (url !== held && url !== anchor && url !== prepared) return result;
  let text = String(result.source);
  if (url === prepared) {
    const site = 'const backing=companions.backing()';
    text = edit(text, site, 'globalThis.mem52D.between();' + site);
  } else if (url === held) {
    if (name === 'f-append') {
      const compare = 'if(again.sha256!==companions.anchors!.sha256||again.bytes!==companions.anchors!.bytes)changed();';
      text = edit(text, compare, 'if(again.bytes!==companions.anchors!.bytes)changed();');
    }
  } else {
    const site = 'sink.head(Object.freeze({';
    text = edit(text, site, 'globalThis.mem52D.entry(status,head);' + site);
  }
  return { ...result, source: text };
}});
const { openHeldHistoryFacts } = await import('../../packages/core/src/history-facts-held-owner.ts');
const { OwnerMemoryLedger } = await import('../../packages/core/src/owner-memory-ledger.ts');
const history = fs.openSync(file, 'r'), fd = fs.openSync(log, 'r');
const ledger = new OwnerMemoryLedger({stage3A:true});
let facts, error, memory, identity;
try {
  const pin = fs.readFileSync(file + '.head');
  assert.equal(sha(pin), manifest.pin);
  assert.equal(sha(fs.readFileSync(file)), manifest.history);
  try {
    facts = openHeldHistoryFacts({ history: { fd: history, size: fs.fstatSync(history).size },
      companions: { pin: { bytes: pin, label: 'pin' }, anchors: {fd, size: fs.fstatSync(fd).size, label: 'history.jsonl.anchors'} },
      witness: false }, { workParent: dir, memoryLedger: ledger });
    identity = facts.identity(); memory = facts.memory();
  } catch (e) { error = {code:e.code, reason:e.detail?.reason, position:e.detail?.anchoredHead?.position, message:e.message}; }
  console.log(JSON.stringify({ name, originalSha256: manifest.files[source].sha256, finalSha256: sha(fs.readFileSync(log)),
    boundaryCalls, judged, error, plannedPositions:memory?.plannedPositions, expectedPlanned:manifest.expectedPlanned, head:identity?.head }));
  if (boundary) {
    assert.equal(boundaryCalls, 1);
    assert.deepEqual([error?.code, error?.reason], name === 'f-append'
      ? ['READ_UNAVAILABLE','PROJECTION_UNSUPPORTED'] : ['HISTORY_CONFLICT','COMPANION_CHANGED_DURING_RUN']);
  } else if (name === 'a-mixed' || name === 'c-exact') {
    assert.equal(error, undefined);
    assert.ok(judged.every(row => row.status === 'PREFIX_OK'));
    if (name === 'a-mixed') {
      assert.deepEqual(judged.map(row => row.position), manifest.versionsAndPositions.map(pair => pair[1]));
      assert.equal(memory.plannedPositions, manifest.expectedPlanned);
    }
  } else if (name.startsWith('c-')) {
    assert.deepEqual([error?.code, error?.reason], ['ANCHOR_LOG_UNREADABLE','ANCHOR_LOG_UNREADABLE']);
    assert.equal(judged.length, 0);
  } else if (name === 'b-wrong') {
    assert.deepEqual([error?.code,error?.reason,error?.position], ['ATTESTED_STATE_ROOT_MISMATCH','ANCHOR_LOG',manifest.wrongPosition??manifest.versionsAndPositions[1][1]]);
  } else if (name === 'd-rollback') {
    assert.deepEqual([error?.code,error?.reason,error?.position], ['ROLLBACK_DETECTED','ANCHOR_LOG_ROLLBACK',manifest.events]);
  } else throw Error('unknown M29 case');
} finally {
  try { facts?.close(); } finally { ledger.close(); fs.closeSync(fd); fs.closeSync(history); fs.rmSync(dir, {recursive:true}); }
}
