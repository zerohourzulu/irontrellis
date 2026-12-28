// MR-182 (f22, the Coordinator; LAYER-DESIGN-02 §3, MR-175): a refusal whose command may have written, or did, never says that
// nothing happened. The step-1 render found 202 rows whose text said "Nothing was ..." where the effect is possible or recorded
// (FLIPS-02 "false nothing"). These tests make the side effect happen through the built command, then assert the rendered
// sentence: "Some files may have been written; check <where>." or "The change was recorded." Before f22 step 3 each fails on
// behaviour: pack printed the loader's "Nothing was deleted and no call is sent." after its recovery had removed a file, and a
// relay refusal for a recorded write printed "Nothing was written." with written: false.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { openHistoryStore } from '@ramex-labs/irontrellis';
import { setup } from './fixtures.mjs';
import { readGatewayConfig } from '../dist/config.js';
import { createGateway } from '../dist/gateway.js';
import { GatewayError } from '../dist/data.js';
import { packCase } from '../dist/operations.js';
import { writeOpsRefusal } from '../dist/ops-refusal-output.js';
import { parseIndex } from '../dist/pack-format.js';
import { encodeRecord } from '../dist/pack-records.js';
import { tracked } from './support/tmp.mjs';

const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const CHECK_PACK = 'Some files may have been written; check the packed files and indexes in the record directory with irontrellis-mcp-ops inspect --config <gateway.json>.';
const NOTHING = /\bnothing (was|is) [a-z]+|\bno call is sent/i;

/** A case with one dispatched call, closed and packed (as snapshot2.test.mjs builds it). */
async function packedCase(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'f22-effect-'))));
  t.after(() => { try { chmodSync(root, 0o700); } catch { /* gone */ } rmSync(root, { recursive: true, force: true, maxRetries: 10 }); });
  const f = await setup(join(root, 'case')), g = await createGateway({ ...f.config, local: f.local });
  assert.equal((await g.run('create_incident_ticket', { title: 'Investigate incident 42' })).status, 'RESPONSE_RETAINED');
  await g.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  t.after(() => { try { f.owner.close(); } catch { /* closed */ } });
  return f;
}
/** A removal receipt bound to the slot's current generation whose head this history holds with other content. */
function boundReceiptWithWrongHead(f, packed) {
  const config = readGatewayConfig(f.configFile);
  const store = openHistoryStore(f.local.historyFile, { inspect: true, witness: false });
  try {
    const state = store.state(), position = state.head.position, slot = config.storageSlot ?? 'attempts';
    const generationId = [...state.events].reverse().find(e => e.type === 'STORAGE_GENERATION_ADVANCED' && e.data.slot === slot).data.generationId;
    const indexBytes = readFileSync(join(packed, 'seg-00000001.index.json'));
    const segment = { storageId: config.storageId, segmentSha256: parseIndex(indexBytes).segmentSha256, indexSha256: '0x' + sha(indexBytes) };
    return encodeRecord('removal-intent', { version: 'irontrellis-mcp-removal-intent/1', seq: 1, round: 1, historyId: state.eventHistoryHashes[0], slot,
      storageId: config.storageId, generationId, head: { position, hash: '0x' + '9'.repeat(64) }, segment, operations: 1, members: 3 });
  } finally { store.close(); }
}

test('MR-182 pack: its recovery removes a temporary, then the agreement check refuses; the refusal says files may have been written, never "Nothing was deleted"', async (t) => {
  const f = await packedCase(t), packed = join(f.config.storage, 'packed');
  const temporary = join(packed, '.tmp-' + 'a'.repeat(32));
  writeFileSync(temporary, 'an interrupted write', { mode: 0o600 });
  writeFileSync(join(packed, 'seg-00000001.removal-1.json'), boundReceiptWithWrongHead(f, packed), { mode: 0o600 });
  const child = spawnSync(process.execPath, [cli, 'pack', '--config', f.configFile], { encoding: 'utf8' });
  assert.ifError(child.error);
  assert.equal(child.status, 2, child.stderr);
  // The side effect happened: pack's recovery (§4.4) unlinked the temporary before the agreement check refused.
  assert.equal(existsSync(temporary), false, 'recovery removed the temporary');
  const view = JSON.parse(child.stderr);
  assert.equal(view.status, 'REFUSED');
  // The behaviour first: no "nothing" claim, and the plain sentence for a possible write (MR-175).
  assert.doesNotMatch(view.detail, NOTHING, view.detail);
  assert.ok(view.detail.endsWith(CHECK_PACK), view.detail);
  assert.equal(view.reason, 'STORAGE_UNAVAILABLE');
  assert.equal(view.errorReason, 'RECORD_HEAD_MISMATCH');
  assert.ok(typeof view.nextStep === 'string' && view.nextStep.length > 0);
  assert.doesNotMatch(JSON.stringify(view), /"(effect|possible|recorded|none)"/, 'the effect token never leaves (MR-175)'); sameProblemShown(f, packed);
});

const sink = () => { const chunks = []; return { stream: new Writable({ write(c, _e, cb) { chunks.push(Buffer.from(c)); cb(); } }), text: () => Buffer.concat(chunks).toString('utf8') }; };
async function relayRefusal(error, command) {
  const out = sink(), err = sink();
  let exit;
  await writeOpsRefusal(error, { command, usage: '', snapshotDiagnostic: undefined, snapshotCompleted: false, stdout: out.stream, stderr: err.stream, setExitCode: (c) => { exit = c; } });
  assert.equal(exit, 2);
  assert.equal(err.text(), '');
  return JSON.parse(out.text());
}
// The relay commands return their recorded and unconfirmed outcomes as answers (operations.ts:1526, :1621), so no relay command
// throws these today; the output step is still total (LAYER-DESIGN-02 §8.2), and the step-1 render showed its fallback said
// "Nothing was written." for them. The errors are built as their sites build them (operations.ts:1061, :1139, :772, :1187).
for (const [code, site, sentence, written] of [
  ['WRITTEN_PENDING', 'A closure is recorded as event:x, but settlement failed (UNAVAILABLE); retain the stop and inspect the history.', 'The change was recorded.', true],
  ['WRITTEN_UNATTESTED', 'the revocation of a IS recorded (event event:x), but its pin attestation failed (SIGNER_FAILED); the pin keeps its earlier head until `irontrellis repin` succeeds', 'The change was recorded.', true],
  ['WRITE_UNCONFIRMED', 'The closure append may have reached storage; retain the stop and inspect the history before retrying.', 'Some files may have been written; check irontrellis-mcp-ops relay-queue --config <gateway.json>.', 'UNKNOWN'],
]) {
  for (const command of ['relay-queue', 'relay-cancel']) {
    test(`MR-182 ${command}: ${code} (mayHaveCommitted) says "${sentence}", never "Nothing was written"`, async () => {
      const view = await relayRefusal(new GatewayError(code, true, site), command);
      assert.equal(view.reason, code);
      assert.equal(view.written, written);
      assert.ok(view.message.includes(sentence), view.message);
      assert.doesNotMatch(view.message, /nothing was written/i, view.message);
      assert.ok(typeof view.nextStep === 'string' && view.nextStep.length > 0);
    });
  }
}
/** The command the refused pack's sentence names shows the same problem, with the file, and changes nothing. (At the end: scripts/check-test-asserts-baseline.txt names lines above.) */
function sameProblemShown(f, packed) {
  const before = readdirSync(packed).sort();
  const inspected = spawnSync(process.execPath, [cli, 'inspect', '--config', f.configFile], { encoding: 'utf8' });
  assert.ifError(inspected.error);
  assert.equal(inspected.status, 2, inspected.stderr);
  assert.equal(inspected.stdout, '');
  assert.match(inspected.stderr, /"errorReason": *"RECORD_HEAD_MISMATCH"/);
  const shown = JSON.parse(inspected.stderr);
  assert.equal(shown.errorReason, 'RECORD_HEAD_MISMATCH');
  assert.match(shown.detail, /seg-00000001\.removal-1\.json/);
  assert.deepEqual(readdirSync(packed).sort(), before);
}
