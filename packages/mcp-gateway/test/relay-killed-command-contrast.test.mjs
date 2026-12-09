// Literal native AT115(b), also run unchanged against the specified M-COMMAND
// mutant. Historical Core stale-repeat receipts and VM scope remain separate.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const SEAMS = new URL('../../core/test/support/seams-live.mjs', import.meta.url).href;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

test('AT115(b) CLI contrast: killed landed HELD, peer RELEASED, exact repeat appends no second HELD', { timeout: 30_000 }, async t => {
  const output = process.env.AT115_COMMAND_EVIDENCE;
  const ledger = { scope: 'Native spawned-CLI AT115(b) only; current-vs-mutant contrast, not historical or VM qualification.', children: [], snapshots: [] };
  let f;
  const save = (name, bytes) => { if (output) { mkdirSync(output, { recursive: true }); writeFileSync(join(output, name), bytes); } };
  const json = (name, value) => save(name, JSON.stringify(value, null, 2) + '\n');
  const rows = () => f.state().events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === f.operationId);
  const snapshot = name => {
    const bytes = f.historyBytes(), state = f.state();
    const item = { name, historySha256: hash(bytes), historyBytes: bytes.length, head: state.head,
      chain: state.relays.get(f.operationId), commandRows: rows(), providerCalls: f.countCalls(),
      requestPresent: existsSync(f.requestPath()), attemptPresent: existsSync(f.paths().attempt) };
    ledger.snapshots.push(item); save(`${name}.history.jsonl`, bytes); return item;
  };
  function run(label, args, { kill = false } = {}) {
    const signsFile = join(f.directory, `${label}-signs.json`), cutFile = join(f.directory, `${label}-cut.json`);
    const preload = join(f.directory, `${label}-preload.mjs`);
    writeFileSync(preload, `
import crypto from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { STORE_CUT } from ${JSON.stringify(SEAMS)};
let signs = 0; const sign = crypto.sign;
writeFileSync(${JSON.stringify(signsFile)}, JSON.stringify({ signs, pid: process.pid }));
crypto.sign = (...args) => { signs++; writeFileSync(${JSON.stringify(signsFile)}, JSON.stringify({ signs, pid: process.pid })); return sign(...args); };
syncBuiltinESMExports();
${kill ? `STORE_CUT.hook = point => {
  if (point !== 'line-appended') return;
  writeFileSync(${JSON.stringify(cutFile)}, JSON.stringify({ point, pid: process.pid, signs }));
  process.kill(process.pid, 'SIGKILL');
};` : ''}
`, { mode: 0o600 });
    const child = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, OPS, ...args], { encoding: 'utf8', timeout: 10_000 });
    const record = { label, pid: child.pid, status: child.status, signal: child.signal,
      stdout: child.stdout, stderr: child.stderr, errorCode: child.error?.code ?? null,
      signer: JSON.parse(readFileSync(signsFile, 'utf8')),
      cut: existsSync(cutFile) ? JSON.parse(readFileSync(cutFile, 'utf8')) : null };
    ledger.children.push(record); json(`${label}.child.json`, record);
    assert.equal(child.error, undefined, String(child.error));
    if (kill) {
      killedBySignal(child); if (process.platform !== 'win32') assert.equal(child.status, null); assert.equal(child.stdout, '');
      assert.equal(record.cut.point, 'line-appended'); assert.equal(record.cut.pid, child.pid);
      assert.equal(record.cut.signs, 1); return record;
    }
    assert.equal(child.signal, null); assert.equal(child.status, 0, child.stdout + child.stderr); assert.equal(child.stderr, '');
    record.answer = JSON.parse(child.stdout); return record;
  }
  try {
    f = await relayStorageFixture(t, { label: 'at115-command-contrast' });
    const operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'at115:command' });
    const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
    try { await gateway.run('create_incident_ticket', relayTitle); } finally { await gateway.close(); }
    assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
    assert.equal(f.countCalls(), 0); assert.equal(existsSync(f.paths().attempt), false);
    const command = (kind, id) => [`relay-${kind}`, '--config', f.configFile, '--operation', f.operationId,
      '--command-id', id, '--operator-session', operator.session, '--operator-key', operator.keyFile, '--reason', 'ops:at115'];
    const original = command('hold', 'at115:killed'), argsDigest = hash(Buffer.from(JSON.stringify(original)));
    ledger.identicalHoldArgumentsSha256 = argsDigest;
    snapshot('pending'); run('killed-hold', original, { kill: true });
    const landed = snapshot('killed-landed');
    assert.equal(landed.chain.held, true); assert.equal(landed.commandRows.filter(row => row.data.commandId === 'at115:killed').length, 1);
    const released = run('peer-release', command('release', 'at115:peer-release'));
    assert.equal(released.answer.status, 'RECORDED'); assert.equal(released.answer.written, true);
    const before = snapshot('after-peer-release'); assert.equal(before.chain.held, false);
    const repeat = run('identical-repeat', original); ledger.repeatedHoldArgumentsSha256 = hash(Buffer.from(JSON.stringify(original)));
    assert.equal(ledger.repeatedHoldArgumentsSha256, argsDigest);
    const after = snapshot('after-repeat'), heldRows = after.commandRows.filter(row => row.data.commandId === 'at115:killed');
    ledger.actual = { status: repeat.answer.status, rowsSince: repeat.answer.rowsSince,
      held: after.chain.held, heldRowsForOriginalCommand: heldRows.length,
      repeatedSignerCalls: repeat.signer.signs, historyChangedAfterRelease: after.historySha256 !== before.historySha256 };
    json('observation.json', ledger);
    // Assert the substantive duplicate effect first, so the mutant's failure
    // cannot be reduced to a renamed result or an earlier setup rejection.
    assert.equal(heldRows.length, 1, 'the identical command must not append a second HELD after the peer RELEASED');
    assert.equal(repeat.answer.status, 'ALREADY_RECORDED'); assert.equal(repeat.answer.written, false);
    assert.equal(repeat.answer.rowsSince, 1); assert.equal(repeat.answer.relay.held, false); assert.equal(after.chain.held, false);
    assert.equal(repeat.answer.eventId, landed.commandRows[0].id); assert.equal(repeat.signer.signs, 0);
    assert.equal(after.historySha256, before.historySha256); assert.equal(f.countCalls(), 0);
    assert.equal(existsSync(f.paths().attempt), false);
    assert.deepEqual(readdirSync(f.config.storage).filter(name => name.includes('relay')), []);
    t.diagnostic(JSON.stringify({ actual: ledger.actual, ownedKill: ledger.children[0].cut, qualification: ledger.scope }));
  } finally {
    if (f) {
      save('final.history.jsonl', f.historyBytes());
      try { ledger.final = snapshot('final'); } catch (error) { ledger.finalCaptureError = { name: error.name, code: error.code ?? null }; }
    }
    json('observation.json', ledger);
  }
});
