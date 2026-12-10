// f25 (SPEC-F25-02 with ERRATUM-01; MR-214, MR-216): the gateway, ops, witness and evidence part of the operator-record
// refusals (section 6, P2, P7, P9, P10) and their spec tests 14, 15, 28 and 45, and the gateway and MCP rows of 27 and 30.
// Every test runs its product code in a child with its own IRONTRELLIS_HOME in a temporary folder (regression item 2); each
// contrast is a source mutant applied in that child through a node:module load hook (support/f25-mutants.mjs), every one of
// whose entries must be applied (the child reports them), and fails on behaviour: a line, a count, an output byte or an exit.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {before, test} from 'node:test';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {tracked} from './support/tmp.mjs';
import {WIN, ownStore, storeFileOf, storeLinesOf} from './support/f25-store.mjs';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const HOOK = new URL('./support/f25-mutant-hook.mjs', import.meta.url).href;
const support = (name) => fileURLToPath(new URL('./support/' + name, import.meta.url));
const OPS_CLI = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'f25-gateway-'))));
chmodSync(root, 0o700);
let serial = 0;
const fresh = (name) => { const dir = join(root, name + '-' + (++serial)); mkdirSync(dir, {mode: 0o700}); return dir; };
// This account's store under a home: <home>/operator-records/uid-<n>.jsonl on Linux and macOS; on Windows the <SID>.jsonl each
// test makes its home own (ownStore), named by the full-brief facts it seeds in the cache, as appendWindows requires (MR-301).
const storeOf = storeFileOf;
const linesOf = storeLinesOf;
/** A fresh IRONTRELLIS_HOME that owns its store (on Windows: its record file and the cache facts naming it). */
const freshHome = (name) => ownStore(fresh(name));
const textOf = (path) => existsSync(path) ? readFileSync(path, 'utf8') : '';
const cacheOf = (home) => { const t = textOf(join(home, 'operator-state.json')); return t === '' ? null : JSON.parse(t); };

/** A node child under the named mutants (each entry must be applied), with this test's own environment additions. */
function child(args, {mutants = [], env = {}, timeout = 600_000} = {}) {
  const applied = join(root, 'applied-' + (++serial) + '.json');
  const childEnv = {...process.env, ...env, IT_F25_MUTANT: mutants.join(','), IT_F25_APPLIED: applied};
  delete childEnv.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, ['--import', HOOK, ...args], {encoding: 'utf8', env: childEnv, timeout, maxBuffer: 256 * 1024 * 1024});
  assert.ifError(r.error);
  if (mutants.length > 0) {
    assert.ok(existsSync(applied), 'the child reported its mutants: ' + r.stderr.slice(-2000));
    const state = JSON.parse(readFileSync(applied, 'utf8'));
    assert.deepEqual(state.applied, state.all, 'every entry of ' + mutants.join(',') + ' was applied');
  }
  return r;
}

// ---------------------------------------------------------------- test 14

/** Walks f22's render harness rows on this part's surfaces (support/f25-row-walk.mjs) and returns its summary. */
function walk(mutants = [], surfaces) {
  const home = fresh('walk'), out = join(home, 'summary.json');
  const r = child([support('f25-row-walk.mjs')], {mutants: ['expose-render-harness', ...mutants], env: {F25_WALK_OUT: out, F25_WALK_HOME: home, ...(surfaces === undefined ? {} : {F25_WALK_SURFACES: surfaces})}, timeout: 1_200_000});
  assert.equal(r.status, 0, r.stderr.slice(-4000));
  return JSON.parse(readFileSync(out, 'utf8'));
}
const SURFACES = ['ops', 'gateway-start', 'mcp', 'witness', 'evidence-start', 'evidence-tool'];

test('14: every row of the render harness on the ops, gateway start, MCP, witness and evidence surfaces leaves exactly one line equal to the refusal', {timeout: 1_200_000}, (t) => {
  const w = walk();
  t.diagnostic(JSON.stringify(w.summary));
  assert.deepEqual(w.byWhy, {}, w.mismatchCount + ' row(s) differ');
  let rows = 0;
  for (const s of SURFACES) {
    const v = w.summary[s];
    assert.ok(v !== undefined && v.rows > 0, s + ' was walked');
    rows += v.rows;
    // Exactly one line for every persisted refusal, none for P4's (USAGE and the like) and for a result that is no refusal.
    assert.deepEqual(v.lineCounts, Object.fromEntries([['0', v.notPersisted], ['1', v.persisted]].filter(([, c]) => c > 0)), s);
    assert.equal(v.oneLine, v.persisted, s);
    assert.equal(v.fieldsEqual, v.persisted, s + ': code, errorReason, effect, surface and operation equal the refusal\'s own');
    assert.equal(v.effectJudged + v.effectNotJudged, v.persisted, s);
  }
  // The rows whose effect sentence f22 itself accepts as not judged (heap-refusal-one-text, usage-after-target): never more.
  assert.ok(SURFACES.reduce((n, s) => n + w.summary[s].effectNotJudged, 0) <= 12);
  // The client was handed exactly the refusal value: the line changed no byte of an MCP result (M3).
  assert.equal(w.summary.mcp.resultEqual, w.summary.mcp.rows);
  assert.equal(w.summary['evidence-tool'].resultEqual, w.summary['evidence-tool'].rows);
  assert.ok(rows >= 10_000, 'rows walked: ' + rows);
  if (w.summary.ops.relayWrittenDisagrees) t.diagnostic('relay refusals whose written field and text disagree (an f22 finding, reported): ' + w.summary.ops.relayWrittenDisagrees);
});

test('14 contrast skip-ops-writer: the ops rows leave no line', {timeout: 1_200_000}, () => {
  const w = walk(['skip-ops-writer'], 'ops');
  assert.equal(w.summary.ops.oneLine, 0);
  assert.ok(w.summary.ops.persisted > 1000);
  assert.equal(w.mismatchCount, w.summary.ops.persisted, 'every persisted ops row fails');
});

test('14 contrast writer-in-public-error: a client refusal built twice leaves two lines', {timeout: 1_200_000}, () => {
  const w = walk(['writer-in-public-error'], 'mcp');
  assert.ok(w.summary.mcp.persisted > 500);
  assert.equal(w.summary.mcp.lineCounts['2'], w.summary.mcp.persisted);
  assert.equal(w.summary.mcp.oneLine, 0);
});

test('14 contrast base (no writer): no row leaves a line', {timeout: 1_200_000}, () => {
  const w = walk(['base-no-writer'], 'ops,mcp,witness');
  for (const s of ['ops', 'mcp', 'witness']) { assert.ok(w.summary[s].persisted > 0); assert.equal(w.summary[s].oneLine, 0, s); assert.deepEqual(Object.keys(w.summary[s].lineCounts), ['0'], s); }
});

/** Tool calls through the real MCP send points (support/f25-mcp-send.mjs). */
function send(scenario, {mutants = [], env = {}, home = freshHome('send')} = {}) {
  const r = child([support('f25-mcp-send.mjs'), scenario], {mutants, env: {IRONTRELLIS_HOME: home, ...env}});
  assert.equal(r.status, 0, r.stderr.slice(-3000));
  return {home, ...JSON.parse(r.stdout)};
}
const refusalLines = (lines) => lines.filter((l) => l.kind === 'refusal');

test('14: a gateway and an evidence tool refusal whose value is built twice leave one line each, as their result is sent', () => {
  const s = send('twice');
  const [gatewayResult, evidenceResult] = s.results;
  assert.equal(gatewayResult.structuredContent.status, 'REFUSED');
  assert.equal(evidenceResult.structuredContent.status, 'REFUSED');
  const lines = refusalLines(s.lines);
  assert.deepEqual(lines.map((l) => [l.surface, l.body.operation, l.body.code, l.body.effect]), [
    ['mcp-client', 'tools/call', gatewayResult.structuredContent.reason, 'possible'],
    ['irontrellis-evidence', 'tools/call', 'WRITE_UNCONFIRMED', 'possible'],
  ]);
  // Never the tool's name or its arguments: the route only.
  for (const l of lines) assert.doesNotMatch(JSON.stringify(l), /f25_tool|irontrellis_collect_evidence|op-1/);
});

test('14 contrast writer-in-public-error: the gateway refusal built twice leaves two lines', () => {
  const s = send('twice', {mutants: ['writer-in-public-error']});
  assert.equal(refusalLines(s.lines).filter((l) => l.surface === 'mcp-client').length, 2);
});

test('14: the value-returned REFUSED results (unknown tool, invalid arguments) leave one line each at the stdio, HTTP-mode and evidence send points', () => {
  const s = send('literals');
  assert.deepEqual(s.results.map((r) => r.structuredContent?.reason), ['UNKNOWN_TOOL', 'INVALID_ARGUMENTS', 'UNKNOWN_TOOL', 'INVALID_ARGUMENTS']);
  assert.deepEqual(refusalLines(s.lines).map((l) => [l.surface, l.body.code, l.body.effect]), [
    ['mcp-client', 'UNKNOWN_TOOL', 'none'], ['mcp-client', 'INVALID_ARGUMENTS', 'none'], ['irontrellis-evidence', 'UNKNOWN_TOOL', 'none'], ['irontrellis-evidence', 'INVALID_ARGUMENTS', 'none']]);
  const base = send('literals', {mutants: ['base-no-writer']});
  assert.deepEqual(base.results, s.results, 'the results are those of a run with no writer, byte for byte');
  assert.equal(refusalLines(base.lines).length, 0, 'contrast: no writer, no line');
});

// ---------------------------------------------------------------- test 15

test('15: a refusal output path that bypasses the writer fails the scan with its file and line; the real tree passes', {timeout: 600_000}, async () => {
  const {scanF25Writers} = await import(pathToFileURL(join(ROOT, 'scripts', 'refusal-scan.mjs')).href);
  assert.deepEqual(scanF25Writers({root: ROOT}), [], 'the real tree');
  const scratch = fresh('scratch'), src = join(scratch, 'packages', 'mcp-gateway', 'src');
  cpSync(join(ROOT, 'packages', 'mcp-gateway', 'src'), src, {recursive: true});
  assert.deepEqual(scanF25Writers({root: scratch, packages: ['mcp-gateway']}), [], 'the scratch copy before the plant');
  // A new output function that writes a refusal and records nothing; and the stdio tools/call handler without its writer.
  writeFileSync(join(src, 'f25-bypass.ts'), '// planted\nexport function writeBypassRefusal(stderr: { write(text: string): void }): void {\n  stderr.write(JSON.stringify({ status: "REFUSED", reason: "BYPASS" }) + "\\n");\n}\n');
  const serverText = readFileSync(join(src, 'server.ts'), 'utf8');
  const planted = serverText.replace('    recordClientResult(value, scope);\n', '');
  assert.notEqual(planted, serverText);
  writeFileSync(join(src, 'server.ts'), planted);
  const handlerLine = planted.split('\n').findIndex((l) => l.includes('server.setRequestHandler("tools/call"')) + 1;
  const findings = scanF25Writers({root: scratch, packages: ['mcp-gateway']});
  assert.deepEqual(findings.sort(), [
    'packages/mcp-gateway/src/f25-bypass.ts:2: refusal output writeBypassRefusal reaches no operator-record writer (f25 P2): call recordRefusal (or a wrapper of it) after the refusal is written',
    'packages/mcp-gateway/src/f25-bypass.ts:3: a status "REFUSED" object is written to an output on a path that reaches no operator-record writer (f25 P2)',
    'packages/mcp-gateway/src/server.ts:' + handlerLine + ': MCP tools/call handler reaches no operator-record writer (f25 P2): record a refused result where it is handed to the client',
  ].sort());
  // F25_NO_RECORD (MR-513): the exemption is by file AND function. A no-record refusal under any other name in the same file
  // still fails; the named function renamed away is a finding too.
  const outText = readFileSync(join(src, 'ops-refusal-output.ts'), 'utf8');
  writeFileSync(join(src, 'ops-refusal-output.ts'), outText + '\nexport function writeOtherStartRefusal(stderr: { write(text: string): void }): void {\n  stderr.write(JSON.stringify({ status: "REFUSED", reason: "OTHER" }) + "\\n");\n}\n');
  const otherLine = outText.split('\n').length + 1;
  const withOther = scanF25Writers({root: scratch, packages: ['mcp-gateway']});
  assert.ok(withOther.includes('packages/mcp-gateway/src/ops-refusal-output.ts:' + otherLine + ': refusal output writeOtherStartRefusal reaches no operator-record writer (f25 P2): call recordRefusal (or a wrapper of it) after the refusal is written'), withOther.join('\n'));
  assert.ok(withOther.includes('packages/mcp-gateway/src/ops-refusal-output.ts:' + (otherLine + 1) + ': a status "REFUSED" object is written to an output on a path that reaches no operator-record writer (f25 P2)'), withOther.join('\n'));
  assert.ok(!withOther.some((l) => l.includes('writeOpsStartRefusal')), 'the named start refusal stays exempt');
  writeFileSync(join(src, 'ops-refusal-output.ts'), outText.replaceAll('writeOpsStartRefusal', 'writeOpsEarlyRefusal'));
  const renamed = scanF25Writers({root: scratch, packages: ['mcp-gateway']});
  assert.ok(renamed.includes('packages/mcp-gateway/src/ops-refusal-output.ts: the function writeOpsStartRefusal F25_NO_RECORD names is not in the file: name its new place in scripts/refusal-scan.mjs'), renamed.join('\n'));
  assert.ok(renamed.some((l) => l.includes('writeOpsEarlyRefusal reaches no operator-record writer')), 'renamed, it is checked like any other output function');
  writeFileSync(join(src, 'ops-refusal-output.ts'), outText);
  // Contrast: the scan without its f25 rule lets the planted tree pass.
  const r = child([support('f25-scan-child.mjs'), scratch, 'mcp-gateway'], {mutants: ['no-f25-scan-rule']});
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), []);
});

// ---------------------------------------------------------------- test 28

function flood(mutants = []) {
  const dir = fresh('flood'), home = join(dir, 'home');
  mkdirSync(home, {mode: 0o700});
  ownStore(home);
  const r = child([support('f25-witness-flood.mjs'), dir], {mutants, env: {IRONTRELLIS_HOME: home, IRONTRELLIS_TEST_F25: JSON.stringify({now: Date.UTC(2026, 10, 30, 9, 10, 0)}), F25_FLOOD_REQUESTS: '10000'}});
  assert.equal(r.status, 0, r.stderr.slice(-3000));
  return {dir, ...JSON.parse(r.stdout)};
}

test('28: 10,000 refused HTTP requests to a witness service in one hour leave no refusal line and one refusal-count line', {timeout: 600_000}, () => {
  const f = flood();
  assert.equal(f.sent, 10000);
  assert.equal((f.statuses['404'] ?? 0) + (f.statuses['429'] ?? 0), 10000, JSON.stringify(f.statuses));
  assert.deepEqual(f.kinds, {'refusal-count': 1});
  const [count] = f.counts;
  assert.equal(count.surface, 'irontrellis-witness');
  assert.equal(count.body.count, 10000);
  assert.equal(count.body.hour, '2026-11-30T09');
  assert.equal(Object.values(count.body.codes).reduce((a, b) => a + b, 0), 10000);
  assert.deepEqual(count.scope, {service: 'irontrellis-witness', dataDir: realpathSync(join(f.dir, 'data'))});
});

test('28 contrast per-request-lines: one line per refused request (1,000 or more)', {timeout: 600_000}, () => {
  const f = flood(['per-request-lines']);
  assert.ok((f.kinds.refusal ?? 0) >= 1000, JSON.stringify(f.kinds));
});

// ---------------------------------------------------------------- tests 45, 27 and 30 on the ops command

let demoSource;
before(async () => {
  const {createDemoCase} = await import('../dist/demo.js');
  const demo = await createDemoCase(join(fresh('demo'), 'case'));
  demo.owner.close?.();
  const config = JSON.parse(readFileSync(demo.configFile, 'utf8'));
  demoSource = ['--history', config.historyFile, '--storage', config.storage];
});
function ops(args, {mutants = [], home = freshHome('ops-home'), seams = {}, env = {}} = {}) {
  const work = fresh('ops-tmp');
  const r = child([OPS_CLI, ...args], {mutants, env: {TMPDIR: work, IRONTRELLIS_HOME: home, IRONTRELLIS_TEST_F25: JSON.stringify(seams), ...env}, timeout: 300_000});
  return {status: r.status, stdout: r.stdout, stderr: r.stderr, home};
}

test('45: irontrellis-mcp-ops snapshot, verify and inspect succeeding make no f25 file call, and print what the base prints', {timeout: 900_000}, () => {
  const live = fresh('snap'), base = fresh('snap');
  const runs = [['snapshot', [...demoSource, '--directory', join(live, 's')], [...demoSource, '--directory', join(base, 's')]], ['verify', ['--directory', join(live, 's')], ['--directory', join(base, 's')]], ['inspect', demoSource, demoSource]];
  for (const [command, liveArgs, baseArgs] of runs) {
    const trace = join(fresh('trace'), 'calls.jsonl');
    const got = ops([command, ...liveArgs], {seams: {trace}});
    assert.equal(got.status, 0, command + ': ' + got.stderr);
    assert.equal(textOf(trace), '', command + ': no f25 file call (cache, store, child, mkdir)');
    // The base: the ops command with no f25 module loaded at all.
    const was = ops([command, ...baseArgs], {mutants: ['ops-no-f25']});
    assert.equal(was.status, 0, command + ': ' + was.stderr);
    // The process's own peak memory (memory.maxRss, the kernel's figure for this run) differs between any two runs; every
    // other byte must be the base's.
    const steady = (text) => text.replace(/"maxRss": \d+/g, '"maxRss": <this run>');
    assert.equal(steady(got.stdout), steady(was.stdout), command + ': stdout equals the base');
    assert.equal(got.stderr, was.stderr, command + ': stderr equals the base');
    assert.deepEqual(linesOf(got.home), [], command + ': no line');
  }
});

test('45 contrast ops-auto-step: a cache read is counted', {timeout: 300_000}, () => {
  const trace = join(fresh('trace'), 'calls.jsonl');
  const got = ops(['inspect', ...demoSource], {mutants: ['ops-auto-step'], seams: {trace}});
  assert.equal(got.status, 0, got.stderr);
  assert.ok(textOf(trace).split('\n').some((l) => l !== '' && JSON.parse(l).op === 'cache-read'), textOf(trace));
});

const missingHistory = (marker) => { const dir = join(fresh('missing'), marker); return ['inspect', '--history', join(dir, 'history.jsonl'), '--storage', join(dir, 'records')]; };

test('27: the ops refusal line cannot be written (an unwritable store, a full disk): every byte and the exit are as with a writable store; notRecorded rises', {timeout: 600_000}, () => {
  const args = missingHistory('gone');
  const writable = ops(args);
  assert.equal(writable.status, 2, writable.stderr);
  assert.equal(refusalLines(linesOf(writable.home)).length, 1);
  let unwritable;
  if (WIN) {
    // Windows: the account's own <SID>.jsonl, named by the cache facts, is read-only (the read-only attribute: the append open
    // fails, appendWindows says STORE_NOT_WRITABLE); and a second home whose facts name a record file that is gone.
    unwritable = freshHome('ops-home');
    chmodSync(storeOf(unwritable), 0o444);
  } else {
    unwritable = fresh('ops-home');
    mkdirSync(join(unwritable, 'operator-records'), {mode: 0o500});
  }
  const runs = {unwritable: ops(args, {home: unwritable}), fullDisk: ops(args, {seams: {fullDisk: true}})};
  if (WIN) {
    const gone = freshHome('ops-home');
    rmSync(storeOf(gone));
    runs.recordFileGone = ops(args, {home: gone});
  }
  for (const [name, r] of Object.entries(runs)) {
    assert.equal(r.status, writable.status, name);
    assert.equal(r.stdout, writable.stdout, name);
    assert.equal(r.stderr, writable.stderr, name + ': no sentence is added to a non-interactive output (M3)');
    assert.equal(refusalLines(linesOf(r.home)).length, 0, name);
    assert.equal(cacheOf(r.home)?.notRecorded?.count, 1, name + ': the cache counts the refusal that could not be recorded');
    // Windows: the cause appendWindows gives (operator-records.ts: a failed open is STORE_NOT_WRITABLE, the fullDisk seam DISK_FULL);
    // the facts stay in the cache. (POSIX keeps the causes its own store checks give, not asserted here as before.)
    if (WIN) {
      assert.equal(cacheOf(r.home).notRecorded.cause, name === 'fullDisk' ? 'DISK_FULL' : 'STORE_NOT_WRITABLE', name);
      assert.equal(cacheOf(r.home).windows?.file, storeOf(r.home), name + ': the record facts are kept');
    }
  }
  if (WIN) chmodSync(storeOf(unwritable), 0o600);
  else chmodSync(join(unwritable, 'operator-records'), 0o700);
  // Contrasts: a writer that throws into the command; the "could not be recorded" sentence on a non-interactive output.
  const throws = ops(args, {mutants: ['writer-throws'], seams: {fullDisk: true}});
  assert.ok(throws.status !== writable.status || throws.stderr !== writable.stderr, 'writer-throws changes the exit or the refusal text');
  const noted = ops(args, {mutants: ['note-everywhere'], seams: {fullDisk: true}});
  assert.notEqual(noted.stderr, writable.stderr, 'note-everywhere adds the sentence');
});

test('27: an MCP result is the same, byte for byte, when its line cannot be written; notRecorded rises', {timeout: 300_000}, () => {
  const writable = send('refusal');
  assert.equal(refusalLines(writable.lines).length, 4);
  const full = send('refusal', {env: {IRONTRELLIS_TEST_F25: JSON.stringify({fullDisk: true})}});
  assert.deepEqual(full.results, writable.results);
  assert.equal(refusalLines(full.lines).length, 0);
  assert.equal(JSON.parse(full.cache).notRecorded.count, 4);
  if (WIN) assert.equal(JSON.parse(full.cache).notRecorded.cause, 'DISK_FULL', 'appendWindows reached its full-disk check with the record facts present');
  for (const mutant of ['writer-throws-mcp', 'note-everywhere-mcp']) {
    const changed = send('refusal', {mutants: [mutant], env: {IRONTRELLIS_TEST_F25: JSON.stringify({fullDisk: true})}});
    assert.notDeepEqual(changed.results, writable.results, mutant + ' changes an MCP result');
  }
});

const CANARY_ENV = (canary) => ({USER: canary, LOGNAME: canary, SUDO_USER: canary, HOSTNAME: canary});

test('30: no canary from a refused ops command\'s arguments, an MCP call or the environment reaches the store or the cache', {timeout: 600_000}, () => {
  const canary = 'canary-f25-' + randomBytes(6).toString('hex');
  const r = ops(missingHistory(canary), {env: CANARY_ENV(canary)});
  assert.equal(r.status, 2, r.stderr);
  const lines = refusalLines(linesOf(r.home));
  assert.equal(lines.length, 1);
  assert.equal(lines[0].scope.history, undefined, 'P10: a path that does not exist is never recorded');
  assert.equal(lines[0].body.pathGiven, 'not found');
  assert.ok(!textOf(storeOf(r.home)).includes(canary), 'store');
  assert.ok(!textOf(join(r.home, 'operator-state.json')).includes(canary), 'cache');
  const s = send('refusal', {env: {...CANARY_ENV(canary), F25_CANARY: canary}});
  assert.equal(refusalLines(s.lines).length, 4);
  assert.ok(!textOf(storeOf(s.home)).includes(canary) && !(s.cache ?? '').includes(canary), 'MCP: no canary in the store or the cache');
  // Contrast store-detail: a line that keeps the refusal's detail or the request carries the canary.
  const leaked = ops(missingHistory(canary), {mutants: ['store-detail'], env: CANARY_ENV(canary)});
  assert.ok(textOf(storeOf(leaked.home)).includes(canary), 'store-detail: ops');
  const leakedSend = send('refusal', {mutants: ['store-detail-mcp'], env: {...CANARY_ENV(canary), F25_CANARY: canary}});
  assert.ok(textOf(storeOf(leakedSend.home)).includes(canary), 'store-detail: MCP');
});

// ---------------------------------------------------------------- the other send points of this part (P2, P7, P10)

const WITNESS_BIN = fileURLToPath(new URL('../../witness/bin/irontrellis-witness.mjs', import.meta.url));
const EVIDENCE_SETUP = fileURLToPath(new URL('../../mcp-evidence/dist/setup.js', import.meta.url));
function command(file, args, env = {}) {
  const home = freshHome('cmd-home');
  return {home, ...child([file, ...args], {env: {IRONTRELLIS_HOME: home, ...env}})};
}

test('30: a witness command refusal names its data folder only when it exists (P10); no canary reaches the store', {timeout: 300_000}, () => {
  const canary = 'canary-f25-' + randomBytes(6).toString('hex');
  const data = fresh('witness-data');
  const present = command(WITNESS_BIN, ['verifier-key', '--data', data]);
  const missing = command(WITNESS_BIN, ['verifier-key', '--data', join(root, canary)], CANARY_ENV(canary));
  for (const r of [present, missing]) assert.equal(r.status, 1, r.stderr);
  const [a] = refusalLines(linesOf(present.home)), [b] = refusalLines(linesOf(missing.home));
  assert.deepEqual([a.surface, a.body.operation, a.scope], ['irontrellis-witness', 'verifier-key', {service: 'irontrellis-witness', dataDir: realpathSync(data)}]);
  assert.deepEqual([b.surface, b.body.operation, b.scope, b.body.pathGiven], ['irontrellis-witness', 'verifier-key', {}, 'not found']);
  assert.equal(b.body.code, a.body.code);
  assert.ok(!textOf(storeOf(missing.home)).includes(canary) && !textOf(join(missing.home, 'operator-state.json')).includes(canary));
  // P4: a usage refusal is not persisted.
  const usage = command(WITNESS_BIN, ['no-such-command']);
  assert.equal(usage.status, 2);
  assert.deepEqual(linesOf(usage.home), []);
});

test('14: the evidence setup command\'s refusal leaves one line, its usage refusal none (P4)', {timeout: 300_000}, () => {
  const refused = command(EVIDENCE_SETUP, [join(root, 'no-parent-' + serial, 'case')]);
  assert.equal(refused.status, 2, refused.stderr);
  const lines = refusalLines(linesOf(refused.home));
  assert.deepEqual(lines.map((l) => [l.surface, l.body.operation, l.body.code, l.body.effect]), [['irontrellis-evidence', 'setup', JSON.parse(refused.stderr).reason, 'none']]);
  const usage = command(EVIDENCE_SETUP, []);
  assert.equal(usage.status, 2);
  assert.deepEqual(linesOf(usage.home), []);
});

test('28 (the gateway\'s HTTP mode): refusals before a caller is authenticated are counted, one refusal-count line at close, no refusal line', {timeout: 300_000}, async () => {
  const home = freshHome('http-home'), saved = process.env.IRONTRELLIS_HOME;
  process.env.IRONTRELLIS_HOME = home;
  try {
    const {createServer} = await import('node:http');
    const common = await import('../dist/http-common.mjs');
    const refusals = await import('../dist/operator-refusals.js');
    const counter = refusals.strangerCounter('irontrellis-mcp-gateway');
    const transport = common.listener(async () => ({response: common.challenge('http://127.0.0.1/.well-known/oauth-protected-resource/mcp')}), () => '', counter);
    const server = createServer(common.serverOptions, transport.request);
    await common.listen(server, {port: 0, counter});
    const {port} = server.address();
    const statuses = [];
    for (let i = 0; i < 200; i++) statuses.push((await fetch('http://127.0.0.1:' + port + '/mcp', {method: 'POST', body: '{}', headers: {'content-type': 'application/json'}})).status);
    transport.close();
    await common.stop(server);
    assert.deepEqual([...new Set(statuses)], [401]);
    assert.deepEqual(linesOf(home), [], 'nothing is written while the process runs');
    refusals.flushStrangerCount(counter);
    const lines = linesOf(home);
    assert.deepEqual(lines.map((l) => [l.kind, l.surface, l.body.count, l.body.codes]), [['refusal-count', 'irontrellis-mcp-gateway', 200, {ACCESS_NOT_CURRENT: 200}]]);
  } finally { if (saved === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = saved; }
});
