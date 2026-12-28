// B3 AT-061 (spec r3 §9.4, B3-034): every read of a call's record goes through the resolver. The inventory counts each call
// of the record-reading functions in packages/mcp-gateway/src and compares it with this table, whose every row says why the
// site may read directly. A new direct read anywhere (in particular a `dispatchStarted(...)` in gateway.ts) fails here;
// so does a removed one, so the table cannot drift into a stale allowance.
// Edition 2 (Astra-Review 143307Z EVIDENCE-01): the raw node:fs primitives are counted too (openSync, readSync, writeSync,
// mkdirSync, readFileSync, writeFileSync, createReadStream), so a raw read cannot hide behind a helper the table does not
// name. Snapshot /2 reads and writes only through anchored-walk.ts, the one audited helper: snapshot2.ts holds none of these,
// and its node:fs import is pinned to closeSync and fsyncSync, so an aliased import cannot step around the count.
// snapshot-records.ts compares a snapshot's loose records for `verify`, through the same helper: it imports nothing of node:fs.
import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import ts from 'typescript';

const SRC = fileURLToPath(new URL('../src/', import.meta.url));
/** The generic restart helpers young-generation.ts uses, moved to core (SPEC-HEAP-SELF-RAISE-05 R30): scanned here too. */
const MOVED_HELPER = '../../core/src/mem-internal/start-reexec.ts';
const READS = /\b(dispatchStarted|readDispatchRequest|readPrivate|privateFileBytes|privateFileRead|lstatSync|readdirSync|opendirSync|openSync|readSync|writeSync|mkdirSync|readFileSync|writeFileSync|createReadStream)\s*[<(]/g;
/** Calls per function in one source text, import lines excluded. */
function count(text) {
  const out = {};
  for (const line of text.split('\n')) {
    if (line.trimStart().startsWith('import ')) continue;
    for (const m of line.matchAll(READS)) out[m[1]] = (out[m[1]] ?? 0) + 1;
  }
  return out;
}
// `readSync` also matches a Dir's own `handle.readSync()` (one directory entry); those sites are named in their rows.
const ALLOWED = {
  'inspect-index-stream.ts': { counts: { openSync: 1, readSync: 2, lstatSync: 1 }, why: 'inspect-only canonical index snapshot: no-follow/nonblocking descriptor, bounded chunk read plus EOF probe and named identity recheck; complete validation precedes item callbacks' },
  'inspect-owned.ts': { counts: { lstatSync: 2 }, why: 'exclusively created scratch-parent identity at creation and nonrecursive removal; no application record bytes' },

  'access-policy.ts': { counts: { lstatSync: 2, mkdirSync: 1, readPrivate: 3, readdirSync: 1 }, why: 'access-policy and key files, not the record directory (mkdirSync: its own private folder)' },
  'anchored-walk.ts': { counts: { lstatSync: 8, mkdirSync: 1, openSync: 5, opendirSync: 2, readSync: 6, writeSync: 1 }, why: 'batch 15: createChildFile\'s exclusive create is Core\'s openNewFileAtName (openSync 6 to 5); P11 (f10 d4695d86, MR-120) splits the held-path and child stats into a number or bigint lstat by the held identity\'s type (two source sites, one call each at run time; metadata only, no new read); MEM inspect adds one held-directory name iterator (opendir + two Dir reads), one held metadata stat, and one no-follow policy-leaf open; snapshot /2\'s audited I/O helper: the root-anchored no-follow walk (SNAPSHOT2-CHOICES-04 D3, -05, -06) and the held-descriptor reads, creates and writes that copy and verify a whole record directory, never one call\'s record' },
  'anchor-barrier.ts': { counts: { mkdirSync: 1, privateFileBytes: 1, readPrivate: 5, readdirSync: 2 }, why: 'anchoring profile and report files, not per-call records; two of them in archiveAnchorReports: readPrivate reads trust-root.json, to know the history whose reports may move; mkdirSync makes the private archive/ folder, never recursively, and privateDirectory checks one that is already there' },
  'config.ts': { counts: { lstatSync: 1, openSync: 1, readFileSync: 1, readPrivate: 3 }, why: 'gateway.json through the separate live and Relay metadata size/node profiles, plus ensureStorageBinding rereading gateway.json to preserve every raw field before its durable binding update; openSync + readFileSync read the key through one no-follow descriptor. None reads application records' },
  'create-case.ts': { counts: { lstatSync: 1, mkdirSync: 2, writeFileSync: 1 }, why: 'a new case (Coordinator 20261224T105438Z), no application record: mkdirSync makes the private folder and its record folder, and it is what decides that the name is free; lstatSync only looks, for an early refusal; writeFileSync writes keys and gateway.json through a descriptor of openNewFileAtName (0600, exclusive, no link followed, nothing overwritten)' },
  'data.ts': { counts: { lstatSync: 4, openSync: 2, privateFileBytes: 1, privateFileRead: 2, readFileSync: 2, readPrivate: 1, writeFileSync: 1 }, why: 'the private-file primitives themselves (batch 15: durableCreate\'s exclusive create is Core\'s openNewFileAtName, openSync 3 to 2)' },
  'demo-upstream.ts': { counts: { openSync: 1, readFileSync: 3, writeFileSync: 2 }, why: 'the demo upstream\'s own files, never the gateway\'s record directory (batch 15: the ticket\'s exclusive create is Core\'s openNewFileAtName, openSync 2 to 1)' },
  'demo.ts': { counts: { mkdirSync: 2, writeFileSync: 4 }, why: 'the demo\'s setup of a fresh case, never a read of a call\'s record' },
  'dispatch-files.ts': { counts: { dispatchStarted: 4, readDispatchRequest: 2, lstatSync: 6, mkdirSync: 1, readPrivate: 3, readdirSync: 1 }, why: 'the request and barrier writers and their live readers; replyPresent asks only whether a kept reply is there without its attempt; readDispatchRequest counts its one helper declaration and dispatchRequestLost, which asks only whether the kept request of an admitted job is still there and fits (yes or no, nothing is taken from it); the helper, whose readPrivate/checkDispatchRequest validates the exact operation, committed terms and configured algorithm; the lease-holder barrier move' },
  'eligibility.ts': { counts: { dispatchStarted: 4, lstatSync: 1, readPrivate: 2 }, why: 'the packer reads live files inside its tenure (§9.4: unchanged)' },
  'gateway.ts': { counts: { readPrivate: 4, readDispatchRequest: 2 }, why: 'readDispatchRequest 1 to 2: recordedFor compares the kept request of an admitted job with the configured server entry, for one sentence in an answer that is already decided; a packed call and one with an attempt come from the snapshot. getReport live path for a call with no entry (2); the attempt this dispatch just wrote (1); the legacy older-format status, which cannot pack (1). readDispatchRequest materializes original arguments for an admitted barrier call only while absent() permits the live route; Relay submit confirmation and the locked predicate use the central reader' },
  // Original operations inventory before the split.
  // 'lease identity checks, snapshot format probe and key presence; private lease/snapshot manifests. Two legacy snapshot listings remain; inspect uses held streaming owners and snapshot bodies use held descriptors. MR-217(1)(a) (host lease takeover): readFileSync 2 reads /proc/sys/kernel/random/boot_id and /proc/<pid>/stat (a process identity, Linux), and MR-221 H1 2 more read where this process runs (/etc/machine-id, /var/lib/dbus/machine-id; the boot id is read in one place since MR-224), writeFileSync 2 write the lease record itself (Windows: the lease created open, and a takeover\'s new lease file; batch 15: both creates are Core\'s openNewFileAtName, openSync 2 to 0), lstatSync +2 the identity of the lease a takeover judged and set aside; MR-229 +3 the takeover guard\'s identity (the sweep\'s judgement of a guard, and the guard this start took, at its creation and at its release). Batch 15 (design-03 section 2, the non-replacing link-back) +4: linkBack\'s identity checks of the name (twice) and of the aside, and the sweep\'s check that an unreadable leftover is a second name of the lease or the guard; metadata only. Batch 15, the empty-lease recovery (design-03 sections 3 and 4): openSync 5 (classifyLease\'s descriptor on the lease, the POSIX removal\'s held descriptor, the Windows exclusive claim, and the per-folder claim check\'s two probe opens), readFileSync +3 (the lease\'s own bytes through those descriptors: classification, the POSIX recheck, the claim\'s recheck), lstatSync +8 (the classification\'s name look, the sweep\'s pair look at the leftover, linkBack\'s gone() look, the POSIX removal\'s aside look and gone look, the Windows claim\'s name look, its final look and its gone look); the lease file only, never a call\'s record. MR-219(3): opendirSync 1 + readSync 2 (the Dir\'s entries) list names only, to find leftover temporary lease files; none reads a call\'s record. Astra\'s implementation review: readFileSync 7 to 5 and readSync 2 to 3 (the removal\'s rechecks read one byte on the held descriptor or the claim, emptyOnDescriptor), lstatSync 23 to 25 (linkBack rechecks the pair when the aside\'s unlink fails), writeFileSync 2 to 3 and openSync unchanged at 5 (the cross-process control\'s child script is a string holding one openSync and one writeFileSync; its claimOnce replaces the two probe opens). Batch 15, GW4 (Astra 20261213T044201Z): lstatSync 25 to 27 (removeOwnCandidate\'s two looks at a Windows start\'s own candidate lease file after its rename failed, before and after its descriptor\'s close); metadata only, the lease file only
  'operations-lease.ts': { counts: { lstatSync: 25, openSync: 5, opendirSync: 1, privateFileRead: 1, readFileSync: 6, readPrivate: 1, readSync: 3, writeFileSync: 3 }, why: 'lease identity checks, process probes and private lease records. recover-dead-host after a restart (Coordinator 20261224T105438Z): readFileSync 6 reads /proc/stat, on Linux only and only its btime line, and a missing or odd value refuses instead of guessing; privateFileRead 1 reads the lease itself (size limit, no link, owner only) for the value the operator repeats' },
  'operations-reconcile.ts': { counts: { lstatSync: 1 }, why: 'reconciliation key presence' },
  'operations-snapshot.ts': { counts: { lstatSync: 1, readPrivate: 1, readdirSync: 2 }, why: 'snapshot manifest, format probe and two legacy listings' },
  'outbox-relay.ts': { counts: { readdirSync: 1 }, why: 'refuseLegacyRelayFiles lists names only to deny the three unreleased legacy-name patterns; no record bytes or attempt/request evidence. The actual locked predicate, E07 confirmation and retained request judgement delegate to retained-request.ts' },
  'ops-main.ts': { counts: { readFileSync: 1 }, why: 'the package\'s own package.json, for --version' },
  'pack.ts': { counts: { lstatSync: 5, mkdirSync: 1, openSync: 1, privateFileBytes: 4, privateFileRead: 5, readFileSync: 1, readPrivate: 1, readDispatchRequest: 1, readdirSync: 1, writeSync: 1 }, why: 'the packer inside its lease: readDispatchRequest validates the exact request before packing; listing through packed-namespace.ts, its packed/ folder and its no-clobber segment writer remain explicit (batch 15: writeTemporary\'s exclusive create is Core\'s openNewFileAtName, openSync 2 to 1). B3-E-03 ruling 3 reads committed pairs with privateFileRead and reuses proofs only for the exact index/segment identities' },
  'packed-namespace.ts': { counts: { lstatSync: 2, opendirSync: 1, privateFileBytes: 1, readSync: 2 }, why: 'the one loader of packed/ (spec r3 §14, §3.9, §10.1): high-water first, names streamed (readSync: the Dir\'s entries), receipts and marker read only to check them. privateFileBytes 1 is byPath, the reader the live gateway passes; snapshot /2 passes its held reader instead' },
  'record-lookup.ts': { counts: { privateFileBytes: 1, dispatchStarted: 1, lstatSync: 8, openSync: 1, opendirSync: 1, privateFileRead: 2, readFileSync: 1, readSync: 2 }, why: 'MEM inspectPackedCounts adds bounded namespace/control metadata reads with held-parent rechecks, not call-family bypass; the resolver (its look, its bounded live-family read through one descriptor, the Dir\'s entries, and the one registry)' },
  'recovery-permit.ts': { counts: { dispatchStarted: 7, lstatSync: 1, opendirSync: 1, readPrivate: 4, readSync: 2 }, why: 'the permit writers (an unused permit is always replaced, so the second read of a kept one is gone); their attempt checks come from the caller (readSync: the Dir\'s entries)' },
  'renew-case.ts': { counts: { readPrivate: 2 }, why: 'gateway.json through the private reader (size limit, no link, owner only), before the renewal and again just before it is replaced by a new file and a rename; no application record (Coordinator 20261224T105438Z)' },
  'retained-request.ts': { counts: { readDispatchRequest: 1 }, why: 'the one LIVE request validation site shared by authenticated supplied-facts and completed-history reader owners; PACKED evidence is resolved and verified by RecordLookup. No direct fs primitive, loose attempt read or history acquisition is allowed here' },
  'server.ts': { counts: { readFileSync: 1 }, why: 'the package\'s own package.json, for the server version' },
  'stopping-files.ts': { counts: { dispatchStarted: 1, readPrivate: 9 }, why: 'the stop-marker writers; their attempt checks come from the caller' },
  'storage-census.ts': { counts: { lstatSync: 1, opendirSync: 1, readSync: 2 }, why: 'pack\'s count of live orphans (B2 §7.2, S9): names and kinds only, no record is read (readSync: the Dir\'s entries)' },
  'storage-generation.ts': { counts: { lstatSync: 2, opendirSync: 1, openSync: 1, readPrivate: 1, readSync: 3 }, why: 'the storage-generation anchor files, not per-call records (readSync: the Dir\'s entries); and the version-set pre-check of recover-storage and reconcile-fenced (RECOVER-STORAGE-ORDER, RSO-1), which opens the history file once and reads it in bounded chunks for the upgrade type, never the record directory' },
  [MOVED_HELPER]: { counts: { openSync: 1, readSync: 1 }, why: 'Linux /proc/self/environ, once per process (the gateway\'s start module takes it at load), for its NODE_OPTIONS entry only (VERIFY-3A-03 finding 8, --import variant), read into its own zeroed buffers (slice-A review Medium 6); never the record directory. Moved with execNodeOptions from young-generation.ts to core (SPEC-HEAP-SELF-RAISE-05 R30; the Coordinator\'s Q9 ruling: the target moves, the assertions stay)' },
};
/** The names snapshot2.ts takes from node:fs, and whether it imports the module whole. */
function fsImports(text) {
  const named = [], whole = /import\s+(\*\s+as\s+\w+|\w+)\s+from\s+["']node:fs["']|require\(\s*["']node:fs["']\s*\)|import\(\s*["']node:fs/.test(text);
  for (const m of text.matchAll(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*["'](?:node:)?fs(?:\/promises)?["']/g)) named.push(...m[1].split(',').map((s) => s.trim()).filter(Boolean));
  return { named: named.sort(), whole };
}
/** The one line before-invoke-failure.ts may hand to the operator: operatorLine(shape.accessNotice("gateway", at, raw, error)) in
 * diagnostic(). operatorLine comes from operator-output.ts under its own name and is used nowhere else in the file, and the file imports
 * nothing of node:fs. All of it is read from the syntax tree. What a function it calls does is not looked at here. */
function operatorWrite(text) {
  const name = 'before-invoke-failure.ts', file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS), uses = [];
  const visit = (node) => { if (ts.isImportDeclaration(node)) return; if (ts.isIdentifier(node) && node.text === 'operatorLine') uses.push(node); ts.forEachChild(node, visit); };
  visit(file);
  const problems = [], imports = file.statements.filter((node) => ts.isImportDeclaration(node)), from = (pattern) => imports.filter((node) => pattern.test(node.moduleSpecifier.text));
  if (from(/^(?:node:)?fs(?:\/promises)?$/).length !== 0) problems.push(name + ': imports node:fs');
  const own = from(/operator-output/), names = own[0]?.importClause?.namedBindings, only = names !== undefined && ts.isNamedImports(names) && names.elements.length === 1 ? names.elements[0] : undefined;
  if (own.length !== 1 || own[0].moduleSpecifier.text !== './operator-output.ts' || only === undefined || own[0].importClause.isTypeOnly || own[0].importClause.name !== undefined
    || only.isTypeOnly || only.propertyName !== undefined || only.name.text !== 'operatorLine') problems.push(name + ': operator-output.ts import is not operatorLine alone');
  if (uses.length !== 1) problems.push(`${name}: operatorLine used ${uses.length} times (allowed 1)`);
  for (const use of uses) {
    const call = use.parent;
    if (!ts.isCallExpression(call) || call.expression !== use) { problems.push(name + ': operatorLine is used without a direct call'); continue; }
    let owner = call.parent;
    while (owner !== undefined && !ts.isFunctionLike(owner)) owner = owner.parent;
    if (owner === undefined || !ts.isFunctionDeclaration(owner) || owner.name?.text !== 'diagnostic') problems.push(name + ': operatorLine outside diagnostic()');
    const [notice] = call.arguments;
    if (call.arguments.length !== 1 || !ts.isCallExpression(notice) || notice.questionDotToken !== undefined || !ts.isPropertyAccessExpression(notice.expression) || notice.expression.questionDotToken !== undefined
      || !ts.isIdentifier(notice.expression.expression) || notice.expression.expression.text !== 'shape' || notice.expression.name.text !== 'accessNotice'
      || notice.arguments.length !== 4 || !ts.isStringLiteral(notice.arguments[0]) || notice.arguments[0].text !== 'gateway'
      || !['at', 'raw', 'error'].every((word, index) => ts.isIdentifier(notice.arguments[index + 1]) && notice.arguments[index + 1].text === word)) problems.push(name + ': operatorLine is given something other than the notice');
  }
  return problems;
}
const operationFiles = [
  'operations-case.ts',
  'operations-heap.ts',
  'operations-inspect.ts',
  'operations-lease.ts',
  'operations-pack.ts',
  'operations-reconcile.ts',
  'operations-recovery.ts',
  'operations-relay.ts',
  'operations-revoke.ts',
  'operations-seam.ts',
  'operations-snapshot.ts',
  'operations.facts.ts',
  'operations.ts',
];
function inventory(sources) {
  const problems = [];
  const operations = sources.map(([file]) => file).filter((file) => file.startsWith('operations')).sort();
  if (operations.join('\n') !== operationFiles.join('\n')) problems.push('unexpected operations inventory: ' + operations.join(', '));
  for (const [file, text] of sources) {
    if (file === 'before-invoke-failure.ts') problems.push(...operatorWrite(text));
    const got = count(text), want = ALLOWED[file]?.counts ?? {};
    for (const name of new Set([...Object.keys(got), ...Object.keys(want)])) {
      if ((got[name] ?? 0) !== (want[name] ?? 0)) problems.push(`${file}: ${name} ${got[name] ?? 0} (allowed ${want[name] ?? 0})`);
    }
  }
  return problems;
}
const sources = () => [...readdirSync(SRC).filter((f) => f.endsWith('.ts')).sort().map((f) => [f, readFileSync(join(SRC, f), 'utf8')]), [MOVED_HELPER, readFileSync(join(SRC, MOVED_HELPER), 'utf8')]];

test('AT-061: every direct read of a call\'s record is in the allow-list, at its counted sites', () => {
  assert.deepEqual(inventory(sources()), []);
  for (const [file, row] of Object.entries(ALLOWED)) assert.ok(row.why.length > 0, file);
});

test('AT-061 contrast: one more dispatchStarted(...) in gateway.ts is caught', () => {
  const scratch = sources().map(([f, text]) => [f, f === 'gateway.ts' ? `${text}\nconst planted = () => dispatchStarted(paths("x").attempt);\n` : text]);
  assert.deepEqual(inventory(scratch), ['gateway.ts: dispatchStarted 1 (allowed 0)']);
});

test('AT-061 central union: extra request/helper reads and extra legacy listings each fail their exact owner inventory', () => {
  const planted = (file, extra) => sources().map(([f, text]) => [f, f === file ? `${text}\n${extra}\n` : text]);
  assert.deepEqual(inventory(planted('outbox-relay.ts', 'const planted = () => readDispatchRequest(storage, id, terms, algorithm);')),
    ['outbox-relay.ts: readDispatchRequest 1 (allowed 0)']);
  assert.deepEqual(inventory(planted('outbox-relay.ts', 'const planted = () => readdirSync(storage);')),
    ['outbox-relay.ts: readdirSync 2 (allowed 1)']);
  assert.deepEqual(inventory(planted('retained-request.ts', 'const planted = () => readPrivate(path);')),
    ['retained-request.ts: readPrivate 1 (allowed 0)']);
  assert.deepEqual(inventory(planted('retained-request.ts', 'const planted = () => readDispatchRequest(storage, id, terms, algorithm);')),
    ['retained-request.ts: readDispatchRequest 2 (allowed 1)']);
  const retained = sources().find(([f]) => f === 'retained-request.ts')[1];
  assert.deepEqual(fsImports(retained), { named: [], whole: false });
});

test('AT-061 (EVIDENCE-01): snapshot2.ts does no raw I/O; its node:fs import is closeSync and fsyncSync only', () => {
  const text = readFileSync(join(SRC, 'snapshot2.ts'), 'utf8');
  assert.deepEqual(count(text), {});
  assert.deepEqual(fsImports(text), { named: ['closeSync', 'fsyncSync'], whole: false });
});

test('AT-061 contrast (EVIDENCE-01): one raw read planted in snapshot2.ts is caught, by name and through an alias', () => {
  const plant = (extra) => sources().map(([f, text]) => [f, f === 'snapshot2.ts' ? `${text}\n${extra}\n` : text]);
  assert.deepEqual(inventory(plant('const planted = (dir) => readFileSync(join(dir, "history.jsonl"));')), ['snapshot2.ts: readFileSync 1 (allowed 0)']);
  assert.deepEqual(inventory(plant('const planted = (fd, b) => readSync(fd, b, 0, b.length, null);')), ['snapshot2.ts: readSync 1 (allowed 0)']);
  // An aliased import escapes the call count, so the import pin is what catches it.
  const aliased = readFileSync(join(SRC, 'snapshot2.ts'), 'utf8').replace('import { closeSync, fsyncSync } from "node:fs";', 'import { closeSync, fsyncSync, readFileSync as slurp } from "node:fs";');
  assert.notEqual(aliased, readFileSync(join(SRC, 'snapshot2.ts'), 'utf8'));
  assert.deepEqual(fsImports(aliased).named, ['closeSync', 'fsyncSync', 'readFileSync as slurp']);
  assert.equal(fsImports('import * as fs from "node:fs";\n').whole, true);
});

test('AT-061 (EVIDENCE-01): snapshot-records.ts reads and looks only through anchored-walk.ts; one raw access planted there is caught', () => {
  const name = 'snapshot-records.ts', text = readFileSync(join(SRC, name), 'utf8'), plant = (extra) => sources().map(([f, old]) => [f, f === name ? `${old}\n${extra}\n` : old]);
  assert.deepEqual(count(text), {});
  assert.deepEqual(fsImports(text), { named: [], whole: false });
  assert.deepEqual(inventory(plant('const planted = (directory, file) => lstatSync(join(heldPath(directory), file));')), [name + ': lstatSync 1 (allowed 0)']);
  assert.deepEqual(inventory(plant('const planted = (path) => readPrivate(path);')), [name + ': readPrivate 1 (allowed 0)']);
  assert.deepEqual(fsImports('import { lstatSync as look } from "node:fs";\n' + text).named, ['lstatSync as look']);
});

test('AT-061 contrast: archiveAnchorReports holds exactly its two listed accesses; a third anywhere in anchor-barrier.ts is caught', () => {
  const text = sources().find(([f]) => f === 'anchor-barrier.ts')[1], start = text.indexOf('export function archiveAnchorReports('), step = text.slice(start, text.indexOf('\n}\n', start));
  assert.ok(start > 0); assert.deepEqual(count(step), { readPrivate: 1, mkdirSync: 1 });
  const planted = (call) => sources().map(([f, source]) => [f, f === 'anchor-barrier.ts' ? source.replace(step, () => `${step}\n  ${call}(directory);`) : source]);
  assert.deepEqual(inventory(planted('readPrivate')), ['anchor-barrier.ts: readPrivate 6 (allowed 5)']);
  assert.deepEqual(inventory(planted('mkdirSync')), ['anchor-barrier.ts: mkdirSync 2 (allowed 1)']);
  assert.deepEqual(inventory(planted('readFileSync')), ['anchor-barrier.ts: readFileSync 1 (allowed 0)']);
});

test('AT-061 MEM contrast: each added metadata owner rejects an extra read or removed counted site', () => {
  for (const [file, call] of [['anchored-walk.ts','opendirSync'], ['inspect-index-stream.ts','readSync'], ['inspect-owned.ts','lstatSync'], ['operations-snapshot.ts','readdirSync'], ['record-lookup.ts','privateFileBytes']]) {
    const expected = ALLOWED[file].counts[call];
    const added = sources().map(([f, text]) => [f, f === file ? text + `\nconst planted = () => ${call}("probe");\n` : text]);
    assert.deepEqual(inventory(added), [`${file}: ${call} ${expected + 1} (allowed ${expected})`]);
    const removed = sources().map(([f, text]) => [f, f === file ? text.replace(new RegExp('\\b' + call + '\\s*\\('), 'removedCountedSite(') : text]);
    assert.deepEqual(inventory(removed), [`${file}: ${call} ${expected - 1} (allowed ${expected})`]);
  }
});

test('AT-061 contrast: before-invoke-failure.ts hands one line to the operator, the notice, and reads and writes no file', () => {
  const name = 'before-invoke-failure.ts', call = 'operatorLine(shape.accessNotice("gateway", at, raw, error))';
  const text = sources().find(([f]) => f === name)[1];
  assert.equal(text.split(call).length, 2);
  const withText = (changed, file = name) => { assert.notEqual(changed, sources().find(([f]) => f === file)[1]); return inventory(sources().map(([f, old]) => [f, f === file ? changed : old])); };
  const other = [name + ': operatorLine is given something other than the notice'], source = [name + ': operator-output.ts import is not operatorLine alone'], line = 'import { operatorLine } from "./operator-output.ts";';
  for (const [from, to] of [[/^.*$/s, 'operatorLine(String(error))'], ['"gateway"', '"gate way"'], ['"gateway"', 'gateway'], ['at, raw', 'raw, at'], ['error))', 'error, stage))'], ['error))', 'error), stage)'], ['shape.', 'other.'], ['shape.', 'shape?.'], ['accessNotice', 'refusal']])
    assert.deepEqual(withText(text.replace(call, () => call.replace(from, () => to))), other, String(to));
  assert.equal(text.split(line).length, 2);
  for (const changed of ['import { operatorLine, startOperatorOutput } from "./operator-output.ts";', 'import { startOperatorOutput as operatorLine } from "./operator-output.ts";', 'import { operatorLine } from "./other-operator-output.ts";', 'import "./operator-output.ts";', 'import * as output from "./operator-output.ts";'])
    assert.deepEqual(withText(text.replace(line, () => changed)), source, changed);
  for (const added of ['import { writeSync } from "node:fs";', 'import * as fs from "fs";', 'import { open } from "node:fs/promises";']) assert.deepEqual(withText(added + '\n' + text), [name + ': imports node:fs'], added);
  assert.deepEqual(withText(text.replace(call, () => call + '; ' + call)), [name + ': operatorLine used 2 times (allowed 1)']);
  assert.deepEqual(withText(text.replace(call, () => '(() => ' + call + ')()')), [name + ': operatorLine outside diagnostic()']);
  assert.deepEqual(withText(text + '\nconst planted = operatorLine;\n'), [name + ': operatorLine used 2 times (allowed 1)', name + ': operatorLine is used without a direct call']);
  const data = sources().find(([f]) => f === 'data.ts')[1];
  assert.deepEqual(withText(data + '\nconst planted = () => writeSync(2, "probe");\n', 'data.ts'), ['data.ts: writeSync 1 (allowed 0)']);
  // Every counted function stays refused here.
  const counted = /\\b\(([\w|]+)\)/.exec(READS.source)[1].split('|');
  assert.equal(counted.length, 15);
  for (const read of counted) assert.deepEqual(withText(text + `\nconst planted = () => ${read}("probe");\n`), [`${name}: ${read} 1 (allowed 0)`]);
});
