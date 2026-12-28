// TEST-SEAMS-01: the live test seams (core). Never published: `files` lists dist only, and package.json "imports" maps
// `#test-seams` here only under `--conditions=irontrellis-test`. Same export names as src/seams-inert.ts, plus the setters and
// counters the tests use. One instance per process, shared by src and dist, so there is one format-1 mark.

import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { basename, dirname, join, resolve, sep } from "node:path";
import { tmpdir, userInfo } from "node:os";

// Require the checkout runner before exposing any live account binding.
// An individual process still needs to bind its own private home.
if (process.env.IRONTRELLIS_TEST_RUN !== "with-test-seams-v1") {
  throw new Error("Run checkout tests through scripts/with-test-seams.mjs.");
}

// A checkout test creates a fresh home and binds it explicitly in each
// participating process. No input from the host or the project selects it.
let boundHome;
function privateFolder(path) {
  const st = fs.lstatSync(path);
  if (!st.isDirectory() || st.uid !== process.getuid() || (st.mode & 0o7777) !== 0o700 ||
      fs.realpathSync.native(path) !== path) throw new Error("Expected a private, physical test directory.");
}
function testRoot(directory) {
  if (import.meta.resolve("#test-seams") !== import.meta.url || boundHome ||
      process.env.IRONTRELLIS_TEST_RUN !== "with-test-seams-v1" ||
      process.platform !== "darwin") throw new Error("Expected a fresh Mac checkout test.");
  privateFolder(directory);
  const temporary = fs.realpathSync.native(tmpdir());
  const realHome = userInfo().homedir;
  const physicalHome = fs.realpathSync.native(realHome);
  if (!directory.startsWith(temporary + sep) || directory === realHome || directory.startsWith(realHome + sep) ||
      directory === physicalHome || directory.startsWith(physicalHome + sep))
    throw new Error("Use a private directory inside the test temporary directory.");
  return physicalHome;
}
// A harness can own several projects. Bind each home only in its own processes.
export function makeAccountHomeForChild(directory) {
  testRoot(directory);
  return fs.mkdtempSync(join(directory, "irontrellis-account-"));
}
export function bindAccountHomeForTests(directory, home) {
  const physicalHome = testRoot(directory);
  if (dirname(home) !== directory || !/^irontrellis-account-[A-Za-z0-9]{6}$/.test(basename(home)) ||
      home === userInfo().homedir || home === physicalHome) throw new Error("Expected a checkout account inside the test directory.");
  privateFolder(home);
  boundHome = Object.freeze({ directory, home });
  return boundHome;
}
export function INSTALL_HOME() {
  if (!boundHome) throw new Error("No checkout account home is bound in this process.");
  return boundHome.home;
}

export const SEAMS_LIVE = true;
/** The format-1 test-tooling mark: an unregistered symbol (a Symbol.for key could be rebuilt from its string). */
export const FORMAT1_TEST_TOOLING = Symbol("irontrellis.internal-format1.test-tooling");

/** settleAfterAppend's seams: set `attestation` or `witness` to throw from that step after the append has committed. */
export const POST_APPEND = {};
export const POST_APPEND_TEST_SEAMS = POST_APPEND;

/** store.ts write-interruption points (before-append … before-reply); a test's worker process kills itself there. */
export const STORE_CUT = {};
export const setStoreCutHookForTests = (hook) => { if (hook === undefined) delete STORE_CUT.hook; else STORE_CUT.hook = hook; };

/** Store diagnostics: how many times a file was fully replayed, resumed from its snapshot, had its snapshot rebuilt or its roots recomputed. */
export const storeCounters = { fullReplays: 0, resumes: 0, snapshotRebuilds: 0, rootRecomputations: 0, poolPrefixHashes: 0, poolPrefixBytes: 0, poolReloads: 0, packedItemIndexBuilds: 0, packedItemIndexEvents: 0 };
/** rotation-pending.ts: each full replay from genesis that judges a recorded rotation's base (DESIGN-06 finding 5, Q). Kept
 * apart from storeCounters, whose key list tests pin. */
export const rotationCounters = { baseReplays: 0 };
/** Item 13, DESIGN-COMPARE-01 (C12): what each full check did, in tests only. Kept apart from storeCounters (whose key list
 * tests pin); storeCounters.poolPrefixHashes and poolPrefixBytes keep their meaning (full validations, and the bytes they cover).
 * serialPrefixPasses: today's serial SHA-256 pass by the full check. keptOpens: descriptors opened by a comparison or a seeding
 * pass. keptCompares / keptMatches: comparisons begun / that matched. keptReadBytes / keptComparedBytes: bytes those read and
 * compared. keptSeeds / keptSeedBytes / keptPublished: seeding passes, their bytes, and those whose digest matched (kept bytes
 * published). keptEmptied: emptyings of usable kept bytes. keptGiveUps: stores that gave up their chunks and charge.
 * keptStaged / keptCommits / keptCommitsVoid: growth staged, counted, and commits that had no effect (emptied since).
 * keptBesideOwner (CT23 (d)): a staging or a commit in a store that has a session's owner; must stay 0 (C16, I1).
 * keptDenied (lane A's arm F): a full check whose request for capacity was denied (Q15): the check is serial. */
export const keptHistoryCounters = { serialPrefixPasses: 0, keptOpens: 0, keptCompares: 0, keptMatches: 0, keptReadBytes: 0, keptComparedBytes: 0, keptSeeds: 0, keptSeedBytes: 0, keptPublished: 0, keptEmptied: 0, keptGiveUps: 0, keptStaged: 0, keptCommits: 0, keptCommitsVoid: 0, keptBesideOwner: 0, keptDenied: 0 };
/** The same, never reset: what the ITEM13-KEPT exit line prints (tests reset keptHistoryCounters between their steps). */
export const keptHistoryTotals = { ...keptHistoryCounters };
export const STORE_COUNTERS = { count: (name, amount = 1) => { if (name === "rotationBaseReplays") rotationCounters.baseReplays += amount; else if (Object.hasOwn(keptHistoryCounters, name)) { keptHistoryCounters[name] += amount; keptHistoryTotals[name] += amount; } else storeCounters[name] += amount; } };
export const resetStoreCountersForTests = () => { for (const k of Object.keys(storeCounters)) storeCounters[k] = 0; rotationCounters.baseReplays = 0; for (const k of Object.keys(keptHistoryCounters)) keptHistoryCounters[k] = 0; };

// AT110(g): metadata only. The five callbacks never throw into product code.
// Context is left synchronously; native-Promise settlement is a separate mark.
let historyContext;
let historyCaptureEnabled = false, historyCount = 0;
export const HISTORY_READS = {};
const historyAliases = new Map();
let historyGeneration = 0, historySequence = 0, historyEntries = [], historySpans = [], historyErrors = [];
let entryTokens = new WeakMap(), spanTokens = new WeakMap();
function historyError(kind, error) {
  let message;
  try { message = String(error?.message ?? error ?? kind); } catch { message = 'unprintable observer error'; }
  historyErrors.push({ kind, message });
}
const guardedHistory = work => { if (!historyCaptureEnabled) return undefined; try { return work(); } catch (error) { try { historyError('bookkeeping', error); } catch { /* observer-only failure */ } return undefined; } };
function canonicalHistory(path) {
  if (typeof path !== 'string') { historyError('unknown-attribution', 'missing history-cache owner'); return null; }
  const canonical = historyAliases.get(resolve(path));
  if (canonical === undefined) historyError('unknown-attribution', path);
  return canonical ?? null;
}
export function bindHistoryReadPathForTests(path, canonicalPath) {
  if (historyContext?.getStore() !== undefined) throw new Error('bind history paths outside host context');
  const canonical = resolve(canonicalPath);
  historyAliases.set(canonical, canonical);
  historyAliases.set(resolve(path), canonical);
}
function requireIdleHistoryObservation() {
  if (historyContext?.getStore() !== undefined || historyEntries.some(entry => entry.pending)
    || historySpans.some(span => span.exitSequence === null)) throw new Error('history observation still active');
}
function clearHistoryObservation() {
  historyGeneration++; historySequence = 0; historyEntries = []; historySpans = []; historyErrors = [];
  entryTokens = new WeakMap(); spanTokens = new WeakMap(); historyCount = 0;
}
export function resetHistoryReadsForTests() {
  requireIdleHistoryObservation(); clearHistoryObservation();
}
export function startHistoryReadCaptureForTests() {
  if (historyCaptureEnabled) throw new Error('history capture already enabled');
  requireIdleHistoryObservation();
  if (Reflect.ownKeys(HISTORY_READS).length !== 0) throw new Error('disabled history namespace is not empty');
  // Reuse, never disable, the ALS instance: old async descendants retain stale generation identity.
  historyContext ??= new AsyncLocalStorage();
  clearHistoryObservation();
  Object.defineProperties(HISTORY_READS, Object.getOwnPropertyDescriptors(historyCallbacks));
  historyCaptureEnabled = true;
}
export function stopHistoryReadCaptureForTests() {
  if (!historyCaptureEnabled) throw new Error('history capture is not enabled');
  requireIdleHistoryObservation();
  for (const name of Object.keys(historyCallbacks)) delete HISTORY_READS[name];
  historyCaptureEnabled = false;
}
const historyCallbacks = {
  beginEntry(metadata) { return guardedHistory(() => {
    const token = Object.freeze(Object.create(null)), spanIds = [];
    for (let span = historyContext?.getStore(); span !== undefined; span = span.previous) {
      if (span.generation !== historyGeneration) { historyError('stale-context', span.id); break; }
      spanIds.push(span.id);
    }
    historyCount++;
    const entry = { ...metadata, id: historyEntries.length + 1, sequence: ++historySequence,
      canonicalHistoryPath: canonicalHistory(metadata.historyPath), spanIds, pending: true, outcome: null };
    historyEntries.push(entry); entryTokens.set(token, entry);
    for (const id of spanIds) historySpans[id - 1].entryIds.push(entry.id);
    return token;
  }); },
  settleEntry(token, outcome) { guardedHistory(() => {
    const entry = entryTokens.get(token);
    if (entry === undefined || !entry.pending) { historyError('entry-settlement', 'unknown or settled token'); return; }
    entry.pending = false; entry.outcome = outcome; entry.settleSequence = ++historySequence;
  }); },
  enterHost(name, intentId, historyPath) { return guardedHistory(() => {
    const token = Object.freeze(Object.create(null)), previous = historyContext?.getStore();
    if (previous !== undefined && previous.generation !== historyGeneration) historyError('stale-parent', previous.id);
    const span = { id: historySpans.length + 1, parentId: previous?.id ?? null, name, intentId,
      canonicalHistoryPath: canonicalHistory(historyPath), enterSequence: ++historySequence,
      leaveSequence: null, exitSequence: null, outcome: null, entryIds: [], previous, generation: historyGeneration };
    historySpans.push(span); spanTokens.set(token, span); historyContext.enterWith(span);
    return token;
  }); },
  leaveHostContext(token) { guardedHistory(() => {
    const span = spanTokens.get(token);
    if (span === undefined || span.leaveSequence !== null || historyContext?.getStore() !== span) {
      historyError('host-context-leave', 'unknown, repeated or improperly nested token'); return;
    }
    span.leaveSequence = ++historySequence; historyContext.enterWith(span.previous);
  }); },
  settleHost(token, outcome) { guardedHistory(() => {
    const span = spanTokens.get(token);
    if (span === undefined || span.exitSequence !== null) { historyError('host-settlement', 'unknown or settled token'); return; }
    if (span.leaveSequence === null) historyError('host-settlement', 'caller context was not left before settlement');
    span.exitSequence = ++historySequence; span.outcome = outcome;
  }); },
};
export function snapshotHistoryReadsForTests() {
  const spans = historySpans.map(({ previous, generation, ...span }) => {
    const entries = span.entryIds.map(id => historyEntries.find(entry => entry.id === id));
    return { ...span,
      targetEntryIds: entries.filter(entry => entry.canonicalHistoryPath !== null && entry.canonicalHistoryPath === span.canonicalHistoryPath).map(entry => entry.id),
      otherHistoryEntryIds: entries.filter(entry => entry.canonicalHistoryPath !== null && entry.canonicalHistoryPath !== span.canonicalHistoryPath).map(entry => entry.id),
      afterExitTargetEntryIds: entries.filter(entry => span.exitSequence !== null && entry.sequence > span.exitSequence
        && entry.canonicalHistoryPath !== null && entry.canonicalHistoryPath === span.canonicalHistoryPath).map(entry => entry.id) };
  });
  return structuredClone({ captureEnabled: historyCaptureEnabled, counter: historyCount, entries: historyEntries, spans, errors: historyErrors,
    pendingEntries: historyEntries.filter(entry => entry.pending).length,
    pendingSpans: historySpans.filter(span => span.exitSequence === null).length,
    unknownAttributions: historyErrors.filter(error => ['unknown-attribution', 'stale-context', 'stale-parent'].includes(error.kind)).length });
}

/** H2 bar-03: test-only per-call trace and injected work at await boundaries. */
export const h2Trace = [];
export let h2AwaitHook;
export const setH2AwaitHook = (hook) => { h2AwaitHook = hook; };
export const H2_TRACE = {
  record: (entry) => { h2Trace.push(Object.freeze({ ...entry })); },
  awaitHook: (name) => h2AwaitHook?.(name),
};

/** witness-session.ts registers each session's observation-map size here; QR12 reads it (never a public property). */
const observedSizes = new WeakMap();
const workerTicks = new WeakMap();
export const WITNESS_OBSERVED = { register: (session, size, workerTick) => { observedSizes.set(session, size); workerTicks.set(session, workerTick); } };
/** One witness worker tick of `session`, now (what the timer runs). */
export const workerTickOf = (session) => workerTicks.get(session)();
export const observedRecordCountOf = (session) => observedSizes.get(session)?.();
/** witness-session.ts reads its monotonic and wall clocks here, and reports each answer it records (MR-217): a test sets them
 * with setWitnessClockForTests({ mono, wall, learned }) and clears them with setWitnessClockForTests(undefined). */
export const WITNESS_CLOCK = {};
export const setWitnessClockForTests = (clock) => {
  for (const key of ["mono", "wall", "learned"]) delete WITNESS_CLOCK[key];
  if (clock === undefined) return;
  for (const key of ["mono", "wall", "learned"]) if (typeof clock[key] === "function") WITNESS_CLOCK[key] = clock[key];
};
/** ssh-agent: replace (or with `undefined` restore) the connector, and optionally the platform the default socket is chosen for. */
export const AGENT_CONNECTOR = {};
export const setAgentConnectorForTests = (replacement, options = {}) => {
  delete AGENT_CONNECTOR.connector; delete AGENT_CONNECTOR.platform;
  if (replacement === undefined) return;
  AGENT_CONNECTOR.connector = replacement;
  if (options.platform !== undefined) AGENT_CONNECTOR.platform = options.platform;
};

/** STEP-1 M7, design r4 section 4 (Astra 20261214T151704Z): store.ts completeTail's timing, one record per call (src/seams-inert.ts
 * TailTimingRecord). Off unless set: a test sets `tail` with setTailTimingForTests; a measurement sets
 * IRONTRELLIS_TEST_TAIL_TIMING to a folder, and every process that loads this module then writes <folder>/tail-<pid>.json at
 * exit: {pid, ppid, argv, timeOrigin, enabled: true, calls, dropped}, where calls is empty if completeTail was never reached
 * (a process that wrote no file is missing data, not "never reached"). At most 2,000 calls are kept; the rest are counted. */
export const TAIL_TIMING = {};
export const setTailTimingForTests = (fn) => { if (fn === undefined) delete TAIL_TIMING.tail; else TAIL_TIMING.tail = fn; };
{
  const folder = process.env.IRONTRELLIS_TEST_TAIL_TIMING;
  if (folder !== undefined && folder !== "") {
    const calls = [];
    let dropped = 0;
    TAIL_TIMING.tail = (record) => { try { if (calls.length < 2_000) calls.push(record); else dropped += 1; } catch { /* never into the product */ } };
    process.on("exit", () => {
      try { fs.writeFileSync(resolve(folder, `tail-${process.pid}.json`), JSON.stringify({ pid: process.pid, ppid: process.ppid, argv: process.argv.slice(1), timeOrigin: performance.timeOrigin, enabled: true, calls, dropped })); } catch { /* the folder is gone */ }
    });
  }
}

// TEST-SEAMS-01 commit 2: the rest of the inventory (M and L rows).
/** Test-only environment switches: IRONTRELLIS_TEST_ASYNC_SIGNERS, IRONTRELLIS_DEBUG_RESUME (read only through here). */
export const TEST_ENV = { envValue: (name) => process.env[name] };
/** MEM-01 Stage 2 ledger seams. IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT=1 turns the dense audit on for a whole run (T-LED-07). */
export const LEDGER = Object.create(null);
if (process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT === "1") LEDGER.denseAudit = true;
/** MEM-01 3A-R05: the allocation-origin record (live: every dedicated store the staging-buffer helpers made). */
const allocationOrigins = new WeakSet();
export const ALLOCATION_ORIGINS = { add: (store) => { allocationOrigins.add(store); }, has: (store) => allocationOrigins.has(store) };
export const setLedgerSeamsForTests = (values) => { for (const k of Object.keys(LEDGER)) delete LEDGER[k]; if (values) Object.assign(LEDGER, values); };
/** owner.ts: `beforeCheckpoint` runs right before the checkpoint after an owner key change; `skip: true` (the conformance
 * generator's frozen vectors) leaves it out, reported as CHECKPOINT_SUPPRESSED {TEST_TOOLING}. */
export const KEY_CHANGE = {};
export const KEY_CHANGE_TEST_SEAMS = KEY_CHANGE;
/** owner.ts: `legacy: true`: legacy writer placement (pre-rc.3); not a current writer requirement (RULING-EVERYEVENTS-01). */
export const CHECKPOINT_PLACEMENT = {};
/** store.ts: `beforeLockedAccept(historyPath)` between an acceptRollback open's judgment and the locked accept. */
export const STORE_ACCEPT = {};
export const STORE_TEST_SEAMS = STORE_ACCEPT;
/** owner.ts: `afterIdentityCheck()` between verify's identity check and the rest. */
export const VERIFY_IDENTITY = {};
export const VERIFY_TEST_SEAMS = VERIFY_IDENTITY;
/** Module-private test setters register here when their module loads (src and dist each register theirs: a call reaches
 * every loaded copy, and returns the first copy's answer). */
const hooks = new Map();
export const TEST_HOOKS = { register: (name, hook) => { if (!hooks.has(name)) hooks.set(name, []); hooks.get(name).push(hook); if (name === "setKeptHistoryForTests") forceKeptHistory(hook); } };
/** Item 13, DESIGN-COMPARE-01 CT16 (tests only): IRONTRELLIS_TEST_KEPT_HISTORY="<chunk bytes>:<minimum bytes>:<bound bytes>[:<file>]"
 * forces the comparison on the suite's small histories in every process of a test run; each process prints its counters at
 * exit as one "ITEM13-KEPT {...}" line, the trace that shows the comparisons ran: on stderr, or at the end of the file when one is
 * named. A whole suite names one: many tests read a command's stderr as its answer. */
function forceKeptHistory(hook) {
  const setting = process.env.IRONTRELLIS_TEST_KEPT_HISTORY;
  if (setting === undefined || setting === "") return;
  const parts = setting.split(":"), file = parts.slice(3).join(":");
  const [chunkBytes, minBytes, boundBytes] = parts.map(Number);
  void hook({ chunkBytes, minBytes, boundBytes });
  process.on("exit", () => {
    const line = "ITEM13-KEPT " + JSON.stringify(keptHistoryTotals) + String.fromCharCode(10);
    try { if (file === "") fs.writeSync(2, line); else fs.appendFileSync(file, line); } catch { /* diagnostics only */ }
  });
}
export const testHook = (name) => (...args) => {
  const list = hooks.get(name);
  if (list === undefined || list.length === 0) throw new Error(`test hook ${name}: its module is not loaded yet`);
  const results = list.map((hook) => hook(...args));
  return results.some((r) => r instanceof Promise) ? Promise.all(results).then((all) => all[0]) : results[0];
};
export const setCapacityLimitsForTests = testHook("setCapacityLimitsForTests");
export const setTransferLimitsForTests = testHook("setTransferLimitsForTests");
export const resetRefusalRateLimitsForTests = testHook("resetRefusalRateLimitsForTests");
export const resetRateCountsForTests = testHook("resetRateCountsForTests");
export const setPendingByteBoundForTests = testHook("setPendingByteBoundForTests");
export const setRotationFaultForTests = testHook("setRotationFaultForTests");
export const setRecoveryOrderForTests = testHook("setRecoveryOrderForTests");
export const setMigrationCutHookForTests = testHook("setMigrationCutHookForTests");
export const setVerifyThreadsForTests = testHook("setVerifyThreadsForTests");
/** Item 13, DESIGN-COMPARE-01 (kept-history.ts): the test-only chunk size, minimum, bound and faults; undefined resets. */
export const setKeptHistoryForTests = testHook("setKeptHistoryForTests");
/** Item 13: the process's account as figures, with whether this copy found it usable. */
export const keptHistoryAccountForTests = testHook("keptHistoryAccountForTests");
/** Item 13 (CT12): { tracked, shared }: whether a value shares a backing store with a chunk or a scratch. */
export const keptBackingSharedForTests = testHook("keptBackingSharedForTests");
/** Item 13 (store.ts): a store's kept bytes as figures and its raw digests (no byte). */
export const keptHistoryOfStoreForTests = testHook("keptHistoryOfStoreForTests");
/** Item 13 (store.ts): empty a store's kept bytes now, leaving the old content in its chunks. */
export const emptyKeptHistoryForTests = testHook("emptyKeptHistoryForTests");
/** Item 13 (store.ts): true lists every store made from now; false stops. Returns the stores listed so far. */
export const keptStoresForTests = testHook("keptStoresForTests");
/** Item 13 (store.ts, Astra 180607Z): one full check now, outside a tenure (CT23 (c) command entry); true on a match. */
export const forceFullCheckForTests = testHook("forceFullCheckForTests");
/** Item 13 (store.ts, Astra 192021Z): the next promotion finds a pending session command at its real guard (CT23 (b)). */
export const pendingCommandAtNextPromotionForTests = testHook("pendingCommandAtNextPromotionForTests");
/** Item 13 (store.ts): one reload now (CT11 replacement of a session's owner). */
export const reloadForTests = testHook("reloadForTests");
export const useNodeCryptoForTests = testHook("useNodeCryptoForTests");
export const setCandidateIndexThresholdForTests = testHook("setCandidateIndexThresholdForTests");
export const observeAlgebraForTests = testHook("observeAlgebraForTests");
/** backing-version.ts: place the process-wide change epoch (MEM-01 Stage 2, T-LED-10c); module-private in the build. */
export const setBackingEpochForTests = testHook("setBackingEpochForTests");
// f24: the Windows rotation publication seams (windows-rotation.ts): stand-in child, clock, sleep, folders, terminal, prompt switch.
export const setWindowsRotationSeamsForTests = testHook("setWindowsRotationSeamsForTests");
// MR-466: the trusted-input walk's lstat, and a hook between its open, decision and read (core trusted-input.ts).
export const setTrustedInputLstatForTests = testHook("setTrustedInputLstatForTests");
export const setTrustedInputReadHookForTests = testHook("setTrustedInputReadHookForTests");
export const setTrustedInputFolderStatForTests = testHook("setTrustedInputFolderStatForTests");
export const setWitnessPolicyReaderUidForTests = testHook("setWitnessPolicyReaderUidForTests");
export const resetWitnessPolicyReaderForTests = testHook("resetWitnessPolicyReaderForTests");

// MEM-01 3C commit C4: the seam keys of the held history descriptor (PSEUDOCODE-06 C1 stableHeld() and C3's cold load;
// TESTS-06 3C: "The descriptor identity seam can vary one stat field independently from a named line's bytes"; C1; C2 "Set
// read count to positive short, then normal; separately return premature zero or throw on positional read"; C3 "fail fstat").
// Core takes the held descriptor's identity and its positional reads with node:fs's own fstatSync and readSync
// (s1/foundation.ts) and reads no seam there, so these keys are kept and checked here: while any key is set, node:fs's two
// functions are wrapped (and the ES-module bindings synced, so src and dist call the wrappers) and each call on the named
// descriptor consults the keys; with none set, node:fs is put back. No other descriptor is touched. Nothing in src or dist
// reads these keys, and a packed install has no live module.
//   fd         the held descriptor (required with any other key; alone, it only traces)
//   statField  {field, when?}    that one stat field (dev, ino, size, mode, uid, gid, nlink, mtimeNs, ctimeNs, ...) of the
//                                descriptor reads one more; the other fields and the file are unchanged
//   statThrow  {when?}           the stat throws Error "EIO: i/o error, fstat" (code EIO, syscall fstat)
//   shortRead  {count, when?}    a positional read returns at most count (a positive integer) bytes; the caller reads the rest
//   zeroRead   {when?}           a positional read returns 0 without reading (a premature end)
//   readThrow  {when?}           a positional read throws Error "EIO: i/o error, read" (code EIO, syscall read)
//   lineBytes  {at, xor, when?}  the byte at file offset at reads as itself XOR xor (1..255); the file is unchanged
// when(call, trace) decides each call (absent: every call); call is the call's trace entry {op: "fstat" | "read", seq,
// position, length, count} (count is set after a read). heldDescriptorFired counts each key's fires; heldDescriptorTrace lists
// every call on the descriptor. Each set (undefined clears) replaces every key and empties both.
export const HELD_DESCRIPTOR = Object.create(null);
export const heldDescriptorTrace = [];
export const heldDescriptorFired = Object.create(null);
const HELD_DESCRIPTOR_KEYS = ["fd", "statField", "statThrow", "shortRead", "zeroRead", "readThrow", "lineBytes"];
const eio = (syscall) => Object.assign(new Error(`EIO: i/o error, ${syscall}`), { code: "EIO", errno: -5, syscall });
// node:fs's functions as they were when the wrappers went in; kept after they come out, so a wrapper someone still holds
// passes every call through.
let heldFs, heldInstalled = false;
const heldFires = (key, call) => {
  const armed = HELD_DESCRIPTOR[key];
  if (armed === undefined || (armed.when !== undefined && !armed.when(call, heldDescriptorTrace))) return undefined;
  heldDescriptorFired[key] = (heldDescriptorFired[key] ?? 0) + 1;
  return armed;
};
function heldFstatSync(fd, options) {
  if (fd !== HELD_DESCRIPTOR.fd) return heldFs.fstatSync(fd, options);
  const call = { op: "fstat", seq: heldDescriptorTrace.length + 1, position: undefined, length: undefined, count: undefined };
  heldDescriptorTrace.push(call);
  if (heldFires("statThrow", call) !== undefined) throw eio("fstat");
  const stat = heldFs.fstatSync(fd, options), changed = heldFires("statField", call);
  if (changed === undefined) return stat;
  return new Proxy(stat, { get(target, name) {
    const value = Reflect.get(target, name, target);
    if (name === changed.field) return typeof value === "bigint" ? value + 1n : value + 1;
    return typeof value === "function" ? value.bind(target) : value;
  } });
}
function heldReadSync(fd, buffer, offsetOrOptions, length, position) {
  if (fd !== HELD_DESCRIPTOR.fd) return heldFs.readSync(...arguments);
  let offset = offsetOrOptions;
  if (offsetOrOptions !== null && typeof offsetOrOptions === "object") ({ offset = 0, length = buffer.byteLength - offset, position = null } = offsetOrOptions);
  offset ??= 0; length ??= buffer.byteLength - offset;
  const call = { op: "read", seq: heldDescriptorTrace.length + 1, position, length, count: undefined };
  heldDescriptorTrace.push(call);
  if (heldFires("readThrow", call) !== undefined) throw eio("read");
  if (heldFires("zeroRead", call) !== undefined) { call.count = 0; return 0; }
  const short = heldFires("shortRead", call);
  const count = heldFs.readSync(fd, buffer, offset, short === undefined ? length : Math.min(length, short.count), position);
  call.count = count;
  const bytes = HELD_DESCRIPTOR.lineBytes, at = typeof position === "bigint" ? Number(position) : position;
  if (bytes !== undefined && count > 0 && typeof at === "number" && at <= bytes.at && bytes.at < at + count && heldFires("lineBytes", call) !== undefined) buffer[offset + bytes.at - at] ^= bytes.xor;
  return count;
}
const heldKey = (values, key, check) => {
  const value = values[key];
  if (value === undefined) return;
  if (value === null || typeof value !== "object" || (value.when !== undefined && typeof value.when !== "function") || !check(value)) throw new Error(`invalid held-descriptor seam ${key}`);
};
export const setHeldDescriptorSeamsForTests = (values) => {
  if (values !== undefined) {
    for (const key of Object.keys(values)) if (!HELD_DESCRIPTOR_KEYS.includes(key)) throw new Error(`unknown held-descriptor seam key ${key}`);
    if (!Number.isSafeInteger(values.fd) || values.fd < 0) throw new Error("held-descriptor seams need the held descriptor (fd)");
    heldKey(values, "statField", (v) => typeof v.field === "string" && v.field !== "");
    heldKey(values, "statThrow", () => true);
    heldKey(values, "shortRead", (v) => Number.isSafeInteger(v.count) && v.count > 0);
    heldKey(values, "zeroRead", () => true);
    heldKey(values, "readThrow", () => true);
    heldKey(values, "lineBytes", (v) => Number.isSafeInteger(v.at) && v.at >= 0 && Number.isInteger(v.xor) && v.xor >= 1 && v.xor <= 255);
  }
  for (const key of Object.keys(HELD_DESCRIPTOR)) delete HELD_DESCRIPTOR[key];
  for (const key of Object.keys(heldDescriptorFired)) delete heldDescriptorFired[key];
  heldDescriptorTrace.length = 0;
  if (values !== undefined) Object.assign(HELD_DESCRIPTOR, values);
  const armed = HELD_DESCRIPTOR.fd !== undefined;
  if (armed && !heldInstalled) {
    heldFs = { fstatSync: fs.fstatSync, readSync: fs.readSync }; heldInstalled = true;
    fs.fstatSync = heldFstatSync; fs.readSync = heldReadSync; syncBuiltinESMExports();
  } else if (!armed && heldInstalled) {
    if (fs.fstatSync === heldFstatSync) fs.fstatSync = heldFs.fstatSync;
    if (fs.readSync === heldReadSync) fs.readSync = heldFs.readSync;
    heldInstalled = false; syncBuiltinESMExports();
  }
};

// MEM-01 3C commit C4: the scanner's own record hash of one held line (TESTS-06 C4: "Hold two valid hashes fixed and change
// the third: scanner only"). The scan of the held history checks each line's recordHash against the record hash it computes
// itself (store.ts parseLine, hash.ts recordHash); the engine's hasher and the held backing's expected hash compute the same
// value independently, later, for the same position. Nothing in src reads a seam there, so while this key is set node:crypto's
// createHash is wrapped (the ES-module bindings synced) and, of the sha256 computations whose input is a format-2 record-hash
// preimage ("irontrellis-record/2" 0x00 previous eventHash be64(position), 93 bytes) for that position, the first, which is
// the scanner's parse of the line, returns digest instead; every other computation is untouched.
//   position   the line's position (a safe integer >= 0)
//   digest     the 0x-prefixed 64-hex-digit hash the scanner's computation returns
//   when?      (computation) => boolean, for the first computation (absent: always)
// scanRecordHashTrace lists every record-hash computation for that position: {position, nth, replaced, stack}.
export const SCAN_RECORD_HASH = Object.create(null);
export const scanRecordHashTrace = [];
const RECORD_PREIMAGE = Buffer.concat([Buffer.from("irontrellis-record/2", "utf8"), Buffer.from([0])]);
let scanCreateHash, scanInstalled = false;
function scanRecordCreateHash(algorithm, options) {
  const real = scanCreateHash(algorithm, options);
  if (SCAN_RECORD_HASH.position === undefined || String(algorithm).toLowerCase() !== "sha256") return real;
  let parts = [], bytes = 0;
  const update = function (data, encoding) {
    real.update(data, encoding);
    if (parts !== undefined) { const chunk = typeof data === "string" ? Buffer.from(data, encoding) : Buffer.from(data.buffer, data.byteOffset, data.byteLength); bytes += chunk.length; if (bytes > 93) parts = undefined; else parts.push(Buffer.from(chunk)); }
    return proxy;
  };
  const digest = function (encoding) {
    let out = real.digest();
    const input = parts === undefined ? undefined : Buffer.concat(parts);
    if (input !== undefined && input.length === 93 && input.subarray(0, RECORD_PREIMAGE.length).equals(RECORD_PREIMAGE) && input.readBigUInt64BE(85) === BigInt(SCAN_RECORD_HASH.position)) {
      const entry = { position: SCAN_RECORD_HASH.position, nth: scanRecordHashTrace.length + 1, replaced: false, stack: new Error().stack ?? "" };
      if (entry.nth === 1 && (SCAN_RECORD_HASH.when === undefined || SCAN_RECORD_HASH.when(entry))) { out.write(SCAN_RECORD_HASH.digest.slice(2), 0, 32, "hex"); entry.replaced = true; }
      scanRecordHashTrace.push(entry);
    }
    return encoding === undefined ? out : out.toString(encoding);
  };
  const proxy = new Proxy(real, { get(target, name) {
    if (name === "update") return update;
    if (name === "digest") return digest;
    const value = Reflect.get(target, name, target);
    return typeof value === "function" ? value.bind(target) : value;
  } });
  return proxy;
}
export const setScanRecordHashForTests = (values) => {
  if (values !== undefined) {
    for (const key of Object.keys(values)) if (!["position", "digest", "when"].includes(key)) throw new Error(`unknown scan record hash seam key ${key}`);
    if (!Number.isSafeInteger(values.position) || values.position < 0 || typeof values.digest !== "string" || !/^0x[0-9a-f]{64}$/.test(values.digest) || (values.when !== undefined && typeof values.when !== "function")) throw new Error("invalid scan record hash seam");
  }
  for (const key of Object.keys(SCAN_RECORD_HASH)) delete SCAN_RECORD_HASH[key];
  scanRecordHashTrace.length = 0;
  if (values !== undefined) Object.assign(SCAN_RECORD_HASH, values);
  const armed = SCAN_RECORD_HASH.position !== undefined;
  if (armed && !scanInstalled) { scanCreateHash = crypto.createHash; scanInstalled = true; crypto.createHash = scanRecordCreateHash; syncBuiltinESMExports(); }
  else if (!armed && scanInstalled) { if (crypto.createHash === scanRecordCreateHash) crypto.createHash = scanCreateHash; scanInstalled = false; syncBuiltinESMExports(); }
};

// SPEC-HEAP-SELF-RAISE-05 4.8: the heap step's five seams, filled from the environment of the process under test. A seam whose
// variable is unset stays absent, so the product reads the real figure. The trace appends one JSON line per record to the file
// IRONTRELLIS_TEST_HEAP_TRACE names, and ends the process (exit 70) instead of writing a fifth "restart" line for one process id,
// so a looping build stops rather than spins. No environment value is ever written by this module.
const heapEnv = (name) => { const v = process.env[name]; return v === undefined || v === "" ? undefined : v; };
const heapMiB = (name) => { const v = heapEnv(name); if (v === undefined) return undefined; const n = Number(v); if (!Number.isSafeInteger(n) || n < 0) throw new Error(name + " must be a whole number of MiB"); return n; };
export const HEAP_START = {};
{
  const limit = heapMiB("IRONTRELLIS_TEST_HEAP_DEFAULT_LIMIT_MIB"); if (limit !== undefined) HEAP_START.defaultHeapLimitMiB = limit;
  const total = heapMiB("IRONTRELLIS_TEST_MEMORY_TOTAL_MIB"); if (total !== undefined) HEAP_START.totalMemoryBytes = total * 2 ** 20;
  const constrained = heapEnv("IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB");
  if (constrained !== undefined) HEAP_START.constrainedMemoryBytes = constrained === "max" ? 2 ** 64 : constrained === "0" ? 0 : heapMiB("IRONTRELLIS_TEST_MEMORY_CONSTRAINED_MIB") * 2 ** 20;
  const root = heapEnv("IRONTRELLIS_TEST_CGROUP_ROOT"); if (root !== undefined) HEAP_START.cgroupRoot = root;
  // Astra-Sec finding 3 (AS-3): outside Linux the step cannot read NODE_OPTIONS as the process started and does not raise. A test
  // on such a system that exercises the raise says, with IRONTRELLIS_TEST_START_OPTIONS_VERIFIED=1, that this run has no preload.
  if (heapEnv("IRONTRELLIS_TEST_START_OPTIONS_VERIFIED") === "1") HEAP_START.startOptionsVerified = true;
  const tracePath = heapEnv("IRONTRELLIS_TEST_HEAP_TRACE");
  if (tracePath !== undefined) {
    HEAP_START.trace = (record) => {
      if (record?.kind === "restart") {
        let restarts = 0;
        try { for (const line of fs.readFileSync(tracePath, "utf8").split("\n")) { if (!line) continue; const r = JSON.parse(line); if (r.kind === "restart" && r.pid === record.pid) restarts += 1; } } catch { /* no trace yet */ }
        if (restarts >= 4) { fs.appendFileSync(tracePath, JSON.stringify({ kind: "loop-stopped", pid: process.pid }) + "\n"); process.exit(70); }
      }
      fs.appendFileSync(tracePath, JSON.stringify({ ...record, pid: record?.pid ?? process.pid, at: new Date().toISOString() }) + "\n");
    };
  }
}
